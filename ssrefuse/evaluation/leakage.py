"""Corpus duplication, near-duplicate and annotation-leakage audit.

PrimeVul's central lesson is that duplication and label leakage can turn an
apparently strong vulnerability benchmark into a memorisation test and cut a
reported F1 from 68 to 3. A 72-variant lab is small enough to audit directly, so
this module reports what a reader would otherwise have to trust:

* exact duplicate variants (normalised tokens, comments stripped);
* near-duplicate pairs and clusters, using a structure shingle that keeps
  control flow and operators and replaces identifiers, numbers and strings with
  placeholders. Paired vulnerable/safe controls are expected to be similar; the
  report keeps cross-label pairs separate from same-label duplication.
* annotation leakage: comments or docstrings inside a variant span that name
  the label, the guard or the attack family. The LLM slicer strips these, but a
  detector that reads raw source does not, and the audit should make the
  difference visible.

The audit is not a train/test split. The lab is synthetic and has no temporal
order; the real-world CVE set is a separate, post-cutoff tier. The report says
so rather than inventing a split the corpus does not have.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path

from ssrefuse import slicing, slicing_js, slicing_php
from ssrefuse.corpus import REPO_ROOT, Corpus, Variant

DEFAULT_THRESHOLD = 0.80
SHINGLE = 5

_JS_SUFFIXES = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts"}
_PHP_SUFFIXES = {".php", ".phtml"}

_TOKEN_RE = re.compile(
    r'[A-Za-z_$][A-Za-z0-9_$]*'
    r'|\d+(?:\.\d+)?'
    r'|"(?:\\.|[^"\\])*"'
    r"|'(?:\\.|[^'\\])*'"
    r'|[^\s]'
)

# Kept in the structure stream. The list is deliberately conservative: it is
# the control-flow and declaration vocabulary shared by the three lab languages,
# not a full grammar. A missing keyword becomes ID, which makes two variants look
# slightly more similar, never less.
_KEYWORDS = {
    "and", "as", "async", "await", "break", "case", "catch", "class", "const",
    "continue", "def", "default", "delete", "do", "else", "elseif", "except",
    "export", "extends", "false", "finally", "for", "foreach", "from",
    "function", "if", "import", "in", "instanceof", "let", "new", "None",
    "not", "null", "or", "pass", "raise", "return", "static", "switch", "this",
    "throw", "true", "try", "typeof", "var", "while", "with", "yield",
}

_LEAK_RE = re.compile(
    r"\b(vulnerable|safe|bypass|attack|exploit|ssrf|guard|denylist|allowlist)\b",
    re.IGNORECASE,
)


@dataclass
class NearPair:
    a: str
    b: str
    app_a: str
    app_b: str
    lang: str
    structure: float
    lexical: float
    same_label: bool
    guards_a: list[str] = field(default_factory=list)
    guards_b: list[str] = field(default_factory=list)
    flow_a: str = ""
    flow_b: str = ""
    sink_a: str = ""
    sink_b: str = ""
    same_guards: bool = False
    same_flow: bool = False
    same_sink: bool = False
    classification: str = ""

    def as_dict(self) -> dict:
        return dict(vars(self))


@dataclass
class AnnotationLeak:
    variant: str
    app: str
    line: int
    words: list[str]
    text: str

    def as_dict(self) -> dict:
        return dict(vars(self))


@dataclass
class LeakageReport:
    variants: int
    languages: dict[str, int]
    threshold: float
    exact_groups: list[list[str]] = field(default_factory=list)
    near_pairs: list[NearPair] = field(default_factory=list)
    cross_label_pairs: list[NearPair] = field(default_factory=list)
    clusters: list[list[str]] = field(default_factory=list)
    structural_clusters: list[list[str]] = field(default_factory=list)
    annotation_leaks: list[AnnotationLeak] = field(default_factory=list)
    shared_helpers: dict[str, list[str]] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    @property
    def distinct_behavioural_variants(self) -> int:
        covered = sum(len(cluster) for cluster in self.clusters)
        return len(self.clusters) + (self.variants - covered)

    @property
    def distinct_structural_variants(self) -> int:
        covered = sum(len(cluster) for cluster in self.structural_clusters)
        return len(self.structural_clusters) + (self.variants - covered)

    @property
    def behavioural_duplicates(self) -> list[NearPair]:
        return [pair for pair in self.near_pairs
                if pair.classification == "same behaviour"]

    def as_dict(self) -> dict:
        return {
            "variants": self.variants,
            "languages": self.languages,
            "threshold": self.threshold,
            "distinct_behavioural_variants": self.distinct_behavioural_variants,
            "distinct_structural_variants": self.distinct_structural_variants,
            "behavioural_duplicates": len(self.behavioural_duplicates),
            "exact_groups": self.exact_groups,
            "near_pairs": [pair.as_dict() for pair in self.near_pairs],
            "cross_label_pairs": [pair.as_dict() for pair in self.cross_label_pairs],
            "clusters": self.clusters,
            "structural_clusters": self.structural_clusters,
            "annotation_leaks": [leak.as_dict() for leak in self.annotation_leaks],
            "shared_helpers": self.shared_helpers,
            "notes": self.notes,
        }

    def render(self) -> str:
        lines = [
            f"corpus duplication: {self.variants} variants, threshold "
            f"{self.threshold:.2f}",
            f"  distinct behavioural variants: {self.distinct_behavioural_variants} "
            f"(behavioural); {self.distinct_structural_variants} "
            f"(structural)",
            f"  exact duplicate groups: {len(self.exact_groups)}",
            f"  near-duplicate pairs: {len(self.near_pairs)} "
            f"(same-behaviour duplicates: {len(self.behavioural_duplicates)}; "
            f"cross-label: {len(self.cross_label_pairs)})",
            f"  annotation leaks: {len(self.annotation_leaks)}",
        ]
        if self.exact_groups:
            lines.append("  exact groups:")
            for group in self.exact_groups:
                lines.append("    " + ", ".join(group))
        if self.near_pairs:
            lines.append("  closest pairs:")
            for pair in self.near_pairs[:10]:
                lines.append(
                    f"    {pair.a} ~ {pair.b}  structure={pair.structure:.3f} "
                    f"lexical={pair.lexical:.3f}  {pair.classification}")
        if self.annotation_leaks:
            lines.append("  annotation examples:")
            for leak in self.annotation_leaks[:5]:
                lines.append(
                    f"    {leak.variant}:{leak.line}  {', '.join(leak.words)}")
        for note in self.notes:
            lines.append(f"  note: {note}")
        return "\n".join(lines)


def _clean_lines(variant: Variant, text: str) -> list[str]:
    suffix = Path(variant.file).suffix
    if suffix in (".py", ".pyi"):
        return slicing.strip_annotations(text)[0]
    if suffix in _JS_SUFFIXES:
        return slicing_js.strip_annotations(text)[0]
    if suffix in _PHP_SUFFIXES:
        return slicing_php.strip_annotations(text)[0]
    return text.splitlines()


def _tokens(text: str) -> tuple[str, ...]:
    return tuple(_TOKEN_RE.findall(text))


def _structure(tokens: tuple[str, ...]) -> tuple[str, ...]:
    out = []
    for token in tokens:
        if token in _KEYWORDS:
            out.append(token)
        elif token[0].isalpha() or token[0] in "_$":
            out.append("ID")
        elif token[0].isdigit():
            out.append("NUM")
        elif token[0] in "'\"":
            out.append("STR")
        else:
            out.append(token)
    return tuple(out)


def _shingles(tokens: tuple[str, ...], size: int = SHINGLE) -> set[tuple[str, ...]]:
    if len(tokens) <= size:
        return {tokens} if tokens else set()
    return {tokens[i:i + size] for i in range(len(tokens) - size + 1)}


def _jaccard(left: set, right: set) -> float:
    if not left and not right:
        return 1.0
    if not left or not right:
        return 0.0
    return len(left & right) / len(left | right)


def _digest(tokens: tuple[str, ...]) -> str:
    return hashlib.sha256("\x1f".join(tokens).encode("utf-8")).hexdigest()


def _variant_lines(variant: Variant, source: str) -> list[str]:
    lines = source.splitlines()
    if variant.line_start <= 0 or variant.line_end < variant.line_start:
        return []
    return lines[variant.line_start - 1:variant.line_end]


def _annotation_leaks(variant: Variant, raw_lines: list[str],
                      clean_lines: list[str]) -> list[AnnotationLeak]:
    leaks = []
    offset = variant.line_start - 1
    for index, raw in enumerate(raw_lines):
        clean = clean_lines[index] if index < len(clean_lines) else ""
        if raw == clean:
            continue
        if not clean.strip():
            removed = raw
        elif raw.startswith(clean):
            removed = raw[len(clean):]
        else:
            removed = raw
        words = sorted({m.group(1).lower() for m in _LEAK_RE.finditer(removed)})
        if words:
            leaks.append(AnnotationLeak(
                variant=variant.id, app=variant.app, line=offset + index + 1,
                words=words, text=removed.strip()[:180]))
    return leaks


def _fingerprint(corpus: Corpus, variant: Variant) -> tuple[tuple, tuple, list[AnnotationLeak]]:
    source = (REPO_ROOT / variant.file).read_text(encoding="utf-8")
    raw_lines = _variant_lines(variant, source)
    clean = _clean_lines(variant, source)
    clean_lines = clean[variant.line_start - 1:variant.line_end]
    tokens = _tokens("\n".join(clean_lines))
    leaks = _annotation_leaks(variant, raw_lines, clean_lines)
    return tokens, _structure(tokens), leaks


def _clusters(pairs: list[NearPair], ids: list[str]) -> list[list[str]]:
    parent = {name: name for name in ids}

    def find(name: str) -> str:
        while parent[name] != name:
            parent[name] = parent[parent[name]]
            name = parent[name]
        return name

    for pair in pairs:
        a, b = find(pair.a), find(pair.b)
        if a != b:
            parent[b] = a
    groups: dict[str, list[str]] = {}
    for name in ids:
        groups.setdefault(find(name), []).append(name)
    return sorted((sorted(group) for group in groups.values() if len(group) > 1),
                  key=lambda group: (-len(group), group))


def analyze(corpus: Corpus, threshold: float = DEFAULT_THRESHOLD) -> LeakageReport:
    report = LeakageReport(
        variants=len(corpus.variants),
        languages={},
        threshold=threshold,
        shared_helpers={
            variant.id: list(variant.uses_shared)
            for variant in corpus.variants if variant.uses_shared
        },
    )
    for variant in corpus.variants:
        report.languages[variant.lang] = report.languages.get(variant.lang, 0) + 1

    tokens: dict[str, tuple] = {}
    structure: dict[str, tuple] = {}
    meta: dict[str, Variant] = {}
    digests: dict[str, list[str]] = {}
    for variant in corpus.variants:
        token_seq, struct_seq, leaks = _fingerprint(corpus, variant)
        tokens[variant.id] = token_seq
        structure[variant.id] = struct_seq
        meta[variant.id] = variant
        digests.setdefault(_digest(token_seq), []).append(variant.id)
        report.annotation_leaks.extend(leaks)

    report.exact_groups = sorted(
        (sorted(group) for group in digests.values() if len(group) > 1),
        key=lambda group: (-len(group), group))

    ids = sorted(meta)
    for i, left in enumerate(ids):
        for right in ids[i + 1:]:
            if meta[left].lang != meta[right].lang:
                continue
            s_score = _jaccard(_shingles(structure[left]),
                               _shingles(structure[right]))
            if s_score < threshold:
                continue
            l_score = _jaccard(_shingles(tokens[left]), _shingles(tokens[right]))
            pair = NearPair(
                a=left, b=right,
                app_a=meta[left].app, app_b=meta[right].app,
                lang=meta[left].lang, structure=round(s_score, 4),
                lexical=round(l_score, 4),
                same_label=meta[left].label == meta[right].label,
                guards_a=list(meta[left].guards),
                guards_b=list(meta[right].guards),
                flow_a=meta[left].flow, flow_b=meta[right].flow,
                sink_a=meta[left].sink, sink_b=meta[right].sink,
                same_guards=set(meta[left].guards) == set(meta[right].guards),
                same_flow=meta[left].flow == meta[right].flow,
                same_sink=meta[left].sink == meta[right].sink,
            )
            if (pair.same_guards and pair.same_flow and pair.same_sink
                    and pair.same_label):
                pair.classification = "same behaviour"
            elif pair.same_guards and not pair.same_sink:
                pair.classification = "same guard, client differential"
            elif not pair.same_label:
                pair.classification = "cross-label scaffolding"
            else:
                pair.classification = "different-guard scaffolding"
            report.near_pairs.append(pair)
            if not pair.same_label:
                report.cross_label_pairs.append(pair)
    report.near_pairs.sort(key=lambda pair: -pair.structure)
    report.cross_label_pairs.sort(key=lambda pair: -pair.structure)
    report.structural_clusters = _clusters(report.near_pairs, ids)
    report.clusters = _clusters(report.behavioural_duplicates, ids)

    report.notes = [
        "cross-label near pairs are flagged for review; closeness alone is not "
        "label leakage, and the classification says which guard and sink differ",
        "same-behaviour pairs (same guard, flow, sink and label) are the ones "
        "that reduce the count of distinct behavioural variants; scaffolding reuse is reported "
        "but not counted as a duplicate",
        "the lab is synthetic and has no temporal order; the CVE-2026 set is a "
        "separate post-cutoff tier, so no train/test split is computed here",
        "shared helpers are counted per variant and excluded from the body "
        "fingerprint; duplication in a shared helper is a single source span",
    ]
    return report
