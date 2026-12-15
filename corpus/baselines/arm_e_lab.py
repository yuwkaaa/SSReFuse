#!/usr/bin/env python3
"""Arm E on the 72-variant lab: candidate recall of the plain-regex generator.

The CVE arm E result measured whether regex candidates let the judge reach the
sink on four files. This script measures the generator itself on the scored lab
without calling a model: for each variant, do the same regex patterns match any
line inside its marked span? It answers the generality question the reviewer
asked (the regexes were written after the CVE sink shapes were known).

Run from the repository root:

    python corpus/baselines/arm_e_lab.py
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "corpus" / "realworld" / "cve2026"))

from arm_e_regex import JS_PATTERNS, PHP_PATTERNS, PYTHON_PATTERNS  # noqa: E402
from ssrefuse.corpus import Corpus  # noqa: E402

OUT = HERE / "arm-e-lab-results.json"


def _patterns(lang: str) -> list[str]:
    if lang == "python":
        return PYTHON_PATTERNS
    if lang == "php":
        return PHP_PATTERNS
    return JS_PATTERNS


def main() -> int:
    corpus = Corpus()
    rows = []
    for variant in corpus.variants:
        source = (REPO / variant.file).read_text(encoding="utf-8").splitlines()
        spans = [(variant.line_start, variant.line_end)]
        spans += list(variant.shared_spans.values())
        patterns = _patterns(variant.lang)
        compiled = [re.compile(pattern) for pattern in patterns]
        matches = []
        for start, end in spans:
            for number in range(start, end + 1):
                line = source[number - 1]
                stripped = line.strip()
                if not stripped or stripped.startswith(("#", "//", "*", "/*")):
                    continue
                for pattern, regex in zip(patterns, compiled):
                    if regex.search(line):
                        matches.append({"line": number, "pattern": pattern})
                        break
        rows.append({
            "variant": variant.id,
            "app": variant.app,
            "lang": variant.lang,
            "label": variant.label,
            "guards": variant.guards,
            "matches": matches,
            "flagged": bool(matches),
        })

    vulnerable = [row for row in rows if row["label"] == "vulnerable"]
    safe = [row for row in rows if row["label"] == "safe"]
    tp = sum(1 for row in vulnerable if row["flagged"])
    fn = len(vulnerable) - tp
    fp = sum(1 for row in safe if row["flagged"])
    tn = len(safe) - fp
    precision = tp / (tp + fp) if (tp + fp) else None
    recall = tp / (tp + fn) if (tp + fn) else None
    f1 = (2 * precision * recall / (precision + recall)
          if precision and recall else None)
    by_lang = {}
    for lang in sorted({row["lang"] for row in rows}):
        lang_vuln = [row for row in vulnerable if row["lang"] == lang]
        by_lang[lang] = {
            "tp": sum(1 for row in lang_vuln if row["flagged"]),
            "vulnerable": len(lang_vuln),
            "fp": sum(1 for row in safe
                      if row["lang"] == lang and row["flagged"]),
            "safe": sum(1 for row in safe if row["lang"] == lang),
        }
    result = {
        "baseline": "plain-regex candidate generator on corpus/labs",
        "scores": {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
                   "precision": precision, "recall": recall, "f1": f1},
        "by_language": by_lang,
        "unflagged_vulnerable": [row["variant"] for row in vulnerable
                                 if not row["flagged"]],
        "flagged_safe": [row["variant"] for row in safe if row["flagged"]],
        "rows": rows,
    }
    OUT.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(f"TP={tp} FP={fp} FN={fn} TN={tn} "
          f"P={None if precision is None else round(precision, 3)} "
          f"R={None if recall is None else round(recall, 3)} "
          f"F1={None if f1 is None else round(f1, 3)}")
    print("by_language:", json.dumps(by_lang))
    print("unflagged vulnerable:", ", ".join(result["unflagged_vulnerable"]))
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
