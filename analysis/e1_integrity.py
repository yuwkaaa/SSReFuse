#!/usr/bin/env python3
"""E1: benchmark integrity and denominator audit.

Writes:
  analysis/data/cases.csv
  analysis/data/labels.csv
  analysis/data/provenance.csv
  analysis/results/predictions.csv
  analysis/results/exclusions.csv
  analysis/results/e1_report.md

The script is deterministic and offline; it reads the committed corpus and
local run artifacts under results/ and never calls a model.
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(REPO))

from analysis.common import (  # noqa: E402
    DATA_DIR, EXPECTED_DIR, METHODS, METHOD_LABELS, OUT_DIR, REPO,
    TRANSCRIPT_DIR, build_predictions, load_corpus, load_probe_dynamic,
    load_static_runs, inventory_proposed, write_csv,
)
from ssrefuse.harness.payloads import FAMILY_BY_ID  # noqa: E402

REPORT = OUT_DIR / "e1_report.md"


def _entry_summary(variant) -> tuple[str, str, str]:
    entry = getattr(variant, "entry", {}) or {}
    if "steps" in entry:
        for step in entry.get("steps", []):
            return (str(step.get("method", "")), str(step.get("path", "")),
                    str(step.get("payload_kind", variant.payload_kind)))
    return (str(entry.get("method", "")), str(entry.get("path", "")),
            str(variant.payload_kind))


def main() -> int:
    corpus = load_corpus()
    dyn = load_probe_dynamic(corpus)
    predictions = build_predictions(corpus, dyn)
    validation = corpus.validate(set(FAMILY_BY_ID))
    proposed = inventory_proposed(corpus)
    all_ids = [v.id for v in corpus.variants]
    paired_ids = sorted(proposed)

    cases = []
    labels = []
    provenance = []
    for variant in corpus.variants:
        method, path, payload_kind = _entry_summary(variant)
        confirmed = "vulnerable" if (dyn is not None
                                     and dyn.bypass_count(variant.id) > 0) else "safe"
        bypass_count = dyn.bypass_count(variant.id) if dyn is not None else ""
        cases.append({
            "variant_id": variant.id,
            "app": variant.app,
            "language": variant.lang,
            "file": variant.file,
            "line_start": variant.line_start,
            "line_end": variant.line_end,
            "label": variant.label,
            "guards": ";".join(variant.guards),
            "flow": variant.flow,
            "sink": variant.sink,
            "payload_kind": payload_kind,
            "uses_shared": ";".join(variant.uses_shared),
            "entry_method": method,
            "entry_path": path,
        })
        labels.append({
            "variant_id": variant.id,
            "app": variant.app,
            "label": variant.label,
            "confirmed_label": confirmed,
            "label_matches_probe": str(confirmed == variant.label).lower(),
            "probe_bypass_count": bypass_count,
            "why_safe": variant.why_safe,
            "notes": variant.notes,
        })
        provenance.append({
            "variant_id": variant.id,
            "app": variant.app,
            "file": variant.file,
            "line_start": variant.line_start,
            "line_end": variant.line_end,
            "uses_shared": ";".join(variant.uses_shared),
            "shared_spans": json.dumps(
                {k: list(v) for k, v in sorted(variant.shared_spans.items())},
                sort_keys=True),
            "entry_method": method,
            "entry_path": path,
            "payload_kind": payload_kind,
            "label": variant.label,
            "confirmed_label": confirmed,
            "label_matches_probe": str(confirmed == variant.label).lower(),
            "markers": "@ssrefuse:begin/end",
        })

    write_csv(DATA_DIR / "cases.csv",
              ["variant_id", "app", "language", "file", "line_start", "line_end",
               "label", "guards", "flow", "sink", "payload_kind", "uses_shared",
               "entry_method", "entry_path"], cases)
    write_csv(DATA_DIR / "labels.csv",
              ["variant_id", "app", "label", "confirmed_label",
               "label_matches_probe", "probe_bypass_count", "why_safe", "notes"],
              labels)
    write_csv(DATA_DIR / "provenance.csv",
              ["variant_id", "app", "file", "line_start", "line_end", "uses_shared",
               "shared_spans", "entry_method", "entry_path", "payload_kind",
               "label", "confirmed_label", "label_matches_probe", "markers"],
              provenance)

    prediction_rows = []
    exclusion_rows = []
    for method in METHODS:
        for variant in corpus.variants:
            entry = predictions[method][variant.id]
            status = entry["status"]
            prediction_rows.append({
                "variant_id": variant.id,
                "label": variant.label,
                "method": method,
                "method_label": METHOD_LABELS[method],
                "status": status,
                "predicted_positive": str(bool(entry["predicted_positive"])).lower(),
                "covered": str(bool(entry["covered"])).lower(),
                "definite": str(bool(entry["definite"])).lower(),
                "prober_resolved": str(bool(entry["prober_resolved"])).lower(),
                "source_line": entry.get("source_line") or "",
            })
            if status in ("no_candidate", "abstain", "prober_resolved", "parse_error"):
                reason = {
                    "no_candidate": "no candidate / not evaluated for this method",
                    "abstain": "judge returned needs_dynamic_test",
                    "prober_resolved": "judge abstained; settled by the prober",
                    "parse_error": "answer could not be parsed into a verdict",
                }[status]
                exclusion_rows.append({
                    "variant_id": variant.id,
                    "label": variant.label,
                    "method": method,
                    "status": status,
                    "reason": reason,
                })
    write_csv(OUT_DIR / "predictions.csv",
              ["variant_id", "label", "method", "method_label", "status",
               "predicted_positive", "covered", "definite", "prober_resolved",
               "source_line"], prediction_rows)
    write_csv(OUT_DIR / "exclusions.csv",
              ["variant_id", "label", "method", "status", "reason"],
              exclusion_rows)

    # Shared-helper attribution audit.
    runs = load_static_runs()
    shared_map = []
    old_ids = set()
    all_owner_ids = set()
    if "inventory" in runs:
        seen = set()
        for raw in runs["inventory"]["candidates"]:
            key = (raw["file"], raw["line"])
            owners = corpus.attribute_all(raw["file"], raw["line"])
            all_owner_ids.update(v.id for v in owners)
            one = corpus.attribute(raw["file"], raw["line"])
            if one is not None:
                old_ids.add(one.id)
            if len(owners) > 1 and key not in seen:
                seen.add(key)
                shared_map.append((Path(raw["file"]).name, raw["line"],
                                   [v.id for v in owners]))
    missing_old = sorted(all_owner_ids - old_ids)

    # Status counts and coverage table.
    status_names = ["vulnerable", "safe", "abstain", "no_candidate",
                    "prober_resolved", "parse_error"]
    coverage_rows = []
    for method in METHODS:
        entries = [predictions[method][vid] for vid in all_ids]
        counts = {name: sum(1 for e in entries if e["status"] == name)
                  for name in status_names}
        covered = sum(1 for e in entries if e["covered"])
        definite = sum(1 for e in entries if e["definite"])
        abstain = counts["abstain"] + counts["prober_resolved"]
        abstain_rate = abstain / covered if covered else 0.0
        coverage_rows.append({
            "method": method, "method_label": METHOD_LABELS[method],
            **counts, "covered": covered, "definite": definite,
            "candidate_coverage": covered / len(all_ids),
            "decisive_coverage": definite / len(all_ids),
            "abstention_rate": abstain_rate,
        })

    # Paired samples used by E2.
    common_covered = sorted(
        vid for vid in all_ids
        if all(predictions[m][vid]["covered"] for m in METHODS
               if m in ("llm_whole_file_generic_high", "llm_one_round_high",
                        "llm_guard_aware_high", "cascade_high")))
    common_definite_guard = sorted(
        vid for vid in paired_ids if predictions["llm_guard_aware_high"][vid]["definite"])

    lines = [
        "# E1 — Benchmark integrity report",
        "",
        f"- generated (UTC): {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}",
        f"- corpus: {len(corpus.variants)} variants; "
        f"vulnerable={sum(1 for v in corpus.variants if v.label == 'vulnerable')}; "
        f"safe={sum(1 for v in corpus.variants if v.label == 'safe')}",
        f"- validation: {'ok' if not validation.problems else 'PROBLEMS'} "
        f"({validation.variants_declared} declared, {validation.markers_found} markers)",
        "",
        "## Validation output",
        "",
        "```",
        validation.render(),
        "```",
        "",
        "## Shared-helper attribution",
        "",
        "`Corpus.attribute_all` maps a finding inside a shared helper to every",
        "variant that declares that helper. The earlier whole-file baseline used",
        "single-owner `Corpus.attribute`, which dropped variants whose only",
        "candidate was a shared helper line.",
        "",
        f"- inventory candidates map to {len(all_owner_ids)} unique variants with "
        f"`attribute_all` vs {len(old_ids)} with single-owner `attribute`",
        f"- variants recovered by multi-owner attribution: "
        f"{', '.join(missing_old) if missing_old else 'none'}",
        f"- shared-helper candidate locations mapping to more than one variant: "
        f"{len(shared_map)}",
    ]
    for name, line, variants in shared_map:
        lines.append(f"  - `{name}:{line}` -> {', '.join(variants)}")
    lines += [
        "",
        "## Label check against the prober",
        "",
        f"- labels checked: {len(labels)}",
        f"- mismatches: {sum(1 for row in labels if row['label_matches_probe'] != 'true')}",
        "",
        "## Status counts and coverage (72 variants)",
        "",
        "| method | vuln | safe | abstain | no_candidate | prober_resolved | "
        "parse_error | covered | definite | candidate_cov | decisive_cov | "
        "abstention_rate |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for row in coverage_rows:
        lines.append(
            f"| {row['method_label']} | {row['vulnerable']} | {row['safe']} | "
            f"{row['abstain']} | {row['no_candidate']} | {row['prober_resolved']} | "
            f"{row['parse_error']} | {row['covered']} | {row['definite']} | "
            f"{row['candidate_coverage']:.3f} | {row['decisive_coverage']:.3f} | "
            f"{row['abstention_rate']:.3f} |")
    lines += [
        "",
        "## Denominator notes",
        "",
        f"- inventory-proposed variants: {len(paired_ids)} "
        f"({sum(1 for vid in paired_ids if corpus.by_id(vid).label == 'vulnerable')} "
        f"vulnerable / "
        f"{sum(1 for vid in paired_ids if corpus.by_id(vid).label == 'safe')} safe)",
        f"- common covered set for the candidate-based LLM methods: "
        f"{len(common_covered)}",
        f"- common definite set for guard-aware LLM: {len(common_definite_guard)}",
        "- the earlier 64-row comparison was an artifact of dropping the two",
        "  shared-helper variants (`py-004`, `js-004`) and six inventory-uncovered",
        "  safe variants from the denominator; E2 recomputes on 72 / 66 / 62.",
        "",
        "## Artifacts written",
        "",
        "- `analysis/data/cases.csv`",
        "- `analysis/data/labels.csv`",
        "- `analysis/data/provenance.csv`",
        "- `analysis/results/predictions.csv`",
        "- `analysis/results/exclusions.csv`",
        "- `analysis/results/e1_report.md`",
    ]
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text("\n".join(lines) + "\n", encoding="utf-8")

    print(f"corpus variants: {len(corpus.variants)}")
    print(f"validation: {validation.variants_declared} declared, "
          f"{validation.markers_found} markers, problems={validation.problems}")
    print(f"inventory shared-helper recovered: {missing_old}")
    print(f"shared-helper locations: {shared_map}")
    print(f"inventory proposed: {len(paired_ids)}; common covered: "
          f"{len(common_covered)}; common definite guard-aware: "
          f"{len(common_definite_guard)}")
    print(f"label mismatches: "
          f"{sum(1 for row in labels if row['label_matches_probe'] != 'true')}")
    for row in coverage_rows:
        print(f"{row['method_label']:<28} covered={row['covered']:>2} "
              f"definite={row['definite']:>2} abstain_rate={row['abstention_rate']:.3f}")
    print(f"wrote {REPORT.relative_to(REPO)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
