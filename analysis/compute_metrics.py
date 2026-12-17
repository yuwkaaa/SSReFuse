#!/usr/bin/env python3
"""E2: fair baseline comparison across three evaluation views.

Reads the variant-level predictions written by e1_integrity.py and writes:
  analysis/results/metrics.csv
  analysis/results/e2_report.md
  analysis/expected/tables/e2_metrics.md

Views:
  end_to_end_72        all 72 variants; abstain and no_candidate count as no alert
  paired_inventory_66  the 66 variants proposed by the inventory, common to
                       every candidate-based method
  selective_definite   method-specific subset where the method gave a definite
                       answer (vulnerable or safe); coverage is reported
"""
from __future__ import annotations

import csv
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(REPO))

from analysis.common import (  # noqa: E402
    EXPECTED_DIR, METHODS, METHOD_LABELS, OUT_DIR, REPO,
    confusion, inventory_proposed, load_corpus, metrics_from_confusion,
    write_csv,
)

PREDICTIONS = OUT_DIR / "predictions.csv"
METRICS_CSV = OUT_DIR / "metrics.csv"
E2_MD = OUT_DIR / "e2_report.md"
EXPECTED_MD = EXPECTED_DIR / "e2_metrics.md"


def _fmt(value) -> str:
    if value is None:
        return "n/a"
    return f"{value:.3f}"


def _view_ids(corpus, predictions, method: str, view: str) -> list[str]:
    if view == "end_to_end_72":
        return [v.id for v in corpus.variants]
    if view == "paired_inventory_66":
        return sorted(inventory_proposed(corpus))
    return [v.id for v in corpus.variants
            if predictions[method][v.id]["definite"]]


def _status_counts(predictions, method: str, all_ids: list[str]) -> dict:
    entries = [predictions[method][vid] for vid in all_ids]
    names = ["vulnerable", "safe", "abstain", "no_candidate",
             "prober_resolved", "parse_error"]
    counts = {name: sum(1 for e in entries if e["status"] == name)
              for name in names}
    covered = sum(1 for e in entries if e["covered"])
    definite = sum(1 for e in entries if e["definite"])
    abstain = counts["abstain"] + counts["prober_resolved"]
    return {
        **counts, "covered": covered, "definite": definite,
        "candidate_coverage": covered / len(all_ids),
        "decisive_coverage": definite / len(all_ids),
        "abstention_rate": abstain / covered if covered else 0.0,
    }


def main() -> int:
    corpus = load_corpus()
    facts_path = OUT_DIR / "predictions.csv"
    if not facts_path.exists():
        raise SystemExit("run analysis/e1_integrity.py first")
    # Rebuild predictions from the same source so this script is self-contained.
    from analysis.common import build_predictions, load_probe_dynamic
    predictions = build_predictions(corpus, load_probe_dynamic(corpus))
    all_ids = [v.id for v in corpus.variants]
    paired = sorted(inventory_proposed(corpus))
    rows = []
    by_key = {}
    for method in METHODS:
        counts = _status_counts(predictions, method, all_ids)
        for view in ("end_to_end_72", "paired_inventory_66",
                     "selective_definite"):
            ids = _view_ids(corpus, predictions, method, view)
            conf = confusion(predictions, method, ids)
            metrics = metrics_from_confusion(conf)
            row = {
                "method": method,
                "method_label": METHOD_LABELS[method],
                "view": view,
                "n": metrics["n"],
                "tp": metrics["tp"], "fp": metrics["fp"],
                "fn": metrics["fn"], "tn": metrics["tn"],
                "precision": metrics["precision"],
                "recall": metrics["recall"],
                "f1": metrics["f1"],
                "specificity": metrics["specificity"],
                "balanced_accuracy": metrics["balanced_accuracy"],
                "mcc": metrics["mcc"],
                "view_coverage": metrics["n"] / len(all_ids),
                "candidate_coverage": counts["candidate_coverage"],
                "decisive_coverage": counts["decisive_coverage"],
                "abstention_rate": counts["abstention_rate"],
                "n_vulnerable_status": counts["vulnerable"],
                "n_safe_status": counts["safe"],
                "n_abstain": counts["abstain"],
                "n_no_candidate": counts["no_candidate"],
                "n_prober_resolved": counts["prober_resolved"],
                "n_parse_error": counts["parse_error"],
            }
            rows.append(row)
            by_key[(method, view)] = row

    fields = [
        "method", "method_label", "view", "n", "tp", "fp", "fn", "tn",
        "precision", "recall", "f1", "specificity", "balanced_accuracy",
        "mcc", "view_coverage", "candidate_coverage", "decisive_coverage",
        "abstention_rate", "n_vulnerable_status", "n_safe_status",
        "n_abstain", "n_no_candidate", "n_prober_resolved", "n_parse_error",
    ]
    write_csv(METRICS_CSV, fields, rows)

    lines = [
        "# E2 — Fair baseline comparison",
        "",
        f"generated (UTC): {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}",
        "",
        "Three views are reported for every method:",
        "",
        "- **end_to_end_72** — all 72 variants; an abstention or no_candidate is",
        "  counted as not raising an alert, matching the repository report's",
        "  convention.",
        "- **paired_inventory_66** — the 66 variants the inventory proposes",
        "  (54 vulnerable, 12 safe), the common sample on which every",
        "  candidate-based method has a candidate.",
        "- **selective_definite** — for each method, the variants where that method",
        "  gave a definite answer (`vulnerable` or `safe`; for the cascade this is",
        "  the judge-decided set, excluding prober-resolved cells). The N and",
        "  coverage are shown so selective numbers cannot be read without their",
        "  denominator.",
        "",
        "Metrics: P/R/F1, specificity, balanced accuracy, MCC; `coverage` is N/72;",
        "`abstention_rate` is (abstain + prober_resolved) divided by covered variants.",
        "",
    ]
    for view in ("end_to_end_72", "paired_inventory_66", "selective_definite"):
        lines += [
            f"## {view}",
            "",
            "| method | N | TP | FP | FN | TN | P | R | F1 | MCC | BA | Spec | coverage | abstain |",
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        ]
        for method in METHODS:
            row = by_key[(method, view)]
            lines.append(
                f"| {row['method_label']} | {row['n']} | {row['tp']} | "
                f"{row['fp']} | {row['fn']} | {row['tn']} | "
                f"{_fmt(row['precision'])} | {_fmt(row['recall'])} | "
                f"{_fmt(row['f1'])} | {_fmt(row['mcc'])} | "
                f"{_fmt(row['balanced_accuracy'])} | {_fmt(row['specificity'])} | "
                f"{row['view_coverage']:.3f} | {row['abstention_rate']:.3f} |")
        lines.append("")
    lines += [
        "## Checks against the teacher plan",
        "",
        "- The plan's 64-row comparison was the attribution artifact: the old",
        "  whole-file baseline used single-owner attribution and dropped",
        "  `py-004` and `js-004`. With `attribute_all` the common inventory-covered",
        "  set is 66, and guard-aware's definite common set is 62 (not 61).",
        "- Always-positive on 72: "
        f"TP={by_key[('always_positive', 'end_to_end_72')]['tp']}, "
        f"FP={by_key[('always_positive', 'end_to_end_72')]['fp']}, "
        f"F1={_fmt(by_key[('always_positive', 'end_to_end_72')]['f1'])}; "
        "class imbalance is reported explicitly.",
        "- On the paired 66 set, whole-file generic LLM is "
        f"{by_key[('llm_whole_file_generic_high', 'paired_inventory_66')]['tp']}/"
        f"{by_key[('llm_whole_file_generic_high', 'paired_inventory_66')]['fp']}/"
        f"{by_key[('llm_whole_file_generic_high', 'paired_inventory_66')]['fn']}/"
        f"{by_key[('llm_whole_file_generic_high', 'paired_inventory_66')]['tn']} "
        f"(F1 {_fmt(by_key[('llm_whole_file_generic_high', 'paired_inventory_66')]['f1'])}), "
        "while guard-aware high is "
        f"{by_key[('llm_guard_aware_high', 'paired_inventory_66')]['tp']}/"
        f"{by_key[('llm_guard_aware_high', 'paired_inventory_66')]['fp']}/"
        f"{by_key[('llm_guard_aware_high', 'paired_inventory_66')]['fn']}/"
        f"{by_key[('llm_guard_aware_high', 'paired_inventory_66')]['tn']} "
        f"(F1 {_fmt(by_key[('llm_guard_aware_high', 'paired_inventory_66')]['f1'])}).",
        "- Guard-aware selective is "
        f"N={by_key[('llm_guard_aware_high', 'selective_definite')]['n']}, "
        f"F1={_fmt(by_key[('llm_guard_aware_high', 'selective_definite')]['f1'])}, "
        f"coverage={by_key[('llm_guard_aware_high', 'selective_definite')]['view_coverage']:.3f}; "
        "the full cascade selective is "
        f"N={by_key[('cascade_high', 'selective_definite')]['n']}, "
        f"F1={_fmt(by_key[('cascade_high', 'selective_definite')]['f1'])}.",
        "",
        "Raw data: `analysis/results/predictions.csv`; metrics:",
        "`analysis/results/metrics.csv`.",
    ]
    text = "\n".join(lines) + "\n"
    E2_MD.write_text(text, encoding="utf-8")
    EXPECTED_MD.parent.mkdir(parents=True, exist_ok=True)
    EXPECTED_MD.write_text(text, encoding="utf-8")
    print(text)
    print(f"wrote {METRICS_CSV.relative_to(REPO)}")
    print(f"wrote {E2_MD.relative_to(REPO)}")
    print(f"wrote {EXPECTED_MD.relative_to(REPO)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
