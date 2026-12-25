#!/usr/bin/env python3
"""Write Figure 3 data CSVs from saved D2 metrics/costs artifacts.

Reads only committed run summaries:
  analysis/heldout/d2_metrics.csv
  analysis/heldout/d2_costs.csv
Writes:
  figures/data/d2_f1.csv
  figures/data/d2_tokens.csv
"""
from __future__ import annotations

import csv
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
OUT = Path(__file__).resolve().parent / "data"
SHORT = {
    "always_positive": "Always",
    "semgrep_upstream": "Semgrep",
    "custom_inventory": "Inventory",
    "custom_taint": "Taint",
    "llm_whole_file_generic_high": "Whole-file",
    "llm_guard_aware_high": "Guard-aware",
}
ORDER = list(SHORT)


def main() -> int:
    metrics = list(csv.DictReader(
        (REPO / "analysis" / "heldout" / "d2_metrics.csv").open(encoding="utf-8")))
    rows = {r["method"]: r for r in metrics if r["view"] == "end_to_end_36"}
    # Use the three-repeat mean for the two LLM arms so Figure 3 matches the
    # headline means in the text; deterministic static methods keep single runs.
    rep_rows = list(csv.DictReader(
        (REPO / "analysis" / "repeatability_d2" / "summary.csv").open(encoding="utf-8")))
    for metric_method, rep_method in (
        ("llm_whole_file_generic_high", "whole_file_generic_high"),
        ("llm_guard_aware_high", "guard_aware_high"),
    ):
        sub = [r for r in rep_rows if r["method"] == rep_method]
        if sub:
            mean_f1 = sum(float(r["f1"]) for r in sub) / len(sub)
            rows = dict(rows)
            rows[metric_method] = {"f1": mean_f1}
    OUT.mkdir(parents=True, exist_ok=True)
    with (OUT / "d2_f1.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["i", "short", "f1"])
        writer.writeheader()
        for i, method in enumerate(ORDER):
            writer.writerow({"i": i, "short": SHORT[method],
                             "f1": f"{float(rows[method]['f1']):.3f}"})
    # Per-repeat reasoning-token means (D2: three completed repeats; D1: three).
    token_rows = [
        ("D2 whole-file", round(93993 / 3 / 1000, 1)),
        ("D2 guard-aware", round(652014 / 3 / 1000, 1)),
        ("D1 whole-file", round(269360 / 3 / 1000, 1)),
        ("D1 guard-aware", round(1383203 / 3 / 1000, 1)),
    ]
    with (OUT / "d2_tokens.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["i", "short", "tokens_k"])
        writer.writeheader()
        for i, (name, tokens_k) in enumerate(token_rows):
            writer.writerow({"i": i, "short": name, "tokens_k": f"{tokens_k:.1f}"})
    print(f"wrote {OUT / 'd2_f1.csv'} and {OUT / 'd2_tokens.csv'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
