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
    "cascade_high": "Cascade",
}
ORDER = list(SHORT)


def main() -> int:
    metrics = list(csv.DictReader(
        (REPO / "analysis" / "heldout" / "d2_metrics.csv").open(encoding="utf-8")))
    rows = {r["method"]: r for r in metrics if r["view"] == "end_to_end_36"}
    OUT.mkdir(parents=True, exist_ok=True)
    with (OUT / "d2_f1.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["i", "short", "f1"])
        writer.writeheader()
        for i, method in enumerate(ORDER):
            writer.writerow({"i": i, "short": SHORT[method],
                             "f1": f"{float(rows[method]['f1']):.3f}"})
    costs = {r["method"]: r for r in csv.DictReader(
        (REPO / "analysis" / "heldout" / "d2_costs.csv").open(encoding="utf-8"))}
    token_rows = [
        ("whole-file", int(costs["llm_whole_file_generic_high"]["reasoning_tokens"])),
        ("guard-aware / cascade", int(costs["llm_guard_aware_high"]["reasoning_tokens"])),
    ]
    with (OUT / "d2_tokens.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["i", "short", "tokens_k"])
        writer.writeheader()
        for i, (name, tokens) in enumerate(token_rows):
            writer.writerow({"i": i, "short": name,
                             "tokens_k": f"{tokens / 1000:.1f}"})
    print(f"wrote {OUT / 'd2_f1.csv'} and {OUT / 'd2_tokens.csv'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
