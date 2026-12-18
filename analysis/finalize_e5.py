#!/usr/bin/env python3
"""Finalize the E5 sample run: filter raw records, summarize, compare and emit a table."""
from __future__ import annotations

import argparse
import csv
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(REPO))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--raw", default=str(HERE / "e5_cross_model" / "raw.jsonl"))
    parser.add_argument("--sample-file",
                        default=str(REPO / "corpus" / "baselines" / "whole-file-results.json"))
    parser.add_argument("--out-dir", default=str(HERE / "e5_cross_model"))
    args = parser.parse_args()
    from ssrefuse.corpus import Corpus
    corpus = Corpus()
    sample_ids = set(json.loads(Path(args.sample_file).read_text(encoding="utf-8"))
                     ["sample"]["ids"])
    raw_path = Path(args.raw)
    out_dir = Path(args.out_dir)
    and_dir = out_dir / "sample"
    and_dir.mkdir(parents=True, exist_ok=True)
    records = [json.loads(line) for line in raw_path.read_text(encoding="utf-8").splitlines()
               if line.strip()]
    kept = []
    for rec in records:
        method = rec.get("method")
        if method == "whole_file_generic_high":
            if rec.get("target") in sample_ids:
                kept.append(rec)
        elif method == "guard_aware_high":
            file = rec.get("file")
            line = rec.get("line")
            if file is not None and line is not None:
                owners = corpus.attribute_all(file, int(line))
                if any(owner.id in sample_ids for owner in owners):
                    kept.append(rec)
    sample_raw = out_dir / "raw_sample.jsonl"
    sample_raw.write_text("\n".join(json.dumps(rec) for rec in kept) + "\n",
                          encoding="utf-8")
    print(f"filtered sample records: {len(kept)} of {len(records)} -> {sample_raw}")

    # Sample partitions file for statistical_analysis and e5_compare.
    parts = list(csv.DictReader((HERE / "data" / "partitions.csv").open(encoding="utf-8")))
    sample_parts = out_dir / "sample_partitions.csv"
    fields = list(parts[0].keys())
    with sample_parts.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for row in parts:
            if row["variant_id"] in sample_ids:
                row["paired_inventory"] = "1"
                writer.writerow(row)
    print(f"wrote {sample_parts}")

    py = sys.executable
    subprocess.run([
        py, str(HERE / "repeatability_summary.py"),
        "--raw", str(sample_raw), "--out", str(and_dir),
        "--cases", str(HERE / "data" / "cases.csv"),
    ], check=True)
    subprocess.run([
        py, str(HERE / "statistical_analysis.py"),
        "--cases", str(HERE / "data" / "cases.csv"),
        "--partitions", str(sample_parts),
        "--repeatability", str(and_dir / "repeatability.csv"),
        "--out-dir", str(and_dir),
        "--table", str(and_dir / "statistics.md"),
    ], check=True)
    subprocess.run([
        py, str(HERE / "e5_compare.py"),
        "--deepseek", str(HERE / "repeatability" / "repeatability.csv"),
        "--qwen", str(and_dir / "repeatability.csv"),
        "--cases", str(HERE / "data" / "cases.csv"),
        "--partitions", str(sample_parts),
        "--out", str(out_dir / "cross_model_report.md"),
    ], check=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
