#!/usr/bin/env python3
"""Aggregate E4 raw repeatability records into variant-level CSV files.

Inputs:
  analysis/repeatability/raw.jsonl
  corpus/ground-truth.yaml (via Corpus)
  analysis/data/cases.csv

Outputs:
  analysis/repeatability/repeatability.csv
  analysis/repeatability/costs.csv
  analysis/repeatability/judgements.csv
  analysis/repeatability/run_metadata.json (normalized)
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(REPO))

from ssrefuse.corpus import Corpus  # noqa: E402

RAW = HERE / "repeatability" / "raw.jsonl"
OUT = HERE / "repeatability"


def _rank(verdict: str, status: str) -> int:
    if status == "vulnerable":
        return 2
    if status in ("abstain", "parse_error"):
        return 1
    return 0


def _status_from_verdict(verdict: str) -> str:
    if verdict in ("vulnerable", "safe"):
        return verdict
    if verdict == "needs_dynamic_test":
        return "abstain"
    return "parse_error"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--raw", default=None)
    parser.add_argument("--out", default=None)
    parser.add_argument("--cases", default=None)
    args = parser.parse_args()
    global RAW, OUT
    if args.raw:
        RAW = Path(args.raw).resolve()
    if args.out:
        OUT = Path(args.out).resolve()
    if not RAW.exists():
        raise SystemExit(f"missing {RAW}; run analysis/repeatability_runner.py first")
    corpus = Corpus()
    variants = {v.id: v for v in corpus.variants}
    cases = {}
    cases_path = Path(args.cases).resolve() if args.cases else HERE / "data" / "cases.csv"
    if cases_path.exists():
        with cases_path.open(encoding="utf-8") as handle:
            for row in csv.DictReader(handle):
                cases[row["variant_id"]] = row
    records = [json.loads(line) for line in RAW.read_text(encoding="utf-8").splitlines()
               if line.strip()]

    def _rec_key(rec: dict) -> str:
        return f"{rec.get('method')}|{rec.get('repeat')}|{rec.get('target')}"

    success_keys = {_rec_key(rec) for rec in records if not rec.get("error")}
    unresolved_errors = [rec for rec in records
                         if rec.get("error") and _rec_key(rec) not in success_keys]
    superseded_errors = sum(1 for rec in records
                            if rec.get("error") and _rec_key(rec) in success_keys)
    if superseded_errors:
        print(f"retried/superseded error records ignored: {superseded_errors}")
        records = [rec for rec in records
                   if not rec.get("error") or _rec_key(rec) not in success_keys]
    print(f"raw records: {len(records)}")

    # Variant-level best judgement per (method, repeat, variant).
    pkey = {}
    errors = []
    for rec in records:
        if rec.get("error"):
            errors.append(rec)
            continue
        method = rec["method"]
        repeat = int(rec["repeat"])
        if method == "whole_file_generic_high":
            targets = [rec["variant"]]
            line = rec.get("line")
        else:
            owners = corpus.attribute_all(rec["file"], rec["line"])
            targets = [owner.id for owner in owners]
            line = rec.get("line")
        status = _status_from_verdict(str(rec.get("verdict", "")))
        for vid in targets:
            key = (method, repeat, vid)
            current = pkey.get(key)
            confidence = float(rec.get("confidence") or 0.0)
            candidate_rank = _rank(str(rec.get("verdict", "")), status)
            if current is None or (candidate_rank, confidence) > (
                    current["rank"], current["confidence"]):
                pkey[key] = {
                    "method": method,
                    "repeat": repeat,
                    "variant_id": vid,
                    "label": variants[vid].label,
                    "language": cases.get(vid, {}).get("language", variants[vid].lang),
                    "status": status,
                    "predicted_positive": str(status == "vulnerable").lower(),
                    "covered": "true",
                    "definite": str(status in ("vulnerable", "safe")).lower(),
                    "line": line,
                    "rank": candidate_rank,
                    "confidence": confidence,
                }

    methods = sorted({key[0] for key in pkey})
    repeats = sorted({key[1] for key in pkey})
    vid_order = sorted(variants)
    rows = []
    for method in methods:
        for repeat in repeats:
            for vid in vid_order:
                item = pkey.get((method, repeat, vid))
                if item is None:
                    v = variants[vid]
                    rows.append({
                        "method": method, "repeat": repeat, "variant_id": vid,
                        "label": v.label,
                        "language": cases.get(vid, {}).get("language", v.lang),
                        "status": "no_candidate",
                        "predicted_positive": "false", "covered": "false",
                        "definite": "false", "line": "",
                    })
                else:
                    rows.append(item)

    OUT.mkdir(parents=True, exist_ok=True)
    with (OUT / "repeatability.csv").open("w", newline="", encoding="utf-8") as handle:
        fields = ["method", "repeat", "variant_id", "label", "language",
                  "status", "predicted_positive", "covered", "definite", "line"]
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)

    # Per-record judgement table.
    with (OUT / "judgements.csv").open("w", newline="", encoding="utf-8") as handle:
        fields = ["method", "repeat", "target", "file", "line", "variant",
                  "verdict", "confidence", "rounds", "parse_error", "calls",
                  "reasoning_tokens", "tokens_in", "tokens_out", "seconds",
                  "cached", "error"]
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for rec in sorted(records, key=lambda r: (
                r.get("method", ""), int(r.get("repeat", 0)),
                str(r.get("target", "")))):
            writer.writerow(rec)

    # Costs aggregated per method and repeat.
    cost_rows = []
    keys = sorted({(rec.get("method", ""), int(rec.get("repeat", 0)))
                   for rec in records if rec.get("method")})
    for method, repeat in keys:
        subset = [r for r in records
                  if r.get("method") == method and int(r.get("repeat", 0)) == repeat]
        cost_rows.append({
            "method": method,
            "repeat": repeat,
            "tasks": len(subset),
            "errors": sum(1 for r in subset if r.get("error")),
            "calls": sum(int(r.get("calls") or 0) for r in subset),
            "reasoning_tokens": sum(int(r.get("reasoning_tokens") or 0) for r in subset),
            "tokens_in": sum(int(r.get("tokens_in") or 0) for r in subset),
            "tokens_out": sum(int(r.get("tokens_out") or 0) for r in subset),
            "seconds_sum": round(sum(float(r.get("seconds") or 0) for r in subset), 2),
        })
    with (OUT / "costs.csv").open("w", newline="", encoding="utf-8") as handle:
        fields = ["method", "repeat", "tasks", "errors", "calls",
                  "reasoning_tokens", "tokens_in", "tokens_out", "seconds_sum"]
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(cost_rows)

    print(f"wrote {OUT / 'repeatability.csv'} rows={len(rows)}")
    print(f"wrote {OUT / 'judgements.csv'} rows={len(records)}")
    print(f"wrote {OUT / 'costs.csv'} rows={len(cost_rows)}")
    if errors:
        print(f"WARNING: {len(errors)} error record(s) in raw.jsonl", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
