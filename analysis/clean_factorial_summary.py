#!/usr/bin/env python3
"""Summarize the clean same-day fixed-round 2x2 ablation."""
from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "analysis" / "package"))

from ssrefuse.corpus import Corpus  # noqa: E402
import generate_fresh_tables as gft  # noqa: E402

RAW_JSONL = HERE / "clean_factorial" / "raw.jsonl"
OUT_DIR = HERE / "clean_factorial"
METHODS = ("clean_whole_generic", "clean_whole_guard",
           "clean_slice_generic", "clean_slice_guard")


def rank(status: str) -> int:
    return 2 if status == "vulnerable" else (1 if status == "abstain" else 0)


def main() -> int:
    corpus = Corpus()
    variants = {v.id: v for v in corpus.variants}
    raw = []
    for line in RAW_JSONL.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rec = json.loads(line)
            if not rec.get("error"):
                raw.append(rec)
    # keep last record per (method, target)
    unique = {}
    for rec in raw:
        unique[(rec["method"], rec["target"])] = rec
    raw = list(unique.values())
    present = sorted({r["variant"] for r in raw if r.get("variant")})
    for rec in raw:
        if rec["method"] in ("clean_whole_generic", "clean_whole_guard"):
            continue
    # Map each method's records to per-variant best status
    rows_out = []
    for method in METHODS:
        subset = [r for r in raw if r["method"] == method]
        best = {}
        for rec in subset:
            if method in ("clean_whole_generic", "clean_whole_guard"):
                targets = [rec["variant"]]
            else:
                targets = [o.id for o in corpus.attribute_all(rec["file"], int(rec["line"]))]
            verdict = str(rec.get("verdict", ""))
            status = verdict if verdict in ("vulnerable", "safe") else "abstain"
            conf = float(rec.get("confidence") or 0.0)
            for vid in targets:
                if vid not in variants:
                    continue
                key = vid
                cur = best.get(key)
                if cur is None or (rank(status), conf) > (cur["rank"], cur["confidence"]):
                    best[key] = {"status": status, "rank": rank(status),
                                 "confidence": conf}
        statuses = []
        for vid in present:
            item = best.get(vid, {"status": "abstain"})
            statuses.append((variants[vid].label, item["status"]))
        m = gft._status_metrics(statuses)
        m.update({
            "method": method, "n": len(statuses),
            "calls": sum(int(r.get("calls") or 0) for r in subset),
            "tokens_in": sum(int(r.get("tokens_in") or 0) for r in subset),
            "tokens_out": sum(int(r.get("tokens_out") or 0) for r in subset),
            "reasoning_tokens": sum(int(r.get("reasoning_tokens") or 0) for r in subset),
            "seconds_sum": round(sum(float(r.get("seconds") or 0) for r in subset), 1),
            "records": len(subset),
        })
        rows_out.append(m)
    cols = ["method", "n", "tp", "fp", "fn", "tn", "definite_tp", "definite_fp",
            "definite_fn", "definite_tn", "abstain_vuln", "abstain_safe",
            "f1", "f1_ai", "mcc_ai", "coverage", "abstention_rate",
            "calls", "tokens_in", "tokens_out", "reasoning_tokens", "seconds_sum"]
    with (OUT_DIR / "summary.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows_out)
    for r in rows_out:
        print(f"{r['method']:20s} n={r['n']} TP/FP/FN/TN={r['tp']}/{r['fp']}/{r['fn']}/{r['tn']} "
              f"def={r['definite_tp']}/{r['definite_fp']}/{r['definite_fn']}/{r['definite_tn']} "
              f"abst={r['abstain_vuln']}/{r['abstain_safe']} F1={r['f1']:.3f} "
              f"F1_ai={r['f1_ai']:.3f} MCC_ai={r['mcc_ai']:.3f} "
              f"cov={r['coverage']:.3f} calls={r['calls']} sec={r['seconds_sum']}")
    print("wrote", OUT_DIR / "summary.csv")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
