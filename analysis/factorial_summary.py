#!/usr/bin/env python3
"""Summarise the fresh cache-disabled factorial / ablation arms.

Inputs:
  analysis/repeatability/raw.jsonl  (3 cache-disabled repeats: whole-file generic, slice guard-aware)
  analysis/factorial/raw.jsonl      (fresh one-round guard, slice generic, whole-file guard, thinking-off)
Outputs under analysis/factorial/:
  summary.csv, costs.csv, factorial_2x2.csv, report.md
"""
from __future__ import annotations

import csv
import json
import math
import statistics
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(REPO))

from ssrefuse.corpus import Corpus  # noqa: E402

OUT = HERE / "factorial"


def status_from_verdict(v: str) -> str:
    if v in ("vulnerable", "safe"):
        return v
    if v == "needs_dynamic_test":
        return "abstain"
    return "parse_error"


def rank(verdict: str, status: str) -> int:
    if status == "vulnerable":
        return 2
    if status in ("abstain", "parse_error"):
        return 1
    return 0


def load_records():
    records = []
    for path in (HERE / "repeatability" / "raw.jsonl", HERE / "factorial" / "raw.jsonl"):
        if not path.exists():
            print("MISSING", path)
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                records.append(json.loads(line))
    # keep last successful record per (method, repeat, target)
    ok = {}
    for rec in records:
        if rec.get("error"):
            continue
        key = (rec["method"], int(rec["repeat"]), rec["target"])
        ok[key] = rec
    return list(ok.values())


def variant_rows(records, corpus: Corpus):
    """Map records to variant-level best status per (method, repeat, variant)."""
    variants = {v.id: v for v in corpus.variants}
    best = {}
    for rec in records:
        method = rec["method"]
        repeat = int(rec["repeat"])
        if method in ("whole_file_generic_high", "whole_file_guard_high"):
            targets = [rec["variant"]]
        else:
            owners = corpus.attribute_all(rec["file"], rec["line"])
            targets = [o.id for o in owners]
        verdict = str(rec.get("verdict", ""))
        status = status_from_verdict(verdict)
        conf = float(rec.get("confidence") or 0.0)
        for vid in targets:
            if vid not in variants:
                continue
            key = (method, repeat, vid)
            cur = best.get(key)
            if cur is None or (rank(verdict, status), conf) > (cur["rank"], cur["confidence"]):
                best[key] = {"method": method, "repeat": repeat, "variant": vid,
                             "label": variants[vid].label, "status": status,
                             "predicted_positive": status == "vulnerable",
                             "definite": status in ("vulnerable", "safe"),
                             "rank": rank(verdict, status), "confidence": conf}
    return best


def metrics(rows: list[dict]):
    tp = sum(1 for r in rows if r["label"] == "vulnerable" and r["predicted_positive"])
    fn = sum(1 for r in rows if r["label"] == "vulnerable" and not r["predicted_positive"])
    fp = sum(1 for r in rows if r["label"] == "safe" and r["predicted_positive"])
    tn = sum(1 for r in rows if r["label"] == "safe" and not r["predicted_positive"])
    p = tp / (tp + fp) if (tp + fp) else 0.0
    r = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * p * r / (p + r) if (p + r) else 0.0
    denom = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    mcc = (tp * tn - fp * fn) / denom if denom else 0.0
    tpr = tp / (tp + fn) if (tp + fn) else 0.0
    tnr = tn / (tn + fp) if (tn + fp) else 0.0
    ba = (tpr + tnr) / 2
    n = len(rows)
    definite = sum(1 for x in rows if x["definite"])
    abst = n - definite
    return {"n": n, "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": p, "recall": r, "f1": f1, "mcc": mcc,
            "ba": ba, "specificity": tnr,
            "coverage": definite / n if n else 0.0,
            "abstention": abst / n if n else 0.0,
            "definite": definite, "abstain": abst}


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    corpus = Corpus()
    records = load_records()
    best = variant_rows(records, corpus)
    vids = sorted(v.id for v in corpus.variants)
    # only the 66 paired inventory variants are in the candidate set;
    # check which variants appear in records
    present = sorted({v for (_, _, v) in best})
    print("records", len(records), "variant-level keys", len(best),
          "variants covered", len(present))

    keys = sorted({(m, r) for (m, r, _v) in best})
    summary_rows = []
    per_variant_rows = []
    for method, repeat in keys:
        rows = []
        for vid in present:
            item = best.get((method, repeat, vid))
            if item is None:
                # no record for this variant: no candidate / missing
                continue
            rows.append(item)
            per_variant_rows.append(item)
        m = metrics(rows)
        m.update({"method": method, "repeat": repeat})
        summary_rows.append(m)

    cols = ["method", "repeat", "n", "tp", "fp", "fn", "tn", "precision",
            "recall", "f1", "mcc", "ba", "specificity", "coverage", "abstention",
            "definite", "abstain"]
    with (OUT / "summary.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        w.writerows(sorted(summary_rows, key=lambda x: (x["method"], x["repeat"])))

    # Costs per (method, repeat)
    costs = []
    for method, repeat in keys:
        subset = [r for r in records if r["method"] == method and int(r["repeat"]) == repeat]
        costs.append({
            "method": method, "repeat": repeat, "tasks": len(subset),
            "calls": sum(int(r.get("calls") or 0) for r in subset),
            "reasoning_tokens": sum(int(r.get("reasoning_tokens") or 0) for r in subset),
            "tokens_in": sum(int(r.get("tokens_in") or 0) for r in subset),
            "tokens_out": sum(int(r.get("tokens_out") or 0) for r in subset),
            "seconds_sum": round(sum(float(r.get("seconds") or 0) for r in subset), 2),
        })
    with (OUT / "costs.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["method", "repeat", "tasks", "calls",
                                           "reasoning_tokens", "tokens_in",
                                           "tokens_out", "seconds_sum"])
        w.writeheader()
        w.writerows(costs)

    # 2x2 table: use repeat 1 for all four fresh cells (for existing arms this is E4 repeat 1).
    cells = {
        ("whole-file", "generic"): "whole_file_generic_high",
        ("slice", "generic"): "slice_generic_high",
        ("whole-file", "guard-aware"): "whole_file_guard_high",
        ("slice", "guard-aware"): "guard_aware_high",
    }
    fact_rows = []
    for (context, schema), method in cells.items():
        item = next((r for r in summary_rows if r["method"] == method and r["repeat"] == 1), None)
        if item is None:
            print("MISSING cell", method)
            continue
        row = {"context": context, "schema": schema, "method": method,
               **{k: item[k] for k in ("n", "tp", "fp", "fn", "tn", "precision",
                                       "recall", "f1", "mcc", "ba", "specificity",
                                       "coverage", "abstention")}}
        fact_rows.append(row)
    with (OUT / "factorial_2x2.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(fact_rows[0].keys()))
        w.writeheader()
        w.writerows(fact_rows)

    # Per-variant status CSV for later analyses (common definite etc.)
    with (OUT / "variant_status.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["method", "repeat", "variant", "label",
                                           "status", "predicted_positive", "definite"])
        w.writeheader()
        for r in per_variant_rows:
            w.writerow({k: r[k] for k in w.fieldnames})

    # Report
    lines = ["# Fresh cache-disabled factorial / ablation summary", ""]
    lines.append("All rows are on the 66 paired D1 variants (54 vulnerable, 12 safe).")
    lines.append("")
    lines.append("## Per-run metrics")
    lines.append("")
    lines.append("| method | repeat | TP | FP | FN | TN | P | R | F1 | MCC | BA | Spec | Cov | Abst |")
    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for r in sorted(summary_rows, key=lambda x: (x["method"], x["repeat"])):
        lines.append(f"| {r['method']} | {r['repeat']} | {r['tp']} | {r['fp']} | {r['fn']} | {r['tn']} | "
                     f"{r['precision']:.3f} | {r['recall']:.3f} | {r['f1']:.3f} | {r['mcc']:.3f} | "
                     f"{r['ba']:.3f} | {r['specificity']:.3f} | {r['coverage']:.3f} | {r['abstention']:.3f} |")
    lines.append("")
    lines.append("## 2x2 (repeat 1 fresh for all four cells)")
    lines.append("")
    lines.append("| context | schema | TP | FP | FN | TN | P | R | F1 | MCC | BA | Spec | Cov | Abst |")
    lines.append("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for r in fact_rows:
        lines.append(f"| {r['context']} | {r['schema']} | {r['tp']} | {r['fp']} | {r['fn']} | {r['tn']} | "
                     f"{r['precision']:.3f} | {r['recall']:.3f} | {r['f1']:.3f} | {r['mcc']:.3f} | "
                     f"{r['ba']:.3f} | {r['specificity']:.3f} | {r['coverage']:.3f} | {r['abstention']:.3f} |")
    lines.append("")
    lines.append("## Costs")
    lines.append("")
    lines.append("| method | repeat | tasks | calls | reasoning | in | out | seconds |")
    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|")
    for c in costs:
        lines.append(f"| {c['method']} | {c['repeat']} | {c['tasks']} | {c['calls']} | "
                     f"{c['reasoning_tokens']} | {c['tokens_in']} | {c['tokens_out']} | {c['seconds_sum']} |")
    (OUT / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines[:40]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
