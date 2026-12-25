#!/usr/bin/env python3
"""Summarise CodeQL and Psalm baseline predictions on their covered subsets."""
from __future__ import annotations

import csv
import json
import math
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def metrics(rows):
    tp = sum(1 for r in rows if r["label"] == "vulnerable" and r["positive"] == "true")
    fn = sum(1 for r in rows if r["label"] == "vulnerable" and r["positive"] == "false")
    fp = sum(1 for r in rows if r["label"] == "safe" and r["positive"] == "true")
    tn = sum(1 for r in rows if r["label"] == "safe" and r["positive"] == "false")
    p = tp / (tp + fp) if (tp + fp) else None
    rec = tp / (tp + fn) if (tp + fn) else None
    f1 = 2 * p * rec / (p + rec) if (p is not None and rec is not None and (p + rec)) else 0.0
    denom = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    mcc = (tp * tn - fp * fn) / denom if denom else 0.0
    tnr = tn / (tn + fp) if (tn + fp) else 0.0
    tpr = rec or 0.0
    return {"n": len(rows), "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": p, "recall": rec, "f1": f1, "mcc": mcc,
            "ba": (tpr + tnr) / 2, "specificity": tnr}


def load_codeql(path: Path):
    out = []
    with path.open(encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            out.append({"variant": row["variant"], "label": row["label"],
                        "lang": row["lang"], "positive": row["codeql_positive"]})
    return out


def load_psalm(path: Path):
    out = []
    with path.open(encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            out.append({"variant": row["variant"], "label": row["label"],
                        "positive": row["psalm_positive"]})
    return out


def load_custom_codeql(path: Path):
    out = []
    with path.open(encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            out.append({"variant": row["variant"], "label": row["label"],
                        "positive": row["custom_positive"]})
    return out


def main() -> int:
    paired_d1 = set()
    part_path = HERE.parent / "data" / "partitions.csv"
    if part_path.exists():
        with part_path.open(encoding="utf-8") as fh:
            paired_d1 = {r["variant_id"] for r in csv.DictReader(fh)
                         if r.get("dataset") == "D1"
                         and str(r.get("paired_inventory", "")).lower() in ("1", "true")}
    rows = []
    for dataset in ("d1", "d2"):
        cq = load_codeql(HERE / "codeql" / f"{dataset}_predictions.csv")
        rows.append({"tool": "CodeQL 2.27.7 (CWE-918)", "dataset": dataset.upper(),
                     "subset": "python+javascript", **metrics(cq)})
        for lang in ("python", "javascript"):
            rows.append({"tool": "CodeQL 2.27.7 (CWE-918)", "dataset": dataset.upper(),
                         "subset": lang, **metrics([r for r in cq if r["lang"] == lang])})
        if dataset == "d1" and paired_d1:
            rows.append({"tool": "CodeQL 2.27.7 (CWE-918)", "dataset": "D1",
                         "subset": "python+javascript (paired)",
                         **metrics([r for r in cq if r["variant"] in paired_d1])})
        ps = load_psalm(HERE / "psalm" / f"{dataset}_php_predictions.csv")
        rows.append({"tool": "Psalm 7.51.1 (taint)", "dataset": dataset.upper(),
                     "subset": "php", **metrics(ps)})
        if (HERE / "codeql" / "custom" / f"{dataset}_js_custom_predictions.csv").exists():
            cc = load_custom_codeql(HERE / "codeql" / "custom" / f"{dataset}_js_custom_predictions.csv")
            rows.append({"tool": "CodeQL 2.27.7 + custom source model",
                         "dataset": dataset.upper(), "subset": "javascript",
                         **metrics(cc)})
            if dataset == "d1" and paired_d1:
                rows.append({"tool": "CodeQL 2.27.7 + custom source model",
                             "dataset": "D1", "subset": "javascript (paired)",
                             **metrics([r for r in cc if r["variant"] in paired_d1])})
    fields = ["tool", "dataset", "subset", "n", "tp", "fp", "fn", "tn",
              "precision", "recall", "f1", "mcc", "ba", "specificity"]
    with (HERE / "summary.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    lines = ["# Static baseline summary (CodeQL + Psalm)", ""]
    lines.append("| tool | dataset | subset | N | TP | FP | FN | TN | P | R | F1 | MCC | BA | Spec |")
    lines.append("|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for r in rows:
        fmt = lambda x: "n/a" if x is None else f"{x:.3f}"
        lines.append(f"| {r['tool']} | {r['dataset']} | {r['subset']} | {r['n']} | {r['tp']} | "
                     f"{r['fp']} | {r['fn']} | {r['tn']} | {fmt(r['precision'])} | {fmt(r['recall'])} | "
                     f"{r['f1']:.3f} | {r['mcc']:.3f} | {r['ba']:.3f} | {r['specificity']:.3f} |")
    lines += ["", "Controls: CodeQL `control.py` -> `py/full-ssrf` at line 10;",
              "`control.js` -> `js/request-forgery` at line 5;",
              "Psalm `control.php` -> `TaintedSSRF` at line 3.",
              "",
              "Custom-model rows add a query-defined source class marking",
              "`req.query`/`req.params`/`req.body` on a parameter named `req`",
              "as remote sources (`codeql/custom/CustomRequestForgery.ql`),",
              "then run the same CWE-918 sinks. False positives are safe routes",
              "whose guards are custom code the query does not model.",
              "",
              "Language coverage limits: CodeQL has no PHP query or extractor in this bundle;",
              "Psalm targets PHP only, so neither tool covers all 72/36 variants."]
    (HERE / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
