#!/usr/bin/env python3
"""Offline recomputation of E2 metrics from saved predictions CSV.

No model call, no local results/ tree: reads cases.csv, partitions.csv and
predictions.csv only. Used by the replication package's clean-room check.
"""
from __future__ import annotations

import argparse
import csv
import math
from pathlib import Path


def _truth(value) -> bool:
    return str(value).strip().lower() in ("1", "true", "yes")


def _metrics(conf: dict) -> dict:
    tp, fp, fn, tn = conf["tp"], conf["fp"], conf["fn"], conf["tn"]
    precision = tp / (tp + fp) if (tp + fp) else None
    recall = tp / (tp + fn) if (tp + fn) else None
    f1 = (2 * precision * recall / (precision + recall)
          if precision and recall else None)
    specificity = tn / (tn + fp) if (tn + fp) else None
    balanced = ((recall or 0.0) + (specificity or 0.0)) / 2
    denom = (tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)
    mcc = ((tp * tn - fp * fn) / math.sqrt(denom)) if denom else 0.0
    return {"prec": precision, "rec": recall, "f1": f1,
            "spec": specificity, "ba": balanced, "mcc": mcc}


def _fmt(value) -> str:
    return "n/a" if value is None else f"{value:.3f}"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cases", required=True)
    parser.add_argument("--partitions", required=True)
    parser.add_argument("--predictions", required=True)
    parser.add_argument("--out-dir", required=True)
    parser.add_argument("--table", required=True)
    args = parser.parse_args()
    cases = {row["variant_id"]: row for row in
             csv.DictReader(Path(args.cases).open(encoding="utf-8"))}
    paired = {row["variant_id"] for row in
              csv.DictReader(Path(args.partitions).open(encoding="utf-8"))
              if _truth(row.get("paired_inventory", ""))}
    pred_rows = list(csv.DictReader(Path(args.predictions).open(encoding="utf-8")))
    methods = []
    for row in pred_rows:
        if row["method"] not in methods:
            methods.append(row["method"])
    labels = {row["method_label"]: row["method_label"] for row in pred_rows}
    pred = {}
    for row in pred_rows:
        pred[(row["method"], row["variant_id"])] = row
    all_ids = sorted(cases)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    metric_rows = []
    for method in methods:
        label = pred[(method, all_ids[0])].get("method_label", method)
        entries = [pred[(method, vid)] for vid in all_ids if (method, vid) in pred]
        covered = sum(1 for e in entries if _truth(e["covered"]))
        definite = sum(1 for e in entries if _truth(e["definite"]))
        abstain = sum(1 for e in entries
                      if e["status"] in ("abstain", "prober_resolved", "parse_error"))
        views = [
            ("end_to_end_72", all_ids),
            ("paired_inventory_66", sorted(paired)),
            ("selective_definite",
             [vid for vid in all_ids
              if (method, vid) in pred and _truth(pred[(method, vid)]["definite"])]),
        ]
        for view, ids in views:
            tp = fp = fn = tn = 0
            for vid in ids:
                hit = _truth(pred[(method, vid)]["predicted_positive"])
                if cases[vid]["label"] == "vulnerable":
                    tp += int(hit)
                    fn += int(not hit)
                else:
                    fp += int(hit)
                    tn += int(not hit)
            conf = {"n": len(ids), "tp": tp, "fp": fp, "fn": fn, "tn": tn}
            m = _metrics(conf)
            row = {
                "method": method, "method_label": label, "view": view,
                "n": len(ids), "tp": tp, "fp": fp, "fn": fn, "tn": tn,
                "precision": m["prec"], "recall": m["rec"],
                "f1": m["f1"], "specificity": m["spec"],
                "balanced_accuracy": m["ba"], "mcc": m["mcc"],
                "coverage": len(ids) / len(all_ids),
                "abstention_rate": abstain / covered if covered else 0.0,
            }
            metric_rows.append(row)
    # Single grouped markdown table per view, matching the E2 report layout.
    lines = [
        "# E2 — Fair baseline comparison (offline recomputation)",
        "",
        f"Views: end_to_end_72; paired_inventory_66 (N={len(paired)}); "
        "selective_definite per method.",
        "",
    ]
    for view in ("end_to_end_72", "paired_inventory_66", "selective_definite"):
        lines += [
            f"## {view}",
            "",
            "| method | N | TP | FP | FN | TN | P | R | F1 | MCC | BA | Spec | coverage | abstain |",
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        ]
        for row in metric_rows:
            if row["view"] != view:
                continue
            lines.append(
                f"| {row['method_label']} | {row['n']} | {row['tp']} | "
                f"{row['fp']} | {row['fn']} | {row['tn']} | "
                f"{_fmt(row['precision'])} | {_fmt(row['recall'])} | "
                f"{_fmt(row['f1'])} | {_fmt(row['mcc'])} | "
                f"{_fmt(row['balanced_accuracy'])} | {_fmt(row['specificity'])} | "
                f"{row['coverage']:.3f} | {row['abstention_rate']:.3f} |")
        lines.append("")
    with (out_dir / "metrics.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(metric_rows[0].keys()))
        writer.writeheader()
        writer.writerows(metric_rows)
    table = Path(args.table)
    table.parent.mkdir(parents=True, exist_ok=True)
    table.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {out_dir / 'metrics.csv'} and {table}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
