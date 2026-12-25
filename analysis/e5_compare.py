#!/usr/bin/env python3
"""Compare DeepSeek (E4) and Qwen (E5) predictions on the paired D1 set."""
from __future__ import annotations

import argparse
import csv
import math
import statistics
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent


def _truth(value) -> bool:
    return str(value).strip().lower() in ("1", "true", "yes")


def _metrics(rows: list[dict]) -> dict:
    tp = fp = fn = tn = 0
    for row in rows:
        hit = _truth(row["predicted_positive"])
        if row["label"] == "vulnerable":
            tp += int(hit)
            fn += int(not hit)
        else:
            fp += int(hit)
            tn += int(not hit)
    precision = tp / (tp + fp) if (tp + fp) else None
    recall = tp / (tp + fn) if (tp + fn) else None
    f1 = (2 * precision * recall / (precision + recall)
          if precision and recall else None)
    return {"n": len(rows), "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": precision, "recall": recall, "f1": f1}


def _load_preds(path: Path, paired: set[str]) -> dict[tuple[str, str, str], dict]:
    out = {}
    for row in csv.DictReader(path.open(encoding="utf-8")):
        if row["variant_id"] in paired:
            out[(row["method"], row["repeat"], row["variant_id"])] = row
    return out


def _modal(rows: list[dict], method: str, repeat_list: list[str],
           vid: str) -> str | None:
    vals = [r["status"] for r in rows
            if r["method"] == method and r["repeat"] in repeat_list
            and r["variant_id"] == vid]
    if not vals:
        return None
    counts = Counter(vals)
    return counts.most_common(1)[0][0]


def _fmt(v) -> str:
    if v is None:
        return "--"
    return f"{v:.3f}"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--deepseek", default=str(HERE / "repeatability" / "repeatability.csv"))
    parser.add_argument("--qwen", default=str(HERE / "e5_cross_model" / "repeatability.csv"))
    parser.add_argument("--cases", default=str(HERE / "data" / "cases.csv"))
    parser.add_argument("--partitions", default=str(HERE / "data" / "partitions.csv"))
    parser.add_argument("--qwen-costs", default=None)
    parser.add_argument("--out", default=str(HERE / "e5_cross_model" / "cross_model_report.md"))
    args = parser.parse_args()
    ds_rows = list(csv.DictReader(Path(args.deepseek).open(encoding="utf-8")))
    qw_rows = list(csv.DictReader(Path(args.qwen).open(encoding="utf-8")))
    cases = {r["variant_id"]: r for r in
             csv.DictReader(Path(args.cases).open(encoding="utf-8"))}
    paired = {r["variant_id"] for r in
              csv.DictReader(Path(args.partitions).open(encoding="utf-8"))
              if _truth(r.get("paired_inventory", ""))}
    methods = sorted({r["method"] for r in ds_rows} & {r["method"] for r in qw_rows})
    ds_repeats = sorted({r["repeat"] for r in ds_rows}, key=int)
    qw_repeats = sorted({r["repeat"] for r in qw_rows}, key=int)
    ds_pred = _load_preds(Path(args.deepseek), paired)
    qw_pred = _load_preds(Path(args.qwen), paired)

    summary = []
    for model, rows, repeats in (("DeepSeek", ds_rows, ds_repeats),
                                 ("Qwen", qw_rows, qw_repeats)):
        for method in methods:
            per_repeat = []
            for repeat in repeats:
                subset = [r for r in rows if r["method"] == method
                          and r["repeat"] == repeat and r["variant_id"] in paired]
                if subset:
                    per_repeat.append((repeat, _metrics(subset)))
            f1s = [m["f1"] for _, m in per_repeat if m["f1"] is not None]
            rs = [m["recall"] for _, m in per_repeat if m["recall"] is not None]
            ps = [m["precision"] for _, m in per_repeat if m["precision"] is not None]
            summary.append({
                "model": model, "method": method, "repeats": len(per_repeat),
                "per_repeat": per_repeat,
                "f1_mean": statistics.mean(f1s) if f1s else None,
                "f1_sd": statistics.stdev(f1s) if len(f1s) > 1 else 0.0,
                "precision_mean": statistics.mean(ps) if ps else None,
                "recall_mean": statistics.mean(rs) if rs else None,
            })

    agreement_rows = []
    for method in methods:
        ds_modal = {vid: _modal(ds_rows, method, ds_repeats, vid) for vid in paired}
        qw_status = {vid: qw_pred.get((method, qw_repeats[0], vid), {}).get("status", "missing")
                     for vid in paired}
        both = [vid for vid in paired if ds_modal.get(vid) and qw_status.get(vid)]
        exact = sum(1 for vid in both if ds_modal[vid] == qw_status[vid])
        pos_agree = sum(1 for vid in both
                        if (ds_modal[vid] == "vulnerable") == (qw_status[vid] == "vulnerable"))
        # Cohen's kappa on predicted-positive binary.
        po = pos_agree / len(both) if both else 0.0
        ds_pos = sum(1 for vid in both if ds_modal[vid] == "vulnerable") / len(both) if both else 0
        qw_pos = sum(1 for vid in both if qw_status[vid] == "vulnerable") / len(both) if both else 0
        pe = ds_pos * qw_pos + (1 - ds_pos) * (1 - qw_pos)
        kappa = ((po - pe) / (1 - pe)) if pe < 1 else 0.0
        agreement_rows.append({
            "method": method, "n": len(both), "exact_status_agreement": exact,
            "exact_status_rate": exact / len(both) if both else 0.0,
            "positive_agreement": pos_agree,
            "positive_agreement_rate": po, "cohens_kappa": kappa,
        })

    # Costs from the saved per-model summaries.
    def cost_lookup(path: Path) -> dict[str, dict]:
        if not path.exists():
            return {}
        rows = list(csv.DictReader(path.open(encoding="utf-8")))
        out = {}
        for row in rows:
            key = row.get("method", "")
            agg = out.setdefault(key, {"calls": 0, "reasoning_tokens": 0,
                                       "tokens_in": 0, "tokens_out": 0,
                                       "seconds_sum": 0.0})
            agg["calls"] += int(row.get("calls") or 0)
            agg["reasoning_tokens"] += int(row.get("reasoning_tokens") or 0)
            agg["tokens_in"] += int(row.get("tokens_in") or 0)
            agg["tokens_out"] += int(row.get("tokens_out") or 0)
            agg["seconds_sum"] += float(row.get("seconds_sum") or row.get("seconds") or 0)
        return out
    ds_costs = cost_lookup(HERE / "repeatability" / "costs.csv")
    qwen_cost_path = (Path(args.qwen_costs) if args.qwen_costs
                      else Path(args.qwen).parent / "costs.csv")
    qw_costs = cost_lookup(qwen_cost_path)

    out = Path(args.out)
    lines = [
        "# E5 cross-model comparison on the paired D1 set",
        "",
        f"- paired inventory variants: N={len(paired)}",
        f"- DeepSeek repeats: {', '.join(ds_repeats)}; Qwen repeats: {', '.join(qw_repeats)}",
        "- Qwen run: single fresh cache-disabled repeat per method (cross-model check).",
        "",
        "## Per-model metrics",
        "",
        "| model | method | repeats | F1 mean | F1 sd | P mean | R mean | per-repeat F1 |",
        "|---|---|---:|---:|---:|---:|---:|---|",
    ]
    for item in summary:
        per = ", ".join(f"r{r}:{_fmt(m['f1'])}" for r, m in item["per_repeat"])
        lines.append(
            f"| {item['model']} | {item['method']} | {item['repeats']} | "
            f"{_fmt(item['f1_mean'])} | {_fmt(item['f1_sd'])} | "
            f"{_fmt(item['precision_mean'])} | {_fmt(item['recall_mean'])} | {per} |")
    lines += [
        "",
        "## Cross-model agreement: Qwen vs DeepSeek modal prediction",
        "",
        "| method | N | exact status agreement | positive agreement | Cohen's kappa |",
        "|---|---:|---:|---:|---:|",
    ]
    for row in agreement_rows:
        lines.append(
            f"| {row['method']} | {row['n']} | {row['exact_status_agreement']} "
            f"({row['exact_status_rate']:.3f}) | {row['positive_agreement']} "
            f"({row['positive_agreement_rate']:.3f}) | {row['cohens_kappa']:.3f} |")
    lines += [
        "",
        "## Cost comparison (saved repeats; scopes differ as noted)",
        "",
        "DeepSeek rows are E4's three-repeat totals on the 66 paired variants;",
        "Qwen rows are the final E5 sample run totals on the 24-case paired sample.",
        "",
        "| model | method | calls | tokens in | tokens out | reasoning tokens | seconds sum |",
        "|---|---|---:|---:|---:|---:|---:|",
    ]
    for model, costs in (("DeepSeek (E4 66x3)", ds_costs),
                         ("Qwen (E5 sample 24x1)", qw_costs)):
        for method in sorted(costs):
            agg = costs[method]
            lines.append(
                f"| {model} | {method} | {agg['calls']} | {agg['tokens_in']} | "
                f"{agg['tokens_out']} | {agg['reasoning_tokens']} | "
                f"{agg['seconds_sum']:.1f} |")
    lines += [
        "",
        "Qwen was called with `enable_thinking: false` through an OpenAI-compatible",
        "endpoint and used browser headers; its `reasoning_tokens` is zero because the",
        "endpoint returns no reasoning field, not because thinking was measured as zero.",
    ]
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    # Machine-readable summary and cross-model agreement CSVs.
    with (out.parent / "cross_model_summary.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=[
            "model", "method", "repeats", "f1_mean", "f1_sd",
            "precision_mean", "recall_mean"])
        writer.writeheader()
        for item in summary:
            writer.writerow({k: item[k] for k in writer.fieldnames})
    with (out.parent / "cross_model_agreement.csv").open(
            "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(agreement_rows[0].keys()))
        writer.writeheader()
        writer.writerows(agreement_rows)
    # Compact booktabs table in the paper's style.
    table_path = REPO / "tables" / "e5_cross_model.tex"
    table_path.parent.mkdir(parents=True, exist_ok=True)
    summary_by_key = {(item["model"], item["method"]): item for item in summary}
    agree_by_key = {item["method"]: item for item in agreement_rows}
    tex = [
        "% generated by analysis/e5_compare.py",
        "\\begin{table}[t]",
        "\\centering",
        "\\caption{RQ3: cross-model check on the paired 24-case sample "
        "(N=24; 12 safe controls plus 4 vulnerable variants per language). "
        "DeepSeek uses three cache-disabled repeats on that sample (mean F1); "
        "Qwen is one fresh cache-disabled run. Agreement compares Qwen status "
        "with the DeepSeek modal prediction.}",
        "\\label{tab:e5}",
        "\\footnotesize",
        "\\setlength{\\tabcolsep}{2.6pt}",
        "\\begin{tabular}{@{}lrrrr@{}}",
        "\\toprule",
        "\\textbf{Method} & \\textbf{DeepSeek F1} & \\textbf{Qwen F1} & "
        "\\textbf{Status agree} & \\textbf{Positive agree}\\\\",
        "\\midrule",
    ]
    label_map = {
        "guard_aware_high": "LLM guard-aware",
        "whole_file_generic_high": "Whole-file generic LLM",
    }
    for method in methods:
        ds = summary_by_key.get(("DeepSeek", method))
        qw = summary_by_key.get(("Qwen", method))
        ag = agree_by_key.get(method)
        if not ds or not qw or not ag:
            continue
        name = label_map.get(method, method.replace("_high", "").replace("_", " "))
        tex.append(
            f"{name} & {_fmt(ds['f1_mean'])} & {_fmt(qw['f1_mean'])} & "
            f"{ag['exact_status_rate']:.3f} & {ag['positive_agreement_rate']:.3f}\\\\")
    tex += ["\\bottomrule", "\\end{tabular}", "\\end{table}", ""]
    table_path.write_text("\n".join(tex), encoding="utf-8")
    print("\n".join(lines))
    print(f"wrote {out}")
    print(f"wrote {table_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
