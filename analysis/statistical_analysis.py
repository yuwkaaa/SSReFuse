#!/usr/bin/env python3
"""E4 statistical analysis over variant-level repeatability predictions.

Reads:
  analysis/repeatability/repeatability.csv
  analysis/data/cases.csv
  analysis/data/partitions.csv (optional; paired_inventory column)

Writes:
  analysis/repeatability/repeatability_summary.csv
  analysis/repeatability/flip_rates.csv
  analysis/repeatability/sensitivity.csv
  analysis/repeatability/mcnemar.csv
  analysis/repeatability/bootstrap_ci.csv
  analysis/repeatability/statistics.md
"""
from __future__ import annotations

import argparse
import csv
import math
import random
import statistics
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
OUT = HERE / "repeatability"
REP_CSV = OUT / "repeatability.csv"
CASES = HERE / "data" / "cases.csv"
PARTITIONS = HERE / "data" / "partitions.csv"
TABLE = OUT / "statistics.md"

SEED = 20261217
BOOTSTRAPS = 10000
STATUS_ORDER = ["vulnerable", "safe", "abstain", "parse_error", "no_candidate"]


def _truth(value: str) -> bool:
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
    specificity = tn / (tn + fp) if (tn + fp) else None
    balanced = ((recall or 0.0) + (specificity or 0.0)) / 2
    denom = (tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)
    mcc = ((tp * tn - fp * fn) / math.sqrt(denom)) if denom else 0.0
    return {
        "n": len(rows), "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": precision, "recall": recall, "f1": f1,
        "specificity": specificity, "balanced_accuracy": balanced, "mcc": mcc,
    }


def _fmt(value) -> str:
    if value is None:
        return "n/a"
    if isinstance(value, float):
        return f"{value:.3f}"
    return str(value)


def _modal_status(values: list[str]) -> str:
    counts = Counter(values)
    best = max(counts.values())
    tied = [status for status in STATUS_ORDER if counts.get(status) == best]
    # deterministic tie-break by STATUS_ORDER preference vulnerable>safe>...
    for status in STATUS_ORDER:
        if status in tied:
            return status
    return sorted(tied)[0]


def _write_csv(path: Path, rows: list[dict]) -> None:
    if not rows:
        return
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def _f1_for_variants(pred: dict[str, str], labels: dict[str, str],
                     variants: list[str]) -> float | None:
    tp = fp = fn = 0
    for vid in variants:
        hit = pred[vid] == "vulnerable"
        if labels[vid] == "vulnerable":
            tp += int(hit)
            fn += int(not hit)
        else:
            fp += int(hit)
    precision = tp / (tp + fp) if (tp + fp) else None
    recall = tp / (tp + fn) if (tp + fn) else None
    if precision and recall:
        return 2 * precision * recall / (precision + recall)
    return None


def _bootstrap_diff(pred_a: dict[str, str], pred_b: dict[str, str],
                    labels: dict[str, str], variants: list[str],
                    rng: random.Random) -> dict:
    n = len(variants)
    diffs = []
    point_a = _f1_for_variants(pred_a, labels, variants)
    point_b = _f1_for_variants(pred_b, labels, variants)
    if point_a is None or point_b is None:
        return {"point": None, "low": None, "high": None}
    for _ in range(BOOTSTRAPS):
        sample = [variants[rng.randrange(n)] for _ in range(n)]
        fa = _f1_for_variants(pred_a, labels, sample)
        fb = _f1_for_variants(pred_b, labels, sample)
        if fa is not None and fb is not None:
            diffs.append(fb - fa)
    diffs.sort()
    if not diffs:
        return {"point": round(point_b - point_a, 4), "low": None, "high": None}
    low = diffs[int(0.025 * (len(diffs) - 1))]
    high = diffs[int(0.975 * (len(diffs) - 1))]
    return {"point": round(point_b - point_a, 4),
            "low": round(low, 4), "high": round(high, 4)}


def _exact_mcnemar(b: int, c: int) -> float:
    n = b + c
    if n == 0:
        return 1.0
    tail = sum(math.comb(n, k) for k in range(0, min(b, c) + 1)) / (2 ** n)
    return min(1.0, 2.0 * tail)


def _bootstrap_cluster_diff(pred_a: dict[str, str], pred_b: dict[str, str],
                             labels: dict[str, str], variants: list[str],
                             app_of: dict[str, str], rng: random.Random) -> dict:
    apps = sorted({app_of[vid] for vid in variants})
    by_app = {app: [vid for vid in variants if app_of[vid] == app] for app in apps}
    point_a = _f1_for_variants(pred_a, labels, variants)
    point_b = _f1_for_variants(pred_b, labels, variants)
    if point_a is None or point_b is None:
        return {"point": None, "low": None, "high": None}
    diffs = []
    for _ in range(BOOTSTRAPS):
        chosen = [apps[rng.randrange(len(apps))] for _ in range(len(apps))]
        sample = [vid for app in chosen for vid in by_app[app]]
        fa = _f1_for_variants(pred_a, labels, sample)
        fb = _f1_for_variants(pred_b, labels, sample)
        if fa is not None and fb is not None:
            diffs.append(fb - fa)
    diffs.sort()
    if not diffs:
        return {"point": round(point_b - point_a, 4), "low": None, "high": None}
    low = diffs[int(0.025 * (len(diffs) - 1))]
    high = diffs[int(0.975 * (len(diffs) - 1))]
    return {"point": round(point_b - point_a, 4),
            "low": round(low, 4), "high": round(high, 4)}


def main() -> int:
    global OUT, REP_CSV, CASES, PARTITIONS, TABLE
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cases", default=str(CASES))
    parser.add_argument("--partitions", default=str(PARTITIONS))
    parser.add_argument("--repeatability", default=str(REP_CSV))
    parser.add_argument("--out-dir", default=str(OUT))
    parser.add_argument("--table", default=None)
    args = parser.parse_args()
    CASES = Path(args.cases)
    PARTITIONS = Path(args.partitions)
    REP_CSV = Path(args.repeatability)
    OUT = Path(args.out_dir)
    TABLE = Path(args.table) if args.table else OUT / "statistics.md"
    OUT.mkdir(parents=True, exist_ok=True)
    path = REP_CSV
    if not path.exists():
        raise SystemExit(f"missing {path}; run repeatability_summary.py first")
    rows = list(csv.DictReader(path.open(encoding="utf-8")))
    cases = {row["variant_id"]: row for row in
             csv.DictReader(CASES.open(encoding="utf-8"))}
    paired = set()
    if PARTITIONS.exists():
        part_rows = list(csv.DictReader(PARTITIONS.open(encoding="utf-8")))
        for row in part_rows:
            uid = row.get("variant_id") or row.get("id")
            if uid and _truth(row.get("paired_inventory", "")):
                paired.add(uid)
    if not paired:
        # Fallback: variants covered by every method and every repeat.
        keys = {(r["method"], r["repeat"], r["variant_id"]) for r in rows}
        methods = sorted({r["method"] for r in rows})
        repeats = sorted({r["repeat"] for r in rows})
        all_vids = sorted({r["variant_id"] for r in rows})
        paired = {vid for vid in all_vids
                  if all((m, rep, vid) in keys
                         for m in methods for rep in repeats
                         and any(x["variant_id"] == vid and x["method"] == m
                                 and x["repeat"] == rep and _truth(x["covered"])
                                 for x in rows))}

    methods = sorted({r["method"] for r in rows})
    repeats = sorted({r["repeat"] for r in rows},
                     key=lambda x: int(x) if str(x).isdigit() else str(x))
    labels = {row["variant_id"]: row["label"] for row in rows}
    for vid, case in cases.items():
        labels.setdefault(vid, case["label"])
    app_of = {vid: cases.get(vid, {}).get("app", "") for vid in labels}
    language_of = {vid: cases.get(vid, {}).get("language", "") for vid in labels}
    paired_list = sorted(paired)

    # Index predictions.
    by_mrv: dict[tuple[str, str, str], dict] = {}
    for row in rows:
        by_mrv[(row["method"], row["repeat"], row["variant_id"])] = row

    # Summary + sensitivity.
    summary_rows = []
    sensitivity_rows = []
    for method in methods:
        for repeat in repeats:
            subset = [by_mrv[(method, repeat, vid)] for vid in paired_list
                      if (method, repeat, vid) in by_mrv]
            m = _metrics(subset)
            covered = sum(1 for r in subset if _truth(r["covered"]))
            definite = sum(1 for r in subset if _truth(r["definite"]))
            abstain = sum(1 for r in subset
                          if r["status"] in ("abstain", "parse_error", "no_candidate"))
            summary_rows.append({
                "method": method, "repeat": repeat, "n_paired": len(subset),
                "tp": m["tp"], "fp": m["fp"], "fn": m["fn"], "tn": m["tn"],
                "precision": m["precision"], "recall": m["recall"],
                "f1": m["f1"], "specificity": m["specificity"],
                "balanced_accuracy": m["balanced_accuracy"], "mcc": m["mcc"],
                "covered": covered, "definite": definite,
                "abstentions": abstain,
                "abstention_rate": abstain / covered if covered else 0.0,
            })
            definite_rows = [r for r in subset if _truth(r["definite"])]
            dm = _metrics(definite_rows)
            sensitivity_rows.append({
                "method": method, "repeat": repeat, "policy": "selective_definite",
                "n": dm["n"], "precision": dm["precision"],
                "recall": dm["recall"], "f1": dm["f1"],
                "coverage": len(definite_rows) / len(paired_list),
            })
            sensitivity_rows.append({
                "method": method, "repeat": repeat, "policy": "abstain_as_negative",
                "n": len(subset), "precision": m["precision"],
                "recall": m["recall"], "f1": m["f1"],
                "coverage": 1.0,
            })
    _write_csv(OUT / "repeatability_summary.csv", summary_rows)
    _write_csv(OUT / "sensitivity.csv", sensitivity_rows)

    # Flip rates: status change across repeats for each method/variant.
    flip_rows = []
    def _add_flip_scope(method: str, scope: str, group: str, vids: list[str]) -> None:
        verdict_flips = 0
        positive_flips = 0
        n = 0
        for vid in vids:
            statuses = [by_mrv[(method, rep, vid)]["status"]
                        for rep in repeats if (method, rep, vid) in by_mrv]
            if len(statuses) < 2:
                continue
            n += 1
            if len(set(statuses)) > 1:
                verdict_flips += 1
            positives = {by_mrv[(method, rep, vid)]["predicted_positive"]
                         for rep in repeats if (method, rep, vid) in by_mrv}
            if len(positives) > 1:
                positive_flips += 1
        if n:
            flip_rows.append({
                "method": method, "scope": scope, "group": group,
                "n_variants": n, "verdict_flips": verdict_flips,
                "verdict_flip_rate": round(verdict_flips / n, 4),
                "positive_flips": positive_flips,
                "positive_flip_rate": round(positive_flips / n, 4),
            })
    for method in methods:
        _add_flip_scope(method, "all", "all", paired_list)
        for lang in sorted({language_of[v] for v in paired_list}):
            _add_flip_scope(method, "language", lang,
                            [v for v in paired_list if language_of[v] == lang])
        for label in sorted({labels[v] for v in paired_list}):
            _add_flip_scope(method, "label", label,
                            [v for v in paired_list if labels[v] == label])
    _write_csv(OUT / "flip_rates.csv", flip_rows)

    # Modal prediction across repeats per method.
    modal: dict[str, dict[str, str]] = {}
    for method in methods:
        modal[method] = {}
        for vid in paired_list:
            if (method, repeats[0], vid) not in by_mrv:
                modal[method][vid] = "no_candidate"
                continue
            statuses = [by_mrv[(method, rep, vid)]["status"] for rep in repeats]
            modal[method][vid] = _modal_status(statuses)

    # McNemar and bootstrap between the two methods (or all pairs if <=3).
    pairs = []
    if len(methods) >= 2:
        if "whole_file_generic_high" in methods and "guard_aware_high" in methods:
            pairs = [("whole_file_generic_high", "guard_aware_high")]
        else:
            for i in range(len(methods)):
                for j in range(i + 1, len(methods)):
                    pairs.append((methods[i], methods[j]))

    mcnemar_rows = []
    bootstrap_rows = []
    for a, b in pairs:
        for scope in ["modal"] + [f"repeat_{r}" for r in repeats]:
            if scope == "modal":
                pa = {v: modal[a][v] for v in paired_list}
                pb = {v: modal[b][v] for v in paired_list}
            else:
                rep = scope.split("_", 1)[1]
                pa = {v: by_mrv[(a, rep, v)]["status"] for v in paired_list
                      if (a, rep, v) in by_mrv}
                pb = {v: by_mrv[(b, rep, v)]["status"] for v in paired_list
                      if (b, rep, v) in by_mrv}
            b_cnt = c_cnt = both_ok = both_bad = 0
            for vid in paired_list:
                ca = (pa[vid] == "vulnerable") == (labels[vid] == "vulnerable")
                cb = (pb[vid] == "vulnerable") == (labels[vid] == "vulnerable")
                if ca and cb:
                    both_ok += 1
                elif not ca and not cb:
                    both_bad += 1
                elif ca and not cb:
                    b_cnt += 1
                else:
                    c_cnt += 1
            p_val = _exact_mcnemar(b_cnt, c_cnt)
            mcnemar_rows.append({
                "method_a": a, "method_b": b, "scope": scope,
                "both_correct": both_ok, "both_wrong": both_bad,
                "a_only_correct": b_cnt, "b_only_correct": c_cnt,
                "odds_ratio": (round(b_cnt / c_cnt, 4) if c_cnt else "inf"),
                "exact_two_sided_p": round(p_val, 6),
            })
            if scope == "modal":
                rng = random.Random(SEED)
                diff = _bootstrap_diff(pa, pb, labels, paired_list, rng)
                bootstrap_rows.append({
                    "method_a": a, "method_b": b, "scheme": "variant_bootstrap_modal",
                    "n_variants": len(paired_list), "resamples": BOOTSTRAPS,
                    "f1_diff_point": diff["point"], "ci_low": diff["low"],
                    "ci_high": diff["high"], "seed": SEED,
                    "note": "b is minus a",
                })
                rng2 = random.Random(SEED)
                cdiff = _bootstrap_cluster_diff(pa, pb, labels, paired_list,
                                                app_of, rng2)
                bootstrap_rows.append({
                    "method_a": a, "method_b": b,
                    "scheme": "app_cluster_bootstrap_modal",
                    "n_variants": len(paired_list), "resamples": BOOTSTRAPS,
                    "f1_diff_point": cdiff["point"], "ci_low": cdiff["low"],
                    "ci_high": cdiff["high"], "seed": SEED,
                    "note": f"b is minus a; resamples {len(set(app_of[v] for v in paired_list))} apps",
                })
            else:
                rep = scope.split("_", 1)[1]
                rng = random.Random(SEED)
                d = _bootstrap_diff(pa, pb, labels, paired_list, rng)
                bootstrap_rows.append({
                    "method_a": a, "method_b": b, "scheme": f"variant_bootstrap_r{rep}",
                    "n_variants": len(paired_list), "resamples": BOOTSTRAPS,
                    "f1_diff_point": d["point"], "ci_low": d["low"],
                    "ci_high": d["high"], "seed": SEED,
                    "note": "b is minus a",
                })
    _write_csv(OUT / "mcnemar.csv", mcnemar_rows)
    _write_csv(OUT / "bootstrap_ci.csv", bootstrap_rows)

    # Markdown report.
    lines = [
        "# E4 repeatability and statistical analysis",
        "",
        f"- paired inventory variants: N={len(paired_list)}",
        f"- methods: {', '.join(methods)}",
        f"- repeats: {', '.join(str(r) for r in repeats)}",
        f"- cache: disabled for every call",
        f"- bootstrap resamples: {BOOTSTRAPS} (seed {SEED})",
        "",
        "## Per-repeat metrics on the paired set",
        "",
        "| method | repeat | TP | FP | FN | TN | P | R | F1 | MCC | coverage | abstain/err. |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for row in summary_rows:
        lines.append(
            f"| {row['method']} | {row['repeat']} | {row['tp']} | {row['fp']} | "
            f"{row['fn']} | {row['tn']} | {_fmt(row['precision'])} | "
            f"{_fmt(row['recall'])} | {_fmt(row['f1'])} | {_fmt(row['mcc'])} | "
            f"{row['covered']}/{row['n_paired']} | {_fmt(row['abstention_rate'])} |")
    lines += [
        "",
        "## Flip rates across repeats",
        "",
        "| method | scope | group | variants | verdict flips | rate | positive flips | rate |",
        "|---|---|---|---:|---:|---:|---:|---:|",
    ]
    for row in flip_rows:
        lines.append(
            f"| {row['method']} | {row['scope']} | {row['group']} | "
            f"{row['n_variants']} | {row['verdict_flips']} | "
            f"{row['verdict_flip_rate']:.3f} | {row['positive_flips']} | "
            f"{row['positive_flip_rate']:.3f} |")
    lines += [
        "",
        "## Sensitivity to abstention",
        "",
        "| method | repeat | policy | N | P | R | F1 | coverage |",
        "|---|---:|---|---:|---:|---:|---:|---:|",
    ]
    for row in sensitivity_rows:
        lines.append(
            f"| {row['method']} | {row['repeat']} | {row['policy']} | {row['n']} | "
            f"{_fmt(row['precision'])} | {_fmt(row['recall'])} | {_fmt(row['f1'])} | "
            f"{_fmt(row['coverage'])} |")
    lines += [
        "",
        "## Exact McNemar (paired correctness)",
        "",
        "| method A | method B | scope | A only correct | B only correct | both correct | odds ratio | exact p |",
        "|---|---|---|---:|---:|---:|---:|---:|",
    ]
    for row in mcnemar_rows:
        lines.append(
            f"| {row['method_a']} | {row['method_b']} | {row['scope']} | "
            f"{row['a_only_correct']} | {row['b_only_correct']} | "
            f"{row['both_correct']} | {row['odds_ratio']} | "
            f"{row['exact_two_sided_p']} |")
    lines += [
        "",
        "## Bootstrap 95% CI for F1 difference (method B minus method A)",
        "",
        "| A | B | scheme | point | CI low | CI high | note |",
        "|---|---|---|---:|---:|---:|---|",
    ]
    for row in bootstrap_rows:
        lines.append(
            f"| {row['method_a']} | {row['method_b']} | {row['scheme']} | "
            f"{_fmt(row['f1_diff_point'])} | {_fmt(row['ci_low'])} | "
            f"{_fmt(row['ci_high'])} | {row['note']} |")
    lines += [
        "",
        "The app-cluster bootstrap resamples only the three applications in D1;",
        "it is reported for transparency and its interval should be read with that",
        "small number of clusters in mind. Repeated runs do not add independent",
        "applications.",
    ]
    TABLE.parent.mkdir(parents=True, exist_ok=True)
    TABLE.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print("\n".join(lines))
    print(f"wrote {TABLE}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
