#!/usr/bin/env python3
"""Summarise the real-dataflow-slice experiment.

Reads ``analysis/dataflow_slice/raw.jsonl`` and reports, per benchmark tier
(D1 66 paired variants at 64 locations, D2 36, D4 18), the usual
definite/abstention views for each arm, plus repeat means when repeats 2-3 are
present.  Also writes ``slice_stats.csv`` comparing local-window and dataflow
slice sizes over all 118 paired inventory locations and per-location
``predictions.csv``/``variant_status.csv`` rows for offline recomputation.
"""
from __future__ import annotations

import csv
import json
import math
import re
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "analysis"))

import dataflow_slice_runner as runner  # noqa: E402
from ssrefuse import slicing  # noqa: E402
from ssrefuse.dataflow_slicing import slice_dataflow  # noqa: E402

OUT = HERE / "dataflow_slice"
RAW = OUT / "raw.jsonl"
SUMMARY_JSON = OUT / "summary.json"
SUMMARY_MD = OUT / "report.md"
SUMMARY_CSV = OUT / "summary.csv"
SLICE_STATS = OUT / "slice_stats.csv"

METHOD_ORDER = [
    "whole_file_generic",
    "whole_file_with_context",
    "local_slice_generic",
    "local_slice_guard",
    "dataflow_slice_generic",
    "dataflow_slice_guard",
]
METHOD_LABEL = {
    "whole_file_generic": "whole file, generic",
    "whole_file_with_context": "whole file + helpers, generic",
    "local_slice_generic": "local slice, generic",
    "local_slice_guard": "local slice, guard-aware",
    "dataflow_slice_generic": "dataflow slice, generic",
    "dataflow_slice_guard": "dataflow slice, guard-aware",
}
RANK = {"vulnerable": 2, "needs_dynamic_test": 1, "parse_error": 1, "safe": 0,
        "": 0}


def _mcc(tp: int, fp: int, fn: int, tn: int) -> float:
    denom = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    return (tp * tn - fp * fn) / denom if denom else 0.0


def _score(rows: list[dict]) -> dict:
    d_tp = d_fp = d_fn = d_tn = 0
    abstain_v = abstain_s = other_v = other_s = 0
    for r in rows:
        v = r.get("verdict", "")
        label = r["label"]
        if v == "vulnerable":
            if label == "vulnerable":
                d_tp += 1
            else:
                d_fp += 1
        elif v == "safe":
            if label == "vulnerable":
                d_fn += 1
            else:
                d_tn += 1
        elif v == "needs_dynamic_test":
            if label == "vulnerable":
                abstain_v += 1
            else:
                abstain_s += 1
        else:
            if label == "vulnerable":
                other_v += 1
            else:
                other_s += 1
    nondef_v = abstain_v + other_v
    nondef_s = abstain_s + other_s
    tp, fp = d_tp, d_fp
    fn, tn = d_fn + nondef_v, d_tn + nondef_s
    p = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * p * rec / (p + rec) if p + rec else 0.0
    spec = tn / (tn + fp) if tn + fp else 0.0
    ba = (rec + spec) / 2
    # abstention-as-incorrect: only a definite safe is TN; non-definite safe
    # is an FP.
    fp_ai = d_fp + nondef_s
    fn_ai = d_fn + nondef_v
    p_ai = d_tp / (d_tp + fp_ai) if d_tp + fp_ai else 0.0
    r_ai = d_tp / (d_tp + fn_ai) if d_tp + fn_ai else 0.0
    f1_ai = 2 * p_ai * r_ai / (p_ai + r_ai) if p_ai + r_ai else 0.0
    spec_ai = d_tn / (d_tn + fp_ai) if d_tn + fp_ai else 0.0
    ba_ai = (r_ai + spec_ai) / 2
    n = len(rows)
    dp = d_tp / (d_tp + d_fp) if d_tp + d_fp else 0.0
    dr = d_tp / (d_tp + d_fn) if d_tp + d_fn else 0.0
    df1 = 2 * dp * dr / (dp + dr) if dp + dr else 0.0
    return {
        "n": n, "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "definite_tp": d_tp, "definite_fp": d_fp,
        "definite_fn": d_fn, "definite_tn": d_tn,
        "abstain": abstain_v + abstain_s,
        "abstain_vuln": abstain_v, "abstain_safe": abstain_s,
        "other_vuln": other_v, "other_safe": other_s,
        "precision": round(p, 4), "recall": round(rec, 4),
        "f1": round(f1, 4), "mcc": round(_mcc(tp, fp, fn, tn), 4),
        "specificity": round(spec, 4), "balanced_accuracy": round(ba, 4),
        "f1_ai": round(f1_ai, 4), "precision_ai": round(p_ai, 4),
        "recall_ai": round(r_ai, 4),
        "mcc_ai": round(_mcc(d_tp, fp_ai, fn_ai, d_tn), 4),
        "balanced_accuracy_ai": round(ba_ai, 4),
        "specificity_ai": round(spec_ai, 4),
        "coverage": round(1 - (abstain_v + abstain_s + other_v + other_s) / n, 4)
        if n else 0.0,
        "abstention_rate": round((abstain_v + abstain_s) / n, 4) if n else 0.0,
        "selective_definite": {
            "n": d_tp + d_fp + d_fn + d_tn,
            "tp": d_tp, "fp": d_fp, "fn": d_fn, "tn": d_tn,
            "f1": round(df1, 4),
        },
    }


def _load_records():
    by_key = {}
    errors = []
    raw_count = 0
    if not RAW.exists():
        raise SystemExit(f"missing {RAW}")
    for line in RAW.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        raw_count += 1
        rec = json.loads(line)
        if rec.get("error"):
            errors.append(rec)
            continue
        key = (rec["dataset"], rec["method"], int(rec.get("repeat", 1)),
               rec["target"])
        by_key[key] = rec
    return list(by_key.values()), raw_count, errors


def _variant_verdicts(records, corpus, whole_rows):
    """Best verdict per (dataset method repeat variant) with location ->
    variant attribution using the corpus markers."""
    variants = {r["variant"] for r in whole_rows}
    out = {}
    for rec in records:
        if rec.get("method") in ("whole_file_generic", "whole_file_with_context"):
            targets = [rec["variant"]]
        else:
            owners = corpus.attribute_all(rec["file"], int(rec["line"]))
            targets = [o.id for o in owners] if owners else (
                [rec["variant"]] if rec.get("variant") else [])
        verdict = str(rec.get("verdict", ""))
        if verdict not in ("vulnerable", "safe", "needs_dynamic_test"):
            verdict = "parse_error"
        conf = float(rec.get("confidence") or 0.0)
        for vid in targets:
            if vid not in variants:
                continue
            key = (rec["method"], int(rec.get("repeat", 1)), vid)
            cur = out.get(key)
            if cur is None or (RANK.get(verdict, 1), conf) > (
                    RANK.get(cur["verdict"], 1), cur["confidence"]):
                out[key] = {"verdict": verdict, "confidence": conf,
                            "method": rec["method"],
                            "repeat": int(rec.get("repeat", 1)),
                            "variant": vid}
    return out


def _slice_stats(rows_by_dataset):
    out = []
    for dataset, (corpus, whole_rows, locations, _) in rows_by_dataset.items():
        local = []
        dfp = []
        dft = []
        for file, line in locations:
            h = slicing.slice_source(REPO / file, line, depth=2, strip=True)
            d = slice_dataflow(REPO / file, line, strip=True)
            context_lines = 0
            if dataset == "d4":
                context_lines = sum(
                    len(text.splitlines())
                    for _label, text in runner._helper_blocks(file, "d4"))
            local.append(h.line_count())
            dfp.append(d.primary.line_count())
            dft.append(d.primary.line_count() + sum(c.slice.line_count()
                                                    for c in d.contexts))
            primary_text = d.primary.render()
            full_text = primary_text + "\n" + "\n".join(
                c.slice.render() for c in d.contexts)
            sink_ok = any(s <= line <= e for s, e, _ in d.primary.regions)
            source_ok = bool(re.search(
                r"request\.args|request\.get_json|req\.query|req\.body|"
                r"\$_GET|\$_POST|php://input|\$_REQUEST", full_text))
            out.append({
                "dataset": dataset, "file": file, "line": line,
                "local_slice_lines": h.line_count(),
                "local_context_lines": context_lines,
                "local_total_lines": h.line_count() + context_lines,
                "dataflow_primary_lines": d.primary.line_count(),
                "dataflow_total_lines": d.primary.line_count() + sum(
                    c.slice.line_count() for c in d.contexts),
                "context_files": ";".join(c.path.name for c in d.contexts),
                "contexts": len(d.contexts),
                "unresolved_call_sites": d.stats.get("unresolved_call_sites", 0),
                "sink_included": int(sink_ok),
                "source_marker": int(source_ok),
                "notes": "|".join(d.notes)[:200],
            })
    return out


def _mean(vals):
    vals = [v for v in vals if v is not None]
    return sum(vals) / len(vals) if vals else 0.0


def _sd(vals):
    vals = [v for v in vals if v is not None]
    return statistics.stdev(vals) if len(vals) > 1 else 0.0


def _mcnemar_pair(variant_rows, dataset: str, method_a: str, method_b: str,
                  repeat: int = 1):
    a = {r["variant"]: r for r in variant_rows
         if r["dataset"] == dataset and r["method"] == method_a
         and int(r["repeat"]) == repeat}
    b = {r["variant"]: r for r in variant_rows
         if r["dataset"] == dataset and r["method"] == method_b
         and int(r["repeat"]) == repeat}
    common = sorted(set(a) & set(b))
    a_only = sum(1 for v in common
                 if a[v]["correct_definite"] and not b[v]["correct_definite"])
    b_only = sum(1 for v in common
                 if b[v]["correct_definite"] and not a[v]["correct_definite"])
    both = sum(1 for v in common
               if a[v]["correct_definite"] and b[v]["correct_definite"])
    neither = len(common) - a_only - b_only - both
    n = a_only + b_only
    if n == 0:
        p = 1.0
    else:
        tail = sum(math.comb(n, k) for k in range(0, min(a_only, b_only) + 1))
        p = min(1.0, 2.0 * tail / (2 ** n))
    return {
        "a_only_correct": a_only, "b_only_correct": b_only,
        "both_correct": both, "neither_correct": neither,
        "discordant_n": n, "exact_mcnemar_two_sided_p": round(p, 6),
    }


def _mcnemar_modal_pair(variant_rows, dataset: str, method_a: str,
                        method_b: str):
    """Exact McNemar on the modal verdict across all repeats per variant."""
    def modal_correct(method):
        grouped = defaultdict(list)
        labels = {}
        for r in variant_rows:
            if r["dataset"] != dataset or r["method"] != method:
                continue
            grouped[r["variant"]].append(r["verdict"])
            labels[r["variant"]] = r["label"]
        out = {}
        for vid, verdicts in grouped.items():
            counts = Counter(verdicts)
            top = counts.most_common()
            if len(top) == 1 or top[0][1] > top[1][1]:
                verdict = top[0][0]
            else:
                verdict = "needs_dynamic_test"
            out[vid] = (verdict == labels[vid]) and verdict in ("vulnerable", "safe")
        return out
    a = modal_correct(method_a)
    b = modal_correct(method_b)
    common = sorted(set(a) & set(b))
    a_only = sum(1 for v in common if a[v] and not b[v])
    b_only = sum(1 for v in common if b[v] and not a[v])
    both = sum(1 for v in common if a[v] and b[v])
    neither = len(common) - a_only - b_only - both
    n = a_only + b_only
    if n == 0:
        p = 1.0
    else:
        tail = sum(math.comb(n, k) for k in range(0, min(a_only, b_only) + 1))
        p = min(1.0, 2.0 * tail / (2 ** n))
    return {
        "a_only_correct": a_only, "b_only_correct": b_only,
        "both_correct": both, "neither_correct": neither,
        "discordant_n": n, "exact_mcnemar_two_sided_p": round(p, 6),
    }


def _mcnemar_location_pair(records, datasets, dataset: str, method_a: str,
                           method_b: str, repeat: int = 1):
    """Location-level exact McNemar (D1 has 64 locations for 66 variants).

    Each location's attributed variant label is the label of the location's
    first owner; the two duplicate locations on D1 carry two vulnerable
    variants each, so correctness is identical for every owner.
    """
    corpus, whole_rows, locations, _ = datasets[dataset]
    label_by_loc = {}
    for file, line in locations:
        owners = corpus.attribute_all(file, line)
        row = next(r for r in whole_rows if r["variant"] == owners[0].id)
        label_by_loc[(file, line)] = row["label"]

    def verdicts(method):
        by_loc = {}
        for rec in records:
            if rec["dataset"] != dataset or rec["method"] != method:
                continue
            if int(rec.get("repeat", 1)) != repeat:
                continue
            loc = (rec["file"], int(rec["line"]))
            v = str(rec.get("verdict", ""))
            if v not in ("vulnerable", "safe"):
                v = "nondefinite"
            by_loc.setdefault(loc, []).append(v)
        out = {}
        for loc, label in label_by_loc.items():
            vs = by_loc.get(loc, [])
            out[loc] = bool(vs) and all(v == label for v in vs)
        return out

    a = verdicts(method_a)
    b = verdicts(method_b)
    common = sorted(label_by_loc)
    a_only = sum(1 for loc in common if a[loc] and not b[loc])
    b_only = sum(1 for loc in common if b[loc] and not a[loc])
    both = sum(1 for loc in common if a[loc] and b[loc])
    neither = len(common) - a_only - b_only - both
    n = a_only + b_only
    if n == 0:
        p = 1.0
    else:
        tail = sum(math.comb(n, k) for k in range(0, min(a_only, b_only) + 1))
        p = min(1.0, 2.0 * tail / (2 ** n))
    return {
        "n_locations": len(common),
        "a_only_correct": a_only, "b_only_correct": b_only,
        "both_correct": both, "neither_correct": neither,
        "discordant_n": n, "exact_mcnemar_two_sided_p": round(p, 6),
    }


def main() -> int:
    records, raw_count, errors = _load_records()
    datasets = {}
    for ds in ("d1", "d2", "d4"):
        datasets[ds] = runner._target_rows(ds)
    all_rows = []
    variant_rows_out = []
    for ds in ("d1", "d2", "d4"):
        corpus, whole_rows, locations, _ = datasets[ds]
        # verify dataset rows are unique by variant
        by_var = {r["variant"]: r for r in whole_rows}
        ds_records = [r for r in records if r["dataset"] == ds]
        # map per (method, repeat) via corpus marker attribution
        vv_by_ds = {}
        methods = sorted({r["method"] for r in ds_records})
        repeats_by_method = {}
        for m in methods:
            reps = sorted({int(r.get("repeat", 1)) for r in ds_records
                           if r["method"] == m})
            repeats_by_method[m] = reps
        # recompute per method/repeat using the same helper on full records
        for m in methods:
            for rep in repeats_by_method[m]:
                sub = [r for r in ds_records
                       if r["method"] == m and int(r.get("repeat", 1)) == rep]
                vmap = _variant_verdicts(sub, corpus, whole_rows)
                scored_rows = []
                missing = []
                for vid, row in sorted(by_var.items()):
                    item = vmap.get((m, rep, vid))
                    if item is None:
                        missing.append(vid)
                        scored_rows.append({"variant": vid, "label": row["label"],
                                            "lang": row["lang"],
                                            "verdict": "parse_error"})
                    else:
                        scored_rows.append({"variant": vid, "label": row["label"],
                                            "lang": row["lang"],
                                            "verdict": item["verdict"]})
                sc = _score(scored_rows)
                for sr in scored_rows:
                    variant_rows_out.append({
                        "dataset": ds, "method": m, "repeat": rep,
                        "variant": sr["variant"], "label": sr["label"],
                        "lang": sr["lang"], "verdict": sr["verdict"],
                        "correct_definite": int(sr["verdict"] == sr["label"]),
                        "predicted_positive": int(sr["verdict"] == "vulnerable"),
                        "definite": int(sr["verdict"] in ("vulnerable", "safe")),
                    })
                cost_recs = [r for r in sub if not r.get("error")]
                all_rows.append({
                    "dataset": ds, "method": m, "repeat": rep,
                    **{k: sc[k] for k in (
                        "n", "tp", "fp", "fn", "tn", "definite_tp",
                        "definite_fp", "definite_fn", "definite_tn",
                        "abstain", "abstain_vuln", "abstain_safe",
                        "precision", "recall", "f1", "mcc", "specificity",
                        "balanced_accuracy", "precision_ai", "recall_ai",
                        "f1_ai", "mcc_ai", "specificity_ai",
                        "balanced_accuracy_ai",
                        "coverage", "abstention_rate")},
                    "selective_n": sc["selective_definite"]["n"],
                    "selective_tp": sc["selective_definite"]["tp"],
                    "selective_fp": sc["selective_definite"]["fp"],
                    "selective_fn": sc["selective_definite"]["fn"],
                    "selective_tn": sc["selective_definite"]["tn"],
                    "selective_f1": sc["selective_definite"]["f1"],
                    "missing_variants": len(missing),
                    "calls": sum(int(r.get("calls") or 0) for r in cost_recs),
                    "reasoning_tokens": sum(int(r.get("reasoning_tokens") or 0)
                                            for r in cost_recs),
                    "tokens_in": sum(int(r.get("tokens_in") or 0) for r in cost_recs),
                    "tokens_out": sum(int(r.get("tokens_out") or 0) for r in cost_recs),
                    "seconds_sum": round(sum(float(r.get("seconds") or 0)
                                             for r in cost_recs), 1),
                    "slice_lines": round(_mean([r.get("slice_lines") for r in cost_recs]), 1),
                    "slice_files": sorted({f for r in cost_recs
                                           for f in (r.get("slice_files") or [])}),
                })

    slice_rows = _slice_stats(datasets)
    SUMMARY_CSV.parent.mkdir(parents=True, exist_ok=True)
    if slice_rows:
        with SLICE_STATS.open("w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=list(slice_rows[0].keys()))
            w.writeheader()
            w.writerows(slice_rows)

    fields = [
        "dataset", "method", "repeat", "n", "tp", "fp", "fn", "tn",
        "definite_tp", "definite_fp", "definite_fn", "definite_tn",
        "abstain", "abstain_vuln", "abstain_safe", "precision", "recall",
        "f1", "mcc", "specificity", "balanced_accuracy", "precision_ai",
        "recall_ai", "f1_ai", "mcc_ai", "specificity_ai",
        "balanced_accuracy_ai", "coverage", "abstention_rate",
        "selective_n", "selective_tp",
        "selective_fp", "selective_fn", "selective_tn", "selective_f1",
        "missing_variants", "calls", "reasoning_tokens", "tokens_in",
        "tokens_out", "seconds_sum", "slice_lines",
    ]
    with SUMMARY_CSV.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(all_rows)

    # De-identified per-location prediction rows and per-variant statuses for
    # offline recomputation (no reasoning text or API credentials).
    predictions_path = OUT / "predictions.csv"
    pred_fields = [
        "dataset", "method", "repeat", "target", "file", "line", "variant",
        "label", "lang", "verdict", "confidence", "rounds", "calls",
        "reasoning_tokens", "tokens_in", "tokens_out", "seconds", "cached",
        "slice_lines", "slice_files", "parse_error",
    ]
    with predictions_path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=pred_fields, extrasaction="ignore")
        w.writeheader()
        for rec in sorted(records, key=lambda r: (
                r.get("dataset", ""), r.get("method", ""),
                int(r.get("repeat", 1)), r.get("target", ""))):
            row = dict(rec)
            if isinstance(row.get("slice_files"), list):
                row["slice_files"] = ";".join(row["slice_files"])
            if isinstance(row.get("parse_error"), str):
                row["parse_error"] = row["parse_error"][:200]
            w.writerow(row)
    variant_status_path = OUT / "variant_status.csv"
    vs_fields = ["dataset", "method", "repeat", "variant", "label", "lang",
                 "verdict", "correct_definite", "predicted_positive", "definite"]
    with variant_status_path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=vs_fields)
        w.writeheader()
        w.writerows(variant_rows_out)

    # Aggregate repeats per dataset/method.
    agg = {}
    for ds in ("d1", "d2", "d4"):
        for m in METHOD_ORDER:
            rows = [r for r in all_rows if r["dataset"] == ds and r["method"] == m]
            if not rows:
                continue
            reps = sorted({r["repeat"] for r in rows})
            agg[(ds, m)] = {
                "repeats": reps,
                "mean": {k: round(_mean([r[k] for r in rows]), 4)
                         for k in ("f1", "f1_ai", "mcc", "mcc_ai", "precision",
                                   "recall", "specificity", "specificity_ai",
                                   "balanced_accuracy", "balanced_accuracy_ai",
                                   "coverage", "abstention_rate",
                                   "definite_tp", "definite_fp", "definite_fn",
                                   "definite_tn", "abstain_vuln",
                                   "abstain_safe", "calls", "reasoning_tokens",
                                   "tokens_in", "tokens_out", "seconds_sum",
                                   "slice_lines")},
                "sd": {k: round(_sd([r[k] for r in rows]), 4)
                       for k in ("f1", "f1_ai", "mcc", "coverage", "abstention_rate")},
                "n_rows": len(rows),
            }
    # slice size summary
    slice_summary = {}
    for ds in ("d1", "d2", "d4"):
        sr = [r for r in slice_rows if r["dataset"] == ds]
        if sr:
            slice_summary[ds] = {
                "locations": len(sr),
                "local_lines_mean": round(_mean([r["local_slice_lines"] for r in sr]), 1),
                "local_total_mean": round(_mean([r["local_total_lines"] for r in sr]), 1),
                "dataflow_primary_mean": round(_mean([r["dataflow_primary_lines"] for r in sr]), 1),
                "dataflow_total_mean": round(_mean([r["dataflow_total_lines"] for r in sr]), 1),
                "contexts_nonempty": sum(1 for r in sr if r["contexts"]),
                "sink_included": sum(int(r["sink_included"]) for r in sr),
                "source_marker": sum(int(r["source_marker"]) for r in sr),
                "ratio_primary_local": round(
                    _mean([r["dataflow_primary_lines"] for r in sr]) /
                    max(1e-9, _mean([r["local_slice_lines"] for r in sr])), 3),
            }
    paired_tests = {}
    for ds in ("d1", "d2", "d4"):
        pairs = [
            ("local_slice_guard", "dataflow_slice_guard"),
            ("whole_file_generic", "dataflow_slice_guard"),
            ("local_slice_generic", "dataflow_slice_generic"),
            ("whole_file_generic", "dataflow_slice_generic"),
            ("whole_file_generic", "local_slice_guard"),
        ]
        if ds == "d4":
            pairs.append(("whole_file_with_context", "dataflow_slice_guard"))
            pairs.append(("whole_file_with_context", "local_slice_guard"))
        for a_method, b_method in pairs:
            if not any(r["dataset"] == ds and r["method"] == a_method
                       for r in variant_rows_out):
                continue
            key = f"{ds}|{a_method}_vs_{b_method}"
            entry = _mcnemar_pair(
                variant_rows_out, ds, a_method, b_method, repeat=1)
            entry["location_level"] = _mcnemar_location_pair(
                records, datasets, ds, a_method, b_method, repeat=1)
            entry["modal"] = _mcnemar_modal_pair(
                variant_rows_out, ds, a_method, b_method)
            paired_tests[key] = entry

    meta_path = OUT / "run_metadata.json"
    run_meta = {}
    if meta_path.exists():
        raw_meta = json.loads(meta_path.read_text(encoding="utf-8"))
        run_meta = {
            k: raw_meta.get(k) for k in (
                "provider", "model", "effort", "temperature",
                "cache_enabled", "comments_stripped", "repeats")
        }
        if raw_meta.get("invocations"):
            run_meta["invocations"] = len(raw_meta["invocations"])
    summary = {
        "raw_rows": raw_count,
        "successful_records": len(records),
        "total_calls": sum(int(r.get("calls") or 0) for r in records),
        "error_attempts": len(errors),
        "run_metadata": run_meta,
        "paired_tests": paired_tests,
        "errors": [
            {"dataset": e.get("dataset"), "method": e.get("method"),
             "repeat": e.get("repeat"), "target": e.get("target"),
             "error": str(e.get("error", ""))[:160]}
            for e in errors
        ],
        "methods": METHOD_ORDER,
        "aggregate": {f"{ds}|{m}": v for (ds, m), v in agg.items()},
        "slice_stats": slice_summary,
        "residual_missing": {},
    }
    for ds in ("d1", "d2", "d4"):
        for m in METHOD_ORDER:
            rows = [r for r in all_rows if r["dataset"] == ds and r["method"] == m]
            if rows and any(r["missing_variants"] for r in rows):
                summary["residual_missing"][f"{ds}|{m}"] = [
                    r["repeat"] for r in rows if r["missing_variants"]]
    SUMMARY_JSON.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    lines = [
        "# Real backward-dataflow slicing arm", "",
        f"raw rows={raw_count} successful={len(records)} error_attempts={len(errors)}", "",
        "## Slice sizes (paired inventory locations)", "",
        "| tier | locations | local-window lines | local total (+helpers) | dataflow primary | dataflow total (+contexts) | contexts used | sink included | source marker |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for ds, v in slice_summary.items():
        lines.append(f"| {ds.upper()} | {v['locations']} | {v['local_lines_mean']} | "
                     f"{v['local_total_mean']} | {v['dataflow_primary_mean']} | "
                     f"{v['dataflow_total_mean']} | {v['contexts_nonempty']} | "
                     f"{v['sink_included']}/{v['locations']} | "
                     f"{v['source_marker']}/{v['locations']} |")
    lines += ["", "## Results by tier (matched fresh OpenRouter batch; mean over available repeats)", ""]
    for ds in ("d1", "d2", "d4"):
        lines += [f"### {ds.upper()}", "",
                  "| method | reps | TP/FP/FN/TN | F1 | F1_ai | MCC_ai | coverage | abstain | calls | tokens(in/out) |",
                  "|---|---:|---|---:|---:|---:|---:|---:|---:|---|"]
        for m in METHOD_ORDER:
            a = agg.get((ds, m))
            if not a:
                continue
            me = a["mean"]
            lines.append(
                f"| {METHOD_LABEL[m]} | {len(a['repeats'])} | "
                f"{me['definite_tp']:.1f}/{me['definite_fp']:.1f}/"
                f"{me['definite_fn']:.1f}/{me['definite_tn']:.1f} | "
                f"{me['f1']:.3f} | {me['f1_ai']:.3f} | {me['mcc_ai']:.3f} | "
                f"{me['coverage']:.3f} | {me['abstention_rate']:.3f} | "
                f"{me['calls']:.0f} | {me['tokens_in']:.0f}/{me['tokens_out']:.0f} |")
        lines.append("")
    if errors:
        lines += ["## Error attempts", ""]
        for e in summary["errors"][:20]:
            lines.append(f"- {e['dataset']} {e['method']} r{e['repeat']} {e['target']}: {e['error']}")
        lines.append("")
    SUMMARY_MD.write_text("\n".join(lines), encoding="utf-8")
    print(f"wrote {SUMMARY_JSON}, {SUMMARY_CSV}, {SUMMARY_MD}, {SLICE_STATS}")
    print(f"successful records {len(records)} errors {len(errors)}")
    for ds in ("d1", "d2", "d4"):
        for m in METHOD_ORDER:
            a = agg.get((ds, m))
            if a:
                me = a["mean"]
                print(f"{ds} {m:24s} reps={len(a['repeats'])} "
                      f"TP/FP/FN/TN={me['definite_tp']:.1f}/{me['definite_fp']:.1f}/"
                      f"{me['definite_fn']:.1f}/{me['definite_tn']:.1f} "
                      f"F1={me['f1']:.3f} F1ai={me['f1_ai']:.3f} "
                      f"cov={me['coverage']:.3f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
