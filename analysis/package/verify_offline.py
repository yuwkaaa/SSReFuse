#!/usr/bin/env python3
"""Clean-room offline verification for the replication package."""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=".")
    args = parser.parse_args()
    root = Path(args.root).resolve()
    failures = []

    required = [
        "README.md", "LICENSE", "MANIFEST.json", "CHECKSUMS.sha256",
        "environment/requirements-lock.txt", "environment/versions.json",
        "data/cases.csv", "data/labels.csv", "data/partitions.csv",
        "data/provenance.csv", "results/predictions.csv",
        "results/repeatability.csv", "results/costs.csv",
        "results/exclusions.csv", "analysis/compute_metrics.py",
        "analysis/statistical_analysis.py", "analysis/generate_tables.py",
        "analysis/generate_fresh_tables.py", "analysis/generate_figures.py",
        "results/factorial_summary.csv", "results/factorial_costs.csv",
        "results/clean_factorial_summary.csv",
        "results/repeatability_flip_split.csv",
        "results/d1_variant_status.csv", "results/d2_variant_status.csv",
        "results/d2_repeatability_summary.csv", "results/d2_repeatability_costs.csv",
        "results/d2_repeatability_flip_rates.csv",
        "results/coverage_common_definite.csv",
        "results/static_baseline_summary.csv",
        "results/static_codeql_d1_predictions.csv",
        "results/static_codeql_d1_js_custom_predictions.csv",
        "results/static_psalm_d1_php_predictions.csv",
        "results/e5_d2_summary.json", "results/e5_d2_agreement.json",
        "results/dataflow_slice_summary.json",
        "results/dataflow_slice_stats.csv",
        "results/dataflow_slice_predictions.csv",
        "results/dataflow_slice_variant_status.csv",
        "results/qwen_d1_summary.json",
        "results/qwen_d1_predictions.csv",
        "results/qwen_d1_variant_status.csv",
        "results/d3_fresh_verdicts.csv",
        "results/d3_extension_matches.csv",
        "results/template_level_stats.json",
        "expected/tables/paper/d3_case_study.tex",
        "results/second_reasoning_summary.json",
        "results/second_reasoning_d2_predictions.csv",
        "results/second_reasoning_d4_predictions.csv",
        "results/second_reasoning_d2_repeat_status.csv",
        "results/second_reasoning_d4_repeat_status.csv",
        "results/d2_whole_file_anonymized.json",
        "results/d1_probe_result.json", "results/d2_probe_result.json",
        "results/d4_probe_result.json", "results/d4_static_runs.json",
        "results/d4_summary.json", "results/d4_report.md",
        "results/d4_metrics.csv", "results/d4_predictions.csv",
        "results/d4_repeatability.csv", "results/d4_repeat_status.csv",
        "results/d4_static_metrics.json", "results/d4_overlap.json",
        "results/d5_probe_result.json", "results/d5_static_runs.json",
        "results/d5_static_metrics.json", "results/d5_static_predictions.csv",
        "results/d5_metrics.csv", "results/d5_repeatability.csv",
        "results/d5_deepseek_summary.json", "results/d5_deepseek_predictions.csv",
        "results/d5_qwen_summary.json", "results/d5_qwen_predictions.csv",
        "results/d5_overlap.json", "results/d5_report.md",
        "expected/tables/paper/attack_families.tex",
        "expected/tables/paper/e2_metrics.tex", "expected/tables/paper/e3_d2.tex",
        "expected/tables/paper/d4_multifile.tex",
        "expected/tables/paper/d5_independent.tex",
        "expected/tables/paper/e4_statistics.tex",
        "expected/tables/paper/e5_cross_model.tex",
        "expected/tables/paper/factorial.tex",
        "expected/tables/paper/factorial_clean.tex",
        "expected/tables/paper/coverage_common.tex",
        "expected/tables/paper/cost_summary.tex",
        "expected/tables/paper/runtime_divergence.tex",
        "documentation/experimental_protocol.md",
        "documentation/labeling_guidelines.md",
        "documentation/threats_to_validity.md",
    ]
    for rel in required:
        if not (root / rel).exists():
            failures.append(f"missing required file: {rel}")

    cases = list(csv.DictReader((root / "data" / "cases.csv").open(encoding="utf-8")))
    partitions = list(csv.DictReader((root / "data" / "partitions.csv").open(encoding="utf-8")))
    predictions = list(csv.DictReader((root / "results" / "predictions.csv").open(encoding="utf-8")))
    repeatability = list(csv.DictReader((root / "results" / "repeatability.csv").open(encoding="utf-8")))
    if len(cases) != 72:
        failures.append(f"cases.csv has {len(cases)} rows, expected 72")
    vuln = sum(1 for row in cases if row["label"] == "vulnerable")
    safe = sum(1 for row in cases if row["label"] == "safe")
    if (vuln, safe) != (54, 18):
        failures.append(f"label counts {vuln}/{safe}, expected 54/18")
    paired = sum(1 for row in partitions if str(row.get("paired_inventory", "")).lower()
                 in ("1", "true"))
    if paired != 66:
        failures.append(f"paired_inventory count {paired}, expected 66")
    methods = {row["method"] for row in predictions}
    if len(predictions) != len(methods) * 72:
        failures.append(f"predictions rows {len(predictions)} != methods*72")
    if not repeatability:
        failures.append("repeatability.csv is empty")

    # New 2026-12-25 result artifacts: row-count sanity checks.
    fact = list(csv.DictReader((root / "results" / "factorial_summary.csv").open(encoding="utf-8")))
    if len(fact) != 14:
        failures.append(f"factorial_summary.csv has {len(fact)} rows, expected 14")
    d2rep = list(csv.DictReader((root / "results" / "d2_repeatability_summary.csv").open(encoding="utf-8")))
    if len(d2rep) != 6:
        failures.append(f"d2_repeatability_summary.csv has {len(d2rep)} rows, expected 6")
    cov = list(csv.DictReader((root / "results" / "coverage_common_definite.csv").open(encoding="utf-8")))
    if len(cov) != 6:
        failures.append(f"coverage_common_definite.csv has {len(cov)} rows, expected 6")
    sb = list(csv.DictReader((root / "results" / "static_baseline_summary.csv").open(encoding="utf-8")))
    if len(sb) != 12:
        failures.append(f"static_baseline_summary.csv has {len(sb)} rows, expected 12")
    # D4 multi-file external-validity tier sanity checks.
    try:
        d4_pred = list(csv.DictReader(
            (root / "results" / "d4_predictions.csv").open(encoding="utf-8")))
        d4_metrics = list(csv.DictReader(
            (root / "results" / "d4_metrics.csv").open(encoding="utf-8")))
        d4_summary = json.loads(
            (root / "results" / "d4_summary.json").read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        failures.append(f"cannot read D4 result artifacts: {exc}")
    else:
        if len(d4_pred) != 18:
            failures.append(f"d4_predictions.csv has {len(d4_pred)} rows, expected 18")
        d4_vuln = sum(1 for row in d4_pred if row.get("label") == "vulnerable")
        d4_safe = sum(1 for row in d4_pred if row.get("label") == "safe")
        if (d4_vuln, d4_safe) != (12, 6):
            failures.append(f"D4 label counts {d4_vuln}/{d4_safe}, expected 12/6")
        if len(d4_metrics) != 12:
            failures.append(f"d4_metrics.csv has {len(d4_metrics)} rows, expected 12")
        if d4_summary.get("residual_errors"):
            failures.append(f"D4 residual errors: {d4_summary['residual_errors']}")
        if d4_summary.get("successful_rows") != 216:
            failures.append(f"D4 successful rows {d4_summary.get('successful_rows')}, expected 216")
        for method in d4_summary.get("methods", {}).values():
            if method.get("repeats") != [1, 2, 3]:
                failures.append(f"D4 arm repeats {method.get('repeats')} != [1, 2, 3]")

    # D5 independent single-file tier sanity checks.
    try:
        d5_probe = json.loads(
            (root / "results" / "d5_probe_result.json").read_text(encoding="utf-8"))
        d5_static = json.loads(
            (root / "results" / "d5_static_metrics.json").read_text(encoding="utf-8"))
        d5_metrics = list(csv.DictReader(
            (root / "results" / "d5_metrics.csv").open(encoding="utf-8")))
        d5_ds = json.loads(
            (root / "results" / "d5_deepseek_summary.json").read_text(encoding="utf-8"))
        d5_qw = json.loads(
            (root / "results" / "d5_qwen_summary.json").read_text(encoding="utf-8"))
        d5_static_pred = list(csv.DictReader(
            (root / "results" / "d5_static_predictions.csv").open(encoding="utf-8")))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        failures.append(f"cannot read D5 result artifacts: {exc}")
    else:
        corpus_counts = d5_probe.get("corpus", {})
        if not d5_probe.get("ok"):
            failures.append("D5 probe ok is not true")
        if (corpus_counts.get("variants"), corpus_counts.get("vulnerable"),
                corpus_counts.get("safe")) != (24, 15, 9):
            failures.append(f"D5 corpus counts {corpus_counts}, expected 24/15/9")
        if len(d5_metrics) != 12:
            failures.append(f"d5_metrics.csv has {len(d5_metrics)} rows, expected 12")
        if len(d5_static_pred) != 8 * 24:
            failures.append(
                f"d5_static_predictions.csv has {len(d5_static_pred)} rows, expected 192")
        expected_static = {
            "semgrep_upstream": (9, 5, 6, 4),
            "custom_inventory": (15, 9, 0, 0),
            "custom_taint": (13, 9, 2, 0),
            "codeql_python": (4, 2, 1, 1),
            "codeql_js": (0, 0, 5, 3),
            "codeql_js_custom": (5, 2, 0, 1),
            "psalm_php": (4, 2, 1, 1),
        }
        for key, expected in expected_static.items():
            row = d5_static.get(key, {})
            got = (row.get("tp"), row.get("fp"), row.get("fn"), row.get("tn"))
            if got != expected:
                failures.append(f"D5 static {key} counts {got}, expected {expected}")
        # Recompute LLM per-repeat F1/F1_ai from de-identified prediction CSVs.
        for pred_name, summary in (
                ("d5_deepseek_predictions.csv", d5_ds),
                ("d5_qwen_predictions.csv", d5_qw)):
            pred = list(csv.DictReader(
                (root / "results" / pred_name).open(encoding="utf-8")))
            if len(pred) != 144:
                failures.append(f"{pred_name} has {len(pred)} rows, expected 144")
                continue
            for method in ("whole_file_generic_high", "guard_aware_high"):
                rows_m = [r for r in pred if r.get("method") == method]
                reps = sorted({int(r["repeat"]) for r in rows_m})
                if reps != [1, 2, 3] or len(rows_m) != 72:
                    failures.append(
                        f"{pred_name} {method}: {len(rows_m)} rows reps={reps}")
                    continue
                for rep in reps:
                    rr = [r for r in rows_m if int(r["repeat"]) == rep]
                    tp = sum(1 for r in rr if r["label"] == "vulnerable"
                             and r["verdict"] == "vulnerable")
                    fn = sum(1 for r in rr if r["label"] == "vulnerable"
                             and r["verdict"] != "vulnerable")
                    fp = sum(1 for r in rr if r["label"] == "safe"
                             and r["verdict"] == "vulnerable")
                    fp_ai = sum(1 for r in rr if r["label"] == "safe"
                                and r["verdict"] != "safe")
                    f1 = 2 * tp / (2 * tp + fp + fn) if (2 * tp + fp + fn) else 0.0
                    fn_ai = sum(1 for r in rr if r["label"] == "vulnerable"
                                and r["verdict"] != "vulnerable")
                    p_ai = tp / (tp + fp_ai) if tp + fp_ai else 0.0
                    r_ai = tp / (tp + fn_ai) if (tp + fn_ai) else 0.0
                    f1_ai = 2 * p_ai * r_ai / (p_ai + r_ai) if p_ai + r_ai else 0.0
                    saved = summary["methods"][method]["all_repeats"][str(rep)]
                    if round(f1, 4) != round(saved.get("f1", -1), 4):
                        failures.append(
                            f"{pred_name} {method} r{rep} F1 recompute {f1:.4f} "
                            f"!= summary {saved.get('f1')}")
                    if round(f1_ai, 4) != round(saved.get("f1_ai", -1), 4):
                        failures.append(
                            f"{pred_name} {method} r{rep} F1_ai recompute "
                            f"{f1_ai:.4f} != summary {saved.get('f1_ai')}")
        d5_overlap = json.loads(
            (root / "results" / "d5_overlap.json").read_text(encoding="utf-8"))
        for lang in ("python", "javascript", "php"):
            if lang not in d5_overlap:
                failures.append(f"d5_overlap.json missing language {lang}")

    # Dataflow-slice arm sanity checks.
    try:
        df_summary = json.loads(
            (root / "results" / "dataflow_slice_summary.json").read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        failures.append(f"cannot read dataflow-slice summary: {exc}")
    else:
        expected_keys = {
            f"{ds}|{m}"
            for ds in ("d1", "d2", "d4")
            for m in ("whole_file_generic", "local_slice_generic",
                      "local_slice_guard", "dataflow_slice_generic",
                      "dataflow_slice_guard")
        } | {"d4|whole_file_with_context"}
        missing = sorted(expected_keys - set(df_summary.get("aggregate", {})))
        if missing:
            failures.append(f"dataflow-slice summary missing arms: {missing}")
        if df_summary.get("residual_missing"):
            failures.append(
                f"dataflow-slice summary has residual missing: "
                f"{df_summary['residual_missing']}")
        # Recompute metrics and API accounting from the per-location
        # predictions and per-variant status rows shipped alongside.
        try:
            df_pred = list(csv.DictReader(
                (root / "results" / "dataflow_slice_predictions.csv").open(encoding="utf-8")))
            df_vs = list(csv.DictReader(
                (root / "results" / "dataflow_slice_variant_status.csv").open(encoding="utf-8")))
            df_stats = list(csv.DictReader(
                (root / "results" / "dataflow_slice_stats.csv").open(encoding="utf-8")))
        except (OSError, ValueError) as exc:
            failures.append(f"cannot read dataflow per-row artifacts: {exc}")
        else:
            expected_n = {"d1": 66, "d2": 36, "d4": 18}
            by_key = {}
            for row in df_vs:
                key = (row["dataset"], row["method"], int(row["repeat"]))
                by_key.setdefault(key, []).append(row)
            per_arm = {}
            for key, rows in sorted(by_key.items()):
                ds, method, rep = key
                if len(rows) != expected_n.get(ds):
                    failures.append(
                        f"dataflow variant_status {ds}|{method}|r{rep} has "
                        f"{len(rows)} rows, expected {expected_n.get(ds)}")
                    continue
                dtp = dfp = dfn = dtn = abv = abs_ = 0
                for row in rows:
                    status = row["verdict"]
                    label = row["label"]
                    if status == "vulnerable":
                        if label == "vulnerable":
                            dtp += 1
                        else:
                            dfp += 1
                    elif status == "safe":
                        if label == "vulnerable":
                            dfn += 1
                        else:
                            dtn += 1
                    elif label == "vulnerable":
                        abv += 1
                    else:
                        abs_ += 1
                n = len(rows)
                tp, fp, fn, tn = dtp, dfp, dfn + abv, dtn + abs_
                p = tp / (tp + fp) if tp + fp else 0.0
                r = tp / (tp + fn) if tp + fn else 0.0
                f1 = 2 * p * r / (p + r) if p + r else 0.0
                ai_fp, ai_fn = dfp + abs_, dfn + abv
                pa = dtp / (dtp + ai_fp) if dtp + ai_fp else 0.0
                ra = dtp / (dtp + ai_fn) if dtp + ai_fn else 0.0
                f1ai = 2 * pa * ra / (pa + ra) if pa + ra else 0.0
                denom = ((dtp + ai_fp) * (dtp + ai_fn)
                         * (dtn + ai_fp) * (dtn + ai_fn)) ** 0.5
                mcc_ai = ((dtp * dtn - ai_fp * ai_fn) / denom) if denom else 0.0
                per_arm.setdefault((ds, method), []).append({
                    "f1": f1, "f1_ai": f1ai, "mcc_ai": mcc_ai,
                    "definite_tp": dtp, "definite_fp": dfp,
                    "definite_fn": dfn, "definite_tn": dtn,
                    "abstain_vuln": abv, "abstain_safe": abs_,
                })
            for (ds, method), items in sorted(per_arm.items()):
                agg = df_summary["aggregate"].get(f"{ds}|{method}")
                if not agg:
                    failures.append(f"dataflow aggregate missing {ds}|{method}")
                    continue
                mean = agg["mean"]
                if len(items) != len(agg.get("repeats", [])):
                    failures.append(
                        f"dataflow summary {ds}|{method} has repeats "
                        f"{agg.get('repeats')} but variant_status has {len(items)}")
                for field in items[0]:
                    rec_mean = sum(item[field] for item in items) / len(items)
                    if abs(float(mean[field]) - rec_mean) > 1.5e-3:
                        failures.append(
                            f"dataflow summary {ds}|{method} {field}="
                            f"{mean[field]} disagrees with variant_status mean "
                            f"{rec_mean:.4f}")
            # Calls/tokens/time from per-location prediction rows: aggregate
            # repeat sums must average back to the summary means.
            pred_sums = {}
            for row in df_pred:
                key = (row["dataset"], row["method"], int(row["repeat"]))
                bucket = pred_sums.setdefault(key, {"calls": 0.0, "tokens_in": 0.0,
                                                    "tokens_out": 0.0,
                                                    "reasoning_tokens": 0.0,
                                                    "seconds_sum": 0.0, "n": 0})
                bucket["calls"] += float(row.get("calls") or 0)
                bucket["tokens_in"] += float(row.get("tokens_in") or 0)
                bucket["tokens_out"] += float(row.get("tokens_out") or 0)
                bucket["reasoning_tokens"] += float(row.get("reasoning_tokens") or 0)
                bucket["seconds_sum"] += float(row.get("seconds") or 0)
                bucket["n"] += 1
            for ds in ("d1", "d2", "d4"):
                for method in sorted({m for (d, m, _) in pred_sums if d == ds}):
                    keys = sorted(k for k in pred_sums if k[0] == ds and k[1] == method)
                    agg = df_summary["aggregate"].get(f"{ds}|{method}")
                    if not agg:
                        failures.append(f"dataflow aggregate missing {ds}|{method}")
                        continue
                    mean = agg["mean"]
                    for field in ("calls", "tokens_in", "tokens_out",
                                  "reasoning_tokens", "seconds_sum"):
                        rec_mean = sum(pred_sums[k][field] for k in keys) / len(keys)
                        if abs(float(mean[field]) - rec_mean) > 1.0:
                            failures.append(
                                f"dataflow summary {ds}|{method} {field}="
                                f"{mean[field]} disagrees with predictions mean "
                                f"{rec_mean:.2f}")
            stats_summary = df_summary.get("slice_stats", {})
            if len(df_stats) != 118:
                failures.append(
                    f"dataflow_slice_stats.csv has {len(df_stats)} rows, expected 118")
            for ds in ("d1", "d2", "d4"):
                sr = [r for r in df_stats if r["dataset"] == ds]
                ss = stats_summary.get(ds, {})
                if len(sr) != ss.get("locations"):
                    failures.append(
                        f"slice_stats {ds} locations {len(sr)} != summary {ss.get('locations')}")
                for field, col in (("sink_included", "sink_included"),
                                   ("source_marker", "source_marker")):
                    got = sum(int(r[col]) for r in sr)
                    if got != ss.get(field):
                        failures.append(
                            f"slice_stats {ds} {field}={got} != summary {ss.get(field)}")
            print(f"dataflow recompute: {len(df_pred)} prediction rows, "
                  f"{len(df_vs)} variant-status rows, {len(df_stats)} slice-audit rows")
        # Qwen-on D1 three-repeat check: recompute macro metrics and costs from
        # the shipped per-variant status and prediction rows.
        try:
            qd_summary = json.loads(
                (root / "results" / "qwen_d1_summary.json").read_text(encoding="utf-8"))
            qd_status = list(csv.DictReader(
                (root / "results" / "qwen_d1_variant_status.csv").open(encoding="utf-8")))
            qd_pred = list(csv.DictReader(
                (root / "results" / "qwen_d1_predictions.csv").open(encoding="utf-8")))
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            failures.append(f"cannot read Qwen D1 artifacts: {exc}")
        else:
            if len(qd_status) != 2 * 3 * 66:
                failures.append(
                    f"qwen_d1_variant_status.csv has {len(qd_status)} rows, expected 396")
            if len(qd_pred) != 2 * 3 * 66:
                failures.append(
                    f"qwen_d1_predictions.csv has {len(qd_pred)} rows, expected 396")
            q_by = {}
            for row in qd_status:
                key = (row["method"], int(row["repeat"]))
                q_by.setdefault(key, []).append(row)
            for method, data in qd_summary.get("methods", {}).items():
                reps = [int(r) for r in data.get("repeats", [])]
                f1s, f1ais = [], []
                for rep in reps:
                    rows = q_by.get((method, rep), [])
                    if len(rows) != 66:
                        failures.append(
                            f"qwen_d1 status {method}|r{rep} has {len(rows)} rows, expected 66")
                        continue
                    dtp = dfp = dfn = dtn = abv = abs_ = 0
                    for row in rows:
                        st, lab = row["status"], row["label"]
                        if st == "vulnerable":
                            if lab == "vulnerable":
                                dtp += 1
                            else:
                                dfp += 1
                        elif st == "safe":
                            if lab == "vulnerable":
                                dfn += 1
                            else:
                                dtn += 1
                        elif lab == "vulnerable":
                            abv += 1
                        else:
                            abs_ += 1
                    tp, fp, fn = dtp, dfp, dfn + abv
                    p = tp / (tp + fp) if tp + fp else 0.0
                    r = tp / (tp + fn) if tp + fn else 0.0
                    f1s.append(2 * p * r / (p + r) if p + r else 0.0)
                    ai_fp, ai_fn = dfp + abs_, dfn + abv
                    pa = dtp / (dtp + ai_fp) if dtp + ai_fp else 0.0
                    ra = dtp / (dtp + ai_fn) if dtp + ai_fn else 0.0
                    f1ais.append(2 * pa * ra / (pa + ra) if pa + ra else 0.0)
                if f1s and abs(float(data["mean"]["f1"]) - sum(f1s) / len(f1s)) > 1.5e-3:
                    failures.append(f"qwen_d1 summary {method} F1 disagrees with status rows")
                if f1ais and abs(float(data["mean"]["f1_ai"]) - sum(f1ais) / len(f1ais)) > 1.5e-3:
                    failures.append(f"qwen_d1 summary {method} F1_ai disagrees with status rows")
                pred_rows = [r for r in qd_pred if r["method"] == method]
                cost = data.get("cost", {})
                for field, col in (("calls", "calls"), ("tokens_in", "tokens_in"),
                                   ("tokens_out", "tokens_out"),
                                   ("reasoning_tokens", "reasoning_tokens")):
                    total = sum(float(r.get(col) or 0) for r in pred_rows)
                    if abs(float(cost.get(field, 0)) - total) > 1.5:
                        failures.append(
                            f"qwen_d1 summary {method} cost {field} disagrees with predictions")
            print(f"qwen-on D1 recompute: {len(qd_pred)} prediction rows, "
                  f"{len(qd_status)} variant-status rows")

    # Recompute tables and figures in a clean temporary root and compare.
    with tempfile.TemporaryDirectory() as tmp:
        troot = Path(tmp)
        (troot / "data").mkdir(parents=True)
        (troot / "results").mkdir(parents=True)
        (troot / "analysis").mkdir(parents=True)
        for name in ("cases.csv", "partitions.csv"):
            shutil.copy2(root / "data" / name, troot / "data" / name)
        copied_results = [
            "predictions.csv", "repeatability.csv", "repeatability_summary.csv",
            "repeatability_costs.csv", "flip_rates.csv",
            "d1_variant_status.csv", "d2_variant_status.csv",
            "d2_metrics.csv", "d2_repeatability_summary.csv",
            "d2_repeatability_costs.csv", "d2_repeatability_flip_rates.csv",
            "factorial_summary.csv", "factorial_costs.csv",
            "clean_factorial_summary.csv", "repeatability_flip_split.csv",
            "coverage_common_definite.csv", "static_baseline_summary.csv",
            "static_codeql_d1_predictions.csv",
            "static_codeql_d1_js_custom_predictions.csv",
            "static_psalm_d1_php_predictions.csv",
            "e5_d2_summary.json", "e5_d2_agreement.json",
            "dataflow_slice_summary.json", "dataflow_slice_stats.csv",
            "dataflow_slice_predictions.csv",
            "dataflow_slice_variant_status.csv",
            "qwen_d1_summary.json",
            "qwen_d1_predictions.csv",
            "qwen_d1_variant_status.csv",
            "second_reasoning_summary.json",
            "d1_probe_result.json", "d4_metrics.csv", "d4_summary.json",
            "d5_metrics.csv",
        ]
        for name in copied_results:
            src = root / "results" / name
            if src.exists():
                shutil.copy2(src, troot / "results" / name)
            else:
                failures.append(f"missing result needed for fresh table generation: {name}")
        for name in ("compute_metrics.py", "statistical_analysis.py",
                     "generate_tables.py", "generate_fresh_tables.py",
                     "generate_figures.py"):
            shutil.copy2(root / "analysis" / name, troot / "analysis" / name)
        if failures:
            for item in failures:
                print("FAIL:", item)
            return 1
        subprocess.run([
            sys.executable, str(troot / "analysis" / "generate_tables.py"),
            "--root", str(troot),
        ], check=True)
        subprocess.run([
            sys.executable, str(troot / "analysis" / "generate_fresh_tables.py"),
            "--root", str(troot),
        ], check=True)
        subprocess.run([
            sys.executable, str(troot / "analysis" / "generate_figures.py"),
            "--root", str(troot),
        ], check=True)
        for name in ("e2_metrics.md", "e2_metrics.tex",
                     "e4_statistics.md", "e4_statistics.tex",
                     "e3_d2.tex"):
            got_path = troot / "expected" / "tables" / name
            want_path = root / "expected" / "tables" / name
            if not want_path.exists() or got_path.read_bytes() != want_path.read_bytes():
                failures.append(f"stored offline regeneration differs from expected/tables/{name}")
            else:
                print(f"stored table match: expected/tables/{name} sha256={_sha(got_path)[:16]}")
        # Fresh paper tables: regenerate every data-driven table from the saved
        # CSV/JSON artifacts and compare byte-for-byte with expected/tables/paper.
        fresh_names = [
            "e2_metrics.tex", "e3_d2.tex", "e4_statistics.tex",
            "e5_cross_model.tex", "d4_multifile.tex", "d5_independent.tex",
            "factorial.tex", "factorial_clean.tex",
            "coverage_common.tex", "cost_summary.tex", "runtime_divergence.tex",
            "matched_batch.tex", "paired_tests.tex",
        ]
        for name in fresh_names:
            got_path = troot / "expected" / "tables" / "fresh" / name
            want_path = root / "expected" / "tables" / "paper" / name
            if not want_path.exists() or not got_path.exists() or (
                    got_path.read_bytes() != want_path.read_bytes()):
                failures.append(f"fresh regeneration differs from expected/tables/paper/{name}")
            else:
                print(f"fresh table match: expected/tables/paper/{name} "
                      f"sha256={_sha(got_path)[:16]}")
        for fig in sorted((troot / "expected" / "figures").glob("*.svg")):
            want_path = root / "expected" / "figures" / fig.name
            if not want_path.exists() or fig.read_bytes() != want_path.read_bytes():
                failures.append(f"offline regeneration differs from expected/figures/{fig.name}")
            else:
                print(f"figure match: expected/figures/{fig.name} "
                      f"sha256={_sha(fig)[:16]}")

    # D3 evidence recompute: verdicts and extension matches from packaged CSVs.
    d3_path = root / "results" / "d3_fresh_verdicts.csv"
    ext_path = root / "results" / "d3_extension_matches.csv"
    if d3_path.exists() and ext_path.exists():
        d3_rows = list(csv.DictReader(d3_path.open(encoding="utf-8")))
        by_pair = {}
        for row in d3_rows:
            by_pair.setdefault(row["pair"], {})[row["side"]] = row["verdict"]
        vuln_flagged = sum(1 for v in by_pair.values()
                           if v.get("vulnerable") == "vulnerable")
        fixed_safe = sum(1 for v in by_pair.values() if v.get("fixed") == "safe")
        fixed_vuln = sum(1 for v in by_pair.values() if v.get("fixed") == "vulnerable")
        fixed_nd = sum(1 for v in by_pair.values()
                       if v.get("fixed") == "needs_dynamic_test")
        discriminated = sum(1 for v in by_pair.values()
                            if v.get("vulnerable") == "vulnerable"
                            and v.get("fixed") == "safe")
        ext_rows = list(csv.DictReader(ext_path.open(encoding="utf-8")))
        ext_exact = sum(1 for r in ext_rows if r.get("match_kind") == "exact")
        ext_offset = sum(1 for r in ext_rows if r.get("match_kind", "").startswith("offset_"))
        ext_within = sum(1 for r in ext_rows if r.get("sink_hit") == "True")
        computed = {
            "pairs": len(by_pair),
            "vulnerable_revisions_flagged": vuln_flagged,
            "fixed_sides_safe": fixed_safe,
            "fixed_sides_vulnerable_residual": fixed_vuln,
            "fixed_sides_needs_dynamic_test": fixed_nd,
            "pairs_discriminated": discriminated,
            "extension_rows": len(ext_rows),
            "extension_within_5_lines": ext_within,
            "extension_exact": ext_exact,
            "extension_offset": ext_offset,
        }
        expected = {
            "pairs": 8,
            "vulnerable_revisions_flagged": 6,
            "fixed_sides_safe": 4,
            "fixed_sides_vulnerable_residual": 2,
            "fixed_sides_needs_dynamic_test": 2,
            "pairs_discriminated": 3,
            "extension_rows": 16,
            "extension_within_5_lines": 16,
            "extension_exact": 14,
            "extension_offset": 2,
        }
        if computed != expected:
            failures.append(f"D3 recompute mismatch: got {computed}, expected {expected}")
        else:
            print("D3 recompute: " + ", ".join(f"{k}={v}" for k, v in computed.items()))
        table_path = root / "expected" / "tables" / "paper" / "d3_case_study.tex"
        if table_path.exists():
            table_text = table_path.read_text(encoding="utf-8")
            for token in ("0/8", "16/16", "6/8; 4/8 safe"):
                if token not in table_text:
                    failures.append(f"D3 static table missing recomputed token {token!r}")

    # Identity/path scan using generic absolute-path and key patterns.
    patterns = [
        r"[A-Za-z]:[\\/]Users[\\/][^\\/\s\"']+",
        r"/mnt/[a-z]/Users/[^/\s\"']+",
        r"/home/[A-Za-z0-9._-]+",
        r"\bsk-[A-Za-z0-9_-]{12,}",
    ]
    hits = []
    for path in root.rglob("*"):
        if not path.is_file() or path.suffix.lower() in (".png", ".jpg", ".gif", ".pdf", ".zip", ".gz"):
            continue
        if path.resolve() == Path(__file__).resolve():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for pattern in patterns:
            if re.search(pattern, text):
                hits.append((str(path.relative_to(root)), pattern))

    if hits:
        failures.append(f"identity/path tokens remain: {hits[:5]}")

    if failures:
        for item in failures:
            print("FAIL:", item)
        return 1
    print("OFFLINE VERIFICATION PASSED: required files, counts, regenerated tables, anonymity scan")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
