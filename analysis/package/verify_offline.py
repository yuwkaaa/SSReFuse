#!/usr/bin/env python3
"""Clean-room offline verification for the replication package."""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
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
        "analysis/template_map.json",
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
        "results/d3_slicer_containment.json",
        "results/express_control_semgrep.json",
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

    # D5 post-hoc single-file tier sanity checks.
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
        # Rescore D5 static baselines from de-identified prediction rows.
        pred_static = d5_static_pred
        static_subsets = {
            "always_positive": None,
            "semgrep_upstream": None,
            "custom_inventory": None,
            "custom_taint": None,
            "codeql_python": "python",
            "codeql_js": "javascript",
            "codeql_js_custom": "javascript",
            "psalm_php": "php",
        }
        if {r["method"] for r in pred_static} != set(static_subsets):
            failures.append("d5_static_predictions.csv method set mismatch")
        for key, lang in static_subsets.items():
            rows_m = [r for r in pred_static if r["method"] == key
                      and (lang is None or r["lang"] == lang)]
            tp = sum(1 for r in rows_m if r["label"] == "vulnerable"
                     and r["predicted_positive"] == "true")
            fn = sum(1 for r in rows_m if r["label"] == "vulnerable"
                     and r["predicted_positive"] != "true")
            fp = sum(1 for r in rows_m if r["label"] == "safe"
                     and r["predicted_positive"] == "true")
            tn = sum(1 for r in rows_m if r["label"] == "safe"
                     and r["predicted_positive"] != "true")
            saved = d5_static.get(key, {})
            got = (tp, fp, fn, tn)
            want = (saved.get("tp"), saved.get("fp"), saved.get("fn"), saved.get("tn"))
            if got != want or saved.get("n") != len(rows_m):
                failures.append(f"D5 static rescore {key}: {got}/{len(rows_m)} != {want}")
            f1 = 2 * tp / (2 * tp + fp + fn) if (2 * tp + fp + fn) else 0.0
            if abs(round(f1, 4) - round(float(saved.get("f1", -1)), 4)) > 1e-6:
                failures.append(f"D5 static rescore {key}: F1 {f1:.4f} != {saved.get('f1')}")

        def _d5_rep_metrics(rr):
            d_tp = d_fp = d_fn = d_tn = abv = abs_ = 0
            for r in rr:
                verdict, label = r["verdict"], r["label"]
                if verdict == "vulnerable":
                    if label == "vulnerable":
                        d_tp += 1
                    else:
                        d_fp += 1
                elif verdict == "safe":
                    if label == "vulnerable":
                        d_fn += 1
                    else:
                        d_tn += 1
                elif label == "vulnerable":
                    abv += 1
                else:
                    abs_ += 1
            n = len(rr)
            tp, fp = d_tp, d_fp
            fn, tn = d_fn + abv, d_tn + abs_
            p = tp / (tp + fp) if tp + fp else 0.0
            r = tp / (tp + fn) if tp + fn else 0.0
            f1 = 2 * p * r / (p + r) if p + r else 0.0
            denom = (tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)
            mcc = (tp * tn - fp * fn) / (denom ** 0.5) if denom else 0.0
            ai_fp, ai_fn = d_fp + abs_, d_fn + abv
            pa = d_tp / (d_tp + ai_fp) if d_tp + ai_fp else 0.0
            ra = d_tp / (d_tp + ai_fn) if d_tp + ai_fn else 0.0
            f1_ai = 2 * pa * ra / (pa + ra) if pa + ra else 0.0
            denom_ai = (d_tp + ai_fp) * (d_tp + ai_fn) * (d_tn + ai_fp) * (d_tn + ai_fn)
            mcc_ai = (d_tp * d_tn - ai_fp * ai_fn) / (denom_ai ** 0.5) if denom_ai else 0.0
            spec = d_tn / (d_tn + ai_fp) if (d_tn + ai_fp) else 0.0
            ba = (ra + spec) / 2
            return {
                "n": n, "tp": tp, "fp": fp, "fn": fn, "tn": tn,
                "definite_tp": d_tp, "definite_fp": d_fp,
                "definite_fn": d_fn, "definite_tn": d_tn,
                "abstain": abv + abs_, "abstain_vuln": abv, "abstain_safe": abs_,
                "parse_error": 0, "other_vuln": 0, "other_safe": 0,
                "precision": round(p, 4), "recall": round(r, 4),
                "f1": round(f1, 4), "mcc": round(mcc, 4),
                "precision_ai": round(pa, 4), "recall_ai": round(ra, 4),
                "f1_ai": round(f1_ai, 4), "mcc_ai": round(mcc_ai, 4),
                "balanced_accuracy_ai": round(ba, 4),
                "specificity_ai": round(spec, 4),
                "coverage": round(1 - (abv + abs_) / n, 4) if n else 0.0,
                "abstention_rate": round((abv + abs_) / n, 4) if n else 0.0,
            }

        compare_fields = (
            "tp", "fp", "fn", "tn", "definite_tp", "definite_fp",
            "definite_fn", "definite_tn", "abstain_vuln", "abstain_safe",
            "precision", "recall", "f1", "mcc", "precision_ai", "recall_ai",
            "f1_ai", "mcc_ai", "balanced_accuracy_ai", "specificity_ai",
            "coverage", "abstention_rate",
        )
        d5_summary_means = {}
        d5_rep_rows = []
        for pred_name, summary in (
                ("d5_deepseek_predictions.csv", d5_ds),
                ("d5_qwen_predictions.csv", d5_qw)):
            pred = list(csv.DictReader(
                (root / "results" / pred_name).open(encoding="utf-8")))
            if len(pred) != 144:
                failures.append(f"{pred_name} has {len(pred)} rows, expected 144")
                continue
            if summary.get("raw_rows") != 144 or summary.get("successful_rows") != 144:
                failures.append(f"{pred_name}: summary row counts not 144")
            if summary.get("error_attempts") or summary.get("residual_errors"):
                failures.append(f"{pred_name}: summary has errors")
            for method in ("whole_file_generic_high", "guard_aware_high"):
                rows_m = [r for r in pred if r.get("method") == method]
                reps = sorted({int(r["repeat"]) for r in rows_m})
                if reps != [1, 2, 3] or len(rows_m) != 72:
                    failures.append(
                        f"{pred_name} {method}: {len(rows_m)} rows reps={reps}")
                    continue
                per_rep = {}
                for rep in reps:
                    rr = [r for r in rows_m if int(r["repeat"]) == rep]
                    if len(rr) != 24:
                        failures.append(f"{pred_name} {method} r{rep}: {len(rr)} rows")
                        continue
                    recomputed = _d5_rep_metrics(rr)
                    per_rep[rep] = recomputed
                    saved = summary["methods"][method]["all_repeats"][str(rep)]
                    for field in compare_fields:
                        got, want = recomputed[field], saved.get(field)
                        if got is None or want is None:
                            if got != want:
                                failures.append(
                                    f"{pred_name} {method} r{rep} {field}: {got} != {want}")
                        elif abs(float(got) - float(want)) > 5e-4:
                            failures.append(
                                f"{pred_name} {method} r{rep} {field}: {got} != {want}")
                if len(per_rep) == 3:
                    mean_re = {
                        f: round(sum(per_rep[r][f] for r in (1, 2, 3)) / 3, 4)
                        for f in compare_fields
                    }
                    mean_re["n"] = 24
                    mean_re["repeats"] = 3
                    saved_mean = summary["methods"][method]["mean"]
                    for field in compare_fields + ("n", "repeats"):
                        got, want = mean_re.get(field), saved_mean.get(field)
                        if got is None or want is None:
                            if got != want:
                                failures.append(
                                    f"{pred_name} {method} mean {field}: {got} != {want}")
                        elif abs(float(got) - float(want)) > 1e-3:
                            failures.append(
                                f"{pred_name} {method} mean {field}: {got} != {want}")
                    d5_summary_means[method + "|" + pred_name] = mean_re
        # Validate d5_metrics.csv against static metrics and summary means.
        d5_by_label = {r["method"]: r for r in d5_metrics}
        static_labels = {
            "always_positive": "Always-positive",
            "semgrep_upstream": "Semgrep upstream",
            "custom_inventory": "Custom static inventory",
            "custom_taint": "Custom taint analysis",
            "codeql_python": "CodeQL (Python)",
            "codeql_js": "CodeQL (JS, out-of-box)",
            "codeql_js_custom": "CodeQL (JS, custom model)",
            "psalm_php": "Psalm 7.51.1 (PHP)",
        }
        for key, label in static_labels.items():
            row = d5_by_label.get(label)
            saved = d5_static.get(key, {})
            if not row:
                failures.append(f"d5_metrics.csv missing row {label}")
                continue
            for col, src in (("tp", "tp"), ("fp", "fp"), ("fn", "fn"), ("tn", "tn"),
                             ("f1", "f1"), ("f1_ai", "f1"), ("precision", "precision"),
                             ("recall", "recall")):
                want = saved.get(src)
                got = row.get(col)
                if want is None or want == "":
                    if got not in ("", None):
                        failures.append(f"d5_metrics {label} {col} expected empty")
                elif got in ("", None) or abs(float(got) - float(want)) > 5e-4:
                    failures.append(f"d5_metrics {label} {col} {got} != {want}")
        llm_metric_specs = [
            ("Whole-file generic (mean 3)", "whole_file_generic_high",
             "d5_deepseek_predictions.csv"),
            ("Guard-aware (mean 3)", "guard_aware_high",
             "d5_deepseek_predictions.csv"),
            ("Qwen-on whole-file (mean 3)", "whole_file_generic_high",
             "d5_qwen_predictions.csv"),
            ("Qwen-on guard-aware (mean 3)", "guard_aware_high",
             "d5_qwen_predictions.csv"),
        ]
        for label, method, pred_name in llm_metric_specs:
            row = d5_by_label.get(label)
            mean_re = d5_summary_means.get(method + "|" + pred_name)
            if not row or mean_re is None:
                failures.append(f"d5_metrics/summary missing {label}")
                continue
            for col, field in (("tp", "tp"), ("fp", "fp"), ("fn", "fn"), ("tn", "tn"),
                               ("definite_tp", "definite_tp"),
                               ("definite_fp", "definite_fp"),
                               ("definite_fn", "definite_fn"),
                               ("definite_tn", "definite_tn"),
                               ("abstain_vuln", "abstain_vuln"),
                               ("abstain_safe", "abstain_safe"),
                               ("f1", "f1"), ("f1_ai", "f1_ai"),
                               ("precision", "precision"), ("recall", "recall"),
                               ("mcc_ai", "mcc_ai"),
                               ("balanced_accuracy_ai", "balanced_accuracy_ai"),
                               ("specificity_ai", "specificity_ai"),
                               ("coverage", "coverage"),
                               ("abstention_rate", "abstention_rate")):
                got = row.get(col)
                want = mean_re.get(field)
                if got in ("", None) or abs(float(got) - float(want)) > 1e-3:
                    failures.append(f"d5_metrics {label} {col} {got} != {want}")
        # Validate d5_repeatability.csv against summary all_repeats.
        try:
            d5_rep = list(csv.DictReader(
                (root / "results" / "d5_repeatability.csv").open(encoding="utf-8")))
        except OSError as exc:
            failures.append(f"cannot read d5_repeatability.csv: {exc}")
        else:
            if len(d5_rep) != 12:
                failures.append(f"d5_repeatability.csv has {len(d5_rep)} rows, expected 12")
            for model_name, summary in (("deepseek", d5_ds), ("qwen", d5_qw)):
                for method_key, method_label in (
                        ("whole_file_generic_high", "whole-file"),
                        ("guard_aware_high", "guard-aware")):
                    for rep in ("1", "2", "3"):
                        row = next((r for r in d5_rep
                                    if r.get("model") == model_name
                                    and r.get("method") == method_label
                                    and r.get("repeat") == rep), None)
                        if not row:
                            failures.append(
                                f"d5_repeatability missing {model_name}/{method_label}/r{rep}")
                            continue
                        saved = summary["methods"][method_key]["all_repeats"][rep]
                        for col, field in (("f1", "f1"), ("f1_ai", "f1_ai"),
                                           ("tp", "tp"), ("fp", "fp"), ("fn", "fn"),
                                           ("tn", "tn"), ("abstain", "abstain"),
                                           ("coverage", "coverage")):
                            got = row.get(col)
                            want = saved.get(field)
                            if got in ("", None) or abs(float(got) - float(want)) > 5e-4:
                                failures.append(
                                    f"d5_repeatability {model_name}/{method_label}/r{rep} "
                                    f"{col} {got} != {want}")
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

    # Template-level clustered stats: recompute from matched-batch status rows.
    try:
        tl = json.loads(
            (root / "results" / "template_level_stats.json").read_text(encoding="utf-8"))
        tmap_raw = json.loads(
            (root / "analysis" / "template_map.json").read_text(encoding="utf-8"))
        df_vs_rows = list(csv.DictReader(
            (root / "results" / "dataflow_slice_variant_status.csv").open(encoding="utf-8")))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        failures.append(f"cannot read template-level inputs: {exc}")
    else:
        def _freeze(x):
            if isinstance(x, list):
                return tuple(_freeze(v) for v in x)
            return x
        tmap = {k: _freeze(v) for k, v in tmap_raw.items()}

        def _exact_two_sided(b, c):
            n = b + c
            if n == 0:
                return 1.0
            tail = sum(math.comb(n, k) for k in range(0, min(b, c) + 1)) / (2 ** n)
            return min(1.0, 2 * tail)

        def _modal_correct(dataset, method):
            vals = {}
            for r in df_vs_rows:
                if r["dataset"] == dataset and r["method"] == method:
                    ok = 1 if (r["definite"] == "1" and r["verdict"] == r["label"]) else 0
                    vals.setdefault(r["variant"], []).append(ok)
            return {v: (1 if sum(xs) * 2 > len(xs) else 0) for v, xs in vals.items() if xs}

        pairs_spec = {
            "d1": [("local_slice_guard", "dataflow_slice_guard"),
                   ("whole_file_generic", "dataflow_slice_guard"),
                   ("local_slice_generic", "dataflow_slice_generic")],
            "d2": [("local_slice_guard", "dataflow_slice_guard"),
                   ("whole_file_generic", "dataflow_slice_guard"),
                   ("local_slice_generic", "dataflow_slice_generic")],
            "d4": [("local_slice_guard", "dataflow_slice_guard"),
                   ("whole_file_generic", "dataflow_slice_guard"),
                   ("whole_file_with_context", "dataflow_slice_guard")],
        }
        expected_tl = {"methods": {}, "comparisons": {}}
        for ds in ("d1", "d2", "d4"):
            variants = {r["variant"] for r in df_vs_rows
                        if r["dataset"] == ds and r["variant"] in tmap}
            expected_tl["methods"][ds] = {
                "variants": len(variants),
                "templates": len({tmap[v][1:] for v in variants}),
            }
        for ds, pairs in pairs_spec.items():
            for a, b in pairs:
                ca, cb = _modal_correct(ds, a), _modal_correct(ds, b)
                common = sorted(set(ca) & set(cb))
                a_only = [v for v in common if ca[v] == 1 and cb[v] == 0]
                b_only = [v for v in common if ca[v] == 0 and cb[v] == 1]
                tdirs = {}
                for v in common:
                    key = tmap[v][1:]
                    if ca[v] == 1 and cb[v] == 0:
                        tdirs.setdefault(key, [0, 0])[0] += 1
                    elif ca[v] == 0 and cb[v] == 1:
                        tdirs.setdefault(key, [0, 0])[1] += 1
                t_a = sum(1 for x in tdirs.values() if x[0] > 0 and x[1] == 0)
                t_b = sum(1 for x in tdirs.values() if x[1] > 0 and x[0] == 0)
                t_conf = sum(1 for x in tdirs.values() if x[0] > 0 and x[1] > 0)
                expected_tl["comparisons"][f"{ds}|{a}_vs_{b}"] = {
                    "variant_a_only_correct": len(a_only),
                    "variant_b_only_correct": len(b_only),
                    "variant_discordant_n": len(a_only) + len(b_only),
                    "variant_exact_mcnemar_p": round(_exact_two_sided(len(a_only), len(b_only)), 6),
                    "template_a_only_correct": t_a,
                    "template_b_only_correct": t_b,
                    "template_conflicting": t_conf,
                    "template_exact_sign_p": round(_exact_two_sided(t_a, t_b), 6),
                    "template_count": len(tdirs),
                }
        if tl.get("methods") != expected_tl["methods"]:
            failures.append("template_level_stats.json methods mismatch")
        if set(tl.get("comparisons", {})) != set(expected_tl["comparisons"]):
            failures.append("template_level_stats.json comparison keys mismatch")
        for key, want in expected_tl["comparisons"].items():
            got = tl.get("comparisons", {}).get(key, {})
            if got != want:
                failures.append(f"template_level_stats.json {key}: {got} != {want}")
        print("template-level stats recompute: "
              f"{len(expected_tl['comparisons'])} comparisons verified")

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
            "d4_repeat_status.csv",
            "d5_metrics.csv", "d5_deepseek_summary.json", "d5_qwen_summary.json",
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
    slicer_path = root / "results" / "d3_slicer_containment.json"
    if slicer_path.exists():
        try:
            slicer = json.loads(slicer_path.read_text(encoding="utf-8"))
            s_rows = slicer.get("rows", [])
            s_total = sum(r["vulnerable"]["context_total"] + r["fixed"]["context_total"]
                          for r in s_rows)
            s_cont = sum(r["vulnerable"]["context_contained"] + r["fixed"]["context_contained"]
                         for r in s_rows)
        except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
            failures.append(f"cannot read D3 slicer containment artifact: {exc}")
        else:
            if s_total != 19 or s_cont != 2:
                failures.append(
                    f"D3 slicer containment total/contained {s_total}/{s_cont}, expected 19/2")
            else:
                print(f"D3 slicer containment recompute: contained={s_cont}/{s_total}")
    express_path = root / "results" / "express_control_semgrep.json"
    if express_path.exists():
        try:
            express = json.loads(express_path.read_text(encoding="utf-8"))
            ex_rows = express.get("rows", [])
            ex_sum = express.get("summary", {})
            ex_v = sum(1 for r in ex_rows
                       if r.get("label") == "vulnerable" and r.get("flagged"))
            ex_s = sum(1 for r in ex_rows
                       if r.get("label") == "safe" and r.get("flagged"))
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            failures.append(f"cannot read Express Semgrep control artifact: {exc}")
        else:
            if (len(ex_rows) != 6 or ex_v != 0 or ex_s != 0
                    or ex_sum.get("findings") != 0
                    or ex_sum.get("vulnerable_total") != 3
                    or ex_sum.get("safe_total") != 3):
                failures.append(
                    f"Express Semgrep control mismatch: rows={len(ex_rows)} "
                    f"vulnerable_flagged={ex_v} safe_flagged={ex_s} summary={ex_sum}")
            else:
                print("Express Semgrep control recompute: 0/6 flagged (0/3 vulnerable)")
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
            "fixed_sides_safe": 3,
            "fixed_sides_vulnerable_residual": 3,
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
        # Base static scan recompute: 8 vulnerable revisions, 0 sink hits.
        static_path = root / "source" / "corpus" / "realworld" / "cve2026" / "static-results.json"
        sap_path = root / "source" / "corpus" / "realworld" / "cve2026" / "sap-base-results.json"
        if not static_path.exists() or not sap_path.exists():
            failures.append("missing packaged D3 static scan artifacts")
        else:
            base_rows = json.loads(static_path.read_text(encoding="utf-8"))
            revs = {}
            for row in base_rows:
                revs.setdefault((row.get("cve"), row.get("version")), []).append(row)
            vuln_revs = [k for k, v in revs.items()
                         if any(int(x.get("sink_line", 0)) > 0 for x in v)]
            base_hits = sum(1 for k in vuln_revs
                            if any(x.get("sink_hit") for x in revs[k]))
            if len(vuln_revs) != 8 or base_hits != 0:
                failures.append(
                    f"D3 base static recompute: vuln_revs={len(vuln_revs)} hits={base_hits}")
            sap = json.loads(sap_path.read_text(encoding="utf-8"))
            sap_findings = sum(int(x.get("findings", 0)) for x in sap.get("scans", []))
            sap_errors = sum(int(x.get("errors", 0)) for x in sap.get("scans", []))
            if sap_findings != 0 or sap_errors != 0:
                failures.append(
                    f"SAP base rescan findings={sap_findings} errors={sap_errors}")
            print(f"D3 base static recompute: vulnerable_revisions={len(vuln_revs)} "
                  f"sink_hits={base_hits} sap_findings={sap_findings}")
        # Extension per-row arithmetic checks.
        for r in ext_rows:
            try:
                declared = int(r["declared_line"])
                matched = int(r["matched_line"])
                offset = int(r["offset"])
            except (KeyError, ValueError):
                failures.append(f"D3 extension row malformed: {r}")
                continue
            if matched - declared != offset:
                failures.append(f"D3 extension offset mismatch: {r}")
            if offset == 0 and r.get("match_kind") != "exact":
                failures.append(f"D3 extension exact kind mismatch: {r}")
            if offset != 0 and r.get("match_kind") != f"offset_{offset}":
                failures.append(f"D3 extension offset kind mismatch: {r}")

        table_path = root / "expected" / "tables" / "paper" / "d3_case_study.tex"
        if table_path.exists():
            table_text = table_path.read_text(encoding="utf-8")
            for token in ("0/8", "16/16", "6/8; 3/8 safe"):
                if token not in table_text:
                    failures.append(f"D3 static table missing recomputed token {token!r}")
            # Per-row table correspondence with the de-identified verdict CSV.
            lines_t = table_text.splitlines()
            mids = [i for i, ln in enumerate(lines_t) if ln.strip() == "\\midrule"]
            pair_rows = []
            if len(mids) >= 2:
                pair_rows = [ln for ln in lines_t[mids[0] + 1:mids[1]]
                             if "&" in ln]
            pair_order = [
                "CVE-2026-27826/27825", "CVE-2026-89111", "CVE-2026-116066",
                "CVE-2026-44578", "CVE-2026-55096", "CVE-2026-117552",
                "CVE-2026-55232", "CVE-2026-158899",
            ]
            vmap = {"vulnerable": "vuln.", "safe": "safe",
                    "needs_dynamic_test": "n.d."}
            if len(pair_rows) != 8:
                failures.append(f"D3 table pair rows {len(pair_rows)} != 8")
            for idx, pair in enumerate(pair_order):
                if idx >= len(pair_rows):
                    break
                cells = [c.strip() for c in pair_rows[idx].split("&")]
                if len(cells) < 6:
                    failures.append(f"D3 table row {idx} columns {len(cells)}")
                    continue
                judge = cells[5]
                if "$" in judge:
                    judge = judge.split("$", 1)[0]
                judge = judge.strip()
                want = (vmap.get(by_pair.get(pair, {}).get("vulnerable"), "?"),
                        vmap.get(by_pair.get(pair, {}).get("fixed"), "?"))
                if judge != f"{want[0]}/{want[1]}":
                    failures.append(
                        f"D3 table row {pair} judge {judge!r} != {want[0]}/{want[1]}")
            print("D3 table row correspondence verified: 8 rows")

    # Identity/path scan using generic absolute-path and key patterns.
    patterns = [
        r"[A-Za-z]:[\\/]Users[\\/][^\\/\s\"']+",
        r"/mnt/[a-z]/Users/[^/\s\"']+",
        r"/home/[A-Za-z0-9._-]+",
        r"\bsk-(?:(?:proj|or-v1|ant)-)?[A-Za-z0-9]{20,}",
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
