#!/usr/bin/env python3
"""Regenerate the paper's data-driven fresh tables from saved CSV/JSON artifacts.

Outputs LaTeX files that must match `expected/tables/paper/*.tex` byte-for-byte.
Only the three definition/manual-review tables (taxonomy, corpus audit, D3 case
study) are static copies; every table built from measurements is regenerated
here without running a model or a lab.
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import statistics
from pathlib import Path


def _f3(value) -> str:
    if value is None or value == "" or value == "None":
        return "n/a"
    return f"{float(value):.3f}"


def _num(value, digits=3) -> str:
    return f"{float(value):.{digits}f}"


def _counts_metrics(tp: int, fp: int, fn: int, tn: int) -> dict:
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = (2 * tp / (2 * tp + fp + fn)) if (2 * tp + fp + fn) else 0.0
    denom = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    mcc = (tp * tn - fp * fn) / denom if denom else 0.0
    ba = ((tp / (tp + fn) if tp + fn else 0.0)
          + (tn / (tn + fp) if tn + fp else 0.0)) / 2
    spec = tn / (tn + fp) if tn + fp else 0.0
    return {"n": tp + fp + fn + tn, "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": precision, "recall": recall, "f1": f1, "mcc": mcc,
            "ba": ba, "specificity": spec, "abstention_rate": 0.0}


def _write(path: Path, lines: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def _paired_ids(data: Path) -> set[str]:
    return {row["variant_id"] for row in
            csv.DictReader((data / "partitions.csv").open(encoding="utf-8"))
            if str(row.get("paired_inventory", "")).lower() in ("1", "true")}


def _score_binary_csv(path: Path, positive_column: str, paired: set[str],
                      lang: str | None = None, variant_column="variant") -> dict:
    tp = fp = fn = tn = 0
    for row in csv.DictReader(path.open(encoding="utf-8")):
        if row[variant_column] not in paired:
            continue
        if lang is not None and row.get("lang") != lang:
            continue
        positive = row[positive_column].lower() == "true"
        label = row["label"]
        if label == "vulnerable":
            tp += int(positive); fn += int(not positive)
        else:
            fp += int(positive); tn += int(not positive)
    return _counts_metrics(tp, fp, fn, tn)


def _abstention(row: dict):
    return row.get("abstention_rate", row.get("abstention"))


def _compact_row(label: str, row: dict, n=None) -> str:
    n_val = n if n is not None else row.get("n", row.get("n_paired", ""))
    counts = f"{row['tp']}/{row['fp']}/{row['fn']}/{row['tn']}"
    ba = _f3(row.get("balanced_accuracy", row.get("ba")))
    return (f"{label} & {n_val} & {counts} & {_f3(row['precision'])} & "
            f"{_f3(row['recall'])} & {_f3(row['f1'])} & {_f3(row['mcc'])} & "
            f"{ba}/{_f3(row['specificity'])} & {_f3(_abstention(row))}\\\\")


def _table_e2(root: Path) -> list[str]:
    results = root / "results"
    data = root / "data"
    paired = _paired_ids(data)
    off = list(csv.DictReader((results / "offline_metrics" / "metrics.csv").open(encoding="utf-8")))
    static = {r["method_label"]: r for r in off if r["view"] == "paired_inventory_66"}
    rep = {(r["method"], int(r["repeat"])): r for r in
           csv.DictReader((results / "repeatability_summary.csv").open(encoding="utf-8"))}
    fac = {(r["method"], int(r["repeat"])): r for r in
           csv.DictReader((results / "factorial_summary.csv").open(encoding="utf-8"))}

    codeql_py = _score_binary_csv(
        results / "static_codeql_d1_predictions.csv", "codeql_positive", paired,
        lang="python")
    codeql_js = _score_binary_csv(
        results / "static_codeql_d1_predictions.csv", "codeql_positive", paired,
        lang="javascript")
    codeql_custom = _score_binary_csv(
        results / "static_codeql_d1_js_custom_predictions.csv", "custom_positive", paired,
        lang="javascript")
    psalm = _score_binary_csv(
        results / "static_psalm_d1_php_predictions.csv", "psalm_positive", paired)

    lines = [
        "% generated from analysis/factorial, analysis/static_baselines, and E2 predictions",
        "\\begin{table}[H]",
        "\\centering",
        "\\caption{RQ2: baseline comparison on the 66-variant paired D1 inventory set (54 vulnerable, 12 safe). LLM rows use fresh cache-disabled single runs (repeat 1 where repeated; multi-repeat means/SD in Table~\\ref{tab:e4}); \\emph{one-round} and \\emph{thinking off} are fresh reruns. CodeQL and Psalm cover language subsets (N shown; CodeQL has no PHP, Psalm PHP only); counts are TP/FP/FN/TN; BA/Spec.\\ is balanced accuracy/specificity. The oracle-assisted cascade is excluded because it resolves abstentions with the ground-truth prober.}",
        "\\label{tab:e2}",
        "\\scriptsize",
        "\\setlength{\\tabcolsep}{1.2pt}",
        "\\begin{tabular}{@{}lrrrrrrrr@{}}",
        "\\toprule",
        "\\textbf{Method} & \\textbf{N} & \\textbf{TP/FP/FN/TN} & \\textbf{P} & \\textbf{R} & \\textbf{F1} & \\textbf{MCC} & \\textbf{BA/Spec.} & \\textbf{Abst.}\\\\",
        "\\midrule",
        _compact_row("Always-positive", static["Always-positive"], 66),
        _compact_row("Semgrep upstream", static["Semgrep upstream"], 66),
        _compact_row("Custom static inventory", static["Custom static inventory"], 66),
        _compact_row("Custom taint analysis", static["Custom taint analysis"], 66),
        _compact_row("CodeQL (Python)", codeql_py),
        _compact_row("CodeQL (JS, out-of-box)", codeql_js),
        _compact_row("CodeQL (JS, custom model)", codeql_custom),
        _compact_row("Psalm 7.51.1 (PHP)", psalm),
        _compact_row("Whole-file generic (fresh r1)",
                     rep[("whole_file_generic_high", 1)], 66),
        _compact_row("LLM one-round (fresh)",
                     fac[("one_round_guard_high", 1)], 66),
        _compact_row("LLM guard-aware (fresh r1)",
                     rep[("guard_aware_high", 1)], 66),
        _compact_row("LLM guard-aware (thinking off)",
                     fac[("guard_aware_off", 1)], 66),
        "\\bottomrule",
        "\\end{tabular}",
        "\\end{table}",
    ]
    return lines


def _table_e3(root: Path) -> list[str]:
    results = root / "results"
    d2 = list(csv.DictReader((results / "d2_metrics.csv").open(encoding="utf-8")))
    by_method = {r["method"]: r for r in d2 if r["view"] == "end_to_end_36"}
    static_rows = list(csv.DictReader(
        (results / "static_baseline_summary.csv").open(encoding="utf-8")))

    def static_row(tool: str, subset: str) -> dict:
        row = next(r for r in static_rows
                   if r["tool"] == tool and r["dataset"] == "D2" and r["subset"] == subset)
        metrics = _counts_metrics(int(row["tp"]), int(row["fp"]),
                                  int(row["fn"]), int(row["tn"]))
        if row["precision"] == "":
            metrics["precision"] = None
        return metrics

    lines = [
        "% generated from analysis/heldout/d2_metrics, analysis/static_baselines",
        "\\begin{table}[H]",
        "\\centering",
        "\\caption{RQ4: frozen held-out D2 benchmark (36 cases: 24 vulnerable, 12 safe; three new applications, cache disabled). End-to-end and paired inventory views coincide. LLM rows show repeat 1 of three completed repeats (means/SDs and flip rates in Table~\\ref{tab:e4}). CodeQL and Psalm are deterministic on their covered subsets (N shown); counts are TP/FP/FN/TN; BA/Spec.\\ is balanced accuracy/specificity. Abstention counts as no alert; one safe route \\texttt{d2-py-012} is a TN for guard-aware. Oracle-assisted cascade excluded.}",
        "\\label{tab:e3d2}",
        "\\scriptsize",
        "\\setlength{\\tabcolsep}{1.2pt}",
        "\\begin{tabular}{@{}lrrrrrrrr@{}}",
        "\\toprule",
        "\\textbf{Method} & \\textbf{N} & \\textbf{TP/FP/FN/TN} & \\textbf{P} & \\textbf{R} & \\textbf{F1} & \\textbf{MCC} & \\textbf{BA/Spec.} & \\textbf{Abst.}\\\\",
        "\\midrule",
        _compact_row("Always-positive", by_method["always_positive"], 36),
        _compact_row("Semgrep upstream", by_method["semgrep_upstream"], 36),
        _compact_row("Custom static inventory", by_method["custom_inventory"], 36),
        _compact_row("Custom taint analysis", by_method["custom_taint"], 36),
        _compact_row("CodeQL (Python)",
                     static_row("CodeQL 2.27.7 (CWE-918)", "python")),
        _compact_row("CodeQL (JS, out-of-box)",
                     static_row("CodeQL 2.27.7 (CWE-918)", "javascript")),
        _compact_row("CodeQL (JS, custom model)",
                     static_row("CodeQL 2.27.7 + custom source model", "javascript")),
        _compact_row("Psalm 7.51.1 (PHP)",
                     static_row("Psalm 7.51.1 (taint)", "php")),
        _compact_row("Whole-file generic (fresh r1)",
                     by_method["llm_whole_file_generic_high"], 36),
        _compact_row("LLM guard-aware (fresh r1)",
                     by_method["llm_guard_aware_high"], 36),
        "\\bottomrule",
        "\\end{tabular}",
        "\\end{table}",
    ]
    return lines


def _summary_stats(rows: list[dict], method: str, coverage_key: str) -> tuple:
    selected = [r for r in rows if r["method"] == method]
    f1s = [float(r["f1"]) for r in selected]
    mean = statistics.mean(f1s)
    std = statistics.stdev(f1s) if len(f1s) > 1 else 0.0
    rng = f"{min(f1s):.3f}--{max(f1s):.3f}"
    cov = statistics.mean(float(r[coverage_key]) for r in selected)
    abst = statistics.mean(float(_abstention(r)) for r in selected)
    return mean, std, rng, cov, abst, len(selected)


def _table_e4(root: Path) -> list[str]:
    results = root / "results"
    d1 = list(csv.DictReader((results / "repeatability_summary.csv").open(encoding="utf-8")))
    d2 = list(csv.DictReader((results / "d2_repeatability_summary.csv").open(encoding="utf-8")))
    d1_flip = list(csv.DictReader((results / "flip_rates.csv").open(encoding="utf-8")))
    d2_flip = list(csv.DictReader((results / "d2_repeatability_flip_rates.csv").open(encoding="utf-8")))

    def flip(rows: list[dict], method: str) -> str:
        row = next(r for r in rows if r["method"] == method and r["scope"] == "all")
        return _num(row.get("verdict_flip_rate", row.get("verdict_rate")))

    lines = [
        "% generated from analysis/repeatability and analysis/repeatability_d2",
        "\\begin{table}[H]",
        "\\centering",
        "\\caption{Repeatability with cache disabled: D1 and D2 each have three repeats (D1 over 66 paired variants; D2 over 36 cases; D2 repeat 1 is the earlier held-out run, repeats 2--3 fresh runs). SD is sample standard deviation; flip is the share of variants whose verdict changes across repeats; coverage and abstention are repeat means.}",
        "\\label{tab:e4}",
        "\\footnotesize",
        "\\setlength{\\tabcolsep}{2.4pt}",
        "\\begin{tabular}{@{}llrrrrr@{}}",
        "\\toprule",
        "\\textbf{Dataset} & \\textbf{Method} & \\textbf{Rep.} & \\textbf{F1 mean} & \\textbf{Range} & \\textbf{Flip} & \\textbf{Cov./Abst.}\\\\",
        "\\midrule",
    ]
    # D1 summary has definite + n_paired rather than a coverage column; D2 has coverage.
    d1_cov = []
    for row in d1:
        clone = dict(row)
        clone["_cov"] = float(row["definite"]) / float(row["n_paired"])
        d1_cov.append(clone)
    specs = [
        ("D1 (66)", "Guard-aware", d1_cov, "guard_aware_high", "_cov",
         flip(d1_flip, "guard_aware_high")),
        ("D1 (66)", "Whole-file", d1_cov, "whole_file_generic_high", "_cov",
         flip(d1_flip, "whole_file_generic_high")),
        ("D2 (36)", "Guard-aware", d2, "guard_aware_high", "coverage",
         flip(d2_flip, "guard_aware_high")),
        ("D2 (36)", "Whole-file", d2, "whole_file_generic_high", "coverage",
         flip(d2_flip, "whole_file_generic_high")),
    ]
    for dataset, label, rows, method, cov_key, flip_val in specs:
        mean, std, rng, cov, abst, reps = _summary_stats(rows, method, cov_key)
        lines.append(
            f"{dataset} & {label} & {reps} & {mean:.3f} $\\pm$ {std:.3f} & {rng} & "
            f"{flip_val} & {cov:.3f} / {abst:.3f}\\\\")
    lines += ["\\bottomrule", "\\end{tabular}", "\\end{table}"]
    return lines


def _table_e5(root: Path) -> list[str]:
    results = root / "results"
    d2 = list(csv.DictReader((results / "d2_repeatability_summary.csv").open(encoding="utf-8")))
    qwen = json.loads((results / "e5_d2_summary.json").read_text(encoding="utf-8"))
    agreement = json.loads((results / "e5_d2_agreement.json").read_text(encoding="utf-8"))
    labels = {"whole_file_generic_high": "Whole-file generic LLM",
              "guard_aware_high": "LLM guard-aware"}
    lines = [
        "% generated by analysis/e5_d2_table.py",
        "\\begin{table}[H]",
        "\\centering",
        "\\caption{RQ3: cross-model check on the full frozen D2 benchmark (36 cases). DeepSeek F1 is the three-repeat mean (Table~\\ref{tab:e4}); Qwen is one clean cache-disabled run with reasoning disabled (endpoint returns no reasoning trace; Section~4.2). Agreement compares Qwen status with the DeepSeek modal status; $\\kappa$ is three-class Cohen's $\\kappa$ over vulnerable/safe/abstain.}",
        "\\label{tab:e5}",
        "\\scriptsize",
        "\\setlength{\\tabcolsep}{2.2pt}",
        "\\begin{tabular}{@{}lrrrrr@{}}",
        "\\toprule",
        "\\textbf{Method} & \\textbf{DeepSeek F1} & \\textbf{Qwen F1} & \\textbf{Qwen P/R} & \\textbf{Status agree} & $\\boldsymbol{\\kappa}$ \\textbf{(3-class)}\\\\",
        "\\midrule",
    ]
    for method in ("whole_file_generic_high", "guard_aware_high"):
        ds_rows = [r for r in d2 if r["method"] == method]
        ds_f1 = statistics.mean(float(r["f1"]) for r in ds_rows)
        q = qwen["methods"][method]
        a = agreement[method]
        lines.append(
            f"{labels[method]} & {ds_f1:.3f} & {q['f1']:.3f} & "
            f"{q['precision']:.3f}/{q['recall']:.3f} & "
            f"{a['exact_agreement']}/{a['n']} & {a['cohen_kappa_3class']:.3f} \\\\")
    lines += ["\\bottomrule", "\\end{tabular}", "\\end{table}"]
    return lines


def _table_factorial(root: Path) -> list[str]:
    results = root / "results"
    summary = list(csv.DictReader((results / "factorial_summary.csv").open(encoding="utf-8")))
    costs = list(csv.DictReader((results / "factorial_costs.csv").open(encoding="utf-8")))
    rows = [
        ("Whole file", "Generic", "whole_file_generic_high"),
        ("Whole file", "Guard-aware", "whole_file_guard_high"),
        ("Local slice", "Generic", "slice_generic_high"),
        ("Local slice", "Guard-aware", "guard_aware_high"),
    ]
    lines = [
        "% generated from analysis/factorial/summary.csv and costs.csv (three repeats per cell)",
        "\\begin{table}[H]",
        "\\centering",
        "\\caption{Three-repeat means (cache disabled, temperature~0, high effort) on the 66 paired D1 variants. F1 is mean$\\pm$SD; MCC, coverage, and abstention are means; reasoning tokens are the per-repeat mean. Context and prompt schema are crossed, but cells mix 2026-12-17 (whole-file generic, slice guard-aware) and 2026-12-25 (whole-file guard-aware, slice generic) batches; interaction rounds and JSON schema still co-vary, and guard-aware call budgets differ (66 vs.\\ 72--73 calls/repeat), so the cells do not isolate slicing as a single cause.}",
        "\\label{tab:factorial}",
        "\\footnotesize",
        "\\setlength{\\tabcolsep}{2.2pt}",
        "\\begin{tabular}{@{}llrrrrr@{}}",
        "\\toprule",
        "\\textbf{Context} & \\textbf{Schema} & \\textbf{F1} & \\textbf{MCC} & \\textbf{Cov.} & \\textbf{Abst.} & \\textbf{Reason.}\\\\",
        "\\midrule",
    ]
    for context, schema, method in rows:
        selected = [r for r in summary if r["method"] == method]
        f1s = [float(r["f1"]) for r in selected]
        mean = statistics.mean(f1s)
        std = statistics.stdev(f1s)
        mcc = statistics.mean(float(r["mcc"]) for r in selected)
        cov = statistics.mean(float(r["coverage"]) for r in selected)
        abst = statistics.mean(float(r["abstention"]) for r in selected)
        tok_rows = [r for r in costs if r["method"] == method]
        tok = statistics.mean(int(r["reasoning_tokens"]) for r in tok_rows) / 1000.0
        lines.append(
            f"{context} & {schema} & {mean:.3f}$\\pm${std:.3f} & {mcc:.3f} & "
            f"{cov:.3f} & {abst:.3f} & {tok:.1f}k\\\\")
    lines += ["\\bottomrule", "\\end{tabular}", "\\end{table}"]
    return lines


def _table_coverage(root: Path) -> list[str]:
    rows = list(csv.DictReader(
        (root / "results" / "coverage_common_definite.csv").open(encoding="utf-8")))
    lines = [
        "% generated from analysis/coverage/common_definite.csv",
        "\\begin{table}[H]",
        "\\centering",
        "\\caption{Coverage and common-definite comparison. Common definite are variants where both LLM arms returned a definite \\texttt{vulnerable}/\\texttt{safe} verdict; accuracy is computed on that shared subset. ``W/G only'' counts variants only whole-file (W) or only guard-aware (G) classified correctly. ``G abst.'' is $N - \\text{G def.}$, i.e.\\ variants where guard-aware returned an abstention or error.}",
        "\\label{tab:coverage}",
        "\\footnotesize",
        "\\setlength{\\tabcolsep}{2.2pt}",
        "\\begin{tabular}{@{}lrrrrrcrr@{}}",
        "\\toprule",
        "\\textbf{Data (rep)} & \\textbf{N} & \\textbf{W def.} & \\textbf{G def.} & \\textbf{Common} & \\textbf{Acc W/G} & \\textbf{W only} & \\textbf{G only} & \\textbf{G abst.}\\\\",
        "\\midrule",
    ]
    for r in rows:
        n = int(r["n_variants"])
        gdef = int(r["guard_definite"])
        lines.append(
            f"{r['dataset']} r{r['repeat']} & {n} & {r['whole_definite']} & "
            f"{gdef} & {r['common_definite']} & "
            f"{float(r['common_whole_acc']):.3f}/{float(r['common_guard_acc']):.3f} & "
            f"{r['common_whole_only_correct']} & {r['common_guard_only_correct']} & "
            f"{n - gdef}\\\\")
    lines += ["\\bottomrule", "\\end{tabular}", "\\end{table}"]
    return lines


def _table_cost(root: Path) -> list[str]:
    results = root / "results"

    def sum_costs(filename: str, method: str, seconds_key: str) -> tuple:
        rows = [r for r in csv.DictReader((results / filename).open(encoding="utf-8"))
                if r["method"] == method]
        return (sum(int(r["calls"]) for r in rows),
                sum(int(r["tokens_in"]) for r in rows),
                sum(int(r["tokens_out"]) for r in rows),
                sum(int(r["reasoning_tokens"]) for r in rows),
                round(sum(float(r[seconds_key]) for r in rows), 1), len(rows))

    qwen = json.loads((results / "e5_d2_summary.json").read_text(encoding="utf-8"))
    lines = [
        "% generated from analysis/repeatability, analysis/repeatability_d2, analysis/e5_d2_cross_model",
        "\\begin{table}[H]",
        "\\centering",
        "\\caption{Measured accounting by model and dataset (cache disabled). Task seconds is cumulative worker/sequential time, not wall-clock time. Qwen D2 is one clean cache-disabled reasoning-disabled run per arm (0/72 residual errors; no reasoning field returned, n/a not zero; Section~5.4). DeepSeek D2 shows three completed repeats; static scans take 7.0--7.4\\,s on D1 and 4.6--5.6\\,s on D2 and spend zero model tokens.}",
        "\\label{tab:cost}",
        "\\scriptsize",
        "\\setlength{\\tabcolsep}{3.0pt}",
        "\\begin{tabular}{@{}llrrrrrr@{}}",
        "\\toprule",
        "\\textbf{Model / data} & \\textbf{Method} & \\textbf{Rep.} & \\textbf{Calls} & \\textbf{Input} & \\textbf{Output} & \\textbf{Reasoning} & \\textbf{Time (s)}\\\\",
        "\\midrule",
    ]
    for model_data, method, filename, sec_key in (
        ("DeepSeek D1 (66)", "Whole-file", "repeatability_costs.csv", "seconds_sum"),
        ("DeepSeek D1 (66)", "Guard-aware", "repeatability_costs.csv", "seconds_sum"),
        ("DeepSeek D2 (36)", "Whole-file", "d2_repeatability_costs.csv", "seconds"),
        ("DeepSeek D2 (36)", "Guard-aware", "d2_repeatability_costs.csv", "seconds"),
    ):
        key = "whole_file_generic_high" if method == "Whole-file" else "guard_aware_high"
        calls, tin, tout, reason, secs, reps = sum_costs(filename, key, sec_key)
        lines.append(
            f"{model_data} & {method} & {reps} & {calls:,} & {tin:,} & {tout:,} & "
            f"{reason:,} & {secs:,.1f}\\\\")
    for method, label in (("whole_file_generic_high", "Whole-file"),
                          ("guard_aware_high", "Guard-aware")):
        q = qwen["methods"][method]
        lines.append(
            f"Qwen D2 (36) & {label} & 1 & {q['calls']:,} & {q['tokens_in']:,} & "
            f"{q['tokens_out']:,} & n/a & {q['seconds_sum']:,.1f}\\\\")
    lines += ["\\bottomrule", "\\end{tabular}", "\\end{table}"]
    return lines


def _table_d4(root: Path) -> list[str]:
    rows = list(csv.DictReader(
        (root / "results" / "d4_metrics.csv").open(encoding="utf-8")))
    by_label = {r["method"]: r for r in rows}
    labels = [
        ("Always-positive", "Always-positive"),
        ("Custom static inventory", "Custom static inventory"),
        ("Custom taint analysis", "Custom taint analysis"),
        ("Whole-file generic LLM (route file only)", "Whole-file generic (route file only)"),
        ("Whole-file generic LLM (+ imported helpers)", "Whole-file generic (+ helpers)"),
        ("LLM guard-aware (no imports)", "Guard-aware, no imports"),
        ("LLM guard-aware (+ imported helpers)", "Guard-aware + imported helpers"),
    ]
    lines = [
        "% D4 multi-file held-out tier (18 variants; 2026-12-26 clean direct-API run)",
        "\\begin{table}[H]",
        "\\centering",
        "\\caption{External-validity multi-file tier D4 (18 variants: 12 vulnerable, 6 safe; three three-file apps; one cache-disabled direct-API run per LLM arm). Route files contain neutral helper calls and sinks; guards and storage live in imported sibling modules. Whole-file pairs and guard-aware pairs hold model, prompt schema, and rounds fixed; only imported helper attachment differs. Abst.\\ counts abstentions and parse errors; end-to-end scoring treats abstention as no alert.}",
        "\\label{tab:d4}",
        "\\scriptsize",
        "\\setlength{\\tabcolsep}{2.7pt}",
        "\\begin{tabular}{@{}lrrrrrrrrr@{}}",
        "\\toprule",
        "\\textbf{Method} & \\textbf{N} & \\textbf{TP} & \\textbf{FP} & \\textbf{FN} & \\textbf{TN} & \\textbf{P} & \\textbf{R} & \\textbf{F1} & \\textbf{Abst.}\\\\",
        "\\midrule",
    ]
    for key, label in labels:
        r = by_label[key]
        lines.append(
            f"{label} & {r['n']} & {r['tp']} & {r['fp']} & {r['fn']} & {r['tn']} & "
            f"{float(r['precision']):.3f} & {float(r['recall']):.3f} & "
            f"{float(r['f1']):.3f} & {float(r['abstention_rate']):.3f}\\\\")
    lines += ["\\bottomrule", "\\end{tabular}", "\\end{table}"]
    return lines


def _table_runtime(root: Path) -> list[str]:
    probe = json.loads((root / "results" / "d1_probe_result.json").read_text(encoding="utf-8"))
    excluded = {"B00_benign_allowed", "B18_oob_callback"}
    hits: dict[str, set[str]] = {}
    for run in probe.get("runs", []):
        for outcome in run.get("outcomes", []):
            if outcome.get("verdict") not in ("reached_internal", "oob_confirmed"):
                continue
            fam = outcome.get("family", "")
            if fam in excluded:
                continue
            hits.setdefault(outcome["variant"], set()).add(fam)

    def n(variant: str) -> int:
        return len(hits.get(variant, set()))

    lines = [
        "\\begin{table}[H]",
        "\\centering",
        "\\caption{Measured cross-runtime and sink divergences on D1 under identical guard logic (from the 7,806-row dynamic probe).}",
        "\\label{tab:runtime}",
        "\\scriptsize",
        "\\setlength{\\tabcolsep}{2.0pt}",
        "\\begin{tabular}{@{}ll>{\\raggedright\\arraybackslash}p{0.58\\columnwidth}r@{}}",
        "\\toprule",
        "\\textbf{Guard} & \\textbf{Variant} & \\textbf{Runtime / key difference and surviving families} & \\textbf{Byp.}\\\\",
        "\\midrule",
        f"\\texttt{{G2}} / \\texttt{{G13}} & \\texttt{{js-008}} & Node \\texttt{{new URL()}} + \\texttt{{fetch}} canonicalizes numeric/encoded IPs; blocks \\texttt{{B03}}--\\texttt{{B05}}, \\texttt{{B19}}; \\texttt{{B02}}/\\texttt{{B06}}/\\texttt{{B13}}/\\texttt{{B14}} remain & {n('js-008')}\\\\",
        f"\\texttt{{G2}} / \\texttt{{G13}} & \\texttt{{js-007}} & Node \\texttt{{url.parse()}} + \\texttt{{fetch}} leaves authority raw; adds \\texttt{{B03}}--\\texttt{{B05}}, \\texttt{{B19}}, \\texttt{{B27}}, \\texttt{{B28}} & {n('js-007')}\\\\",
        f"\\texttt{{G2}} & \\texttt{{py-007}}/\\texttt{{017}} & Python \\texttt{{requests}} vs.\\ \\texttt{{httpx}}: \\texttt{{httpx}} normalizes UTS-46 dots; \\texttt{{B27}} hits loopback via \\texttt{{httpx}} & {n('py-007')}/{n('py-017')}\\\\",
        f"\\texttt{{G2}} & \\texttt{{php-004}} & PHP \\texttt{{parse\\_url()}} + \\texttt{{file\\_get\\_contents}}: raw authority, falls to \\texttt{{B03}}--\\texttt{{B05}} unlike Node \\texttt{{new URL()}} & {n('php-004')}\\\\",
        f"\\texttt{{G8}} & \\texttt{{php-012}}/\\texttt{{014}} & PHP \\texttt{{filter\\_var}} allows RFC~6598 CGNAT; \\texttt{{php-012}} falls to \\texttt{{B16}}, \\texttt{{php-014}} explicit CIDRs block all & {n('php-012')}/{n('php-014')}\\\\",
        f"\\texttt{{G17}}+\\texttt{{G9}} & \\texttt{{py-024}}/\\texttt{{js-024}} & Port allowlist (80, 443): same 4 survivors in both: \\texttt{{B13}}, \\texttt{{B15}}, \\texttt{{B16}}, \\texttt{{B25}} & {n('py-024')}/{n('js-024')}\\\\",
        f"\\texttt{{G0}} & \\texttt{{py-018}}/\\texttt{{js-018}} & Subprocess \\texttt{{curl}} opens non-HTTP schemes; adds \\texttt{{B17}} (\\texttt{{file}}), \\texttt{{B22}} (\\texttt{{gopher}}), \\texttt{{B23}}, \\texttt{{B33}} & {n('py-018')}/{n('js-018')}\\\\",
        "\\bottomrule",
        "\\end{tabular}",
        "\\end{table}",
    ]
    return lines


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=".")
    args = parser.parse_args()
    root = Path(args.root).resolve()
    out = root / "expected" / "tables" / "fresh"
    out.mkdir(parents=True, exist_ok=True)
    builders = {
        "e2_metrics.tex": _table_e2,
        "e3_d2.tex": _table_e3,
        "e4_statistics.tex": _table_e4,
        "e5_cross_model.tex": _table_e5,
        "factorial.tex": _table_factorial,
        "coverage_common.tex": _table_coverage,
        "cost_summary.tex": _table_cost,
        "d4_multifile.tex": _table_d4,
        "runtime_divergence.tex": _table_runtime,
    }
    for name, builder in builders.items():
        _write(out / name, builder(root))
    print(f"fresh tables regenerated under {out} ({len(builders)} files)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
