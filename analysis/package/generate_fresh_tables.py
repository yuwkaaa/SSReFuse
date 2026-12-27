#!/usr/bin/env python3
"""Regenerate the paper's data-driven fresh tables from saved CSV/JSON artifacts.

Outputs LaTeX files that must match `expected/tables/paper/*.tex` byte-for-byte.
Only the four definition/manual-review tables (taxonomy, corpus audit,
attack-family legend, D3 case study) are static copies; every table built from
measurements is regenerated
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


def _with_definite(m: dict) -> dict:
    """Add definite-count and abstention-view fields to a deterministic row."""
    out = dict(m)
    out.update({
        "definite_tp": m["tp"], "definite_fp": m["fp"],
        "definite_fn": m["fn"], "definite_tn": m["tn"],
        "abstain_vuln": 0, "abstain_safe": 0,
        "precision_ai": m.get("precision"),
        "recall_ai": m.get("recall"),
        "f1_ai": m.get("f1"),
        "mcc_ai": m.get("mcc"),
        "balanced_accuracy_ai": m.get("balanced_accuracy", m.get("ba")),
        "specificity_ai": m.get("specificity"),
        "coverage": 1.0, "abstention_rate": 0.0,
    })
    return out


def _status_metrics(status_rows: list[tuple[str, str]]) -> dict:
    """Compute metrics from (label, status) rows.

    status is one of vulnerable/safe/abstain/parse_error.  `TP/FP/FN/TN`
    use end-to-end abstention-as-negative; definite counts exclude every
    non-definite verdict; `*_ai` metrics count every abstention as an error
    (vulnerable as FN, safe as FP).
    """
    dtp = dfp = dfn = dtn = abv = abs_ = 0
    for label, status in status_rows:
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
        else:
            if label == "vulnerable":
                abv += 1
            else:
                abs_ += 1
    n = len(status_rows)

    def prf(tp, fp, fn):
        p = tp / (tp + fp) if tp + fp else None
        r = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * p * r / (p + r) if (p is not None and p + r) else 0.0
        return p, r, f1

    tp, fp, fn, tn = dtp, dfp, dfn + abv, dtn + abs_
    p, r, f1 = prf(tp, fp, fn)
    ai_tp, ai_fp, ai_fn, ai_tn = dtp, dfp + abs_, dfn + abv, dtn
    pa, ra, fa = prf(ai_tp, ai_fp, ai_fn)
    spec_a = ai_tn / (ai_tn + ai_fp) if ai_tn + ai_fp else 0.0
    return {
        "n": n, "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "definite_tp": dtp, "definite_fp": dfp,
        "definite_fn": dfn, "definite_tn": dtn,
        "abstain_vuln": abv, "abstain_safe": abs_,
        "precision": p, "recall": r, "f1": f1,
        "precision_ai": pa, "recall_ai": ra, "f1_ai": fa,
        "mcc_ai": _mcc(ai_tp, ai_fp, ai_fn, ai_tn),
        "balanced_accuracy_ai": (ra + spec_a) / 2,
        "specificity_ai": spec_a,
        "coverage": (n - abv - abs_) / n if n else 0.0,
        "abstention_rate": (abv + abs_) / n if n else 0.0,
    }


_MEAN_FIELDS = (
    "tp", "fp", "fn", "tn", "definite_tp", "definite_fp", "definite_fn",
    "definite_tn", "abstain_vuln", "abstain_safe", "precision", "recall",
    "f1", "precision_ai", "recall_ai", "f1_ai", "mcc_ai",
    "balanced_accuracy_ai", "specificity_ai", "coverage", "abstention_rate",
)


def _mean_metrics(items: list[dict]) -> dict:
    out = {"n": items[0]["n"], "repeats": len(items)}
    for field in _MEAN_FIELDS:
        vals = [m[field] for m in items if m.get(field) is not None]
        out[field] = sum(vals) / len(vals) if vals else None
    return out


def _norm_status(value: str) -> str:
    value = (value or "").strip()
    return value if value in ("vulnerable", "safe") else "abstain"


def _load_status_file(path: Path) -> dict[tuple[str, int], list[tuple[str, str]]]:
    grouped: dict[tuple[str, int], list[tuple[str, str]]] = {}
    for row in csv.DictReader(path.open(encoding="utf-8")):
        key = (row["method"], int(row["repeat"]))
        grouped.setdefault(key, []).append(
            (row["label"], _norm_status(row["status"])))
    return grouped


def _fmt_count(value) -> str:
    if value is None:
        return "n/a"
    value = float(value)
    if abs(value - round(value)) < 1e-6:
        return str(int(round(value)))
    return f"{value:.1f}"


def _engine_metrics(row: dict) -> dict:
    def num(key):
        value = row.get(key)
        return None if value in ("", None, "n/a") else float(value)
    m = {
        "n": int(row.get("n", row.get("subset_n", 0))),
        "tp": int(row["tp"]), "fp": int(row["fp"]),
        "fn": int(row["fn"]), "tn": int(row["tn"]),
        "precision": num("precision"), "recall": float(row.get("recall", 0.0)),
        "f1": float(row.get("f1", 0.0)),
        "mcc": float(row.get("mcc", 0.0)),
        "balanced_accuracy": num("balanced_accuracy") if num("balanced_accuracy") is not None else num("ba"),
        "specificity": num("specificity"),
    }
    if m["balanced_accuracy"] is None:
        m["balanced_accuracy"] = 0.0
    if m["specificity"] is None:
        m["specificity"] = 0.0
    return _with_definite(m)


def _row_latex(label: str, n, m: dict) -> str:
    counts = "/".join(_fmt_count(m[k]) for k in
                      ("definite_tp", "definite_fp", "definite_fn", "definite_tn"))
    abst = f"{_fmt_count(m['abstain_vuln'])}/{_fmt_count(m['abstain_safe'])}"
    ba = _f3(m.get("balanced_accuracy_ai"))
    spec = _f3(m.get("specificity_ai"))
    return (f"{label} & {n} & {counts} & {abst} & "
            f"{_f3(m.get('f1'))} & {_f3(m.get('f1_ai'))} & "
            f"{_f3(m.get('mcc_ai'))} & {ba}/{spec}\\\\")

def _mcc(tp: int, fp: int, fn: int, tn: int) -> float:
    denom = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    if denom == 0:
        return 0.0
    return (tp * tn - fp * fn) / denom


def _write(path: Path, lines: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def _status_score(statuses: list[tuple[str, str]]) -> dict:
    dtp = dfp = dfn = dtn = abv = abs_ = 0
    for label, status in statuses:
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
        else:
            if label == "vulnerable":
                abv += 1
            else:
                abs_ += 1
    n = len(statuses)
    fp_ai = dfp + abs_
    fn_ai = dfn + abv
    p_ai = dtp / (dtp + fp_ai) if dtp + fp_ai else 0.0
    r_ai = dtp / (dtp + fn_ai) if dtp + fn_ai else 0.0
    f1_ai = 2 * p_ai * r_ai / (p_ai + r_ai) if p_ai + r_ai else 0.0
    spec_ai = dtn / (dtn + fp_ai) if dtn + fp_ai else 0.0
    ba_ai = (r_ai + spec_ai) / 2
    tp, fp, fn = dtp, dfp, dfn + abv
    p = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * p * rec / (p + rec) if p + rec else 0.0
    return {
        "n": n, "definite_tp": dtp, "definite_fp": dfp,
        "definite_fn": dfn, "definite_tn": dtn,
        "abstain_vuln": abv, "abstain_safe": abs_,
        "f1": f1, "f1_ai": f1_ai,
        "mcc_ai": _mcc(dtp, fp_ai, fn_ai, dtn),
        "balanced_accuracy_ai": ba_ai, "specificity_ai": spec_ai,
        "coverage": 1 - (abv + abs_) / n if n else 0.0,
        "abstention_rate": (abv + abs_) / n if n else 0.0,
    }


def _mean_status_metrics(rows: list[dict], status_key: str):
    """Exact repeat means from per-variant status/verdict rows (no 4-dp intermediate rounding)."""
    by_repeat: dict[int, list[tuple[str, str]]] = {}
    for row in rows:
        rep = int(row["repeat"])
        status = str(row.get(status_key) or row.get("status") or row.get("verdict") or "")
        if status not in ("vulnerable", "safe"):
            status = "abstain"
        by_repeat.setdefault(rep, []).append((row["label"], status))
    if not by_repeat:
        return {}, []
    per_repeat = [_status_score(by_repeat[r]) for r in sorted(by_repeat)]
    out = {}
    for field in per_repeat[0]:
        value = sum(m[field] for m in per_repeat) / len(per_repeat)
        out[field] = int(round(value)) if field == "n" else value
    return out, sorted(by_repeat)


def _exact_dataflow_mean(root: Path, dataset: str, method: str):
    path = root / "results" / "dataflow_slice_variant_status.csv"
    if not path.is_file():
        return None
    rows = [r for r in csv.DictReader(path.open(encoding="utf-8"))
            if r.get("dataset") == dataset and r.get("method") == method]
    if not rows:
        return None
    metrics, repeats = _mean_status_metrics(rows, "verdict")
    return metrics, repeats


def _dataflow_row(root: Path, dataset: str, method: str):
    """Mean metrics and repeat count for a dataflow-slice arm, if measured."""
    path = root / "results" / "dataflow_slice_summary.json"
    if not path.is_file():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    agg = data.get("aggregate", {}).get(f"{dataset}|{method}")
    if not agg:
        return None
    mean = dict(agg["mean"])
    repeats = list(agg.get("repeats", []))
    exact = _exact_dataflow_mean(root, dataset, method)
    if exact is not None:
        exact_mean, exact_repeats = exact
        if len(exact_repeats) == len(repeats):
            mean.update(exact_mean)
            repeats = exact_repeats
    return mean, repeats


def _dataflow_label(prefix: str, repeats: list[int]) -> str:
    if len(repeats) <= 1:
        return f"{prefix} (fresh)"
    return f"{prefix} (mean {len(repeats)})"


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


_HEADER_9 = (
    "\\textbf{Method} & \\textbf{N} & "
    "\\textbf{TP$_d$/FP$_d$/FN$_d$/TN$_d$} & "
    "\\textbf{Abst. V/S} & \\textbf{F1} & "
    "\\textbf{F1$_{ai}$} & \\textbf{MCC$_{ai}$} & "
    "\\textbf{BA/Spec.$_{ai}$}\\\\")


def _static_d1(root: Path, dataset: str, tool: str, subset: str) -> dict:
    rows = list(csv.DictReader(
        (root / "results" / "static_baseline_summary.csv").open(encoding="utf-8")))
    row = next(r for r in rows
               if r["tool"] == tool and r["dataset"] == dataset
               and r["subset"] == subset)
    return _engine_metrics(row)


def _table_e2(root: Path) -> list[str]:
    results = root / "results"
    data = root / "data"
    paired = _paired_ids(data)
    off = list(csv.DictReader((results / "offline_metrics" / "metrics.csv").open(encoding="utf-8")))
    static = {r["method_label"]: r for r in off if r["view"] == "paired_inventory_66"}
    d1_status = _load_status_file(results / "d1_variant_status.csv")

    def mean_method(method: str) -> dict:
        reps = sorted(rep for (m, rep) in d1_status if m == method)
        return _mean_metrics([_status_metrics(d1_status[(method, rep)])
                              for rep in reps])

    def single(method: str, rep: int = 1) -> dict:
        return _status_metrics(d1_status[(method, rep)])

    codeql_py = _with_definite(_score_binary_csv(
        results / "static_codeql_d1_predictions.csv", "codeql_positive", paired,
        lang="python"))
    codeql_js = _with_definite(_score_binary_csv(
        results / "static_codeql_d1_predictions.csv", "codeql_positive", paired,
        lang="javascript"))
    codeql_custom = _with_definite(_score_binary_csv(
        results / "static_codeql_d1_js_custom_predictions.csv", "custom_positive", paired,
        lang="javascript"))
    psalm = _with_definite(_score_binary_csv(
        results / "static_psalm_d1_php_predictions.csv", "psalm_positive", paired))

    lines = [
        "% generated from analysis factorials/status, static baselines, and repeatability statuses",
        "\\begin{table}[t]",
        "\\centering",
        "\\caption{RQ2: baseline comparison on the 66-variant paired D1 inventory set (54 vulnerable, 12 safe). Static baselines are deterministic on covered subsets (N shown: CodeQL 25 Python / 25 JavaScript, Psalm 16 PHP). Whole-file and guard-aware LLM rows are three-repeat means (mean of per-repeat metrics; counts are per-repeat means) from direct-API runs, while one-round and thinking-off rows are fresh single runs. Rows marked (m) are from the separate matched fresh OpenRouter DeepSeek V4.1 Flash batch (Table~\\ref{tab:matched}), not merged with direct-API rows. Count columns are definite TP$_d$/FP$_d$/FN$_d$/TN$_d$; F1 counts abstention as no alert; F1$_{ai}$, MCC$_{ai}$, BA$_{ai}$, and Spec.$_{ai}$ count every abstention as an error. Scoring conventions are defined in Section~4.3.}",
        "\\label{tab:e2}",
        "\\scriptsize",
        "\\setlength{\\tabcolsep}{1.6pt}",
        "\\resizebox{\\columnwidth}{!}{%",
        "\\begin{tabular}{@{}lrrrrrrr@{}}",
        "\\toprule",
        _HEADER_9,
        "\\midrule",
        _row_latex("Always-pos.", 66, _engine_metrics(static["Always-positive"])),
        _row_latex("Semgrep upstream", 66, _engine_metrics(static["Semgrep upstream"])),
        _row_latex("Custom inventory", 66, _engine_metrics(static["Custom static inventory"])),
        _row_latex("Custom taint", 66, _engine_metrics(static["Custom taint analysis"])),
        _row_latex("CodeQL (Py)", codeql_py["n"], codeql_py),
        _row_latex("CodeQL (JS box)", codeql_js["n"], codeql_js),
        _row_latex("CodeQL (JS custom)", codeql_custom["n"], codeql_custom),
        _row_latex("Psalm (PHP)", psalm["n"], psalm),
        _row_latex("Whole-file (mean 3)", 66, mean_method("whole_file_generic_high")),
        _row_latex("One-round (fresh)", 66, single("one_round_guard_high")),
        _row_latex("Guard-aware (mean 3)", 66, mean_method("guard_aware_high")),
        _row_latex("Guard-aware (think off)", 66, single("guard_aware_off")),
    ]
    item = _dataflow_row(root, "d1", "dataflow_slice_guard")
    if item:
        m, reps = item
        lines.append("\\midrule")
        lines.append(_row_latex(f"Dataflow + guard (m, mean {len(reps)})", 66, m))
    lines += [
        "\\bottomrule",
        "\\end{tabular}}",
        "\\end{table}",
    ]
    return lines


def _table_e3(root: Path) -> list[str]:
    results = root / "results"
    d2 = list(csv.DictReader((results / "d2_metrics.csv").open(encoding="utf-8")))
    by_method = {r["method"]: r for r in d2 if r["view"] == "end_to_end_36"}
    d2_status = _load_status_file(results / "d2_variant_status.csv")

    def mean_method(method: str) -> dict:
        reps = sorted(rep for (m, rep) in d2_status if m == method)
        return _mean_metrics([_status_metrics(d2_status[(method, rep)])
                              for rep in reps])

    def static_row(tool: str, subset: str) -> dict:
        return _static_d1(root, "D2", tool, subset)

    lines = [
        "% generated from analysis/heldout/d2_metrics, static baselines, and D2 repeat statuses",
        "\\begin{table}[t]",
        "\\centering",
        "\\caption{RQ4: frozen held-out D2 benchmark (36 cases: 24 vulnerable, 12 safe; three new applications, cache disabled), with three-repeat means for the two direct-API LLM rows (mean of per-repeat metrics; counts are per-repeat means); rows marked (m) come from the separate matched fresh OpenRouter DeepSeek V4.1 Flash batch (Table~\\ref{tab:matched}), not merged with direct-API rows. End-to-end and paired inventory views coincide; CodeQL and Psalm cover subsets (N shown). The safe guard-aware abstention on \\texttt{d2-py-012} occurs in repeats~1--2 (mean Abst.\\ S=0.7) and is not a definite TN. Count columns are definite counts; conventions as in Section~4.3.}",
        "\\label{tab:e3d2}",
        "\\scriptsize",
        "\\setlength{\\tabcolsep}{1.6pt}",
        "\\resizebox{\\columnwidth}{!}{%",
        "\\begin{tabular}{@{}lrrrrrrr@{}}",
        "\\toprule",
        _HEADER_9,
        "\\midrule",
        _row_latex("Always-pos.", 36, _engine_metrics(by_method["always_positive"])),
        _row_latex("Semgrep upstream", 36, _engine_metrics(by_method["semgrep_upstream"])),
        _row_latex("Custom inventory", 36, _engine_metrics(by_method["custom_inventory"])),
        _row_latex("Custom taint", 36, _engine_metrics(by_method["custom_taint"])),
        _row_latex("CodeQL (Py)", 12,
                   static_row("CodeQL 2.27.7 (CWE-918)", "python")),
        _row_latex("CodeQL (JS box)", 12,
                   static_row("CodeQL 2.27.7 (CWE-918)", "javascript")),
        _row_latex("CodeQL (JS custom)", 12,
                   static_row("CodeQL 2.27.7 + custom source model", "javascript")),
        _row_latex("Psalm (PHP)", 12,
                   static_row("Psalm 7.51.1 (taint)", "php")),
        _row_latex("Whole-file (mean 3)", 36, mean_method("whole_file_generic_high")),
        _row_latex("Guard-aware (mean 3)", 36, mean_method("guard_aware_high")),
    ]
    item = _dataflow_row(root, "d2", "dataflow_slice_guard")
    if item:
        m, reps = item
        lines.append("\\midrule")
        lines.append(_row_latex(f"Dataflow + guard (m, mean {len(reps)})", 36, m))
    lines += [
        "\\bottomrule",
        "\\end{tabular}}",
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
    flips = {(r["dataset"], r["method"]): r for r in
             csv.DictReader((results / "repeatability_flip_split.csv").open(encoding="utf-8"))}
    second = json.loads((results / "second_reasoning_summary.json").read_text(encoding="utf-8"))

    def flip_pair(dataset: str, method: str) -> str:
        r = flips[(dataset, method)]
        return f"{float(r['semantic_rate']):.3f} / {float(r['parse_rate']):.3f}"

    lines = [
        "% generated from analysis/repeatability, repeatability_d2, D4 summary, flip split, and Qwen repeats",
        "\\begin{table}[t]",
        "\\centering",
        "\\caption{Repeatability with cache disabled: D1 (66 paired variants), D2 (36 cases), D4 (18 variants), and D5 (24 variants) each have three repeats; Qwen-on rows are the second reasoning-enabled model with three cache-disabled repeats per arm (D1 two arms, D2 two arms, D4 four arms, D5 two arms). SD is sample standard deviation; Flip S/P separates semantic verdict changes from parse-induced changes (DeepSeek from per-repeat records; Qwen-on from three-repeat raw records). Coverage and abstention are repeat means; F1 is end-to-end (abstention as no alert).}",
        "\\label{tab:e4}",
        "\\scriptsize",
        "\\renewcommand{\\arraystretch}{0.88}",
        "\\setlength{\\tabcolsep}{1.6pt}",
        "\\begin{tabular}{@{}llrrrrr@{}}",
        "\\toprule",
        "\\textbf{Dataset} & \\textbf{Method} & \\textbf{Rep.} & \\textbf{F1 mean} & \\textbf{Range} & \\textbf{Flip S/P} & \\textbf{Cov./Abst.}\\\\",
        "\\midrule",
    ]
    d1_cov = []
    for row in d1:
        clone = dict(row)
        clone["_cov"] = float(row["definite"]) / float(row["n_paired"])
        d1_cov.append(clone)
    specs = [
        ("D1 (66)", "Guard-aware", "guard_aware_high", d1_cov, "guard_aware_high", "_cov"),
        ("D1 (66)", "Whole-file", "whole_file_generic_high", d1_cov, "whole_file_generic_high", "_cov"),
        ("D2 (36)", "Guard-aware", "guard_aware_high", d2, "guard_aware_high", "coverage"),
        ("D2 (36)", "Whole-file", "whole_file_generic_high", d2, "whole_file_generic_high", "coverage"),
    ]
    for dataset, label, method, rows, flip_method, cov_key in specs:
        mean, std, rng, cov, abst, reps = _summary_stats(rows, method, cov_key)
        lines.append(
            f"{dataset} & {label} & {reps} & {mean:.3f} $\\pm$ {std:.3f} & {rng} & "
            f"{flip_pair(dataset.split()[0], flip_method)} & {cov:.3f} / {abst:.3f}\\\\")
    d4_summary = json.loads((results / "d4_summary.json").read_text(encoding="utf-8"))
    d4_specs = [
        ("Whole-file", "whole_file_generic"),
        ("Whole-file+help", "whole_file_with_context"),
        ("Guard-aware", "guard_no_context"),
        ("Guard-aware+help", "guard_with_context"),
    ]
    for label, method in d4_specs:
        data = d4_summary["methods"][method]
        vals = [float(data["all_repeats"][rep]["f1"]) for rep in ("1", "2", "3")]
        mean = statistics.mean(vals)
        std = statistics.stdev(vals)
        rng = f"{min(vals):.3f}--{max(vals):.3f}"
        cov = data["mean"]["coverage"]
        abst = data["mean"]["abstention_rate"]
        lines.append(
            f"D4 (18) & {label} & 3 & {mean:.3f} $\\pm$ {std:.3f} & {rng} & "
            f"{flip_pair('D4', method)} & {cov:.3f} / {abst:.3f}\\\\")
    for summary_name, model_label in (("d5_deepseek_summary.json", ""),
                                      ("d5_qwen_summary.json", "Qwen ")):
        d5_path = results / summary_name
        if not d5_path.is_file():
            continue
        d5 = json.loads(d5_path.read_text(encoding="utf-8"))
        for method, label in (("whole_file_generic_high", f"{model_label}whole-file"),
                              ("guard_aware_high", f"{model_label}guard-aware")):
            data = d5["methods"][method]
            f1s = [float(data["all_repeats"][rep]["f1"]) for rep in ("1", "2", "3")]
            mean = statistics.mean(f1s)
            std = statistics.stdev(f1s) if len(f1s) > 1 else 0.0
            rng = f"{min(f1s):.3f}--{max(f1s):.3f}"
            cov = data["mean"]["coverage"]
            abst = data["mean"]["abstention_rate"]
            fl = data.get("flips", {}).get("verdict_flip_rate", 0.0)
            lines.append(
                f"D5 (24) & {label} & 3 & {mean:.3f} $\\pm$ {std:.3f} & {rng} & "
                f"{fl:.3f} / 0.000 & {cov:.3f} / {abst:.3f}\\\\")
    qwen_d1_path = results / "qwen_d1_summary.json"
    if qwen_d1_path.is_file():
        qd = json.loads(qwen_d1_path.read_text(encoding="utf-8"))
        for method, label in (("guard_aware_high", "Qwen guard-aware"),
                              ("whole_file_generic_high", "Qwen whole-file")):
            data = qd.get("methods", {}).get(method)
            if not data:
                continue
            f1s = [float(p["f1"]) for p in data["per_repeat"].values()]
            mean = statistics.mean(f1s)
            std = statistics.stdev(f1s) if len(f1s) > 1 else 0.0
            rng = f"{min(f1s):.3f}--{max(f1s):.3f}"
            cov = data["mean"]["coverage"]
            abst = data["mean"]["abstention_rate"]
            fl = data.get("flips", {})
            flip = f"{fl.get('semantic_rate', 0.0):.3f} / {fl.get('parse_rate', 0.0):.3f}"
            lines.append(
                f"D1 (66) & {label} & {len(data['repeats'])} & "
                f"{mean:.3f} $\\pm$ {std:.3f} & {rng} & {flip} & "
                f"{cov:.3f} / {abst:.3f}\\\\")
    qwen_specs = [
        ("D2 (36)", "Qwen whole-file", "d2", "whole_file_generic_high", "qwen_whole_file_generic_high"),
        ("D2 (36)", "Qwen guard-aware", "d2", "guard_aware_high", "qwen_guard_aware_high"),
        ("D4 (18)", "Qwen whole-file", "d4", "whole_file_generic", "qwen_whole_file_generic"),
        ("D4 (18)", "Qwen whole-file+help", "d4", "whole_file_with_context", "qwen_whole_file_with_context"),
        ("D4 (18)", "Qwen guard-aware", "d4", "guard_no_context", "qwen_guard_no_context"),
        ("D4 (18)", "Qwen guard-aware+help", "d4", "guard_with_context", "qwen_guard_with_context"),
    ]
    for dataset_label, label, ds, method, flip_method in qwen_specs:
        data = second[ds][method]
        pr = data["per_repeat"]
        f1s = [float(p["metrics"]["f1"]) for p in pr]
        mean = statistics.mean(f1s)
        std = statistics.stdev(f1s) if len(f1s) > 1 else 0.0
        rng = f"{min(f1s):.3f}--{max(f1s):.3f}"
        cov = statistics.mean(float(p["metrics"]["coverage"]) for p in pr)
        abst = statistics.mean(float(p["metrics"]["abstention_rate"]) for p in pr)
        reps = data["repeats"]
        lines.append(
            f"{dataset_label} & {label} & {reps} & {mean:.3f} $\\pm$ {std:.3f} & {rng} & "
            f"{flip_pair('Qwen ' + dataset_label.split()[0], flip_method)} & {cov:.3f} / {abst:.3f}\\\\")
    lines += ["\\bottomrule", "\\end{tabular}", "\\end{table}"]
    return lines


def _d2_agreement_on(results: Path, method: str, second: dict) -> tuple:
    rows = list(csv.DictReader((results / "d2_variant_status.csv").open(encoding="utf-8")))
    by: dict[tuple[str, str], list[str]] = {}
    for r in rows:
        st = r["status"] if r["status"] in ("vulnerable", "safe") else "abstain"
        by.setdefault((r["method"], r["variant"]), []).append(st)
    ds_modal = {}
    for (m, v), vals in by.items():
        if m != method:
            continue
        top = sorted(((vals.count(c), c) for c in ("vulnerable", "safe", "abstain")), reverse=True)
        ds_modal[v] = top[0][1] if top[0][0] > top[1][0] else "abstain"
    q = second["d2"][method]["verdicts"]
    qn = {v: (s if s in ("vulnerable", "safe") else "abstain") for v, s in q.items()}
    common = sorted(set(ds_modal) & set(qn))
    n = len(common)
    exact = sum(1 for v in common if ds_modal[v] == qn[v])
    cats = ("vulnerable", "safe", "abstain")
    p_e = sum((sum(1 for v in common if ds_modal[v] == c) / n) *
              (sum(1 for v in common if qn[v] == c) / n) for c in cats) if n else 0.0
    p_o = exact / n if n else 0.0
    kappa = (p_o - p_e) / (1 - p_e) if p_e < 1 else 0.0
    return exact, n, kappa


def _table_e5(root: Path) -> list[str]:
    results = root / "results"
    d2 = list(csv.DictReader((results / "d2_repeatability_summary.csv").open(encoding="utf-8")))
    qwen = json.loads((results / "e5_d2_summary.json").read_text(encoding="utf-8"))
    agreement = json.loads((results / "e5_d2_agreement.json").read_text(encoding="utf-8"))
    second = json.loads((results / "second_reasoning_summary.json").read_text(encoding="utf-8"))
    labels = {"whole_file_generic_high": "Whole-file",
              "guard_aware_high": "Guard-aware"}
    rows1 = []
    rows2 = []
    for method in ("whole_file_generic_high", "guard_aware_high"):
        ds_rows = [r for r in d2 if r["method"] == method]
        ds_f1 = statistics.mean(float(r["f1"]) for r in ds_rows)
        q = qwen["methods"][method]
        a = agreement[method]
        on_m = second["d2"][method]["metrics"]
        ex_on, n_on, k_on = _d2_agreement_on(results, method, second)
        rows1.append(
            f"{labels[method]} & {ds_f1:.3f} & {q['f1']:.3f} & {on_m['f1']:.3f} & "
            f"{q['precision']:.3f}/{q['recall']:.3f} & {on_m['precision']:.3f}/{on_m['recall']:.3f}"
        )
        rows2.append(
            f"{labels[method]} & {on_m['f1_ai']:.3f} & {on_m['coverage']:.3f} & "
            f"{a['exact_agreement']}/{a['n']}; {a['cohen_kappa_3class']:.3f} & "
            f"{ex_on}/{n_on}; {k_on:.3f}"
        )
    lines = [
        "% generated from D2 repeatability, Qwen cross-model, and second reasoning model summaries",
        "\\begin{table}[t]",
        "\\centering",
        "\\caption{RQ3: cross-model check on the full frozen D2 benchmark (36 cases). DeepSeek F1 is the three-repeat mean; Qwen-off is one clean cache-disabled run per arm with reasoning disabled (no reasoning field returned); Qwen-on is a second reasoning-enabled model (\\texttt{qwen/qwen4-35b-a3b} via OpenRouter, effort high, three cache-disabled repeats per arm, mean metrics shown). P/R, F1$_{ai}$, coverage, status agreement, and three-class $\\kappa$ are reported for Qwen-off and Qwen-on; agreement is against DeepSeek modal status.}",
        "\\label{tab:e5}",
        "\\scriptsize",
        "\\renewcommand{\\arraystretch}{0.88}",
        "\\setlength{\\tabcolsep}{1.2pt}",
        "\\begin{tabular}{@{}lrrrrr@{}}",
        "\\toprule",
        "\\textbf{Method} & \\textbf{DS F1} & \\textbf{Q off F1} & \\textbf{Q on F1} & \\textbf{Q-off P/R} & \\textbf{Q-on P/R}\\\\",
        "\\midrule",
        *[r + "\\\\" for r in rows1],
        "\\bottomrule",
        "\\end{tabular}",
        "\\par\\vspace{2pt}",
        "\\begin{tabular}{@{}lrrrr@{}}",
        "\\toprule",
        "\\textbf{Method} & \\textbf{Q-on F1$_{ai}$} & \\textbf{Q-on Cov.} & \\textbf{Q-off agree/$\\kappa$} & \\textbf{Q-on agree/$\\kappa$}\\\\",
        "\\midrule",
        *[r + "\\\\" for r in rows2],
        "\\bottomrule",
        "\\end{tabular}",
        "\\end{table}",
    ]
    return lines


def _table_factorial(root: Path) -> list[str]:
    results = root / "results"
    costs = list(csv.DictReader((results / "factorial_costs.csv").open(encoding="utf-8")))
    status = _load_status_file(results / "d1_variant_status.csv")
    rows = [
        ("Whole file", "Generic", "whole_file_generic_high"),
        ("Whole file", "Guard-aware", "whole_file_guard_high"),
        ("Local slice", "Generic", "slice_generic_high"),
        ("Local slice", "Guard-aware", "guard_aware_high"),
    ]
    lines = [
        "% generated from variant statuses and factorial costs (three repeats per cell)",
        "\\begin{table}[t]",
        "\\centering",
        "\\caption{Three-repeat means (cache disabled, temperature~0, high effort) on the 66 paired D1 variants. F1 is end-to-end abstention-as-negative mean$\\pm$SD; MCC is abstention-as-incorrect (safe abstentions count as FP); coverage and abstention are means; reasoning tokens are the per-repeat mean. Context and prompt schema are crossed, but cells mix 2026-12-17 (whole-file generic, slice guard-aware) and 2026-12-25 (whole-file guard-aware, slice generic) batches; interaction rounds and JSON schema still co-vary, and guard-aware call budgets differ (66 vs.\\ 72--73 calls/repeat), so the cells do not isolate slicing as a single cause.}",
        "\\label{tab:factorial}",
        "\\footnotesize",
        "\\setlength{\\tabcolsep}{2.2pt}",
        "\\begin{tabular}{@{}llrrrrr@{}}",
        "\\toprule",
        "\\textbf{Context} & \\textbf{Schema} & \\textbf{F1} & \\textbf{MCC} & \\textbf{Cov.} & \\textbf{Abst.} & \\textbf{Reason.}\\\\",
        "\\midrule",
    ]
    for context, schema, method in rows:
        reps = sorted(rep for (m, rep) in status if m == method)
        items = [_status_metrics(status[(method, rep)]) for rep in reps]
        f1s = [m["f1"] for m in items]
        mean = statistics.mean(f1s)
        std = statistics.stdev(f1s)
        mcc = statistics.mean(m["mcc_ai"] for m in items)
        cov = statistics.mean(m["coverage"] for m in items)
        abst = statistics.mean(m["abstention_rate"] for m in items)
        tok_rows = [r for r in costs if r["method"] == method]
        tok = statistics.mean(int(r["reasoning_tokens"]) for r in tok_rows) / 1000.0
        lines.append(
            f"{context} & {schema} & {mean:.3f}$\\pm${std:.3f} & {mcc:.3f} & "
            f"{cov:.3f} & {abst:.3f} & {tok:.1f}k\\\\")
    lines += ["\\bottomrule", "\\end{tabular}", "\\end{table}"]
    return lines


def _table_factorial_clean(root: Path) -> list[str]:
    rows = list(csv.DictReader(
        (root / "results" / "clean_factorial_summary.csv").open(encoding="utf-8")))
    by = {r["method"]: r for r in rows}
    order = [
        ("Whole file", "Generic", "clean_whole_generic"),
        ("Whole file", "Guard-aware", "clean_whole_guard"),
        ("Local slice", "Generic", "clean_slice_generic"),
        ("Local slice", "Guard-aware", "clean_slice_guard"),
    ]
    lines = [
        "% generated from clean same-day fixed-round 2x2 summary",
        "\\begin{table}[t]",
        "\\centering",
        "\\caption{Clean same-day, fixed-round 2$\\times$2 ablation on the 66 paired D1 variants: one cache-disabled repeat per cell, one LLM round in every cell, identical model, prompts, and schema within each schema arm, run in two invocations on the same day after a host interruption (59 + 205 tasks). F1 is end-to-end (abstention as no alert); MCC is abstention-as-incorrect; coverage and abstention are shares; reasoning tokens are the per-cell total. A single repeat cannot estimate run-to-run variance; the three-repeat mixed-batch table (Appendix) shows the same ordering.}",
        "\\label{tab:factorial-clean}",
        "\\footnotesize",
        "\\setlength{\\tabcolsep}{2.2pt}",
        "\\begin{tabular}{@{}llrrrrr@{}}",
        "\\toprule",
        "\\textbf{Context} & \\textbf{Schema} & \\textbf{F1} & \\textbf{MCC} & \\textbf{Cov.} & \\textbf{Abst.} & \\textbf{Reason.}\\\\",
        "\\midrule",
    ]
    for context, schema, method in order:
        r = by[method]
        lines.append(
            f"{context} & {schema} & {float(r['f1']):.3f} & "
            f"{float(r['mcc_ai']):.3f} & {float(r['coverage']):.3f} & "
            f"{float(r['abstention_rate']):.3f} & "
            f"{float(r['reasoning_tokens']) / 1000.0:.1f}k\\\\")
    lines += ["\\bottomrule", "\\end{tabular}", "\\end{table}"]
    return lines


def _table_coverage(root: Path) -> list[str]:
    rows = list(csv.DictReader(
        (root / "results" / "coverage_common_definite.csv").open(encoding="utf-8")))
    lines = [
        "% generated from analysis/coverage/common_definite.csv",
        "\\begin{table}[t]",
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
    second = json.loads((results / "second_reasoning_summary.json").read_text(encoding="utf-8"))
    d4_summary = json.loads((results / "d4_summary.json").read_text(encoding="utf-8"))
    d5_ds_summary = json.loads((results / "d5_deepseek_summary.json").read_text(encoding="utf-8"))
    d5_qw_summary = json.loads((results / "d5_qwen_summary.json").read_text(encoding="utf-8"))
    qwen_d1_path = results / "qwen_d1_summary.json"
    qwen_d1 = json.loads(qwen_d1_path.read_text(encoding="utf-8")) if qwen_d1_path.is_file() else None
    df_path = results / "dataflow_slice_summary.json"
    df = json.loads(df_path.read_text(encoding="utf-8")) if df_path.is_file() else None
    cost_caption_extra = ""
    if df:
        df_executed = int(df.get("raw_rows", 0))
        df_table_rows = 0
        for ds_key, n_key, methods_key in (
                ("d1", 66, ("whole_file_generic", "local_slice_generic",
                            "local_slice_guard", "dataflow_slice_generic",
                            "dataflow_slice_guard")),
                ("d2", 36, ("whole_file_generic", "local_slice_generic",
                            "local_slice_guard", "dataflow_slice_generic",
                            "dataflow_slice_guard")),
                ("d4", 18, ("whole_file_generic", "whole_file_with_context",
                            "local_slice_generic", "local_slice_guard",
                            "dataflow_slice_generic", "dataflow_slice_guard"))):
            for method_key in methods_key:
                item = df.get("aggregate", {}).get(f"{ds_key}|{method_key}")
                if item:
                    df_table_rows += n_key * len(item.get("repeats", []))
        df_dupes = df_table_rows - df_executed
        cost_caption_extra = (
            f" D1 slice arms run on 64 unique locations for 66 attributed variants, so "
            f"{df_executed:,} executed rows equal the {df_table_rows:,} N$\\times$repeats "
            f"total minus {df_dupes} duplicate-variant evaluations."
        )
    qwen_d1_note = ""
    if qwen_d1 and "whole_file_generic_high" in qwen_d1.get("methods", {}):
        qwen_d1_note = " Qwen-on D1 rows are the three-repeat D1 check."
    lines = [
        "% generated from analysis/repeatability, analysis/repeatability_d2, analysis/e5_d2_cross_model",
        "\\begin{table}[t]",
        "\\centering",
        "\\caption{Measured accounting by model and dataset (cache disabled). Calls, tokens, and task seconds are totals across the reported repeats; task seconds is cumulative worker/sequential time, not wall-clock time. Qwen-off D2 (reasoning disabled) and Qwen-on (reasoning high, OpenRouter) ran on different endpoints, so their task-second columns reflect different endpoint latency and throttling and are not comparable across rows. Qwen-off D2 is one clean run per arm (0/72 residual errors; no reasoning field returned, n/a not zero; Section~4.2 and Table~\\ref{tab:e5}); Qwen-on rows aggregate three cache-disabled repeats per arm (D1 two arms, D2 two arms, D4 four arms, D5 two arms). DeepSeek direct-API D1, D2, and D4 show three completed repeats (D4 four arms); DeepSeek D5-OR rows use OpenRouter (two arms, three repeats); rows marked ``(m)'' are from the separate matched fresh OpenRouter batch (Section~4.2, Table~\\ref{tab:matched}) and show their repeat count in Rep.\\ column." + cost_caption_extra + qwen_d1_note + " Static scans take 7.0--7.4\\,s on D1 and 4.6--5.6\\,s on D2 and spend zero model tokens.}",
        "\\label{tab:cost}",
        "\\scriptsize",
        "\\setlength{\\tabcolsep}{2.2pt}",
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
            f"Qwen-off D2 (36) & {label} & 1 & {q['calls']:,} & {q['tokens_in']:,} & "
            f"{q['tokens_out']:,} & n/a & {q['seconds_sum']:,.1f}\\\\")
    if qwen_d1 and "whole_file_generic_high" in qwen_d1.get("methods", {}):
        for method, label in (("whole_file_generic_high", "Whole-file"),
                              ("guard_aware_high", "Guard-aware")):
            q = qwen_d1["methods"][method]
            c = q["cost"]
            lines.append(
                f"Qwen-on D1 (66) & Qwen {label.lower()} & {len(q['repeats'])} & "
                f"{c['calls']:,.0f} & {c['tokens_in']:,.0f} & {c['tokens_out']:,.0f} & "
                f"{c['reasoning_tokens']:,.0f} & {c['seconds_sum']:,.1f}\\\\")
    for method, label in (("whole_file_generic_high", "Whole-file"),
                          ("guard_aware_high", "Guard-aware")):
        q = second["d2"][method]["cost"]
        lines.append(
            f"Qwen-on D2 (36) & {label} & {second['repeats']} & {q['calls']:,} & {q['tokens_in']:,} & "
            f"{q['tokens_out']:,} & {q['reasoning_tokens']:,} & {q['seconds_sum']:,.1f}\\\\")
    for method, label in (("whole_file_generic", "Whole-file"),
                          ("whole_file_with_context", "Whole-file+help"),
                          ("guard_no_context", "Guard-aware"),
                          ("guard_with_context", "Guard-aware+help")):
        d = d4_summary["methods"][method]
        lines.append(
            f"DeepSeek D4 (18) & {label} & 3 & {d['calls']:,} & {d['tokens_in']:,} & "
            f"{d['tokens_out']:,} & {d['reasoning_tokens']:,} & {d['seconds_sum']:,.1f}\\\\")
    for method, label in (("whole_file_generic", "Whole-file"),
                          ("whole_file_with_context", "Whole-file+help"),
                          ("guard_no_context", "Guard-aware"),
                          ("guard_with_context", "Guard-aware+help")):
        q = second["d4"][method]["cost"]
        lines.append(
            f"Qwen-on D4 (18) & {label} & {second['repeats']} & {q['calls']:,} & {q['tokens_in']:,} & "
            f"{q['tokens_out']:,} & {q['reasoning_tokens']:,} & {q['seconds_sum']:,.1f}\\\\")
    for model_data, summary in (("DeepSeek D5-OR (24)", d5_ds_summary),
                                ("Qwen-on D5 (24)", d5_qw_summary)):
        for method, label in (("whole_file_generic_high", "Whole-file"),
                              ("guard_aware_high", "Guard-aware")):
            d = summary["methods"][method]
            lines.append(
                f"{model_data} & {label} & 3 & {d['calls']:,} & {d['tokens_in']:,} & "
                f"{d['tokens_out']:,} & {d['reasoning_tokens']:,} & {d['seconds_sum']:,.1f}\\\\")
    if df:
        matched_rows = [
            ("d1", "whole_file_generic", "D1 (66)", "Whole-file"),
            ("d1", "local_slice_generic", "D1 (66)", "Local-window generic"),
            ("d1", "local_slice_guard", "D1 (66)", "Local-window guard"),
            ("d1", "dataflow_slice_generic", "D1 (66)", "Dataflow+generic"),
            ("d1", "dataflow_slice_guard", "D1 (66)", "Dataflow+guard"),
            ("d2", "whole_file_generic", "D2 (36)", "Whole-file"),
            ("d2", "local_slice_generic", "D2 (36)", "Local-window generic"),
            ("d2", "local_slice_guard", "D2 (36)", "Local-window guard"),
            ("d2", "dataflow_slice_generic", "D2 (36)", "Dataflow+generic"),
            ("d2", "dataflow_slice_guard", "D2 (36)", "Dataflow+guard"),
            ("d4", "whole_file_generic", "D4 (18)", "Whole-file route"),
            ("d4", "whole_file_with_context", "D4 (18)", "Whole-file+help"),
            ("d4", "local_slice_generic", "D4 (18)", "Local-window generic+help"),
            ("d4", "local_slice_guard", "D4 (18)", "Local-window guard+help"),
            ("d4", "dataflow_slice_generic", "D4 (18)", "Dataflow+generic"),
            ("d4", "dataflow_slice_guard", "D4 (18)", "Dataflow+guard"),
        ]
        for ds, method, model_data, label in matched_rows:
            agg = df.get("aggregate", {}).get(f"{ds}|{method}")
            if not agg:
                continue
            me = agg["mean"]
            reps = len(agg.get("repeats", []))
            lines.append(
                f"OpenRouter {model_data} & {label} (m) & {reps} & "
                f"{me['calls'] * reps:,.0f} & {me['tokens_in'] * reps:,.0f} & "
                f"{me['tokens_out'] * reps:,.0f} & "
                f"{me['reasoning_tokens'] * reps:,.0f} & "
                f"{me['seconds_sum'] * reps:,.1f}\\\\")
    lines += ["\\bottomrule", "\\end{tabular}", "\\end{table}"]
    return lines


def _d4_row(raw: dict) -> dict:
    keys = ("tp", "fp", "fn", "tn", "definite_tp", "definite_fp",
            "definite_fn", "definite_tn", "abstain_vuln", "abstain_safe",
            "precision", "recall", "f1", "precision_ai", "recall_ai",
            "f1_ai", "mcc_ai", "balanced_accuracy_ai", "specificity_ai",
            "coverage", "abstention_rate")
    out = {}
    for key in keys:
        value = raw.get(key, "")
        out[key] = None if value in ("", "n/a", None) else float(value)
    out["n"] = int(raw["n"])
    return out


def _table_d4(root: Path) -> list[str]:
    rows = list(csv.DictReader(
        (root / "results" / "d4_metrics.csv").open(encoding="utf-8")))
    by_label = {r["method"]: _d4_row(r) for r in rows}
    # Recompute LLM-arm means from per-repeat status rows so rounding is done
    # once, at display precision (avoids 0.1805 -> 0.180 double-rounding).
    repeat_status = root / "results" / "d4_repeat_status.csv"
    if repeat_status.is_file():
        rs_rows = list(csv.DictReader(repeat_status.open(encoding="utf-8")))
        direct_map = {
            "Whole-file generic LLM (route file only)": "whole_file_generic",
            "Whole-file generic LLM (+ imported helpers)": "whole_file_with_context",
            "LLM guard-aware (no imports)": "guard_no_context",
            "LLM guard-aware (+ imported helpers)": "guard_with_context",
        }
        for label_key, summary_key in direct_map.items():
            sub = [r for r in rs_rows if r.get("method") == summary_key]
            if sub and label_key in by_label:
                exact, _ = _mean_status_metrics(sub, "status")
                if exact:
                    by_label[label_key].update(exact)
    labels = [
        ("Always-positive", "Always-pos."),
        ("Semgrep upstream", "Semgrep upstream"),
        ("Custom static inventory", "Custom inventory"),
        ("Custom taint analysis", "Custom taint"),
        ("CodeQL (Python)", "CodeQL (Py)"),
        ("CodeQL (JS, out-of-box)", "CodeQL (JS box)"),
        ("CodeQL (JS, custom model)", "CodeQL (JS custom)"),
        ("Psalm 7.51.1 (PHP)", "Psalm (PHP)"),
        ("Whole-file generic LLM (route file only)", "Whole-file route-only"),
        ("Whole-file generic LLM (+ imported helpers)", "Whole-file + helpers"),
        ("LLM guard-aware (no imports)", "Guard-aware no imports"),
        ("LLM guard-aware (+ imported helpers)", "Guard-aware + helpers"),
    ]
    lines = [
        "% D4 multi-file held-out tier (18 variants; three direct-API repeats per LLM arm; static baselines)",
        "\\begin{table}[t]",
        "\\centering",
        "\\caption{External-validity multi-file tier D4 (18 variants: 12 vulnerable, 6 safe; three three-file apps). Static tools receive all three files per app (N=6 for CodeQL Python/JS and Psalm subsets; N=18 otherwise). DeepSeek direct-API arms are three repeats (216 evaluation rows from 266 API calls, zero residual errors; mean of per-repeat metrics, counts are per-repeat means); matched fresh OpenRouter rows (label gives repeats; helper context full for whole-file+helpers and auto-sliced for dataflow rows) come from the separate batch and are not merged with direct-API rows. Qwen-on rows are a second reasoning-enabled model (\\texttt{qwen/qwen4-35b-a3b} via OpenRouter, effort high) with three cache-disabled repeats per arm (mean over repeats; 216 evaluations). Context pairs hold model, prompt schema, and rounds fixed; only imported helper attachment differs. Count columns are definite counts; conventions as in Section~4.3.}",
        "\\label{tab:d4}",
        "\\scriptsize",
        "\\setlength{\\tabcolsep}{1.6pt}",
        "\\begin{tabular}{@{}lrrrrrrr@{}}",
        "\\toprule",
        _HEADER_9,
        "\\midrule",
    ]
    for key, label in labels:
        m = by_label[key]
        lines.append(_row_latex(label, m["n"], m))
    for method, label in (
            ("whole_file_with_context", "Whole-file + helpers, matched"),
            ("dataflow_slice_generic", "Dataflow + generic"),
            ("dataflow_slice_guard", "Dataflow + guard")):
        item = _dataflow_row(root, "d4", method)
        if item:
            m, reps = item
            lines.append(_row_latex(_dataflow_label(label, reps), 18, m))
    second = json.loads((root / "results" / "second_reasoning_summary.json").read_text(encoding="utf-8"))
    qwen_rows = [
        ("whole_file_generic", "Qwen-on whole-file route"),
        ("whole_file_with_context", "Qwen-on whole-file+help"),
        ("guard_no_context", "Qwen-on guard-aware"),
        ("guard_with_context", "Qwen-on guard-aware+help"),
    ]
    lines.append("\\midrule")
    for method, label in qwen_rows:
        m = second["d4"][method]["metrics"]
        lines.append(_row_latex(label, int(round(m["n"])), m))
    lines += ["\\bottomrule", "\\end{tabular}", "\\end{table}"]
    return lines


def _table_d5(root: Path) -> list[str]:
    rows = list(csv.DictReader(
        (root / "results" / "d5_metrics.csv").open(encoding="utf-8")))
    by_label = {r["method"]: _d4_row(r) for r in rows}
    labels = [
        ("Always-positive", "Always-pos."),
        ("Semgrep upstream", "Semgrep upstream"),
        ("Custom static inventory", "Custom inventory"),
        ("Custom taint analysis", "Custom taint"),
        ("CodeQL (Python)", "CodeQL (Py)"),
        ("CodeQL (JS, out-of-box)", "CodeQL (JS box)"),
        ("CodeQL (JS, custom model)", "CodeQL (JS custom)"),
        ("Psalm 7.51.1 (PHP)", "Psalm (PHP)"),
        ("Whole-file generic (mean 3)", "Whole-file (mean 3)"),
        ("Guard-aware (mean 3)", "Guard-aware (mean 3)"),
        ("Qwen-on whole-file (mean 3)", "Qwen-on whole-file"),
        ("Qwen-on guard-aware (mean 3)", "Qwen-on guard-aware"),
    ]
    lines = [
        "% D5 post-hoc single-file replication tier (24 variants; three repeats per LLM arm; static baselines)",
        "\\begin{table}[t]",
        "\\centering",
        "\\caption{Post-hoc single-file replication tier D5 (24 variants: 15 vulnerable, 9 safe; three new app files; eight guard/flow templates S0--S7 mirroring earlier mechanisms; shares D2 scaffolding; hashed after scoring, not pre-registered). Static baselines receive one file per app (N=8 for CodeQL Python/JS, including a custom router source model, and Psalm PHP; N=24 otherwise). DeepSeek V4.1 Flash rows (OpenRouter) are three cache-disabled repeats (72 evaluations per arm; 144 per model; mean of per-repeat metrics, counts are per-repeat means); Qwen-on rows are three cache-disabled repeats per arm (\\texttt{qwen/qwen4-35b-a3b}, effort high). Custom inventory equals always-positive on D5 (candidate-generation only). Count columns are definite counts; conventions as in Section~4.3.}",
        "\\label{tab:d5}",
        "\\scriptsize",
        "\\setlength{\\tabcolsep}{1.6pt}",
        "\\begin{tabular}{@{}lrrrrrrr@{}}",
        "\\toprule",
        _HEADER_9,
        "\\midrule",
    ]
    for key, label in labels:
        m = by_label[key]
        lines.append(_row_latex(label, m["n"], m))
    lines += ["\\bottomrule", "\\end{tabular}", "\\end{table}"]
    return lines


def _table_matched(root: Path) -> list[str]:
    data = json.loads((root / "results" / "dataflow_slice_summary.json").read_text(encoding="utf-8"))
    agg = data.get("aggregate", {})
    rep_counts = sorted({len(v.get("repeats", [])) for v in agg.values() if v})
    uniform_reps = rep_counts[0] if len(rep_counts) == 1 else None
    executed_rows = int(data.get("raw_rows", 0))
    table_rows = 0
    for ds, n, methods in (
            ("d1", 66, ("whole_file_generic", "local_slice_generic",
                        "local_slice_guard", "dataflow_slice_generic",
                        "dataflow_slice_guard")),
            ("d2", 36, ("whole_file_generic", "local_slice_generic",
                        "local_slice_guard", "dataflow_slice_generic",
                        "dataflow_slice_guard")),
            ("d4", 18, ("whole_file_generic", "whole_file_with_context",
                        "local_slice_generic", "local_slice_guard",
                        "dataflow_slice_generic", "dataflow_slice_guard"))):
        for method in methods:
            item = agg.get(f"{ds}|{method}")
            if item:
                table_rows += n * len(item.get("repeats", []))
    duplicate_rows = table_rows - executed_rows
    rep_text = (f"All rows average {uniform_reps} cache-disabled repeats per arm."
                if uniform_reps and uniform_reps > 1 else
                "Unmarked rows are single repeats; rows marked mean~$k$ average "
                "$k$ cache-disabled repeats of that arm.")
    rows = []
    for label, ds, methods in (
            ("D1", "d1", ("whole_file_generic", "local_slice_generic",
                          "local_slice_guard", "dataflow_slice_generic",
                          "dataflow_slice_guard")),
            ("D2", "d2", ("whole_file_generic", "local_slice_generic",
                          "local_slice_guard", "dataflow_slice_generic",
                          "dataflow_slice_guard")),
            ("D4", "d4", ("whole_file_generic", "whole_file_with_context",
                          "local_slice_generic", "local_slice_guard",
                          "dataflow_slice_generic", "dataflow_slice_guard"))):
        n = {"D1": 66, "D2": 36, "D4": 18}[label]
        if rows:
            rows.append("\\midrule")
        rows.append(f"\\multicolumn{{8}}{{@{{}}l}}{{\\emph{{{label}}}}}\\\\")
        for method in methods:
            item = agg.get(f"{ds}|{method}")
            if not item:
                continue
            m = dict(item["mean"])
            reps = len(item.get("repeats", []))
            exact = _exact_dataflow_mean(root, ds, method)
            if exact is not None:
                exact_mean, exact_repeats = exact
                if len(exact_repeats) == reps:
                    m.update(exact_mean)
            n_label = n
            name = {
                "whole_file_generic": "whole file, generic",
                "whole_file_with_context": "whole file + helpers, generic",
                "local_slice_generic": "local-window slice, generic",
                "local_slice_guard": "local-window slice, guard-aware",
                "dataflow_slice_generic": "dataflow slice, generic",
                "dataflow_slice_guard": "dataflow slice, guard-aware",
            }[method]
            if label == "D4":
                name = {
                    "whole_file_generic": "whole file, generic (route-only)",
                    "whole_file_with_context": "whole file + helpers, generic (full helpers)",
                    "local_slice_generic": "local-window slice, generic (+ full helpers)",
                    "local_slice_guard": "local-window slice, guard-aware (+ full helpers)",
                    "dataflow_slice_generic": "dataflow slice, generic (auto helpers)",
                    "dataflow_slice_guard": "dataflow slice, guard-aware (auto helpers)",
                }[method]
            if reps > 1 and uniform_reps is None:
                name += f" (mean {reps})"
            rows.append(_row_latex(name, n_label, m))
    lines = [
        "% generated from results/dataflow_slice_summary.json",
        "\\begin{table}[t]",
        "\\centering",
        "\\caption{Matched fresh OpenRouter DeepSeek V4.1 Flash batch (cache disabled, temperature 0, high effort). All arms within a tier use the same endpoint/model configuration across three repeats, prompt schema, and candidate set; D4 helper rows attach helper context (full or auto-sliced). " + rep_text + f" On D4, whole-file generic is route-only, local-window rows attach full helpers, and dataflow rows use auto-sliced helpers. D1 slice arms run on 64 unique locations for 66 attributed variants, so {executed_rows:,} executed rows equal the {table_rows:,} N$\\times$repeats total minus {duplicate_rows} duplicate-variant evaluations. Count columns are per-repeat means, F1 is the mean of per-repeat F1, and paired exact McNemar tests for selected pairs are in Table~\\ref{{tab:pairstats}}.}}",
        "\\label{tab:matched}",
        "\\scriptsize",
        "\\setlength{\\tabcolsep}{1.6pt}",
        "\\begin{tabular}{@{}lrrrrrrr@{}}",
        "\\toprule",
        _HEADER_9,
        "\\midrule",
        *rows,
        "\\bottomrule",
        "\\end{tabular}",
        "\\end{table}",
    ]
    return lines


def _table_pairstats(root: Path) -> list[str]:
    data = json.loads((root / "results" / "dataflow_slice_summary.json").read_text(encoding="utf-8"))
    tests = data.get("paired_tests", {})
    pairs = [
        ("D1", "local_slice_guard", "dataflow_slice_guard"),
        ("D2", "local_slice_guard", "dataflow_slice_guard"),
        ("D4", "local_slice_guard", "dataflow_slice_guard"),
        ("D1", "whole_file_generic", "dataflow_slice_guard"),
        ("D2", "whole_file_generic", "dataflow_slice_guard"),
        ("D4", "whole_file_generic", "dataflow_slice_guard"),
        ("D4", "whole_file_with_context", "dataflow_slice_guard"),
        ("D1", "local_slice_generic", "dataflow_slice_generic"),
        ("D2", "local_slice_generic", "dataflow_slice_generic"),
        ("D4", "local_slice_generic", "dataflow_slice_generic"),
        ("D4", "whole_file_with_context", "local_slice_guard"),
    ]
    short = {
        "whole_file_generic": "whole file",
        "whole_file_with_context": "whole file+help",
        "local_slice_generic": "local gen.",
        "local_slice_guard": "local guard",
        "dataflow_slice_generic": "dataflow gen.",
        "dataflow_slice_guard": "dataflow guard",
    }
    lines = [
        "% generated from results/dataflow_slice_summary.json paired_tests",
        "\\begin{table}[t]",
        "\\centering",
        "\\caption{Exact two-sided McNemar tests on matched-batch predictions (definite correctness only; abstentions count as incorrect). A/B gives the number of cases correct only under A and only under B; p is the exact two-sided test; n is the discordant count. ``Modal variant'' uses the majority verdict across all repeats on the 66/36/18 variant set; ``repeat-1 location'' uses the 64/36/18 flagged-location set on repeat 1 (D1 has two locations that each carry two vulnerable variants, so variant- and location-level discordances differ). D4 whole file is route-only; local-window rows attach full helpers; dataflow guard attaches auto-sliced helpers. These descriptive tests condition on these small labs and treat cross-language template replicas as independent; template-clustered sign tests are reported in Section~5.2 (D1 0 vs.\\ 4, p=0.125; D4 whole-file vs.\\ dataflow 0 vs.\\ 5, p=0.0625; results in \\texttt{template\\_level\\_stats.json}; package copy \\texttt{results/template\\_level\\_stats.json}, repository source \\texttt{analysis/template\\_level\\_stats.json}).}",
        "\\label{tab:pairstats}",
        "\\scriptsize",
        "\\setlength{\\tabcolsep}{1.6pt}",
        "\\begin{tabular}{@{}llrrrrrr@{}}",
        "\\toprule",
        "\\textbf{Tier} & \\textbf{A vs.\\ B} & \\multicolumn{3}{c}{\\textbf{Modal variant}} & \\multicolumn{3}{c}{\\textbf{Repeat-1 location}}\\\\",
        "\\cmidrule(lr){3-5}\\cmidrule(lr){6-8}",
        " & & \\textbf{A/B} & \\textbf{p} & \\textbf{n} & \\textbf{A/B} & \\textbf{p} & \\textbf{n}\\\\",
        "\\midrule",
    ]
    for tier, a, b in pairs:
        t = tests.get(f"{tier.lower()}|{a}_vs_{b}")
        if not t:
            continue
        modal = t.get("modal", t)
        loc = t.get("location_level", {})
        lines.append(
            f"{tier} & {short[a]} vs.\\ {short[b]} & "
            f"{modal.get('a_only_correct', 0)}/{modal.get('b_only_correct', 0)} & "
            f"{modal.get('exact_mcnemar_two_sided_p', 1.0):.3f} & "
            f"{modal.get('discordant_n', 0)} & "
            f"{loc.get('a_only_correct', 0)}/{loc.get('b_only_correct', 0)} & "
            f"{loc.get('exact_mcnemar_two_sided_p', 1.0):.3f} & "
            f"{loc.get('discordant_n', 0)}\\\\")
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
        "\\begin{table}[t]",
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
        f"\\texttt{{G2}} & \\texttt{{py-007}}/\\texttt{{017}} & Python \\texttt{{requests}} vs.\\ \\texttt{{httpx}}: \\texttt{{httpx}} adds \\texttt{{B27}} (UTS-46 dots) but drops \\texttt{{B13}} and \\texttt{{B19}}, net 13 vs.\\ 14 & {n('py-007')}/{n('py-017')}\\\\",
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
        "factorial_clean.tex": _table_factorial_clean,
        "coverage_common.tex": _table_coverage,
        "cost_summary.tex": _table_cost,
        "d4_multifile.tex": _table_d4,
        "d5_independent.tex": _table_d5,
        "matched_batch.tex": _table_matched,
        "paired_tests.tex": _table_pairstats,
        "runtime_divergence.tex": _table_runtime,
    }
    for name, builder in builders.items():
        _write(out / name, builder(root))
    print(f"fresh tables regenerated under {out} ({len(builders)} files)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
