#!/usr/bin/env python3
"""Build the D5 metrics CSV, repeatability CSV, and report from saved artifacts."""
from __future__ import annotations

import csv
import json
import math
import shutil
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
STATIC = HERE / "d5_static_metrics.json"
DS = HERE.parent / "d5_deepseek_openrouter"
QW = HERE.parent / "d5_qwen_openrouter"
METRICS = HERE / "d5_metrics.csv"
REPEAT = HERE / "d5_repeatability.csv"
REPORT = HERE / "d5_report.md"

COLUMNS = [
    "method", "kind", "subset_n", "n", "repeats", "tp", "fp", "fn", "tn",
    "definite_tp", "definite_fp", "definite_fn", "definite_tn",
    "abstain_vuln", "abstain_safe", "precision", "recall", "f1",
    "precision_ai", "recall_ai", "f1_ai", "mcc_ai", "balanced_accuracy_ai",
    "specificity_ai", "coverage", "abstention_rate",
]
STATIC_KEYS = [
    ("always_positive", "Always-positive"),
    ("semgrep_upstream", "Semgrep upstream"),
    ("custom_inventory", "Custom static inventory"),
    ("custom_taint", "Custom taint analysis"),
    ("codeql_python", "CodeQL (Python)"),
    ("codeql_js", "CodeQL (JS, out-of-box)"),
    ("codeql_js_custom", "CodeQL (JS, custom model)"),
    ("psalm_php", "Psalm 7.51.1 (PHP)"),
]
LLM_KEYS = [
    ("whole_file_generic_high", "Whole-file generic (mean 3)"),
    ("guard_aware_high", "Guard-aware (mean 3)"),
]


def _fmt(value):
    if value is None:
        return ""
    if isinstance(value, float):
        if math.isnan(value):
            return ""
        return f"{value:.4f}"
    return value


def _static_row(key: str, label: str, raw: dict) -> dict:
    m = {
        "method": label, "kind": "static", "subset_n": raw["subset"], "n": raw["n"],
        "repeats": 1,
        "tp": raw["tp"], "fp": raw["fp"], "fn": raw["fn"], "tn": raw["tn"],
        "definite_tp": raw["tp"], "definite_fp": raw["fp"],
        "definite_fn": raw["fn"], "definite_tn": raw["tn"],
        "abstain_vuln": 0, "abstain_safe": 0,
        "precision": raw["precision"], "recall": raw["recall"], "f1": raw["f1"],
        "precision_ai": raw["precision"], "recall_ai": raw["recall"],
        "f1_ai": raw["f1"], "mcc_ai": raw["mcc"],
        "balanced_accuracy_ai": raw["balanced_accuracy"],
        "specificity_ai": raw["specificity"],
        "coverage": raw.get("coverage", 1.0),
        "abstention_rate": raw.get("abstention_rate", 0.0),
    }
    return m


def _llm_row(label: str, summary: dict, method: str) -> dict:
    mean = summary["methods"][method]["mean"]
    m = {
        "method": label, "kind": "llm", "subset_n": mean.get("n", 24),
        "n": mean.get("n", 24), "repeats": mean.get("repeats", 3),
    }
    for field in ("tp", "fp", "fn", "tn", "definite_tp", "definite_fp",
                  "definite_fn", "definite_tn", "abstain_vuln", "abstain_safe",
                  "precision", "recall", "f1", "precision_ai", "recall_ai",
                  "f1_ai", "mcc_ai", "balanced_accuracy_ai", "specificity_ai",
                  "coverage", "abstention_rate"):
        m[field] = mean.get(field)
    return m


def _write_csv(path: Path, rows: list[dict]) -> None:
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=COLUMNS)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: _fmt(row.get(k)) for k in COLUMNS})


def main() -> int:
    static = json.loads(STATIC.read_text(encoding="utf-8"))
    ds = json.loads((DS / "summary.json").read_text(encoding="utf-8"))
    qw = json.loads((QW / "summary.json").read_text(encoding="utf-8"))
    rows = [_static_row(k, label, static[k]) for k, label in STATIC_KEYS]
    rows += [_llm_row(label, ds, key) for key, label in LLM_KEYS]
    rows += [
        _llm_row("Qwen-on whole-file (mean 3)", qw, "whole_file_generic_high"),
        _llm_row("Qwen-on guard-aware (mean 3)", qw, "guard_aware_high"),
    ]
    _write_csv(METRICS, rows)

    # Repeatability rows from the two three-repeat summaries.
    rep_rows = []
    for model, summary in (("deepseek", ds), ("qwen", qw)):
        for method, method_label in (
                ("whole_file_generic_high", "whole-file"),
                ("guard_aware_high", "guard-aware")):
            data = summary["methods"][method]
            for rep, sc in sorted(data["all_repeats"].items(), key=lambda kv: int(kv[0])):
                rep_rows.append({
                    "model": model, "method": method_label, "repeat": rep,
                    "f1": round(sc["f1"], 4), "f1_ai": round(sc["f1_ai"], 4),
                    "tp": sc.get("tp"), "fp": sc.get("fp"),
                    "fn": sc.get("fn"), "tn": sc.get("tn"),
                    "abstain": sc.get("abstain"),
                    "coverage": round(sc.get("coverage", 0.0), 4),
                })
    with REPEAT.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(rep_rows[0].keys()))
        writer.writeheader()
        writer.writerows(rep_rows)

    # Canonical de-identified prediction CSVs.
    shutil.copyfile(QW / "d5_predictions.csv", HERE / "d5_qwen_predictions.csv")
    shutil.copyfile(DS / "d5_predictions.csv", HERE / "d5_deepseek_predictions.csv")

    probe = json.loads((REPO / "results" / "heldout" / "d5" / "probe.json").read_text(encoding="utf-8"))
    corpus = probe.get("corpus", {})
    overlap = json.loads((HERE / "d5_overlap.json").read_text(encoding="utf-8"))
    lines = [
        "# D5 independent single-file held-out tier", "",
        f"Probe ok={probe.get('ok')} variants={corpus.get('variants')} "
        f"vulnerable={corpus.get('vulnerable')} safe={corpus.get('safe')} "
        f"with_line_span={corpus.get('with_line_span')}.",
        f"DeepSeek rows={ds.get('successful_rows')} errors={ds.get('error_attempts')} "
        f"residual={len(ds.get('residual_errors', {}))}; "
        f"Qwen rows={qw.get('successful_rows')} errors={qw.get('error_attempts')} "
        f"residual={len(qw.get('residual_errors', {}))}.",
        "",
        "## Static baselines", "",
    ]
    for row in rows[:len(STATIC_KEYS)]:
        lines.append(
            f"- {row['method']} (N={row['subset_n']}): TP={row['tp']} FP={row['fp']} "
            f"FN={row['fn']} TN={row['tn']} P={_fmt(row['precision'])} "
            f"R={_fmt(row['recall'])} F1={_fmt(row['f1'])} MCC={_fmt(row['mcc_ai'])}"
        )
    lines += ["", "## LLM arms (three cache-disabled repeats per arm)", ""]
    for row in rows[len(STATIC_KEYS):]:
        lines.append(
            f"- {row['method']}: definite TP={_fmt(row['definite_tp'])} "
            f"FP={_fmt(row['definite_fp'])} FN={_fmt(row['definite_fn'])} "
            f"TN={_fmt(row['definite_tn'])} abstain V/S={_fmt(row['abstain_vuln'])}/"
            f"{_fmt(row['abstain_safe'])} F1={_fmt(row['f1'])} F1_ai={_fmt(row['f1_ai'])} "
            f"coverage={_fmt(row['coverage'])}"
        )
    for model, summary in (("DeepSeek V4.1 Flash", ds), ("Qwen4-35B-A3B", qw)):
        for method, label in (("whole_file_generic_high", "whole-file"),
                              ("guard_aware_high", "guard-aware")):
            data = summary["methods"][method]
            lines.append(
                f"- {model} {label}: per-repeat F1 "
                + "/".join(f"{sc['f1']:.3f}" for _, sc in sorted(
                    data['all_repeats'].items(), key=lambda kv: int(kv[0])))
                + f"; flips={data['flips']['verdict_flips']}/{data['flips']['variants']}; "
                f"calls={data['calls']} tokens_in={data['tokens_in']} "
                f"tokens_out={data['tokens_out']} reasoning_tokens={data['reasoning_tokens']} "
                f"seconds_sum={data['seconds_sum']}"
            )
    lines += ["", "## Overlap", "",
              "Identifier 5-token shingle containment of D5 route files vs earlier tiers:", ""]
    for lang, data in overlap.items():
        lines.append(
            f"- {lang}: shingles={data['shingles']} vs D1={data['vs_d1']:.4f} "
            f"vs D2={data['vs_d2']:.4f} vs D4={data['vs_d4']:.4f}"
        )
    lines += ["", "Sign conventions: F1 treats abstention as no alert; F1_ai treats "
              "every abstention as an error. Counts are per-repeat means for LLM rows."]
    REPORT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {METRICS}, {REPEAT}, {REPORT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
