#!/usr/bin/env python3
"""Assemble the committed D4 summaries from the direct-API LLM run and the
static baselines (Semgrep upstream, inventory, taint, CodeQL, Psalm).

Reads:
  analysis/d4_multifile/summary.json
  analysis/heldout/d4_static_metrics.json
  results/heldout/d4/llm-raw.jsonl

Writes:
  analysis/heldout/d4_metrics.csv
  analysis/heldout/d4_predictions.csv
  analysis/heldout/d4_repeatability.csv
  analysis/heldout/d4_report.md
"""
from __future__ import annotations

import csv
import json
import math
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
D4_DIR = HERE / "d4_multifile"
LLM_RAW = REPO / "results" / "heldout" / "d4" / "llm-raw.jsonl"
OUT_DIR = HERE / "heldout"
SUMMARY = D4_DIR / "summary.json"
STATIC = OUT_DIR / "d4_static_metrics.json"

STATIC_ROWS = [
    ("always_positive", "Always-positive"),
    ("semgrep_upstream", "Semgrep upstream"),
    ("custom_inventory", "Custom static inventory"),
    ("custom_taint", "Custom taint analysis"),
    ("codeql_python", "CodeQL (Python)"),
    ("codeql_js_out_of_box", "CodeQL (JS, out-of-box)"),
    ("codeql_js_custom", "CodeQL (JS, custom model)"),
    ("psalm_php", "Psalm 7.51.1 (PHP)"),
]
LLM_ROWS = [
    ("whole_file_generic", "Whole-file generic LLM (route file only)"),
    ("whole_file_with_context", "Whole-file generic LLM (+ imported helpers)"),
    ("guard_no_context", "LLM guard-aware (no imports)"),
    ("guard_with_context", "LLM guard-aware (+ imported helpers)"),
]
METRIC_FIELDS = [
    "method", "kind", "subset_n", "n", "repeats",
    "tp", "fp", "fn", "tn",
    "definite_tp", "definite_fp", "definite_fn", "definite_tn",
    "abstain_vuln", "abstain_safe",
    "precision", "recall", "f1",
    "precision_ai", "recall_ai", "f1_ai",
    "mcc_ai", "balanced_accuracy_ai", "specificity_ai",
    "coverage", "abstention_rate",
]


def _mcc(tp: int, fp: int, fn: int, tn: int) -> float:
    denom = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    return (tp * tn - fp * fn) / denom if denom else 0.0


def static_record(key: str, label: str, data: dict) -> dict:
    tp, fp, fn, tn = (int(data[k]) for k in ("tp", "fp", "fn", "tn"))
    prec = data.get("precision")
    recall = float(data.get("recall", 0.0))
    f1 = float(data.get("f1", 0.0))
    return {
        "method": label, "kind": "static", "subset_n": int(data["subset"]),
        "n": int(data["n"]), "repeats": 1,
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "definite_tp": tp, "definite_fp": fp, "definite_fn": fn,
        "definite_tn": tn, "abstain_vuln": 0, "abstain_safe": 0,
        "precision": "" if prec is None else round(float(prec), 4),
        "recall": round(recall, 4), "f1": round(f1, 4),
        "precision_ai": "" if prec is None else round(float(prec), 4),
        "recall_ai": round(recall, 4), "f1_ai": round(f1, 4),
        "mcc_ai": round(float(data.get("mcc", 0.0)), 4),
        "balanced_accuracy_ai": round(float(data.get("balanced_accuracy", 0.0)), 4),
        "specificity_ai": round(float(data.get("specificity", 0.0)), 4),
        "coverage": 1.0, "abstention_rate": 0.0,
    }


def llm_record(key: str, label: str, method: dict) -> dict:
    m = method.get("mean") or {}
    if not m or int(m.get("repeats", 0)) != 3:
        raise SystemExit(f"{key}: expected 3 completed repeats, got {m.get('repeats')}")
    return {
        "method": label, "kind": "llm", "subset_n": 18,
        "n": int(m["n"]), "repeats": int(m["repeats"]),
        "tp": round(float(m["tp"]), 3), "fp": round(float(m["fp"]), 3),
        "fn": round(float(m["fn"]), 3), "tn": round(float(m["tn"]), 3),
        "definite_tp": round(float(m["definite_tp"]), 3),
        "definite_fp": round(float(m["definite_fp"]), 3),
        "definite_fn": round(float(m["definite_fn"]), 3),
        "definite_tn": round(float(m["definite_tn"]), 3),
        "abstain_vuln": round(float(m["abstain_vuln"]), 3),
        "abstain_safe": round(float(m["abstain_safe"]), 3),
        "precision": round(float(m["precision"]), 4),
        "recall": round(float(m["recall"]), 4),
        "f1": round(float(m["f1"]), 4),
        "precision_ai": round(float(m["precision_ai"]), 4),
        "recall_ai": round(float(m["recall_ai"]), 4),
        "f1_ai": round(float(m["f1_ai"]), 4),
        "mcc_ai": round(float(m["mcc_ai"]), 4),
        "balanced_accuracy_ai": round(float(m["balanced_accuracy_ai"]), 4),
        "specificity_ai": round(float(m["specificity_ai"]), 4),
        "coverage": round(float(m["coverage"]), 4),
        "abstention_rate": round(float(m["abstention_rate"]), 4),
    }


def modal_status(values: list[str]) -> str:
    counts = Counter(values)
    top = max(counts.values())
    winners = [k for k, c in counts.items() if c == top]
    if len(winners) == 1:
        return winners[0]
    # Deterministic tie break: safer status wins for paper predictions.
    for cand in ("safe", "needs_dynamic_test", "vulnerable"):
        if cand in winners:
            return cand
    return winners[0]


def main() -> int:
    summary = json.loads(SUMMARY.read_text(encoding="utf-8"))
    static = json.loads(STATIC.read_text(encoding="utf-8"))
    if summary.get("residual_errors"):
        raise SystemExit(f"D4 residual errors: {summary['residual_errors']}")
    expected_rows = 72 * 3
    if summary.get("successful_rows") != expected_rows:
        raise SystemExit(f"D4 successful rows {summary.get('successful_rows')}, "
                         f"expected {expected_rows} (4 arms x 18 variants x 3 repeats)")
    for key, _ in LLM_ROWS:
        method = summary["methods"].get(key)
        if not method:
            raise SystemExit(f"missing D4 method {key}")
        if method.get("repeats") != [1, 2, 3]:
            raise SystemExit(f"{key}: repeats {method.get('repeats')} != [1, 2, 3]")

    # Preserve explicit static order then explicit LLM order.
    ordered = [static_record(k, label, static[k]) for k, label in STATIC_ROWS]
    ordered += [llm_record(k, label, summary["methods"][k]) for k, label in LLM_ROWS]
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    with (OUT_DIR / "d4_metrics.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=METRIC_FIELDS)
        w.writeheader()
        w.writerows(ordered)

    # Per-repeat metrics for the four LLM arms.
    rep_rows = []
    for key, label in LLM_ROWS:
        all_rep = summary["methods"][key]["all_repeats"]
        for rep in ("1", "2", "3"):
            sc = all_rep.get(rep, {})
            if "tp" not in sc:
                raise SystemExit(f"{key} repeat {rep} incomplete: {sc}")
            rep_rows.append({
                "method": label, "repeat": rep, "n": sc["n"],
                "tp": sc["tp"], "fp": sc["fp"], "fn": sc["fn"], "tn": sc["tn"],
                "definite_tp": sc["definite_tp"],
                "definite_fp": sc["definite_fp"],
                "definite_fn": sc["definite_fn"],
                "definite_tn": sc["definite_tn"],
                "abstain_vuln": sc["abstain_vuln"],
                "abstain_safe": sc["abstain_safe"],
                "precision": sc["precision"], "recall": sc["recall"],
                "f1": sc["f1"], "f1_ai": sc["f1_ai"],
                "mcc_ai": sc["mcc_ai"],
                "balanced_accuracy_ai": sc["balanced_accuracy_ai"],
                "specificity_ai": sc["specificity_ai"],
                "coverage": sc["coverage"],
                "abstention_rate": sc["abstention_rate"],
            })
    with (OUT_DIR / "d4_repeatability.csv").open("w", newline="", encoding="utf-8") as fh:
        fields = ["method", "repeat", "n", "tp", "fp", "fn", "tn",
                  "definite_tp", "definite_fp", "definite_fn", "definite_tn",
                  "abstain_vuln", "abstain_safe", "precision", "recall", "f1",
                  "f1_ai", "mcc_ai", "balanced_accuracy_ai",
                  "specificity_ai", "coverage", "abstention_rate"]
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        w.writerows(rep_rows)

    # Per-variant predictions (modal status across the three repeats).
    raw = [json.loads(line) for line in LLM_RAW.read_text(encoding="utf-8").splitlines()
           if line.strip()]
    by_method: dict[str, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
    meta: dict[str, dict] = {}
    for rec in raw:
        if rec.get("error"):
            continue
        method = rec.get("method")
        if method not in dict(LLM_ROWS):
            continue
        variant = rec.get("variant")
        status = rec.get("verdict", "")
        status = status if status in ("vulnerable", "safe") else "needs_dynamic_test"
        by_method[method][variant].append(status)
        meta[variant] = {"label": rec["label"], "lang": rec["lang"], "app": rec["app"]}
    pred_rows = []
    for vid in sorted(meta):
        row = {"variant": vid, **meta[vid]}
        for key, _ in LLM_ROWS:
            row[key] = modal_status(by_method[key].get(vid, ["needs_dynamic_test"]))
        pred_rows.append(row)
    with (OUT_DIR / "d4_predictions.csv").open("w", newline="", encoding="utf-8") as fh:
        fields = ["variant", "label", "lang", "app"] + [k for k, _ in LLM_ROWS]
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        w.writerows(pred_rows)

    # Per-repeat status rows for all 4 x 18 x 3 evaluations (ignores error rows).
    repeat_rows = []
    for rec in raw:
        if rec.get("error"):
            continue
        method = rec.get("method")
        if method not in dict(LLM_ROWS):
            continue
        variant = rec.get("variant")
        status = rec.get("verdict", "")
        status = status if status in ("vulnerable", "safe") else "needs_dynamic_test"
        repeat_rows.append({
            "method": method, "repeat": int(rec.get("repeat", 1)),
            "variant": variant, "label": rec.get("label"),
            "status": status,
        })
    repeat_rows.sort(key=lambda r: (r["method"], r["repeat"], r["variant"]))
    if len(repeat_rows) != 216:
        raise SystemExit(f"expected 216 per-repeat status rows, got {len(repeat_rows)}")
    with (OUT_DIR / "d4_repeat_status.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["method", "repeat", "variant", "label", "status"])
        w.writeheader()
        w.writerows(repeat_rows)

    # Report.
    lines = [
        "# D4 multi-file held-out external-validity tier",
        "",
        "18 variants (12 vulnerable / 6 safe) across three three-file applications:",
        "`py_worker`, `node_router`, `php_dispatcher`. Each app has a route file with",
        "neutral helper calls and outbound sinks, plus imported policy and job-store",
        "helper modules containing the guards and storage logic.",
        "",
        "- dynamic-probe label mismatches: 0 (12 vulnerable, 6 safe)",
        "- inventory coverage: 18/18 variants (20 raw inventory candidates: 18 map to",
        "  variants; 2 are unrelated file reads in PHP helpers/dispatch)",
        "- identifiers are neutralized; helper modules are new, while route files share",
        "  generic dispatch boilerplate with D2 (5-token containment vs. D2: 45.0% Python,",
        "  68.0% JavaScript, 47.4% PHP; helper modules vs. D2: 27.7% / 13.8% / 11.7%;",
        "  `analysis/d4_overlap.py`)",
        "- LLM arms: four cache-disabled direct-API arms, 3 repeats each (216 row",
        "  evaluations total), temperature 0, high reasoning effort; zero residual",
        "  errors. Counts and metrics are three-repeat means; static baselines are",
        "  deterministic and see all three files per app (CodeQL/Psalm DBs at the app",
        "  root).",
        "",
        "## Results (3-repeat LLM means; definite TN separated from abstention)",
        "",
        "| method | N | TP/FP/FN/TN(neg) | def. TN | Abst V/S | P | R | F1 | F1_ai | MCC_ai | BA/Spec_ai |",
        "|---|---:|---|---:|---|---:|---:|---:|---:|---:|---:|",
    ]
    for r in ordered:
        p = "n/a" if r["precision"] == "" else f"{float(r['precision']):.3f}"
        lines.append(
            f"| {r['method']} | {r['subset_n']} | {r['tp']}/{r['fp']}/{r['fn']}/{r['tn']} | "
            f"{r['definite_tn']} | {r['abstain_vuln']}/{r['abstain_safe']} | "
            f"{p} | {float(r['recall']):.3f} | {float(r['f1']):.3f} | "
            f"{float(r['f1_ai']):.3f} | {float(r['mcc_ai']):.3f} | "
            f"{float(r['balanced_accuracy_ai']):.3f}/{float(r['specificity_ai']):.3f} |")
    lines += [
        "",
        "Conventions: `TP/FP/FN/TN(neg)` is end-to-end abstention-as-negative",
        "(safe abstentions count as TN there); `def. TN` counts only definite safe",
        "verdicts; `Abst V/S` splits abstentions by true label; `F1_ai`, `MCC_ai`,",
        "and `BA/Spec_ai` treat every abstention as an error (vulnerable as FN, safe",
        "as FP).",
        "",
        "## LLM arm costs (three repeats)",
        "",
        "| arm | calls | input | output | reasoning | task sec |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for key, label in LLM_ROWS:
        d = summary["methods"][key]
        lines.append(
            f"| {label} | {d['calls']:,} | {d['tokens_in']:,} | {d['tokens_out']:,} | "
            f"{d['reasoning_tokens']:,} | {d['seconds_sum']:,.1f} |")
    lines += [
        "",
        "## Repeatability",
        "",
        "| arm | F1 mean ± SD | F1_ai mean | range F1 | flips | coverage |",
        "|---|---:|---:|---|---:|---:|",
    ]
    for key, label in LLM_ROWS:
        d = summary["methods"][key]
        vals = [float(d["all_repeats"][rep]["f1"]) for rep in ("1", "2", "3")]
        vals_ai = [float(d["all_repeats"][rep]["f1_ai"]) for rep in ("1", "2", "3")]
        lines.append(
            f"| {label} | {statistics.mean(vals):.3f} ± {statistics.stdev(vals):.3f} | "
            f"{statistics.mean(vals_ai):.3f} | {min(vals):.3f}--{max(vals):.3f} | "
            f"{d['flips']['verdict_flips']}/{d['flips']['variants']} | "
            f"{d['mean']['coverage']:.3f} |")
    lines += [
        "",
        "Notes:",
        "- `whole_file_with_context` appends the imported sibling helper modules to",
        "  the same whole-file generic prompt; `guard_with_context` attaches the same",
        "  helper modules to the guard-aware judge. Context pairs hold model, prompt",
        "  schema and rounds fixed.",
        "- Static tools receive all three files per app: CodeQL 2.27.7 (Python/JS,",
        "  with out-of-box and custom-router source model for JS), Psalm 7.51.1 (PHP",
        "  taint over index.php + helpers), pinned upstream semgrep/semgrep-rules",
        "  (commit bcee624), plus custom inventory/taint Semgrep rules.",
        "- D4 LLM arms are three repeats per arm in direct DeepSeek API calls",
        "  (cache disabled, temperature 0, high effort); no OpenCode transport rows.",
        "",
        "Modal per-variant predictions: `analysis/heldout/d4_predictions.csv` (tie broken toward safe; aggregate metrics are computed from per-repeat records in `d4_repeat_status.csv` and `d4_repeatability.csv`); metrics:",
        "`analysis/heldout/d4_metrics.csv`; per-repeat metrics:",
        "`analysis/heldout/d4_repeatability.csv`; static summaries:",
        "`analysis/heldout/d4_static_metrics.json`; run summary:",
        "`analysis/d4_multifile/summary.json`; transcripts:",
        "`analysis/transcripts/2026-12-26-d4-*.log`.",
    ]
    (OUT_DIR / "d4_report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    print(f"wrote {OUT_DIR / 'd4_metrics.csv'} ({len(ordered)} rows)")
    for r in ordered:
        print(f"{r['method']:45s} n={r['subset_n']:2d} "
              f"def={r['definite_tp']}/{r['definite_fp']}/{r['definite_fn']}/{r['definite_tn']} "
              f"abst={r['abstain_vuln']}/{r['abstain_safe']} "
              f"F1={float(r['f1']):.3f} F1_ai={float(r['f1_ai']):.3f} "
              f"MCC_ai={float(r['mcc_ai']):.3f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
