#!/usr/bin/env python3
"""Score the held-out D2 benchmark from saved artifacts.

Reads:
  results/heldout/d2/probe.json
  results/heldout/d2/static-runs.json
  results/heldout/d2/semgrep-upstream-results.json
  results/heldout/d2/whole-file-results.json
  results/heldout/d2/llm-judgements.json

Writes (tracked summary artifacts):
  analysis/heldout/d2_predictions.csv
  analysis/heldout/d2_metrics.csv
  analysis/heldout/d2_costs.csv
  analysis/heldout/d2_report.md
"""
from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO))

from analysis.common import confusion, metrics_from_confusion, write_csv  # noqa: E402
from ssrefuse.corpus import Corpus  # noqa: E402
from ssrefuse.evaluation.dynamic import evaluate  # noqa: E402

D2_TRUTH = REPO / "corpus" / "heldout" / "d2" / "ground-truth.yaml"
RESULTS = REPO / "results" / "heldout" / "d2"
OUT = REPO / "analysis" / "heldout"

METHODS = [
    "always_positive",
    "semgrep_upstream",
    "custom_inventory",
    "custom_taint",
    "llm_whole_file_generic_high",
    "llm_guard_aware_high",
    "cascade_high",
]
LABELS = {
    "always_positive": "Always-positive",
    "semgrep_upstream": "Semgrep upstream",
    "custom_inventory": "Custom static inventory",
    "custom_taint": "Custom taint analysis",
    "llm_whole_file_generic_high": "Whole-file generic LLM",
    "llm_guard_aware_high": "LLM guard-aware",
    "cascade_high": "Full cascade",
}


def _load_json(path: Path) -> dict | list:
    if not path.exists():
        raise SystemExit(f"missing artifact: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def _empty(variant_id: str, label: str) -> dict:
    return {
        "variant_id": variant_id,
        "label": label,
        "status": "no_candidate",
        "predicted_positive": False,
        "covered": False,
        "definite": False,
        "prober_resolved": False,
        "source_line": "",
    }


def _from_flag(variant, flag: bool) -> dict:
    return {
        "variant_id": variant.id,
        "label": variant.label,
        "status": "vulnerable" if flag else "safe",
        "predicted_positive": bool(flag),
        "covered": True,
        "definite": True,
        "prober_resolved": False,
        "source_line": "",
    }


def _awkward_status(verdict: str) -> str:
    if verdict in ("vulnerable", "safe"):
        return verdict
    if verdict == "needs_dynamic_test":
        return "abstain"
    return "parse_error"


def _fmt(value) -> str:
    if value is None:
        return "n/a"
    return f"{value:.3f}"


def main() -> int:
    corpus = Corpus(D2_TRUTH)
    all_ids = [v.id for v in corpus.variants]
    probe = _load_json(RESULTS / "probe.json")
    dyn = evaluate(corpus, probe)
    static_runs = _load_json(RESULTS / "static-runs.json")
    runs_by_name = {run["detector"]: run for run in static_runs}
    upstream = _load_json(RESULTS / "semgrep-upstream-results.json")
    whole = _load_json(RESULTS / "whole-file-results.json")
    guard_raw = _load_json(RESULTS / "llm-judgements.json")

    predictions: dict[str, dict[str, dict]] = {
        method: {vid: _empty(vid, corpus.by_id(vid).label) for vid in all_ids}
        for method in METHODS
    }

    for variant in corpus.variants:
        predictions["always_positive"][variant.id] = _from_flag(variant, True)

    def flagged_from(run_name: str) -> set[str]:
        run = runs_by_name.get(run_name)
        if not run or not run.get("status", "").startswith("ok"):
            raise SystemExit(f"static run {run_name!r} missing or unusable")
        flagged: set[str] = set()
        for candidate in run.get("candidates", []):
            for owner in corpus.attribute_all(candidate["file"], candidate["line"]):
                flagged.add(owner.id)
        return flagged

    for method, run_name in (("custom_inventory", "inventory"),
                             ("custom_taint", "taint-nosan")):
        flagged = flagged_from(run_name)
        for variant in corpus.variants:
            predictions[method][variant.id] = _from_flag(variant, variant.id in flagged)

    upstream_flagged = set(upstream.get("flagged_variants", []))
    for variant in corpus.variants:
        predictions["semgrep_upstream"][variant.id] = _from_flag(
            variant, variant.id in upstream_flagged)

    # Whole-file baseline rows.
    wf_verdicts: dict[str, dict] = {}
    for row in whole.get("whole_file", {}).get("results", []):
        wf_verdicts[row["variant"]] = row
    for variant in corpus.variants:
        row = wf_verdicts.get(variant.id)
        if row is None:
            predictions["llm_whole_file_generic_high"][variant.id] = _empty(
                variant.id, variant.label)
            continue
        status = _awkward_status(str(row.get("verdict", "parse_error")))
        predictions["llm_whole_file_generic_high"][variant.id] = {
            "variant_id": variant.id,
            "label": variant.label,
            "status": status,
            "predicted_positive": status == "vulnerable",
            "covered": True,
            "definite": status in ("vulnerable", "safe"),
            "prober_resolved": False,
            "source_line": row.get("line", ""),
        }

    # Guard-aware judgements: best verdict per variant as in fuse._judgement_map.
    rank = {"vulnerable": 2, "needs_dynamic_test": 1, "safe": 0}
    best: dict[str, dict] = {}
    for judgement in guard_raw.get("judgements", []):
        verdict = str(judgement.get("verdict", "needs_dynamic_test"))
        if verdict not in rank:
            verdict = "needs_dynamic_test"
        for owner in corpus.attribute_all(judgement["file"], judgement["line"]):
            current = best.get(owner.id)
            cand_key = (rank[verdict], float(judgement.get("confidence") or 0.0))
            if current is None or cand_key > current[0]:
                best[owner.id] = (cand_key, {
                    "verdict": verdict,
                    "confidence": float(judgement.get("confidence") or 0.0),
                    "line": judgement.get("line"),
                })
    best = {vid: item[1] for vid, item in best.items()}

    for variant in corpus.variants:
        item = best.get(variant.id)
        if item is None:
            predictions["llm_guard_aware_high"][variant.id] = _empty(
                variant.id, variant.label)
            continue
        status = _awkward_status(item["verdict"])
        predictions["llm_guard_aware_high"][variant.id] = {
            "variant_id": variant.id,
            "label": variant.label,
            "status": status,
            "predicted_positive": status == "vulnerable",
            "covered": True,
            "definite": status in ("vulnerable", "safe"),
            "prober_resolved": False,
            "source_line": item["line"],
        }

    inventory_flagged = flagged_from("inventory")
    for variant in corpus.variants:
        if variant.id not in inventory_flagged:
            predictions["cascade_high"][variant.id] = _empty(variant.id, variant.label)
            continue
        item = best.get(variant.id)
        if item is None:
            predictions["cascade_high"][variant.id] = {
                "variant_id": variant.id, "label": variant.label,
                "status": "abstain", "predicted_positive": False,
                "covered": True, "definite": False,
                "prober_resolved": False, "source_line": "",
            }
            continue
        verdict = item["verdict"]
        if verdict in ("vulnerable", "safe"):
            predictions["cascade_high"][variant.id] = {
                "variant_id": variant.id, "label": variant.label,
                "status": verdict,
                "predicted_positive": verdict == "vulnerable",
                "covered": True, "definite": True,
                "prober_resolved": False, "source_line": item["line"],
            }
        else:
            positive = dyn.bypass_count(variant.id) > 0
            predictions["cascade_high"][variant.id] = {
                "variant_id": variant.id, "label": variant.label,
                "status": "prober_resolved",
                "predicted_positive": positive,
                "covered": True, "definite": False,
                "prober_resolved": True, "source_line": item["line"],
            }

    # Write long-form predictions CSV.
    pred_rows = []
    for method in METHODS:
        for vid in all_ids:
            entry = predictions[method][vid]
            pred_rows.append({
                "variant_id": vid,
                "label": entry["label"],
                "method": method,
                "method_label": LABELS[method],
                "status": entry["status"],
                "predicted_positive": str(entry["predicted_positive"]).lower(),
                "covered": str(entry["covered"]).lower(),
                "definite": str(entry["definite"]).lower(),
                "prober_resolved": str(entry["prober_resolved"]).lower(),
                "source_line": entry["source_line"],
            })
    OUT.mkdir(parents=True, exist_ok=True)
    write_csv(OUT / "d2_predictions.csv",
              ["variant_id", "label", "method", "method_label", "status",
               "predicted_positive", "covered", "definite", "prober_resolved",
               "source_line"], pred_rows)

    # Metrics under three views.
    paired_ids = sorted(inventory_flagged)
    metric_rows = []
    by_key = {}
    for method in METHODS:
        entries = [predictions[method][vid] for vid in all_ids]
        covered = sum(1 for e in entries if e["covered"])
        definite = sum(1 for e in entries if e["definite"])
        abstain = sum(1 for e in entries if e["status"] in ("abstain", "prober_resolved"))
        for view in ("end_to_end_36", "paired_inventory", "selective_definite"):
            if view == "end_to_end_36":
                ids = list(all_ids)
            elif view == "paired_inventory":
                ids = list(paired_ids)
            else:
                ids = [vid for vid in all_ids if predictions[method][vid]["definite"]]
            conf = confusion(predictions, method, ids)
            metrics = metrics_from_confusion(conf)
            row = {
                "method": method,
                "method_label": LABELS[method],
                "view": view,
                "n": metrics["n"],
                "tp": metrics["tp"], "fp": metrics["fp"],
                "fn": metrics["fn"], "tn": metrics["tn"],
                "precision": metrics["precision"],
                "recall": metrics["recall"],
                "f1": metrics["f1"],
                "specificity": metrics["specificity"],
                "balanced_accuracy": metrics["balanced_accuracy"],
                "mcc": metrics["mcc"],
                "coverage": metrics["n"] / len(all_ids),
                "candidate_coverage": covered / len(all_ids),
                "decisive_coverage": definite / len(all_ids),
                "abstention_rate": abstain / covered if covered else 0.0,
            }
            metric_rows.append(row)
            by_key[(method, view)] = row
    write_csv(OUT / "d2_metrics.csv", list(metric_rows[0].keys()), metric_rows)

    # Costs from the saved artifacts, with no invented values.
    cost_rows = []
    for run_name in ("inventory", "taint-nosan"):
        run = runs_by_name.get(run_name, {})
        cost_rows.append({
            "method": run_name, "calls": 0, "reasoning_tokens": "",
            "seconds": run.get("duration_s", ""), "note": "semgrep scan time",
        })
    cost_rows.append({
        "method": "semgrep_upstream", "calls": 0, "reasoning_tokens": "",
        "seconds": "", "note": f"findings={upstream.get('findings')}",
    })
    cost = whole.get("cost", {})
    cost_rows.append({
        "method": "llm_whole_file_generic_high",
        "calls": cost.get("calls", ""),
        "reasoning_tokens": cost.get("reasoning_tokens", ""),
        "seconds": cost.get("seconds", ""),
        "note": f"cache enabled={cost.get('cache', {}).get('enabled')}",
    })
    gclient = guard_raw.get("client", {})
    cost_rows.append({
        "method": "llm_guard_aware_high",
        "calls": gclient.get("calls", ""),
        "reasoning_tokens": gclient.get("reasoning_tokens", ""),
        "seconds": guard_raw.get("duration_s", ""),
        "note": f"locations={guard_raw.get('candidates_judged')}",
    })
    probe_seconds = ""
    if probe.get("started_at") and probe.get("finished_at"):
        probe_seconds = round(probe["finished_at"] - probe["started_at"], 1)
    cost_rows.append({
        "method": "dynamic_probe", "calls": 0, "reasoning_tokens": "",
        "seconds": probe_seconds, "note": "ground-truth verification",
    })
    write_csv(OUT / "d2_costs.csv", ["method", "calls", "reasoning_tokens", "seconds", "note"], cost_rows)

    # Report.
    label_mismatches = [v.id for v in corpus.variants
                        if (v.label == "vulnerable") != (dyn.bypass_count(v.id) > 0)]
    lines = [
        "# E3 held-out D2 evaluation",
        "",
        "Frozen 36-case benchmark over three new applications (24 vulnerable, 12 safe).",
        "",
        f"- label mismatches against dynamic probe: {len(label_mismatches)}",
        f"- paired inventory set N = {len(paired_ids)} "
        f"({sum(1 for vid in paired_ids if corpus.by_id(vid).label == 'vulnerable')} "
        f"vulnerable / {sum(1 for vid in paired_ids if corpus.by_id(vid).label == 'safe')} safe)",
        "",
        "## Methods and status",
        "",
        "| method | covered | definite | abstentions | statuses |",
        "|---|---:|---:|---:|---|",
    ]
    for method in METHODS:
        entries = [predictions[method][vid] for vid in all_ids]
        statuses: dict[str, int] = {}
        for e in entries:
            statuses[e["status"]] = statuses.get(e["status"], 0) + 1
        covered = sum(1 for e in entries if e["covered"])
        definite = sum(1 for e in entries if e["definite"])
        abstain = statuses.get("abstain", 0) + statuses.get("prober_resolved", 0)
        status_text = ", ".join(f"{k}={v}" for k, v in sorted(statuses.items()))
        lines.append(f"| {LABELS[method]} | {covered} | {definite} | {abstain} | {status_text} |")
    for view in ("end_to_end_36", "paired_inventory", "selective_definite"):
        lines += [
            "",
            f"## {view}",
            "",
            "| method | N | TP | FP | FN | TN | P | R | F1 | MCC | BA | Spec | coverage | abstain |",
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        ]
        for method in METHODS:
            row = by_key[(method, view)]
            lines.append(
                f"| {row['method_label']} | {row['n']} | {row['tp']} | "
                f"{row['fp']} | {row['fn']} | {row['tn']} | "
                f"{_fmt(row['precision'])} | {_fmt(row['recall'])} | "
                f"{_fmt(row['f1'])} | {_fmt(row['mcc'])} | "
                f"{_fmt(row['balanced_accuracy'])} | {_fmt(row['specificity'])} | "
                f"{row['coverage']:.3f} | {row['abstention_rate']:.3f} |")
    lines += [
        "",
        "## Costs",
        "",
        "| method | calls | reasoning tokens | seconds | note |",
        "|---|---:|---:|---:|---|",
    ]
    for row in cost_rows:
        lines.append(
            f"| {row['method']} | {row['calls']} | {row['reasoning_tokens']} | "
            f"{row['seconds']} | {row['note']} |")
    lines += [
        "",
        "Raw predictions: `analysis/heldout/d2_predictions.csv`; metrics:",
        "`analysis/heldout/d2_metrics.csv`; costs: `analysis/heldout/d2_costs.csv`.",
    ]
    (OUT / "d2_report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    print(f"wrote {OUT / 'd2_report.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
