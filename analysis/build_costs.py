#!/usr/bin/env python3
"""Build analysis/costs.csv from saved run artifacts (E2/E3/E4/E6 cost table)."""
from __future__ import annotations

import csv
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent


def _load(path: Path):
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def _row(experiment, dataset, method, n, calls=None, reasoning=None,
         tokens_in=None, tokens_out=None, seconds=None, source="", notes=""):
    return {
        "experiment": experiment, "dataset": dataset, "method": method,
        "scope_n": n, "calls": "" if calls is None else calls,
        "reasoning_tokens": "" if reasoning is None else reasoning,
        "tokens_in": "" if tokens_in is None else tokens_in,
        "tokens_out": "" if tokens_out is None else tokens_out,
        "seconds": "" if seconds is None else seconds,
        "source": source, "notes": notes,
    }


def main() -> int:
    rows = []
    # E2 static durations (D1 scan over corpus/labs).
    static_d1 = _load(REPO / "results" / "static-runs.json")
    if isinstance(static_d1, list):
        for run in static_d1:
            if run.get("detector") in ("inventory", "taint-nosan"):
                rows.append(_row(
                    "E2", "D1", run["detector"], 72, calls=0,
                    seconds=run.get("duration_s"),
                    source="results/static-runs.json",
                    notes="Semgrep scan time; no model calls"))
    # E2 baseline runs that carry cost blocks.
    for fname, method, scope, source in (
        ("whole-file-results.json", "llm_whole_file_generic_high", 24,
         "corpus/baselines/whole-file-results.json"),
        ("keep-comments-results.json", "llm_guard_aware_comments_kept_high", 24,
         "corpus/baselines/keep-comments-results.json"),
    ):
        data = _load(REPO / "corpus" / "baselines" / fname)
        cost = data.get("cost") or {}
        if cost:
            rows.append(_row(
                "E2", "D1", method, scope, cost.get("calls"),
                cost.get("reasoning_tokens"), seconds=cost.get("seconds"),
                source=source, notes="paired 24-case sample; live calls"))
    d1_judge = _load(REPO / "results" / "llm-judgements.json")
    client = d1_judge.get("client") or {}
    if client:
        rows.append(_row(
            "E2", "D1", "llm_guard_aware_high", 72, client.get("calls"),
            client.get("reasoning_tokens"), client.get("tokens_in"),
            client.get("tokens_out"), d1_judge.get("duration_s"),
            "results/llm-judgements.json",
            "main high arm over inventory candidate locations"))
    # E3 D2 measured runs.
    d2_static = _load(REPO / "results" / "heldout" / "d2" / "static-runs.json")
    if isinstance(d2_static, list):
        for run in d2_static:
            if run.get("detector") in ("inventory", "taint-nosan"):
                rows.append(_row(
                    "E3", "D2", run["detector"], 36, calls=0,
                    seconds=run.get("duration_s"),
                    source="results/heldout/d2/static-runs.json",
                    notes="Semgrep scan time; no model calls"))
    d2_whole = _load(REPO / "results" / "heldout" / "d2" / "whole-file-results.json")
    cost = d2_whole.get("cost") or {}
    if cost:
        rows.append(_row(
            "E3", "D2", "llm_whole_file_generic_high", 36, cost.get("calls"),
            cost.get("reasoning_tokens"), seconds=cost.get("seconds"),
            source="results/heldout/d2/whole-file-results.json",
            notes="cache disabled"))
    d2_guard = _load(REPO / "results" / "heldout" / "d2" / "llm-judgements.json")
    gc = d2_guard.get("client") or {}
    if gc:
        rows.append(_row(
            "E3", "D2", "llm_guard_aware_high", 36, gc.get("calls"),
            gc.get("reasoning_tokens"), gc.get("tokens_in"),
            gc.get("tokens_out"), d2_guard.get("duration_s"),
            "results/heldout/d2/llm-judgements.json",
            "36 candidate locations, cache disabled"))
    probe = _load(REPO / "results" / "heldout" / "d2" / "probe.json")
    if probe.get("started_at") and probe.get("finished_at"):
        rows.append(_row(
            "E3", "D2", "dynamic_probe", 36, calls=0,
            seconds=round(probe["finished_at"] - probe["started_at"], 1),
            source="results/heldout/d2/probe.json",
            notes="ground-truth verification; no model calls"))
    # E4 repeatability aggregated from per-repeat costs.csv if present.
    e4_costs = HERE / "repeatability" / "costs.csv"
    if e4_costs.exists():
        grouped = {}
        for item in csv.DictReader(e4_costs.open(encoding="utf-8")):
            key = item["method"]
            agg = grouped.setdefault(key, {"tasks": 0, "calls": 0, "tokens": 0,
                                           "tin": 0, "tout": 0, "sec": 0.0,
                                           "repeats": 0})
            agg["tasks"] += int(item.get("tasks") or 0)
            agg["calls"] += int(item.get("calls") or 0)
            agg["tokens"] += int(item.get("reasoning_tokens") or 0)
            agg["tin"] += int(item.get("tokens_in") or 0)
            agg["tout"] += int(item.get("tokens_out") or 0)
            agg["sec"] += float(item.get("seconds_sum") or 0)
            agg["repeats"] += 1
        for method, agg in sorted(grouped.items()):
            rows.append(_row(
                "E4", "D1", method, 66, agg["calls"], agg["tokens"],
                agg["tin"], agg["tout"], round(agg["sec"], 1),
                "analysis/repeatability/costs.csv",
                f"{agg['repeats']} repeats, cache disabled, task seconds sum"))
    # E4 D2 repeatability aggregated from per-repeat costs.csv if present.
    e4_d2_costs = HERE / "repeatability_d2" / "costs.csv"
    if e4_d2_costs.exists():
        grouped = {}
        for item in csv.DictReader(e4_d2_costs.open(encoding="utf-8")):
            key = item["method"]
            agg = grouped.setdefault(key, {"tasks": 0, "calls": 0, "tokens": 0,
                                           "tin": 0, "tout": 0, "sec": 0.0,
                                           "repeats": 0})
            agg["tasks"] += int(item.get("tasks") or 0)
            agg["calls"] += int(item.get("calls") or 0)
            agg["tokens"] += int(item.get("reasoning_tokens") or 0)
            agg["tin"] += int(item.get("tokens_in") or 0)
            agg["tout"] += int(item.get("tokens_out") or 0)
            agg["sec"] += float(item.get("seconds") or 0)
            agg["repeats"] += 1
        for method, agg in sorted(grouped.items()):
            rows.append(_row(
                "E4", "D2", method, 36, agg["calls"], agg["tokens"],
                agg["tin"], agg["tout"], round(agg["sec"], 1),
                "analysis/repeatability_d2/costs.csv",
                f"{agg['repeats']} repeats, cache disabled, task seconds sum"))
    # E5 cross-model costs if present.
    e5_costs = HERE / "e5_cross_model" / "sample" / "costs.csv"
    if not e5_costs.exists():
        e5_costs = HERE / "e5_cross_model" / "costs.csv"
    if e5_costs.exists():
        grouped = {}
        for item in csv.DictReader(e5_costs.open(encoding="utf-8")):
            key = item["method"]
            agg = grouped.setdefault(key, {"calls": 0, "tokens": 0,
                                           "tin": 0, "tout": 0, "sec": 0.0})
            agg["calls"] += int(item.get("calls") or 0)
            agg["tokens"] += int(item.get("reasoning_tokens") or 0)
            agg["tin"] += int(item.get("tokens_in") or 0)
            agg["tout"] += int(item.get("tokens_out") or 0)
            agg["sec"] += float(item.get("seconds_sum") or 0)
        for method, agg in sorted(grouped.items()):
            rows.append(_row(
                "E5", "D1", method, 24, agg["calls"], agg["tokens"],
                agg["tin"], agg["tout"], round(agg["sec"], 1),
                "analysis/e5_cross_model/sample/costs.csv",
                "paired 24-case sample, 1 repeat, cache disabled, Qwen UIT"))
    out = HERE / "costs.csv"
    fields = ["experiment", "dataset", "method", "scope_n", "calls",
              "reasoning_tokens", "tokens_in", "tokens_out", "seconds",
              "source", "notes"]
    with out.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    print(f"wrote {out} rows={len(rows)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
