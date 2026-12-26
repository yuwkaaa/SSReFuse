#!/usr/bin/env python3
"""Summarize the second reasoning-enabled model check (D2 and D4).

Aggregates all completed repeats in results/second_reasoning/*.jsonl: reports
per-repeat metrics, three-repeat means/SD, flip counts, modal per-variant
verdicts, and total token/call/time costs.
"""
from __future__ import annotations

import argparse
import csv
import json
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(HERE / "package"))

from ssrefuse.corpus import Corpus  # noqa: E402
import generate_fresh_tables as gft  # noqa: E402

RAW_DIR = REPO / "results" / "second_reasoning"
OUT_DIR = HERE / "second_reasoning"
D2_TRUTH = REPO / "corpus" / "heldout" / "d2" / "ground-truth.yaml"
D4_TRUTH = REPO / "corpus" / "heldout" / "d4" / "ground-truth.yaml"
D2_METHODS = ("whole_file_generic_high", "guard_aware_high")
D4_METHODS = ("whole_file_generic", "whole_file_with_context",
              "guard_no_context", "guard_with_context")


def load_rows(name: str) -> list[dict]:
    rows = [json.loads(line) for line in
            (RAW_DIR / f"{name}-raw.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()]
    ok = [r for r in rows if not r.get("error")]
    # Deduplicate by method|repeat|target (last successful record wins).
    unique = {}
    for r in ok:
        key = (r["method"], int(r.get("repeat", 1)), r.get("target"))
        unique[key] = r
    return list(unique.values())


def metrics_from_rows(rows: list[dict], corpus: Corpus = None) -> dict:
    statuses = []
    for r in rows:
        label = r.get("label")
        if not label and corpus is not None:
            vid = r.get("variant")
            if not vid:
                owners = corpus.attribute_all(r["file"], int(r["line"]))
                vid = owners[0].id if owners else None
            label = corpus.by_id(vid).label
        verdict = r.get("verdict")
        statuses.append((label, verdict if verdict in ("vulnerable", "safe") else "abstain"))
    return gft._status_metrics(statuses)


def cost(rows: list[dict]) -> dict:
    return {
        "rows": len(rows),
        "calls": sum(int(r.get("calls") or 0) for r in rows),
        "tokens_in": sum(int(r.get("tokens_in") or 0) for r in rows),
        "tokens_out": sum(int(r.get("tokens_out") or 0) for r in rows),
        "reasoning_tokens": sum(int(r.get("reasoning_tokens") or 0) for r in rows),
        "seconds_sum": round(sum(float(r.get("seconds") or 0) for r in rows), 1),
        "providers": dict(Counter(f"{r.get('provider')}/{r.get('model_used')}"
                                  for r in rows)),
        "parse_errors": sum(1 for r in rows if r.get("parse_error")),
    }


def mean_metrics(items: list[dict]) -> dict:
    out = {"n": items[0]["n"]}
    for field in list(gft._MEAN_FIELDS) + ["n"]:
        vals = [m[field] for m in items if m.get(field) is not None]
        out[field] = sum(vals) / len(vals) if vals else None
    f1s = [m["f1"] for m in items]
    out["f1_sd"] = statistics.stdev(f1s) if len(f1s) > 1 else 0.0
    out["f1_min"] = min(f1s)
    out["f1_max"] = max(f1s)
    covs = [m["coverage"] for m in items]
    out["coverage_min"] = min(covs)
    out["coverage_max"] = max(covs)
    return out


def modal_verdict(per_repeat_verdicts: list[str]) -> str:
    counts = Counter(per_repeat_verdicts)
    top = counts.most_common()
    if len(top) == 1 or top[0][1] > top[1][1]:
        return top[0][0]
    return "needs_dynamic_test"


def status_of(verdict: str) -> str:
    return verdict if verdict in ("vulnerable", "safe") else "needs_dynamic_test"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--round", type=int, default=0)
    args = parser.parse_args()
    d2_corpus = Corpus(D2_TRUTH)
    d4_corpus = Corpus(D4_TRUTH)
    d2_rows = load_rows("d2")
    d4_rows = load_rows("d4")
    d2_repeats = sorted({int(r.get("repeat", 1)) for r in d2_rows})
    d4_repeats = sorted({int(r.get("repeat", 1)) for r in d4_rows})
    repeats = max(len(d2_repeats), len(d4_repeats))
    out = {
        "provider": "openrouter",
        "model": "qwen/qwen4-35b-a3b",
        "reasoning_effort": "high",
        "temperature": 0.0,
        "cache_enabled": False,
        "repeats": repeats,
        "d2_repeats": d2_repeats,
        "d4_repeats": d4_repeats,
        "d2": {},
        "d4": {},
    }
    for dataset, rows, corpus, methods, n_expected in (
            ("d2", d2_rows, d2_corpus, D2_METHODS, 36),
            ("d4", d4_rows, d4_corpus, D4_METHODS, 18)):
        for method in methods:
            sub = [r for r in rows if r["method"] == method]
            rep_ids = sorted({int(r.get("repeat", 1)) for r in sub})
            per_repeat = []
            per_repeat_verdicts = defaultdict(list)
            for rid in rep_ids:
                rrows = [r for r in sub if int(r.get("repeat", 1)) == rid]
                if len(rrows) != n_expected:
                    raise SystemExit(f"{dataset.upper()} {method} r{rid}: "
                                     f"{len(rrows)} rows, expected {n_expected}")
                m = metrics_from_rows(rrows, corpus if dataset == "d2" else None)
                per_repeat.append({"repeat": rid, "metrics": m, "cost": cost(rrows)})
                for r in rrows:
                    vid = r.get("variant")
                    if not vid and dataset == "d2":
                        owners = d2_corpus.attribute_all(r["file"], int(r["line"]))
                        vid = owners[0].id if owners else None
                    per_repeat_verdicts[vid].append(status_of(str(r.get("verdict", ""))))
            ordered_vids = []
            if dataset == "d2":
                ordered_vids = [r.get("variant") or (
                    d2_corpus.attribute_all(r["file"], int(r["line"]))[0].id)
                    for r in [x for x in sub if int(x.get("repeat", 1)) == rep_ids[0]]]
            else:
                ordered_vids = [r.get("variant") for r in
                                [x for x in sub if int(x.get("repeat", 1)) == rep_ids[0]]]
            modal = {vid: modal_verdict(vals) for vid, vals in per_repeat_verdicts.items()}
            flips = [vid for vid, vals in per_repeat_verdicts.items()
                     if len(set(vals)) > 1]
            # label per variant for false positives/abstentions
            labels = {}
            for vid in ordered_vids:
                if dataset == "d2":
                    labels[vid] = d2_corpus.by_id(vid).label
                else:
                    labels[vid] = next((r["label"] for r in sub
                                        if r.get("variant") == vid), "")
            out[dataset][method] = {
                "metrics": mean_metrics([p["metrics"] for p in per_repeat]),
                "cost": cost(sub),
                "per_repeat": per_repeat,
                "repeats": len(rep_ids),
                "verdicts": modal,
                "verdicts_by_repeat": {str(rid): {vid: per_repeat_verdicts[vid][i]
                                                  for vid in ordered_vids}
                                       for i, rid in enumerate(rep_ids)},
                "abstentions": [vid for vid in ordered_vids
                                if modal[vid] == "needs_dynamic_test"],
                "false_positives": [vid for vid in ordered_vids
                                    if modal[vid] == "vulnerable" and labels.get(vid) == "safe"],
                "status_flips": flips,
            }
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    (OUT_DIR / "summary.json").write_text(json.dumps(out, indent=2) + "\n",
                                           encoding="utf-8")
    lines = ["# Second reasoning-enabled model check (Qwen4-35B-A3B)",
             "",
             f"provider=openrouter model={out['model']} effort=high "
             f"temperature=0 cache=disabled repeats={repeats}", ""]
    for ds in ("d2", "d4"):
        lines += [f"## {ds.upper()}", "",
                  "| method | repeats | TP/FP/FN/TN | def. TP/FP/FN/TN | Abst V/S | F1 mean ± SD (per repeat) | F1_ai | MCC_ai | coverage | calls | tokens in/out/reasoning | sec | status flips |",
                  "|---|---:|---|---:|---:|---|---:|---:|---:|---:|---|---:|---|"]
        for method, data in out[ds].items():
            m, c = data["metrics"], data["cost"]
            f1s = "/".join(f"{p['metrics']['f1']:.3f}" for p in data["per_repeat"])
            lines.append(
                f"| {method} | {data['repeats']} | {m['tp']:.1f}/{m['fp']:.1f}/{m['fn']:.1f}/{m['tn']:.1f} | "
                f"{m['definite_tp']:.1f}/{m['definite_fp']:.1f}/{m['definite_fn']:.1f}/{m['definite_tn']:.1f} | "
                f"{m['abstain_vuln']:.1f}/{m['abstain_safe']:.1f} | "
                f"{m['f1']:.3f} ± {m['f1_sd']:.3f} ({f1s}) | "
                f"{m['f1_ai']:.3f} | {m['mcc_ai']:.3f} | {m['coverage']:.3f} | "
                f"{c['calls']} | {c['tokens_in']:,}/{c['tokens_out']:,}/{c['reasoning_tokens']:,} | "
                f"{c['seconds_sum']:.1f} | {len(data['status_flips'])} |")
        lines.append("")
    (OUT_DIR / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    # Per-variant modal predictions and per-repeat status rows.
    for ds, methods, corpus, n in (
            ("d2", D2_METHODS, d2_corpus, 36),
            ("d4", D4_METHODS, d4_corpus, 18)):
        rows_out = []
        for vid in sorted(v.id for v in corpus.variants):
            row = {"variant": vid, "label": corpus.by_id(vid).label,
                   "lang": corpus.by_id(vid).lang}
            for method in methods:
                row[method] = out[ds][method]["verdicts"].get(vid, "")
            rows_out.append(row)
        assert len(rows_out) == n
        with (OUT_DIR / f"{ds}_predictions.csv").open("w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=list(rows_out[0].keys()))
            w.writeheader(); w.writerows(rows_out)
        repeat_rows = []
        for method in methods:
            for rid in out[f"{ds}_repeats"]:
                verdicts = out[ds][method]["verdicts_by_repeat"][str(rid)]
                for vid in sorted(verdicts):
                    repeat_rows.append({"method": method, "repeat": rid,
                                        "variant": vid,
                                        "status": verdicts[vid]})
        with (OUT_DIR / f"{ds}_repeat_status.csv").open("w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=["method", "repeat", "variant", "status"])
            w.writeheader(); w.writerows(repeat_rows)
    print("wrote", OUT_DIR / "summary.json")
    for ds in ("d2", "d4"):
        for method, data in out[ds].items():
            m = data["metrics"]; c = data["cost"]
            print(f"{ds} {method:26s} reps={data['repeats']} "
                  f"TP/FP/FN/TN={m['tp']:.1f}/{m['fp']:.1f}/{m['fn']:.1f}/{m['tn']:.1f} "
                  f"def={m['definite_tp']:.1f}/{m['definite_fp']:.1f}/{m['definite_fn']:.1f}/{m['definite_tn']:.1f} "
                  f"F1={m['f1']:.3f}+/-{m['f1_sd']:.3f} range={m['f1_min']:.3f}-{m['f1_max']:.3f} "
                  f"F1_ai={m['f1_ai']:.3f} MCC_ai={m['mcc_ai']:.3f} cov={m['coverage']:.3f}/{m['coverage_min']:.3f}-{m['coverage_max']:.3f} "
                  f"calls={c['calls']} reason={c['reasoning_tokens']:,} sec={c['seconds_sum']} "
                  f"flips={len(data['status_flips'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
