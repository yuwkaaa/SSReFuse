#!/usr/bin/env python3
"""Summarize the Qwen reasoning-enabled D1 3-repeat check."""
from __future__ import annotations

import csv
import json
import statistics
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "analysis" / "package"))

from ssrefuse.corpus import Corpus  # noqa: E402
import generate_fresh_tables as gft  # noqa: E402
import repeatability_runner as rr  # noqa: E402

RAW = REPO / "results" / "qwen_d1" / "raw.jsonl"
OUT = HERE / "qwen_d1"
METHODS = ("whole_file_generic_high", "guard_aware_high")


def status_of(verdict: str) -> str:
    return verdict if verdict in ("vulnerable", "safe") else "abstain"


def main() -> int:
    rows = [json.loads(line) for line in RAW.read_text(encoding="utf-8").splitlines()
            if line.strip()]
    ok = [r for r in rows if not r.get("error")]
    unique = {}
    for r in ok:
        unique[(r["method"], int(r.get("repeat", 1)), r["target"])] = r
    records = list(unique.values())
    corpus = Corpus()
    whole_rows, locations = rr.load_targets(corpus)
    label_by_variant = {r["variant"]: r["label"] for r in whole_rows}
    loc_owners = {}
    for file, line in locations:
        loc_owners[(file, line)] = [v.id for v in corpus.attribute_all(file, line)]

    per_repeat = {}
    variant_status = []
    parse_variants = {m: set() for m in METHODS}
    for method in METHODS:
        repeats = sorted({int(r.get("repeat", 1)) for r in records
                          if r["method"] == method})
        for rep in repeats:
            sub = [r for r in records if r["method"] == method
                   and int(r.get("repeat", 1)) == rep]
            verdict_by_variant = {}
            for r in sub:
                status = status_of(r.get("verdict", ""))
                if method == "whole_file_generic_high":
                    verdict_by_variant[r["variant"]] = status
                else:
                    for vid in loc_owners.get((r["file"], int(r["line"])), []):
                        verdict_by_variant[vid] = status
                if r.get("parse_error"):
                    if method == "whole_file_generic_high":
                        parse_variants[method].add(r["variant"])
                    else:
                        parse_variants[method].update(
                            loc_owners.get((r["file"], int(r["line"])), []))
            scored = []
            for vid, label in sorted(label_by_variant.items()):
                st = verdict_by_variant.get(vid, "abstain")
                scored.append((label, st))
                variant_status.append({"method": method, "repeat": rep,
                                       "variant": vid, "label": label,
                                       "status": st})
            m = gft._status_metrics(scored)
            tin = sum(int(r.get("tokens_in") or 0) for r in sub)
            tout = sum(int(r.get("tokens_out") or 0) for r in sub)
            rea = sum(int(r.get("reasoning_tokens") or 0) for r in sub)
            calls = sum(int(r.get("calls") or 0) for r in sub)
            secs = sum(float(r.get("seconds") or 0) for r in sub)
            per_repeat[(method, rep)] = {
                "metrics": m, "calls": calls, "tokens_in": tin,
                "tokens_out": tout, "reasoning_tokens": rea,
                "seconds_sum": round(secs, 1),
                "parse_errors": sum(1 for r in sub if r.get("parse_error")),
            }
    summary = {"raw_rows": len(rows), "successful_rows": len(records),
               "error_rows": sum(1 for r in rows if r.get("error")),
               "methods": {}}
    for method in METHODS:
        reps = sorted({rep for (m, rep) in per_repeat if m == method})
        if not reps:
            continue
        ms = [per_repeat[(method, rep)]["metrics"] for rep in reps]
        means = {f: sum(m[f] for m in ms if m.get(f) is not None) / len(ms)
                 for f in gft._MEAN_FIELDS}
        f1s = [m["f1"] for m in ms]
        covs = [m["coverage"] for m in ms]
        costs = [per_repeat[(method, rep)] for rep in reps]
        by_variant = {}
        for row in variant_status:
            if row["method"] == method:
                by_variant.setdefault(row["variant"], []).append(row["status"])
        sem = parse = 0
        for vid, vals in by_variant.items():
            if len(set(vals)) <= 1:
                continue
            if vid in parse_variants[method]:
                parse += 1
            else:
                sem += 1
        n_var = len(label_by_variant)
        summary["methods"][method] = {
            "repeats": reps,
            "mean": means,
            "f1_sd": statistics.stdev(f1s) if len(f1s) > 1 else 0.0,
            "f1_range": [min(f1s), max(f1s)],
            "coverage_range": [min(covs), max(covs)],
            "flips": {"semantic_flips": sem, "parse_flips": parse,
                      "semantic_rate": round(sem / n_var, 4),
                      "parse_rate": round(parse / n_var, 4)},
            "cost": {k: round(sum(float(c[k]) for c in costs), 2)
                     for k in ("calls", "tokens_in", "tokens_out",
                               "reasoning_tokens", "seconds_sum")},
            "per_repeat": {
                str(rep): {
                    "f1": per_repeat[(method, rep)]["metrics"]["f1"],
                    "f1_ai": per_repeat[(method, rep)]["metrics"]["f1_ai"],
                    "coverage": per_repeat[(method, rep)]["metrics"]["coverage"],
                    "definite_tp": per_repeat[(method, rep)]["metrics"]["definite_tp"],
                    "definite_fp": per_repeat[(method, rep)]["metrics"]["definite_fp"],
                    "definite_fn": per_repeat[(method, rep)]["metrics"]["definite_fn"],
                    "definite_tn": per_repeat[(method, rep)]["metrics"]["definite_tn"],
                    "abstain_vuln": per_repeat[(method, rep)]["metrics"]["abstain_vuln"],
                    "abstain_safe": per_repeat[(method, rep)]["metrics"]["abstain_safe"],
                    "calls": per_repeat[(method, rep)]["calls"],
                    "parse_errors": per_repeat[(method, rep)]["parse_errors"],
                } for rep in reps},
        }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "summary.json").write_text(json.dumps(summary, indent=2) + "\n",
                                      encoding="utf-8")
    with (OUT / "d1_variant_status.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["method", "repeat", "variant", "label", "status"])
        w.writeheader()
        w.writerows(variant_status)
    with (OUT / "d1_predictions.csv").open("w", newline="", encoding="utf-8") as fh:
        fields = ["method", "repeat", "target", "file", "line", "verdict",
                  "confidence", "rounds", "calls", "reasoning_tokens",
                  "tokens_in", "tokens_out", "seconds", "cached", "parse_error"]
        w = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for r in sorted(records, key=lambda x: (x["method"], int(x.get("repeat", 1)),
                                                x["target"])):
            row = dict(r)
            row["parse_error"] = str(row.get("parse_error", ""))[:200]
            w.writerow(row)
    lines = ["# Qwen-on D1 3-repeat summary", "",
             f"raw rows={len(rows)} successful={len(records)} errors={summary['error_rows']}",
             ""]
    for method in METHODS:
        if method not in summary["methods"]:
            continue
        m = summary["methods"][method]["mean"]
        s = summary["methods"][method]
        lines.append(f"- {method}: F1 mean {m['f1']:.3f} (SD {s['f1_sd']:.3f}, "
                     f"range {s['f1_range'][0]:.3f}-{s['f1_range'][1]:.3f}), "
                     f"F1_ai {m['f1_ai']:.3f}, coverage {m['coverage']:.3f}, "
                     f"definite {m['definite_tp']:.1f}/{m['definite_fp']:.1f}/"
                     f"{m['definite_fn']:.1f}/{m['definite_tn']:.1f}, "
                     f"abstain {m['abstain_vuln']:.1f}/{m['abstain_safe']:.1f}")
    (OUT / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
