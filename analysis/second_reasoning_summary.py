#!/usr/bin/env python3
"""Summarize the second reasoning-enabled model check (D2 and D4)."""
from __future__ import annotations

import argparse
import csv
import json
import math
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
    # Deduplicate by method|repeat|target (should not occur after successful reruns)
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


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--round", type=int, default=0)
    args = parser.parse_args()
    d2_corpus = Corpus(D2_TRUTH)
    d2_rows = load_rows("d2")
    d4_rows = load_rows("d4")
    out = {
        "provider": "openrouter",
        "model": "qwen/qwen4-35b-a3b",
        "reasoning_effort": "high",
        "temperature": 0.0,
        "cache_enabled": False,
        "repeats": 1,
        "d2": {},
        "d4": {},
    }
    for method in D2_METHODS:
        sub = [r for r in d2_rows if r["method"] == method]
        if len(sub) != 36:
            raise SystemExit(f"D2 {method}: {len(sub)} rows, expected 36")
        out["d2"][method] = {
            "metrics": metrics_from_rows(sub, d2_corpus),
            "cost": cost(sub),
            "verdicts": {r["variant"]: r["verdict"] for r in sub},
            "abstentions": [r["variant"] for r in sub
                            if r["verdict"] not in ("vulnerable", "safe")],
            "false_positives": [r["variant"] for r in sub
                                if r.get("label") == "safe"
                                and r["verdict"] == "vulnerable"],
        }
    for method in D4_METHODS:
        sub = [r for r in d4_rows if r["method"] == method]
        if len(sub) != 18:
            raise SystemExit(f"D4 {method}: {len(sub)} rows, expected 18")
        out["d4"][method] = {
            "metrics": metrics_from_rows(sub, None),
            "cost": cost(sub),
            "verdicts": {r["variant"]: r["verdict"] for r in sub},
            "abstentions": [r["variant"] for r in sub
                            if r["verdict"] not in ("vulnerable", "safe")],
            "false_positives": [r["variant"] for r in sub
                                if r.get("label") == "safe"
                                and r["verdict"] == "vulnerable"],
        }
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    (OUT_DIR / "summary.json").write_text(json.dumps(out, indent=2) + "\n",
                                           encoding="utf-8")
    lines = ["# Second reasoning-enabled model check (Qwen4-35B-A3B)",
             "",
             f"provider=openrouter model={out['model']} effort=high "
             "temperature=0 cache=disabled repeats=1", ""]
    for ds in ("d2", "d4"):
        lines += [f"## {ds.upper()}", "",
                  "| method | TP/FP/FN/TN | def. TP/FP/FN/TN | Abst V/S | P | R | F1 | F1_ai | MCC_ai | coverage | calls | tokens in/out/reasoning | sec |",
                  "|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|"]
        for method, data in out[ds].items():
            m, c = data["metrics"], data["cost"]
            lines.append(
                f"| {method} | {m['tp']}/{m['fp']}/{m['fn']}/{m['tn']} | "
                f"{m['definite_tp']}/{m['definite_fp']}/{m['definite_fn']}/{m['definite_tn']} | "
                f"{m['abstain_vuln']}/{m['abstain_safe']} | "
                f"{m['precision']:.3f} | {m['recall']:.3f} | {m['f1']:.3f} | "
                f"{m['f1_ai']:.3f} | {m['mcc_ai']:.3f} | {m['coverage']:.3f} | "
                f"{c['calls']} | {c['tokens_in']:,}/{c['tokens_out']:,}/{c['reasoning_tokens']:,} | "
                f"{c['seconds_sum']:.1f} |")
        lines.append("")
    (OUT_DIR / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    # Per-variant predictions (committed small artifacts)
    for ds, methods, corpus, n in (
            ("d2", D2_METHODS, d2_corpus, 36),
            ("d4", D4_METHODS, Corpus(D4_TRUTH), 18)):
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
    print("wrote", OUT_DIR / "summary.json")
    for ds in ("d2", "d4"):
        for method, data in out[ds].items():
            m = data["metrics"]; c = data["cost"]
            print(f"{ds} {method:26s} TP/FP/FN/TN={m['tp']}/{m['fp']}/{m['fn']}/{m['tn']} "
                  f"def={m['definite_tp']}/{m['definite_fp']}/{m['definite_fn']}/{m['definite_tn']} "
                  f"abst={m['abstain_vuln']}/{m['abstain_safe']} F1={m['f1']:.3f} "
                  f"F1_ai={m['f1_ai']:.3f} MCC_ai={m['mcc_ai']:.3f} calls={c['calls']} "
                  f"reason={c['reasoning_tokens']:,} sec={c['seconds_sum']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
