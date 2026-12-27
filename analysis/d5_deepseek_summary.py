#!/usr/bin/env python3
"""Summarize the D5 post-hoc replication tier DeepSeek V4.1 Flash (OpenRouter) three-repeat run."""
from __future__ import annotations

import csv
import json
import math
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(HERE))

from d4_multifile_runner import score_rows  # noqa: E402

RAW = REPO / "results" / "d5_deepseek_openrouter" / "raw.jsonl"
OUT_DIR = HERE / "d5_deepseek_openrouter"
OUT_JSON = OUT_DIR / "summary.json"
OUT_MD = OUT_DIR / "summary.md"
PRED_CSV = OUT_DIR / "d5_predictions.csv"
METHODS = ("whole_file_generic_high", "guard_aware_high")
MEAN_FIELDS = ("tp", "fp", "fn", "tn", "definite_tp", "definite_fp",
               "definite_fn", "definite_tn", "abstain", "abstain_vuln",
               "abstain_safe", "precision", "recall", "f1", "precision_ai",
               "recall_ai", "f1_ai", "mcc", "mcc_ai", "balanced_accuracy_ai",
               "specificity_ai", "coverage", "abstention_rate")


def main() -> int:
    if not RAW.exists():
        raise SystemExit(f"missing {RAW}")
    all_rows = [json.loads(line) for line in RAW.read_text(encoding="utf-8").splitlines()
                if line.strip()]
    ok = [r for r in all_rows if not r.get("error")]
    errors = [r for r in all_rows if r.get("error")]
    meta_path = OUT_DIR / "run_metadata.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}
    for r in ok:
        if not r.get("provider"):
            r["provider"] = meta.get("provider", "")
        if not r.get("model_used"):
            r["model_used"] = meta.get("model", "")
    # Guard rows carry file/line but not variant/label/lang; fill from whole rows.
    by_loc = {}
    for r in ok:
        if r.get("variant") and r.get("file") and r.get("line"):
            by_loc[(r["file"].replace("\\", "/"), int(r["line"]))] = r
    for r in ok:
        if not r.get("variant") and r.get("file") and r.get("line"):
            src = by_loc.get((r["file"].replace("\\", "/"), int(r["line"])))
            if src is not None:
                for key in ("variant", "label", "lang", "app", "framework"):
                    r[key] = src.get(key)
    variants = sorted({r["variant"] for r in ok if r.get("variant")})
    out = {
        "raw_rows": len(all_rows), "successful_rows": len(ok),
        "error_attempts": len(errors),
        "errors": [{"method": r.get("method"), "repeat": r.get("repeat"),
                    "variant": r.get("variant") or r.get("target"),
                    "error": str(r.get("error", ""))[:200]} for r in errors],
        "methods": {},
    }
    all_pred_rows = []
    for method in METHODS:
        rows = [r for r in ok if r.get("method") == method]
        if not rows:
            continue
        repeats = sorted({int(r.get("repeat", 1)) for r in rows})
        by_rep = {}
        rep_f1s = []
        for rep in repeats:
            rep_rows = [r for r in rows if int(r.get("repeat", 1)) == rep]
            if len(rep_rows) != len(variants):
                by_rep[str(rep)] = {
                    "n": len(rep_rows),
                    "missing": sorted(set(variants) - {r["variant"] for r in rep_rows}),
                }
                continue
            sc = score_rows(rep_rows)
            by_rep[str(rep)] = sc
            rep_f1s.append(sc["f1"])
            for r in sorted(rep_rows, key=lambda x: x["variant"]):
                all_pred_rows.append({
                    "method": method, "repeat": rep, "variant": r["variant"],
                    "label": r["label"], "lang": r["lang"], "verdict": r["verdict"],
                    "confidence": r.get("confidence", 0.0),
                    "provider": r.get("provider", ""), "model_used": r.get("model_used", ""),
                })
        complete = [rep for rep in repeats if "tp" in by_rep.get(str(rep), {})]
        mean = {}
        if complete:
            for field in MEAN_FIELDS:
                vals = [by_rep[str(rep)][field] for rep in complete
                        if field in by_rep[str(rep)]]
                if vals:
                    mean[field] = round(sum(vals) / len(vals), 4)
            mean["n"] = by_rep[str(complete[0])].get("n")
            mean["repeats"] = len(complete)
        status_by_variant = defaultdict(list)
        if len(complete) > 1:
            for rep in complete:
                for r in rows:
                    if int(r.get("repeat", 1)) != rep:
                        continue
                    v = r.get("verdict", "")
                    status = v if v in ("vulnerable", "safe") else "abstain"
                    status_by_variant[r["variant"]].append(status)
        changed = [vid for vid, sts in status_by_variant.items() if len(set(sts)) > 1]
        pos_changed = [vid for vid, sts in status_by_variant.items()
                       if "vulnerable" in sts and any(st != "vulnerable" for st in sts)]
        out["methods"][method] = {
            "repeats": repeats,
            "headline_repeat": complete[0] if complete else repeats[0],
            "headline": by_rep[str(complete[0])] if complete else by_rep[str(repeats[0])],
            "mean": mean,
            "mean_f1": round(sum(rep_f1s) / len(rep_f1s), 4) if rep_f1s else None,
            "all_repeats": by_rep,
            "flips": {
                "variants": len(status_by_variant),
                "verdict_flips": len(changed),
                "verdict_flip_rate": round(len(changed) / len(status_by_variant), 4)
                if status_by_variant else 0.0,
                "positive_flips": len(pos_changed),
            },
            "calls": sum(int(r.get("calls") or 0) for r in rows),
            "tokens_in": sum(int(r.get("tokens_in") or 0) for r in rows),
            "tokens_out": sum(int(r.get("tokens_out") or 0) for r in rows),
            "reasoning_tokens": sum(int(r.get("reasoning_tokens") or 0) for r in rows),
            "seconds_sum": round(sum(float(r.get("seconds") or 0) for r in rows), 1),
            "providers_used": dict(sorted(Counter(
                f"{r.get('provider') or 'unknown'}/{r.get('model_used') or 'unknown'}"
                for r in rows).items())),
        }
    residual = {}
    for method in METHODS:
        seen = {(int(r.get("repeat", 1)), r["variant"]) for r in ok if r.get("method") == method}
        repeats_for = {int(r.get("repeat", 1)) for r in ok if r.get("method") == method}
        missing = [f"r{rep}:{v}" for rep in sorted(repeats_for) for v in variants
                   if (rep, v) not in seen]
        if missing:
            residual[method] = missing
    out["residual_errors"] = residual
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(out, indent=2), encoding="utf-8")
    lines = ["# D5 post-hoc single-file replication tier - DeepSeek V4.1 Flash (OpenRouter) results", "",
             f"raw_rows={out['raw_rows']} successful_rows={out['successful_rows']} "
             f"error_attempts={out['error_attempts']} residual_errors={len(residual)}",
             f"variants={len(variants)}", ""]
    for method, data in out["methods"].items():
        m = data.get("mean", {})
        h = data["headline"]
        lines += [f"## {method}", f"- repeats: {data['repeats']}",
                  f"- mean: F1={m.get('f1')} F1_ai={m.get('f1_ai')} "
                  f"definite TP/FP/FN/TN={m.get('definite_tp')}/{m.get('definite_fp')}/"
                  f"{m.get('definite_fn')}/{m.get('definite_tn')} coverage={m.get('coverage')}",
                  f"- headline repeat {data['headline_repeat']}: TP={h.get('tp')} FP={h.get('fp')} "
                  f"FN={h.get('fn')} TN={h.get('tn')} abstain={h.get('abstain')}",
                  f"- flips: {data.get('flips')}",
                  f"- calls={data['calls']} tokens_in={data['tokens_in']} "
                  f"tokens_out={data['tokens_out']} reasoning_tokens={data['reasoning_tokens']} "
                  f"seconds_sum={data['seconds_sum']}", ""]
    OUT_MD.write_text("\n".join(lines) + "\n", encoding="utf-8")
    with PRED_CSV.open("w", newline="", encoding="utf-8") as fh:
        if all_pred_rows:
            writer = csv.DictWriter(fh, fieldnames=list(all_pred_rows[0].keys()))
            writer.writeheader()
            writer.writerows(all_pred_rows)
    print(json.dumps({m: {"mean_f1": d.get("mean_f1"),
                          "mean": d.get("mean", {})}
                      for m, d in out["methods"].items()}, indent=2))
    print("errors:", len(errors), "residual:", residual)
    print("wrote", OUT_JSON)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
