#!/usr/bin/env python3
"""Agreement between Qwen full-D2 predictions and DeepSeek modal status (D2)."""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
RAW_QWEN = HERE / "e5_d2_cross_model" / "raw.jsonl"
OUT = HERE / "e5_d2_cross_model" / "agreement.json"


def norm(v: str) -> str:
    if v == "vulnerable":
        return "vulnerable"
    if v == "safe":
        return "safe"
    return "abstain"


def main() -> int:
    truth = {}
    base = json.loads((REPO / "results" / "heldout" / "d2" / "whole-file-results.json").read_text(encoding="utf-8"))
    for r in base["whole_file"]["results"]:
        truth[(r["file"], r["line"])] = r["variant"]
    # DeepSeek statuses per method/repeat.
    ds = {"whole_file_generic_high": {}, "guard_aware_high": {}}
    for r in base["whole_file"]["results"]:
        ds["whole_file_generic_high"].setdefault(r["variant"], []).append(norm(r["verdict"]))
    gj = json.loads((REPO / "results" / "heldout" / "d2" / "llm-judgements.json").read_text(encoding="utf-8"))
    for j in gj["judgements"]:
        v = truth[(j["file"], j["line"])]
        ds["guard_aware_high"].setdefault(v, []).append(norm(j["verdict"]))
    for line in (HERE / "repeatability_d2" / "raw.jsonl").read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        r = json.loads(line)
        if r.get("error"):
            continue
        v = r.get("variant") or truth[(r["file"], r["line"])]
        ds[r["method"]].setdefault(v, []).append(norm(r["verdict"]))
    ds_modal = {}
    for method, byv in ds.items():
        ds_modal[method] = {}
        for v, vals in byv.items():
            ds_modal[method][v] = Counter(vals).most_common(1)[0][0]
    # Qwen rows.
    qw = {"whole_file_generic_high": {}, "guard_aware_high": {}}
    for line in RAW_QWEN.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        r = json.loads(line)
        if r.get("error"):
            continue
        v = r.get("variant")
        if v is None:
            v = truth[(r["file"], r["line"])]
        qw[r["method"]][v] = norm(r.get("verdict", ""))
    out = {}
    for method in ds_modal:
        common = sorted(set(ds_modal[method]) & set(qw.get(method, {})))
        exact = [v for v in common if ds_modal[method][v] == qw[method][v]]
        pos = [v for v in common if (ds_modal[method][v] == "vulnerable") == (qw[method][v] == "vulnerable")]
        n = len(common)
        po = len(pos) / n if n else 0.0
        ds_pos = sum(1 for v in common if ds_modal[method][v] == "vulnerable") / n if n else 0
        qw_pos = sum(1 for v in common if qw[method][v] == "vulnerable") / n if n else 0
        pe = ds_pos * qw_pos + (1 - ds_pos) * (1 - qw_pos)
        kappa = (po - pe) / (1 - pe) if pe < 1 else 0.0
        cats = ("vulnerable", "safe", "abstain")
        p_o = len(exact) / n if n else 0.0
        p_e = sum(
            (sum(1 for v in common if ds_modal[method][v] == c) / n)
            * (sum(1 for v in common if qw[method][v] == c) / n)
            for c in cats
        ) if n else 0.0
        kappa3 = (p_o - p_e) / (1 - p_e) if p_e < 1 else 0.0
        both_pos = sum(1 for v in common if ds_modal[method][v] == "vulnerable" and qw[method][v] == "vulnerable")
        pos_union = sum(1 for v in common if ds_modal[method][v] == "vulnerable" or qw[method][v] == "vulnerable")
        disagree = [{"variant": v, "deepseek": ds_modal[method][v], "qwen": qw[method][v]}
                    for v in common if ds_modal[method][v] != qw[method][v]]
        out[method] = {"n": n, "exact_agreement": len(exact),
                       "binary_vulnerable_agreement": len(pos),
                       "binary_kappa": round(kappa, 3),
                       "cohen_kappa_3class": round(kappa3, 3),
                       "both_positive": both_pos, "positive_union": pos_union,
                       "disagreements": disagree}
    OUT.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
