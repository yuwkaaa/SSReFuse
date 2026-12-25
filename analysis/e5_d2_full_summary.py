#!/usr/bin/env python3
"""Summarize the full-D2 Qwen run (both arms) in analysis/e5_d2_cross_model/raw.jsonl."""
from __future__ import annotations

import json
import statistics
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
RAW = HERE / "e5_d2_cross_model" / "raw.jsonl"
OUT_JSON = HERE / "e5_d2_cross_model" / "summary.json"
OUT_MD = HERE / "e5_d2_cross_model" / "summary.md"


def status(verdict: str) -> str:
    if verdict in ("vulnerable", "safe"):
        return verdict
    if verdict == "needs_dynamic_test":
        return "abstain"
    return "parse_error"


def metrics(rows: list[dict]) -> dict:
    # rows have label (vulnerable/safe) for whole-file; for guard use mapping.
    tp = fp = fn = tn = abst = 0
    per_lang = defaultdict(lambda: Counter())
    for r in rows:
        label = r["label"]
        v = status(r.get("verdict", ""))
        lang = r.get("lang", "?")
        c = per_lang[lang]
        if v == "abstain":
            abst += 1
            c["abstain"] += 1
            if label == "vulnerable":
                fn += 1
            else:
                tn += 1
        elif v == "vulnerable":
            if label == "vulnerable":
                tp += 1; c["tp"] += 1
            else:
                fp += 1; c["fp"] += 1
        elif v == "safe":
            if label == "vulnerable":
                fn += 1; c["fn"] += 1
            else:
                tn += 1; c["tn"] += 1
        else:
            if label == "vulnerable":
                fn += 1
            else:
                tn += 1
            c["parse_error"] += 1
    p = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * p * rec / (p + rec) if p + rec else 0.0
    return {
        "n": len(rows), "tp": tp, "fp": fp, "fn": fn, "tn": tn, "abstain": abst,
        "precision": round(p, 4), "recall": round(rec, 4), "f1": round(f1, 4),
        "coverage": round(1 - abst / len(rows), 4) if rows else 0.0,
        "per_lang": {k: dict(v) for k, v in sorted(per_lang.items())},
    }


def main() -> int:
    raw = [json.loads(l) for l in RAW.read_text(encoding="utf-8").splitlines() if l.strip()]
    error_rows = [r for r in raw if r.get("error")]
    ok = [r for r in raw if not r.get("error")]
    # Guard rows lack label in raw; attach label from D2 whole-file rows.
    truth = {}
    base = json.loads((Path(__file__).resolve().parent.parent / "results" / "heldout" / "d2" / "whole-file-results.json").read_text(encoding="utf-8"))
    for r in base["whole_file"]["results"]:
        truth[(r["file"], r["line"])] = (r["label"], r["variant"], r["lang"])
    by_method = defaultdict(list)
    for r in ok:
        if r["method"] == "guard_aware_high" and "label" not in r:
            label, variant, lang = truth[(r["file"], r["line"])]
            r = dict(r, label=label, variant=variant, lang=lang)
        by_method[r["method"]].append(r)
    expected = {
        "whole_file_generic_high": {r["variant"] for r in base["whole_file"]["results"]},
        "guard_aware_high": {f"{r['file']}:{r['line']}" for r in base["whole_file"]["results"]},
    }
    residual = {}
    for method, targets in expected.items():
        rows = by_method.get(method, [])
        seen = {r.get("target") for r in rows}
        residual[method] = sorted(targets - seen)
    out = {"raw_rows": len(raw), "error_rows": len(error_rows),
           "errors": sum(len(v) for v in residual.values()),
           "residual_errors": residual, "methods": {}}
    for method, rows in sorted(by_method.items()):
        m = metrics(rows)
        m["calls"] = sum(int(r.get("calls") or 0) for r in rows)
        m["tokens_in"] = sum(int(r.get("tokens_in") or 0) for r in rows)
        m["tokens_out"] = sum(int(r.get("tokens_out") or 0) for r in rows)
        m["reasoning_tokens"] = sum(int(r.get("reasoning_tokens") or 0) for r in rows)
        m["seconds_sum"] = round(sum(float(r.get("seconds") or 0) for r in rows), 1)
        m["repeats"] = sorted({int(r.get("repeat", 1)) for r in rows})
        out["methods"][method] = m
    out["error_targets"] = [(r.get("method"), r.get("target"), str(r.get("error"))[:160]) for r in error_rows]
    OUT_JSON.write_text(json.dumps(out, indent=2), encoding="utf-8")
    lines = ["# Full-D2 Qwen run summary", "",
             f"raw_rows={len(raw)} error_rows={len(error_rows)} "
             f"residual_errors={out['errors']}", ""]
    for method, m in out["methods"].items():
        lines.append(f"## {method}")
        lines.append(json.dumps(m, indent=2))
        lines.append("")
    if out["error_targets"]:
        lines.append("## Error attempts (may include retried targets)")
        for e in out["error_targets"]:
            lines.append(f"- {e}")
    if out["errors"]:
        lines.append("## Residual errors")
        lines.append(json.dumps(residual, indent=2))
    OUT_MD.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps({k: {kk: vv for kk, vv in v.items() if kk not in ("per_lang",)} for k, v in out["methods"].items()}, indent=2))
    print("raw_rows", len(raw), "error_rows", len(error_rows), "residual_errors", out["errors"])
    if out["errors"]:
        print("RESIDUAL", json.dumps(residual))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
