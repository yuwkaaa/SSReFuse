#!/usr/bin/env python3
"""Materialize per-variant repeat statuses for D2 (repeat 1 from the frozen
held-out predictions, repeats 2-3 from the repeatability raw log).

The exported CSV uses the same schema as `analysis/factorial/variant_status.csv`
so the table generator can compute definite TN, abstention split, and both
abstention scoring conventions consistently.
"""
from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(REPO))

from ssrefuse.corpus import Corpus  # noqa: E402

D2_TRUTH = REPO / "corpus" / "heldout" / "d2" / "ground-truth.yaml"
OUT = HERE / "heldout" / "d2_variant_status.csv"
METHODS = {"llm_whole_file_generic_high": "whole_file_generic_high",
           "llm_guard_aware_high": "guard_aware_high"}


def norm_status(value: str) -> str:
    value = (value or "").strip()
    if value in ("vulnerable", "safe"):
        return value
    return "abstain" if value in ("abstain", "needs_dynamic_test", "parse_error", "") else value


def main() -> int:
    corpus = Corpus(D2_TRUTH)
    rows: dict[tuple[str, int, str], dict] = {}
    # Repeat 1 from frozen D2 predictions.
    for row in csv.DictReader((HERE / "heldout" / "d2_predictions.csv").open(encoding="utf-8")):
        method = METHODS.get(row["method"])
        if not method:
            continue
        status = norm_status(row["status"])
        rows[(method, 1, row["variant_id"])] = {
            "method": method, "repeat": 1, "variant": row["variant_id"],
            "label": row["label"], "status": status,
            "predicted_positive": str(status == "vulnerable").lower(),
            "definite": str(status in ("vulnerable", "safe")).lower(),
        }
    # Repeats 2-3 from raw records (ignore provider-error lines from partial attempts).
    raw = HERE / "repeatability_d2" / "raw.jsonl"
    best: dict[tuple[str, int, str], tuple[tuple[int, float], dict]] = {}
    rank = {"vulnerable": 2, "safe": 0, "abstain": 1}
    for line in raw.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        if rec.get("error") or rec.get("repeat", 1) == 1:
            continue
        if rec.get("verdict") is None:
            continue
        method = rec.get("method")
        if method not in ("whole_file_generic_high", "guard_aware_high"):
            continue
        repeat = int(rec["repeat"])
        if rec.get("variant"):
            vid = rec["variant"]
        else:
            owners = corpus.attribute_all(rec["file"], int(rec["line"]))
            if not owners:
                continue
            # Shared/ambiguous locations pick every owner; keep best per owner.
            for owner in owners:
                vid = owner.id
                status = norm_status(rec.get("verdict", ""))
                key = (method, repeat, vid)
                cand = ((rank.get(status, 0),
                         float(rec.get("confidence") or 0.0)), {
                    "method": method, "repeat": repeat, "variant": vid,
                    "label": owner.label, "status": status,
                    "predicted_positive": str(status == "vulnerable").lower(),
                    "definite": str(status in ("vulnerable", "safe")).lower()})
                if key not in best or cand[0] > best[key][0]:
                    best[key] = cand
            continue
        variant = corpus.by_id(vid)
        status = norm_status(rec.get("verdict", ""))
        key = (method, repeat, vid)
        cand = ((rank.get(status, 0), float(rec.get("confidence") or 0.0)), {
            "method": method, "repeat": repeat, "variant": vid,
            "label": variant.label, "status": status,
            "predicted_positive": str(status == "vulnerable").lower(),
            "definite": str(status in ("vulnerable", "safe")).lower()})
        if key not in best or cand[0] > best[key][0]:
            best[key] = cand
    for key, (_, row) in best.items():
        rows[key] = row
    expected = {(m, r, v.id) for m in ("whole_file_generic_high", "guard_aware_high")
                for r in (1, 2, 3) for v in corpus.variants}
    missing = sorted(expected - set(rows))
    if missing:
        raise SystemExit(f"missing variant status rows: {missing[:10]} ({len(missing)})")
    ordered = [rows[k] for k in sorted(rows)]
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with OUT.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["method", "repeat", "variant", "label",
                                           "status", "predicted_positive", "definite"])
        w.writeheader()
        w.writerows(ordered)
    print(f"wrote {OUT} ({len(ordered)} rows)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
