#!/usr/bin/env python3
"""Ablation: one judging round instead of the ask-back loop.

The high arm used up to two rounds; only six of 66 candidates actually reached
round two. This script re-runs the same inventory candidates with
``max_rounds=1``. The first-round prompts were already served in the high run,
so the comparison should be cache-served and cost zero new tokens; the result
records cache hits to make that visible.

Run from the repository root in the host Python environment:

    python corpus/baselines/rounds_ablation.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from ssrefuse.corpus import Corpus  # noqa: E402
from ssrefuse.detectors.base import Candidate  # noqa: E402
from ssrefuse.detectors.llm_judge import LLMJudge  # noqa: E402
from ssrefuse.env import describe, load  # noqa: E402
from ssrefuse.llm.cache import ResponseCache  # noqa: E402
from ssrefuse.llm.client import LLMClient  # noqa: E402

STATIC = REPO / "results" / "static-runs.json"
OUT = Path(__file__).resolve().parent / "rounds-1-results.json"


def _candidates() -> list[Candidate]:
    runs = json.loads(STATIC.read_text(encoding="utf-8"))
    inventory = next(run for run in runs if run["detector"] == "inventory")
    out = []
    for raw in inventory["candidates"]:
        file = raw["file"]
        if file.startswith("/work/"):
            file = str(REPO / file[len("/work/"):])
        out.append(Candidate(**{**raw, "file": file}))
    return out


def main() -> int:
    print("env:", describe(load()))
    corpus = Corpus()
    candidates = _candidates()
    cache = ResponseCache(enabled=True)
    client = LLMClient(provider="deepseek", model="deepseek-flash",
                       reasoning_effort="high", cache=cache)
    client.check_ready()
    judge = LLMJudge(client, max_rounds=1, slice_depth=2, strip_comments=True)
    judgements = judge.judge_candidates(candidates, corpus)

    flagged = set()
    verdicts = {}
    for judgement in judgements:
        verdicts[judgement.verdict] = verdicts.get(judgement.verdict, 0) + 1
        variant = corpus.attribute(judgement.file, judgement.line)
        if variant is not None and judgement.verdict == "vulnerable":
            flagged.add(variant.id)
    vulnerable = {v.id for v in corpus.variants if v.label == "vulnerable"}
    safe = {v.id for v in corpus.variants if v.label == "safe"}
    tp = len(flagged & vulnerable)
    fp = len(flagged & safe)
    fn = len(vulnerable - flagged)
    tn = len(safe - flagged)
    precision = tp / (tp + fp) if (tp + fp) else None
    recall = tp / (tp + fn) if (tp + fn) else None
    f1 = (2 * precision * recall / (precision + recall)
          if precision and recall else None)
    result = {
        "ablation": "one round (max_rounds=1), same inventory candidates, high effort",
        "candidates": len(judgements),
        "verdicts": verdicts,
        "flagged_variants": sorted(flagged),
        "scores": {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
                   "precision": precision, "recall": recall, "f1": f1},
        "cache": cache.stats(),
        "client": client.describe(),
        "judgements": [j.as_dict() for j in judgements],
    }
    OUT.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(f"candidates {len(judgements)} verdicts {verdicts}")
    print(f"TP={tp} FP={fp} FN={fn} TN={tn} "
          f"P={None if precision is None else round(precision, 3)} "
          f"R={None if recall is None else round(recall, 3)} "
          f"F1={None if f1 is None else round(f1, 3)}")
    print(f"cache {cache.stats()}, client calls {client.calls}, "
          f"reasoning tokens {client.reasoning_tokens}")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
