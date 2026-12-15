#!/usr/bin/env python3
"""Ablation: keep comments and docstrings in the sliced judge prompt.

The guarded judge strips comments before slicing. The lab comments name guard
behaviour and sometimes the bypass, so a comment-kept arm measures how much the
model leans on annotations. Same 24-variant paired sample as whole_file.py,
same candidates and high effort; only `strip_comments` changes.

Run from the repository root with the key in .env:

    python corpus/baselines/keep_comments.py
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(HERE))

from whole_file import _existing_high, _inventory, _sample, _scores  # noqa: E402
from ssrefuse.corpus import Corpus  # noqa: E402
from ssrefuse.detectors.llm_judge import LLMJudge  # noqa: E402
from ssrefuse.env import describe, load  # noqa: E402
from ssrefuse.llm.cache import ResponseCache  # noqa: E402
from ssrefuse.llm.client import LLMClient  # noqa: E402

OUT = HERE / "keep-comments-results.json"


def main() -> int:
    print("env:", describe(load()))
    corpus = Corpus()
    rows = _sample(_inventory(corpus), 24)
    cache = ResponseCache(enabled=True)
    client = LLMClient(provider="deepseek", model="deepseek-flash",
                       reasoning_effort="high", cache=cache)
    client.check_ready()
    judge = LLMJudge(client, max_rounds=2, slice_depth=2, strip_comments=False)
    started = time.time()
    verdicts = {}
    results = []
    for row in rows:
        judgement = judge.judge_location(
            row["file"], row["line"], "inventory",
            hint={"lang": row["lang"], "framework": row["framework"]})
        verdicts[row["variant"]] = judgement.verdict
        results.append({
            "variant": row["variant"],
            "label": row["label"],
            "lang": row["lang"],
            "guards": row["guards"],
            "verdict": judgement.verdict,
            "confidence": judgement.confidence,
            "rounds": judgement.rounds,
            "slice_lines": judgement.slice_lines,
            "reasoning_tokens": judgement.reasoning_tokens,
            "cached": judgement.cached,
            "reasoning": judgement.reasoning[:800],
        })
        print(f"{row['variant']:<8} {row['label']:<10} "
              f"{judgement.verdict:<18} cached={judgement.cached}")
    high = _existing_high(corpus)
    stripped = {row["variant"]: high.get(row["variant"], "missing") for row in rows}
    result = {
        "ablation": "comments kept (strip_comments=False), same 24 sample",
        "model": client.model,
        "effort": client.reasoning_effort,
        "sample": {
            "size": len(rows),
            "ids": [row["variant"] for row in rows],
        },
        "comments_kept": {"scores": _scores(rows, verdicts),
                          "verdicts": verdicts, "results": results},
        "comments_stripped_existing": {"scores": _scores(rows, stripped),
                                       "verdicts": stripped},
        "cost": {
            "calls": client.calls,
            "reasoning_tokens": client.reasoning_tokens,
            "seconds": round(time.time() - started, 1),
            "cache": cache.stats(),
        },
        "client": client.describe(),
    }
    OUT.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print("comments kept:", result["comments_kept"]["scores"])
    print("comments stripped:", result["comments_stripped_existing"]["scores"])
    print("cost:", result["cost"])
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
