#!/usr/bin/env python3
"""Ablation: fixed-CVE judgement with and without the attached guard code.

The final patch-differential run gave each fixed revision its guard/import
context. The first run gave none and got `needs_dynamic_test` on every fixed
side. This script re-judges the four fixed lines with no context; the prompts
are the original first-round prompts, so the comparison should be cache-served.

Run from the repository root with the key in .env:

    python corpus/baselines/context_ablation.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "corpus" / "realworld" / "cve2026"))

from patch_diff import CASES, _one  # noqa: E402
from ssrefuse.detectors.llm_judge import LLMJudge  # noqa: E402
from ssrefuse.env import describe, load  # noqa: E402
from ssrefuse.llm.cache import ResponseCache  # noqa: E402
from ssrefuse.llm.client import LLMClient  # noqa: E402

OUT = HERE / "context-ablation-results.json"
CONTEXT = REPO / "corpus" / "realworld" / "cve2026" / "patch-diff-results.json"


def main() -> int:
    print("env:", describe(load()))
    final = {}
    if CONTEXT.exists():
        raw = json.loads(CONTEXT.read_text(encoding="utf-8"))
        final = {row["cve"]: row["fixed"]["verdict"] for row in raw.get("rows", [])}
    cache = ResponseCache(enabled=True)
    client = LLMClient(provider="deepseek", model="deepseek-flash",
                       reasoning_effort="high", cache=cache)
    client.check_ready()
    judge = LLMJudge(client, max_rounds=2, slice_depth=2, strip_comments=True)
    rows = []
    for case in CASES:
        file, line = case["fixed"]
        no_context = _one(judge, file, line, case["lang"], case["framework"], [])
        rows.append({
            "cve": case["cve"],
            "fixed_file": file,
            "fixed_line": line,
            "no_context_verdict": no_context["verdict"],
            "with_context_verdict": final.get(case["cve"], "missing"),
            "no_context_confidence": no_context["confidence"],
            "reasoning": no_context["reasoning"][:800],
        })
        print(f"{case['cve']:<20} no_context={no_context['verdict']:<18} "
              f"with_context={final.get(case['cve'], 'missing')}")
    result = {
        "ablation": "fixed-revision judgement without attached guard/import context",
        "rows": rows,
        "cache": cache.stats(),
        "client": client.describe(),
    }
    OUT.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print("cache:", cache.stats(), "calls:", client.calls,
          "reasoning tokens:", client.reasoning_tokens)
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
