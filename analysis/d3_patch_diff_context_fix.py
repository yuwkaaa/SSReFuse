#!/usr/bin/env python3
"""One-side retry for D3 expansion fixed contexts after adding missing code.

The first expansion run for Vvveb 1.0.8.6 and smallcode 1.1.0 gave the judge
slices that omitted getUrl() and assertEndpointAllowed(), respectively, which
the judge explicitly requested. This script reruns only the fixed sides with
the corrected context in corpus/realworld/cve2026/patch_diff.py and writes
results/patch-diff-fresh-expansion-retry.json.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(HERE))

from factorial_runner import load_browser_headers  # noqa: E402
from ssrefuse.env import describe, load  # noqa: E402
from ssrefuse.detectors.llm_judge import LLMJudge  # noqa: E402
from ssrefuse.llm.cache import ResponseCache  # noqa: E402
from ssrefuse.llm.client import LLMClient  # noqa: E402

PD_PATH = REPO / "corpus" / "realworld" / "cve2026" / "patch_diff.py"
OUT = REPO / "results" / "patch-diff-fresh-expansion-retry.json"
DEFAULT_CVES = ["CVE-2026-55232", "CVE-2026-158899"]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--provider", default="openrouter")
    parser.add_argument("--model", default="deepseek/deepseek-v4.1-flash-1214")
    parser.add_argument("--effort", default="high")
    parser.add_argument("--cves", default=",".join(DEFAULT_CVES))
    args = parser.parse_args()
    wanted = [c.strip() for c in args.cves.split(",") if c.strip()]
    print("env:", describe(load()), flush=True)
    headers = load_browser_headers()
    print("browser headers:", ", ".join(sorted(headers)), flush=True)
    spec = importlib.util.spec_from_file_location("patch_diff", PD_PATH)
    pd = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pd)
    client = LLMClient(provider=args.provider, model=args.model,
                       reasoning_effort=args.effort,
                       cache=ResponseCache(enabled=False),
                       extra_headers=headers)
    client.check_ready()
    judge = LLMJudge(client, max_rounds=2, slice_depth=2, strip_comments=True)
    cases = [c for c in pd.CASES if c["cve"] in wanted]
    rows = []
    started = time.time()
    for case in cases:
        ffile, fline = case["fixed"]
        t0 = time.time()
        fixed = pd._one(judge, ffile, fline, case["lang"], case["framework"],
                        case["fixed_context"])
        row = {
            "cve": case["cve"], "side": "fixed", "fixed": fixed,
            "context": case["fixed_context"],
            "seconds": round(time.time() - t0, 1),
        }
        rows.append(row)
        OUT.parent.mkdir(parents=True, exist_ok=True)
        OUT.write_text(json.dumps({
            "provider": args.provider, "model": client.model,
            "effort": client.reasoning_effort, "cache_enabled": False,
            "rows": rows, "partial": len(rows) < len(cases),
            "elapsed_seconds": round(time.time() - started, 1),
            "client": client.describe(),
        }, indent=2), encoding="utf-8")
        print(f"{case['cve']} fixed={fixed['verdict']} "
              f"guard={bool(fixed['validated_expression']) and fixed['same_value_validated_and_fetched'] is True} "
              f"sec={row['seconds']}", flush=True)
    OUT.write_text(json.dumps({
        "provider": args.provider, "model": client.model,
        "effort": client.reasoning_effort, "cache_enabled": False,
        "rows": rows, "partial": False,
        "elapsed_seconds": round(time.time() - started, 1),
        "client": client.describe(),
    }, indent=2), encoding="utf-8")
    print(f"wrote {OUT}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
