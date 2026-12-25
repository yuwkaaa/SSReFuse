#!/usr/bin/env python3
"""Cache-disabled rerun of the D3 patch-differential judge (4 CVE pairs).

Same cases, prompt, model (deepseek-flash, high effort), and context as
corpus/realworld/cve2026/patch_diff.py, but with the response cache disabled
and browser headers supplied from ua.py.
"""
from __future__ import annotations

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
OUT = REPO / "results" / "patch-diff-fresh.json"


def main() -> int:
    print("env:", describe(load()), flush=True)
    headers = load_browser_headers()
    print("browser headers:", ", ".join(sorted(headers)), flush=True)
    spec = importlib.util.spec_from_file_location("patch_diff", PD_PATH)
    pd = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pd)
    client = LLMClient(provider="deepseek", model="deepseek-flash",
                       reasoning_effort="high",
                       cache=ResponseCache(enabled=False),
                       extra_headers=headers)
    client.check_ready()
    judge = LLMJudge(client, max_rounds=2, slice_depth=2, strip_comments=True)
    rows = []
    started = time.time()
    for case in pd.CASES:
        vfile, vline = case["vulnerable"]
        ffile, fline = case["fixed"]
        if not (pd.SRC / vfile).exists() or not (pd.SRC / ffile).exists():
            rows.append({"cve": case["cve"], "status": "source missing"})
            continue
        t0 = time.time()
        vuln = pd._one(judge, vfile, vline, case["lang"], case["framework"],
                       case["vulnerable_context"])
        fixed = pd._one(judge, ffile, fline, case["lang"], case["framework"],
                        case["fixed_context"])
        row = {
            "cve": case["cve"], "vulnerable": vuln, "fixed": fixed,
            "guard_recognized": (
                bool(fixed["validated_expression"])
                and fixed["same_value_validated_and_fetched"] is True
            ),
            "discriminated": (
                vuln["verdict"] == "vulnerable" and fixed["verdict"] == "safe"
            ),
            "seconds": round(time.time() - t0, 1),
        }
        rows.append(row)
        print(f"{case['cve']:<20} vuln={vuln['verdict']:<18} "
              f"fixed={fixed['verdict']:<18} "
              f"guard={row['guard_recognized']} "
              f"discriminated={row['discriminated']} sec={row['seconds']}",
              flush=True)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps({
        "model": client.model, "effort": client.reasoning_effort,
        "cache_enabled": False, "rows": rows,
        "elapsed_seconds": round(time.time() - started, 1),
        "client": client.describe(),
    }, indent=2), encoding="utf-8")
    print(f"wrote {OUT} elapsed={round(time.time() - started, 1)}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
