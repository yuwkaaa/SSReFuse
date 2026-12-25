#!/usr/bin/env python3
"""Whole-file generic LLM baseline on the four D3 CVE revision pairs.

Two conditions per revision:
  file          - the target file only (comments stripped)
  with_context  - the target file followed by the same related context files
                  used by patch_diff.py (comments stripped)

Same model, high reasoning effort, temperature 0, cache disabled, browser
headers from ua.py. Writes corpus/realworld/cve2026/whole-file-results.json.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "corpus" / "baselines"))
sys.path.insert(0, str(REPO / "analysis"))
sys.path.insert(0, str(HERE))

from patch_diff import CASES, SRC  # noqa: E402
from whole_file import _parse, _prompt, _strip, SYSTEM  # noqa: E402
from factorial_runner import load_browser_headers  # noqa: E402
from ssrefuse.env import describe, load  # noqa: E402
from ssrefuse.llm.cache import ResponseCache  # noqa: E402
from ssrefuse.llm.client import LLMClient  # noqa: E402

OUT = HERE / "whole-file-results.json"


def _lines(path: Path) -> list[str]:
    return _strip(path, path.read_text(encoding="utf-8"))


def _combined(target: Path, context: list[dict]) -> list[str]:
    lines = _lines(target)
    seen = {target.resolve()}
    for item in context:
        path = SRC / item["path"]
        if path.resolve() in seen or not path.exists():
            continue
        seen.add(path.resolve())
        lines.append("")
        lines.append(f"# --- related file: {item['path']} ---")
        lines.extend(_lines(path))
    return lines


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--workers", type=int, default=2)
    args = parser.parse_args()
    print("env:", describe(load()), flush=True)
    headers = load_browser_headers()
    print("browser headers:", ", ".join(sorted(headers)), flush=True)
    tasks = []
    for case in CASES:
        for side in ("vulnerable", "fixed"):
            rel, line = case[side]
            target = SRC / rel
            if not target.exists():
                print(f"MISSING source {rel}", flush=True)
                continue
            context = case.get(f"{side}_context", [])
            for condition in ("file", "with_context"):
                tasks.append((case, side, rel, line, target, context, condition))
    print(f"tasks={len(tasks)}", flush=True)
    rows = []
    for case, side, rel, line, target, context, condition in tasks:
        started = time.time()
        lines = _lines(target) if condition == "file" else _combined(target, context)
        row = {"file": rel, "lang": case["lang"], "line": line}
        prompt = _prompt(row, lines)
        try:
            client = LLMClient(provider="deepseek", model="deepseek-flash",
                               temperature=0.0, reasoning_effort="high",
                               cache=ResponseCache(enabled=False),
                               extra_headers=headers)
            client.check_ready()
            completion = client.complete(prompt, system=SYSTEM)
            answer = _parse(completion.text)
            rec = {
                "cve": case["cve"], "side": side, "condition": condition,
                "file": rel, "line": line, "lang": case["lang"],
                "verdict": answer["verdict"],
                "confidence": answer.get("confidence", 0.0),
                "reasoning": answer.get("reasoning", ""),
                "calls": client.calls,
                "reasoning_tokens": client.reasoning_tokens,
                "tokens_in": client.tokens_in, "tokens_out": client.tokens_out,
                "seconds": round(time.time() - started, 3),
                "cached": completion.cached, "prompt_chars": len(prompt),
            }
        except Exception as exc:  # noqa: BLE001
            rec = {
                "cve": case["cve"], "side": side, "condition": condition,
                "file": rel, "line": line, "lang": case["lang"],
                "error": f"{type(exc).__name__}: {exc}",
                "seconds": round(time.time() - started, 3),
            }
        rows.append(rec)
        print(f"{case['cve']:<20} {side:<10} {condition:<12} "
              f"-> {rec.get('verdict', 'ERROR')} "
              f"sec={rec.get('seconds', 0)}", flush=True)
    summary = {}
    for condition in ("file", "with_context"):
        sub = [r for r in rows if r["condition"] == condition]
        vuln = [r for r in sub if r["side"] == "vulnerable"]
        fixed = [r for r in sub if r["side"] == "fixed"]
        pairs = {}
        for r in sub:
            pairs.setdefault(r["cve"], {})[r["side"]] = r.get("verdict")
        discriminated = sum(
            1 for p in pairs.values()
            if p.get("vulnerable") == "vulnerable" and p.get("fixed") == "safe")
        summary[condition] = {
            "vulnerable_called_vulnerable": sum(
                1 for r in vuln if r.get("verdict") == "vulnerable"),
            "fixed_called_safe": sum(
                1 for r in fixed if r.get("verdict") == "safe"),
            "discriminated_pairs": discriminated,
            "vulnerable_n": len(vuln), "fixed_n": len(fixed),
        }
    payload = {
        "baseline": "whole-file single-shot generic LLM, comments stripped",
        "model": "deepseek-flash", "effort": "high", "temperature": 0.0,
        "cache_enabled": False, "rows": rows, "summary": summary,
    }
    OUT.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print("summary:", json.dumps(summary, indent=2), flush=True)
    print(f"wrote {OUT}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
