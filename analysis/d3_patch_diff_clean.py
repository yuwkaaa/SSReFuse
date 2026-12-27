#!/usr/bin/env python3
"""Clean cache-disabled D3 patch-differential run with neutral context labels.

Uses corpus/realworld/cve2026/patch_diff.py after its context labels were
replaced by revision-relative file paths. Writes results/patch-diff-clean.json
(ignored run artifact; only verdicts are later copied into de-identified CSVs).
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(HERE))

from factorial_runner import load_browser_headers  # noqa: E402
from ssrefuse.detectors.llm_judge import LLMJudge  # noqa: E402
from ssrefuse.env import describe, load  # noqa: E402
from ssrefuse.llm.cache import ResponseCache  # noqa: E402
from ssrefuse.llm.client import LLMClient  # noqa: E402

PD_PATH = REPO / "corpus" / "realworld" / "cve2026" / "patch_diff.py"
OUT = REPO / "results" / "patch-diff-clean.json"


def _load_pd():
    spec = importlib.util.spec_from_file_location("patch_diff_clean", PD_PATH)
    pd = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(pd)
    return pd


def _run_case(case: dict, args, headers: dict, pd) -> dict:
    started = time.time()
    client = LLMClient(
        provider=args.provider, model=args.model,
        reasoning_effort=args.effort,
        cache=ResponseCache(enabled=False),
        extra_headers=headers,
    )
    client.check_ready()
    judge = LLMJudge(client, max_rounds=2, slice_depth=2, strip_comments=True)
    vfile, vline = case["vulnerable"]
    ffile, fline = case["fixed"]
    vuln = pd._one(judge, vfile, vline, case["lang"], case["framework"],
                   case["vulnerable_context"])
    fixed = pd._one(judge, ffile, fline, case["lang"], case["framework"],
                    case["fixed_context"])
    return {
        "cve": case["cve"],
        "vulnerable": vuln,
        "fixed": fixed,
        "guard_recognized": (
            bool(fixed["validated_expression"])
            and fixed["same_value_validated_and_fetched"] is True
        ),
        "discriminated": (
            vuln["verdict"] == "vulnerable" and fixed["verdict"] == "safe"
        ),
        "seconds": round(time.time() - started, 1),
        "calls": client.calls,
        "tokens_in": client.tokens_in,
        "tokens_out": client.tokens_out,
        "reasoning_tokens": client.reasoning_tokens,
        "client": client.describe(),
    }


def _write(path: Path, rows: list[dict], args, started: float, partial: bool) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "provider": args.provider,
        "model": args.model,
        "effort": args.effort,
        "temperature": 0.0,
        "cache_enabled": False,
        "labels": "neutral revision-relative paths",
        "rows": rows,
        "partial": partial,
        "elapsed_seconds": round(time.time() - started, 1),
        "calls": sum(int(r.get("calls", 0)) for r in rows),
        "tokens_in": sum(int(r.get("tokens_in", 0)) for r in rows),
        "tokens_out": sum(int(r.get("tokens_out", 0)) for r in rows),
        "reasoning_tokens": sum(int(r.get("reasoning_tokens", 0)) for r in rows),
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--provider", default="openrouter")
    ap.add_argument("--model", default="deepseek/deepseek-v4.1-flash-1214")
    ap.add_argument("--effort", default="high")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--cves", default="")
    ap.add_argument("--out", default=str(OUT))
    args = ap.parse_args()
    print("env:", describe(load()), flush=True)
    headers = load_browser_headers()
    print("browser headers:", ", ".join(sorted(headers)), flush=True)
    pd = _load_pd()
    wanted = [c.strip() for c in args.cves.split(",") if c.strip()]
    cases = [c for c in pd.CASES if not wanted or c["cve"] in wanted]
    print(f"cases={len(cases)} provider={args.provider} model={args.model} "
          f"workers={args.workers}", flush=True)
    started = time.time()
    rows_by_cve: dict[str, dict] = {}
    out = Path(args.out)
    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        futs = {pool.submit(_run_case, c, args, headers, pd): c for c in cases}
        for fut in as_completed(futs):
            case = futs[fut]
            try:
                row = fut.result()
            except Exception as exc:  # noqa: BLE001
                print(f"{case['cve']:<22} ERROR {type(exc).__name__}: {exc}", flush=True)
                continue
            rows_by_cve[case["cve"]] = row
            ordered = [rows_by_cve[c["cve"]] for c in cases if c["cve"] in rows_by_cve]
            _write(out, ordered, args, started, partial=len(ordered) < len(cases))
            print(f"{case['cve']:<22} vuln={row['vulnerable']['verdict']:<18} "
                  f"fixed={row['fixed']['verdict']:<18} "
                  f"guard={row['guard_recognized']} "
                  f"discriminated={row['discriminated']} sec={row['seconds']}",
                  flush=True)
    ordered = [rows_by_cve[c["cve"]] for c in cases if c["cve"] in rows_by_cve]
    _write(out, ordered, args, started, partial=len(ordered) < len(cases))
    print(f"wrote {out.relative_to(REPO).as_posix()} rows={len(ordered)}/{len(cases)} "
          f"elapsed={round(time.time() - started, 1)}", flush=True)
    return 0 if len(ordered) == len(cases) else 1


if __name__ == "__main__":
    raise SystemExit(main())
