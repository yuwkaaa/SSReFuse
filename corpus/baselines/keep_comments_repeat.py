#!/usr/bin/env python3
"""Fresh cache-disabled repeats of the comment-kept ablation.

Same 24-variant paired sample and guard-aware judge as keep_comments.py, but
with the response cache disabled, temperature 0, high reasoning effort, and
browser headers from ua.py. Results stream to keep-comments-repeats.json.
"""
from __future__ import annotations

import argparse
import json
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "analysis"))

from whole_file import _inventory, _sample, _scores  # noqa: E402
from factorial_runner import load_browser_headers  # noqa: E402
from ssrefuse.corpus import Corpus  # noqa: E402
from ssrefuse.detectors.llm_judge import LLMJudge  # noqa: E402
from ssrefuse.env import describe, load  # noqa: E402
from ssrefuse.llm.cache import ResponseCache  # noqa: E402
from ssrefuse.llm.client import LLMClient  # noqa: E402

OUT = HERE / "keep-comments-repeats.json"
OUT_STRIPPED = HERE / "keep-comments-stripped-repeats.json"
_HEADERS: dict = {}


def run_one(row: dict, repeat: int, strip_comments: bool = False) -> dict:
    started = time.time()
    try:
        client = LLMClient(provider="deepseek", model="deepseek-flash",
                           temperature=0.0, reasoning_effort="high",
                           cache=ResponseCache(enabled=False),
                           extra_headers=_HEADERS)
        client.check_ready()
        judge = LLMJudge(client, max_rounds=2, slice_depth=2,
                         strip_comments=strip_comments)
        judgement = judge.judge_location(
            row["file"], row["line"], "inventory",
            hint={"lang": row["lang"], "framework": row["framework"]})
        return {
            "repeat": repeat, "variant": row["variant"],
            "label": row["label"], "lang": row["lang"],
            "guards": row["guards"], "verdict": judgement.verdict,
            "confidence": judgement.confidence, "rounds": judgement.rounds,
            "slice_lines": judgement.slice_lines,
            "reasoning_tokens": judgement.reasoning_tokens,
            "tokens_in": client.tokens_in, "tokens_out": client.tokens_out,
            "calls": client.calls, "seconds": round(time.time() - started, 3),
            "cached": judgement.cached,
            "reasoning": judgement.reasoning[:800],
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "repeat": repeat, "variant": row["variant"],
            "label": row["label"], "lang": row["lang"],
            "guards": row["guards"], "error": f"{type(exc).__name__}: {exc}",
            "seconds": round(time.time() - started, 3),
        }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repeats", default="1,2,3")
    parser.add_argument("--workers", type=int, default=3)
    parser.add_argument("--strip-comments", action="store_true",
                        help="run the matched comment-stripped arm on the same sample")
    args = parser.parse_args()
    strip_comments = bool(args.strip_comments)
    out_path = OUT_STRIPPED if strip_comments else OUT
    repeats = [int(x) for x in args.repeats.split(",") if x.strip()]
    print("env:", describe(load()), flush=True)
    global _HEADERS
    _HEADERS = load_browser_headers()
    print("browser headers:", ", ".join(sorted(_HEADERS)), flush=True)
    corpus = Corpus()
    rows = _sample(_inventory(corpus), 24)
    tasks = [(row, rep) for rep in repeats for row in rows]
    print(f"sample={len(rows)} repeats={repeats} tasks={len(tasks)}", flush=True)
    results = []
    lock = threading.Lock()
    started = time.time()
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = {pool.submit(run_one, row, rep, strip_comments): (row, rep)
                   for row, rep in tasks}
        for future in as_completed(futures):
            rec = future.result()
            with lock:
                results.append(rec)
            print(f"[{len(results)}/{len(tasks)}] r{rec['repeat']} "
                  f"{rec['variant']} -> {rec.get('verdict', 'ERROR')} "
                  f"sec={rec.get('seconds', 0)}", flush=True)
    results.sort(key=lambda r: (r["repeat"], r["variant"]))
    by_repeat = {}
    for rep in repeats:
        sub = [r for r in results if r["repeat"] == rep]
        verdicts = {r["variant"]: r.get("verdict", "parse_error") for r in sub}
        costs = {
            "calls": sum(int(r.get("calls") or 0) for r in sub),
            "reasoning_tokens": sum(int(r.get("reasoning_tokens") or 0) for r in sub),
            "tokens_in": sum(int(r.get("tokens_in") or 0) for r in sub),
            "tokens_out": sum(int(r.get("tokens_out") or 0) for r in sub),
            "seconds": round(sum(float(r.get("seconds") or 0) for r in sub), 1),
        }
        by_repeat[str(rep)] = {
            "scores": _scores(rows, verdicts),
            "verdicts": verdicts,
            "cost": costs,
            "errors": [r for r in sub if r.get("error")],
        }
    payload = {
        "ablation": ("comments stripped (strip_comments=True), same 24 sample, cache disabled"
                     if strip_comments else
                     "comments kept (strip_comments=False), same 24 sample, cache disabled"),
        "model": "deepseek-flash",
        "effort": "high",
        "temperature": 0.0,
        "cache_enabled": False,
        "sample": {"size": len(rows), "ids": [r["variant"] for r in rows]},
        "repeats": by_repeat,
        "results": results,
        "elapsed_seconds": round(time.time() - started, 1),
    }
    out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    for rep in repeats:
        print(f"repeat {rep}: {by_repeat[str(rep)]['scores']} "
              f"cost={by_repeat[str(rep)]['cost']}", flush=True)
    print(f"wrote {out_path}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
