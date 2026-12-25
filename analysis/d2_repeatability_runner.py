#!/usr/bin/env python3
"""D2 repeatability runner: fresh cache-disabled repeats of the two LLM arms.

Repeat 1 was produced on 2026-12-17 by corpus/heldout/run_heldout.py with the
cache disabled. This runner adds repeats 2..N on the frozen 36-case D2 set
under the same protocol: temperature 0, high reasoning effort, comments and
docstrings stripped, cache disabled, and the same whole-file generic prompt /
guard-aware judge settings. Results stream to analysis/repeatability_d2/raw.jsonl.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "corpus" / "heldout"))

import run_heldout as rh  # noqa: E402
from factorial_runner import load_browser_headers  # noqa: E402
from ssrefuse import env as env_mod  # noqa: E402
from ssrefuse.detectors.llm_judge import LLMJudge  # noqa: E402
from ssrefuse.detectors.base import Candidate  # noqa: E402
from ssrefuse.llm.cache import ResponseCache  # noqa: E402
from ssrefuse.llm.client import LLMClient  # noqa: E402

OUT_DIR = HERE / "repeatability_d2"
RAW_JSONL = OUT_DIR / "raw.jsonl"
META_JSON = OUT_DIR / "run_metadata.json"
_HEADERS: dict = {}


def _key(rec: dict) -> str:
    return f"{rec['method']}|{rec['repeat']}|{rec['target']}"


def load_done() -> set[str]:
    done: set[str] = set()
    if RAW_JSONL.exists():
        for line in RAW_JSONL.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not rec.get("error"):
                done.add(_key(rec))
    return done


def target_lists():
    corpus = rh.load_d2()
    rows = rh._inventory_rows(corpus)
    unique_rows = rh._unique_rows(rows)
    seen: set[tuple[str, int]] = set()
    locations = []
    for row in sorted(rows, key=lambda r: (r["file"], r["line"])):
        key = (row["file"], row["line"])
        if key in seen:
            continue
        seen.add(key)
        locations.append((row["file"], row["line"]))
    return corpus, unique_rows, locations


def _client(provider: str, model: str | None, temperature: float) -> LLMClient:
    return LLMClient(provider=provider, model=model, temperature=temperature,
                     reasoning_effort="high",
                     cache=ResponseCache(enabled=False),
                     extra_headers=_HEADERS)


def run_whole(row: dict, repeat: int, provider: str, model: str | None,
              temperature: float) -> dict:
    started = time.time()
    try:
        client = _client(provider, model, temperature)
        client.check_ready()
        path = REPO / row["file"]
        lines = rh._strip_source(path, path.read_text(encoding="utf-8"))
        prompt = rh._whole_file_prompt(row, lines)
        completion = client.complete(prompt, system=rh.WF_SYSTEM)
        answer = rh._parse_answer(completion.text)
        return {
            "method": "whole_file_generic_high", "repeat": repeat,
            "target": row["variant"], "file": row["file"],
            "line": row["line"], "variant": row["variant"],
            "label": row["label"], "verdict": answer["verdict"],
            "confidence": answer.get("confidence", 0.0),
            "reasoning": answer.get("reasoning", ""),
            "parse_error": "", "rounds": 1, "calls": client.calls,
            "reasoning_tokens": client.reasoning_tokens,
            "tokens_in": client.tokens_in, "tokens_out": client.tokens_out,
            "seconds": round(time.time() - started, 3),
            "cached": completion.cached, "prompt_chars": len(prompt),
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "method": "whole_file_generic_high", "repeat": repeat,
            "target": row["variant"], "file": row["file"],
            "line": row["line"], "variant": row["variant"],
            "label": row["label"],
            "error": f"{type(exc).__name__}: {exc}",
            "seconds": round(time.time() - started, 3),
        }


def run_guard(location: tuple[str, int], corpus, repeat: int, provider: str,
              model: str | None, temperature: float) -> dict:
    file, line = location
    started = time.time()
    try:
        client = _client(provider, model, temperature)
        client.check_ready()
        judge = LLMJudge(client, max_rounds=2, strip_comments=True)
        hint = {"lang": "python", "framework": "flask"}
        variant = corpus.attribute(file, line)
        if variant is not None:
            hint["lang"] = variant.lang
            hint["framework"] = corpus.apps[variant.app].framework
        judgement = judge.judge_location(file, line, "inventory", hint)
        return {
            "method": "guard_aware_high", "repeat": repeat,
            "target": f"{file}:{line}", "file": file, "line": line,
            "verdict": judgement.verdict,
            "confidence": judgement.confidence,
            "reasoning": judgement.reasoning,
            "parse_error": judgement.parse_error,
            "rounds": judgement.rounds,
            "requested": judgement.requested,
            "unknowns": judgement.unknowns,
            "calls": client.calls,
            "reasoning_tokens": client.reasoning_tokens,
            "tokens_in": client.tokens_in, "tokens_out": client.tokens_out,
            "seconds": round(time.time() - started, 3),
            "cached": judgement.cached,
            "slice_lines": judgement.slice_lines,
            "raw_head": judgement.raw[:1000],
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "method": "guard_aware_high", "repeat": repeat,
            "target": f"{file}:{line}", "file": file, "line": line,
            "error": f"{type(exc).__name__}: {exc}",
            "seconds": round(time.time() - started, 3),
        }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repeats", default="2,3")
    parser.add_argument("--provider", default="deepseek")
    parser.add_argument("--model", default="deepseek-flash")
    parser.add_argument("--temperature", type=float, default=0.0)
    parser.add_argument("--workers", type=int, default=3)
    args = parser.parse_args()
    repeats = [int(x) for x in args.repeats.split(",") if x.strip()]
    print("env:", env_mod.describe(env_mod.load()), flush=True)
    global _HEADERS
    _HEADERS = load_browser_headers()
    print("browser headers:", ", ".join(sorted(_HEADERS)), flush=True)
    corpus, whole_rows, locations = target_lists()
    tasks = []
    for repeat in repeats:
        for row in whole_rows:
            tasks.append(("whole_file_generic_high", repeat, row["variant"], row))
        for loc in locations:
            tasks.append(("guard_aware_high", repeat, f"{loc[0]}:{loc[1]}", loc))
    done = load_done()
    pending = [t for t in tasks if f"{t[0]}|{t[1]}|{t[2]}" not in done]
    print(f"whole={len(whole_rows)} guard_locs={len(locations)} "
          f"repeats={repeats} tasks={len(tasks)} done={len(tasks)-len(pending)} "
          f"pending={len(pending)}", flush=True)
    if not pending:
        print("nothing to do")
        return 0
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    META_JSON.write_text(json.dumps({
        "provider": args.provider, "model": args.model,
        "temperature": args.temperature, "reasoning_effort": "high",
        "cache_enabled": False, "comments_stripped": True,
        "repeats": repeats, "whole_targets": len(whole_rows),
        "guard_locations": len(locations),
        "browser_headers_used": sorted(_HEADERS),
    }, indent=2), encoding="utf-8")
    write_lock = threading.Lock()
    errors = 0
    finished = 0
    started = time.time()
    with RAW_JSONL.open("a", encoding="utf-8") as handle, \
            ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = {}
        for method, repeat, target, payload in pending:
            if method == "whole_file_generic_high":
                fut = pool.submit(run_whole, payload, repeat, args.provider,
                                  args.model, args.temperature)
            else:
                fut = pool.submit(run_guard, payload, corpus, repeat,
                                  args.provider, args.model, args.temperature)
            futures[fut] = (method, repeat, target)
        for future in as_completed(futures):
            method, repeat, target = futures[future]
            try:
                rec = future.result()
            except Exception as exc:  # noqa: BLE001
                rec = {"method": method, "repeat": repeat, "target": target,
                       "error": f"worker exception: {exc}"}
            if rec.get("error"):
                errors += 1
            with write_lock:
                handle.write(json.dumps(rec) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            finished += 1
            print(f"[{finished}/{len(pending)}] {method} r{repeat} {target} "
                  f"-> {rec.get('verdict', 'ERROR')} "
                  f"calls={rec.get('calls', 0)} tok={rec.get('reasoning_tokens', 0)} "
                  f"sec={rec.get('seconds', 0)} elapsed={round(time.time()-started, 1)}",
                  flush=True)
    print(f"done={finished} errors={errors} elapsed={round(time.time()-started, 1)}")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
