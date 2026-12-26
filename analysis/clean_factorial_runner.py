#!/usr/bin/env python3
"""Clean same-day, fixed-round 2x2 ablation on the 66 paired D1 variants.

Crosses context {whole file, local slice} with schema {generic, guard-aware},
with every cell held to exactly one LLM round and identical prompts/schemas
within each schema arm. One cache-disabled repeat per cell (264 tasks total:
66 whole-file variants x two schemas, 66 candidate locations x two schemas),
run in a single invocation so batch/date is fixed across cells.

Outputs:
  analysis/clean_factorial/raw.jsonl
  analysis/clean_factorial/run_metadata.json
  analysis/clean_factorial/summary.csv  (written by clean_factorial_summary.py)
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
sys.path.insert(0, str(REPO / "corpus" / "baselines"))
sys.path.insert(0, str(HERE))

import factorial_runner as fr  # noqa: E402
from ssrefuse import env as env_mod  # noqa: E402
from ssrefuse.corpus import Corpus  # noqa: E402
import whole_file as wf  # noqa: E402

OUT_DIR = HERE / "clean_factorial"
RAW_JSONL = OUT_DIR / "raw.jsonl"
META_JSON = OUT_DIR / "run_metadata.json"

METHODS = ("clean_whole_generic", "clean_whole_guard",
           "clean_slice_generic", "clean_slice_guard")


def _key(rec: dict) -> str:
    return f"{rec['method']}|{int(rec['repeat'])}|{rec['target']}"


def load_done() -> set[str]:
    done: set[str] = set()
    if not RAW_JSONL.exists():
        return done
    for line in RAW_JSONL.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if rec.get("error"):
            continue
        done.add(_key(rec))
    return done


def run_whole_generic(row: dict, provider: str, model: str | None,
                      temperature: float) -> dict:
    started = time.time()
    try:
        client = fr._client("high", provider, model, temperature)
        client.check_ready()
        path = REPO / row["file"]
        lines = wf._strip(path, path.read_text(encoding="utf-8"))
        prompt = wf._prompt(row, lines)
        completion = client.complete(prompt, system=wf.SYSTEM)
        answer = wf._parse(completion.text)
        return {
            "method": "clean_whole_generic", "repeat": 1,
            "target": row["variant"], "file": row["file"], "line": row["line"],
            "variant": row["variant"], "label": row["label"],
            "lang": row["lang"], "app": row["app"],
            "verdict": answer["verdict"],
            "confidence": answer.get("confidence", 0.0),
            "reasoning": answer.get("reasoning", ""),
            "parse_error": answer.get("parse_error", ""),
            "rounds": 1, "calls": client.calls,
            "reasoning_tokens": client.reasoning_tokens,
            "tokens_in": client.tokens_in, "tokens_out": client.tokens_out,
            "seconds": round(time.time() - started, 3),
            "cached": completion.cached, "prompt_chars": len(prompt),
        }
    except Exception as exc:  # noqa: BLE001
        return {"method": "clean_whole_generic", "repeat": 1,
                "target": row["variant"], "file": row["file"],
                "line": row["line"], "variant": row["variant"],
                "label": row["label"], "error": f"{type(exc).__name__}: {exc}",
                "seconds": round(time.time() - started, 3)}


def run_whole_guard(row: dict, provider: str, model: str | None,
                    temperature: float) -> dict:
    rec = fr.run_whole_guard(row, provider, model, temperature)
    rec["method"] = "clean_whole_guard"
    rec["repeat"] = 1
    return rec


def run_slice_generic(location: tuple[str, int], corpus: Corpus,
                      provider: str, model: str | None,
                      temperature: float) -> dict:
    rec = fr.run_slice_generic(location, corpus, provider, model, temperature)
    rec["method"] = "clean_slice_generic"
    rec["repeat"] = 1
    return rec


def run_slice_guard(location: tuple[str, int], corpus: Corpus,
                    provider: str, model: str | None,
                    temperature: float) -> dict:
    rec = fr.run_judge("clean_slice_guard", location, corpus, "high", 1,
                       provider, model, temperature)
    rec["method"] = "clean_slice_guard"
    rec["repeat"] = 1
    return rec


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--provider", default="deepseek")
    parser.add_argument("--model", default="deepseek-flash")
    parser.add_argument("--temperature", type=float, default=0.0)
    parser.add_argument("--workers", type=int, default=6)
    args = parser.parse_args()
    print("env:", env_mod.describe(env_mod.load()), flush=True)
    fr._HEADERS = fr.load_browser_headers()
    print("browser headers:", ", ".join(sorted(fr._HEADERS)), flush=True)
    corpus = Corpus()
    whole_rows, locations = fr.load_targets(corpus)
    tasks = []
    for row in whole_rows:
        tasks.append(("clean_whole_generic", row["variant"], row))
        tasks.append(("clean_whole_guard", row["variant"], row))
    for loc in locations:
        target = f"{loc[0]}:{loc[1]}"
        tasks.append(("clean_slice_generic", target, loc))
        tasks.append(("clean_slice_guard", target, loc))
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    done = load_done()
    pending = [t for t in tasks if f"{t[0]}|1|{t[1]}" not in done]
    print(f"tasks={len(tasks)} done={len(tasks)-len(pending)} pending={len(pending)} "
          f"workers={args.workers}", flush=True)
    started_all = time.time()
    meta = {
        "methods": list(METHODS),
        "provider": args.provider,
        "model": args.model,
        "effort": "high",
        "temperature": args.temperature,
        "cache_enabled": False,
        "comments_stripped": True,
        "repeat": 1,
        "rounds": {"clean_whole_generic": 1, "clean_whole_guard": 1,
                   "clean_slice_generic": 1, "clean_slice_guard": 1},
        "same_day_single_invocation": True,
        "whole_file_rows": len(whole_rows),
        "candidate_locations": len(locations),
        "tasks": len(tasks),
    }
    if not pending:
        print("nothing pending")
        return 0
    lock = threading.Lock()
    errors = 0
    finished = 0
    with RAW_JSONL.open("a", encoding="utf-8") as handle, \
            ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = {}
        for method, target, payload in pending:
            if method == "clean_whole_generic":
                fut = pool.submit(run_whole_generic, payload, args.provider,
                                  args.model, args.temperature)
            elif method == "clean_whole_guard":
                fut = pool.submit(run_whole_guard, payload, args.provider,
                                  args.model, args.temperature)
            elif method == "clean_slice_generic":
                fut = pool.submit(run_slice_generic, payload, corpus,
                                  args.provider, args.model, args.temperature)
            else:
                fut = pool.submit(run_slice_guard, payload, corpus,
                                  args.provider, args.model, args.temperature)
            futures[fut] = (method, target)
        for future in as_completed(futures):
            method, target = futures[future]
            try:
                rec = future.result()
            except Exception as exc:  # noqa: BLE001
                rec = {"method": method, "repeat": 1, "target": target,
                       "error": f"worker exception: {exc}"}
            if rec.get("error"):
                errors += 1
            with lock:
                handle.write(json.dumps(rec) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            finished += 1
            print(f"[{finished}/{len(pending)}] {method} {target} -> "
                  f"{rec.get('verdict', 'ERROR')} sec={rec.get('seconds', 0)} "
                  f"elapsed={round(time.time()-started_all, 1)}", flush=True)
    meta["finished"] = finished
    meta["errors"] = errors
    meta["elapsed_seconds"] = round(time.time() - started_all, 1)
    META_JSON.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    print(f"done={finished} errors={errors} elapsed={meta['elapsed_seconds']}",
          flush=True)
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
