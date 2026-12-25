#!/usr/bin/env python3
"""Run repeats 2 and 3 for the two single-run 2x2 cells.

Adds `whole_file_guard_high` and `slice_generic_high` repeats 2-3 on the 66
paired D1 variants to analysis/factorial/raw.jsonl (cache disabled, temperature
0, high reasoning effort, browser headers from ua.py).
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

import factorial_runner as fr  # noqa: E402
from ssrefuse import env as env_mod  # noqa: E402
from ssrefuse.corpus import Corpus  # noqa: E402

RAW = HERE / "factorial" / "raw.jsonl"


def _key(method: str, repeat: int, target: str) -> str:
    return f"{method}|{repeat}|{target}"


def load_done() -> set[str]:
    done: set[str] = set()
    if RAW.exists():
        for line in RAW.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not rec.get("error"):
                done.add(_key(rec["method"], int(rec["repeat"]), rec["target"]))
    return done


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repeats", default="2,3")
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--provider", default="deepseek")
    parser.add_argument("--model", default="deepseek-flash")
    parser.add_argument("--temperature", type=float, default=0.0)
    args = parser.parse_args()
    repeats = [int(x) for x in args.repeats.split(",") if x.strip()]
    print("env:", env_mod.describe(env_mod.load()), flush=True)
    fr._HEADERS = fr.load_browser_headers()
    print("browser headers:", ", ".join(sorted(fr._HEADERS)), flush=True)
    corpus = Corpus()
    whole_rows, locations = fr.load_targets(corpus)
    print(f"whole_rows={len(whole_rows)} locations={len(locations)} repeats={repeats}", flush=True)
    tasks = []
    for repeat in repeats:
        for row in whole_rows:
            tasks.append(("whole_file_guard_high", repeat, row["variant"], row))
        for loc in locations:
            tasks.append(("slice_generic_high", repeat, f"{loc[0]}:{loc[1]}", loc))
    done = load_done()
    pending = [t for t in tasks if _key(t[0], t[1], t[2]) not in done]
    print(f"tasks={len(tasks)} done={len(tasks)-len(pending)} pending={len(pending)}", flush=True)
    if not pending:
        return 0
    RAW.parent.mkdir(parents=True, exist_ok=True)
    lock = threading.Lock()
    errors = 0
    started = time.time()
    with RAW.open("a", encoding="utf-8") as handle, \
            ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = {}
        for method, repeat, target, payload in pending:
            if method == "whole_file_guard_high":
                fut = pool.submit(fr.run_whole_guard, payload, args.provider,
                                  args.model, args.temperature)
            else:
                fut = pool.submit(fr.run_slice_generic, payload, corpus,
                                  args.provider, args.model, args.temperature)
            futures[fut] = (method, repeat, target)
        finished = 0
        for future in as_completed(futures):
            method, repeat, target = futures[future]
            try:
                rec = future.result()
            except Exception as exc:  # noqa: BLE001
                rec = {"method": method, "repeat": repeat, "target": target,
                       "error": f"worker exception: {exc}"}
            rec["repeat"] = repeat
            if rec.get("error"):
                errors += 1
            with lock:
                handle.write(json.dumps(rec) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            finished += 1
            print(f"[{finished}/{len(pending)}] {method} r{repeat} {target} "
                  f"-> {rec.get('verdict', 'ERROR')} "
                  f"sec={rec.get('seconds', 0)} "
                  f"elapsed={round(time.time()-started, 1)}", flush=True)
    print(f"done={finished} errors={errors} elapsed={round(time.time()-started, 1)}", flush=True)
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
