#!/usr/bin/env python3
"""E4 repeatability runner: fresh, cache-disabled repeats of two LLM methods.

Methods (both on the corrected 66-variant paired inventory set):
  whole_file_generic_high  one whole-file generic prompt per variant
  guard_aware_high        guard-aware sliced judge per inventory candidate

Every call runs with the response cache disabled. Results are streamed to
`analysis/repeatability/raw.jsonl`, one JSON object per completed task, so an
interrupted run can resume without repeating finished tasks. A task key is
(method, repeat, target); failed/error rows are not treated as complete.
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

from ssrefuse import env as env_mod  # noqa: E402
from ssrefuse.corpus import Corpus  # noqa: E402
from ssrefuse.detectors.base import Candidate  # noqa: E402
from ssrefuse.detectors.llm_judge import LLMJudge  # noqa: E402
from ssrefuse.llm.cache import ResponseCache  # noqa: E402
from ssrefuse.llm.client import LLMClient  # noqa: E402

OUT_DIR = REPO / "analysis" / "repeatability"
RAW_JSONL = OUT_DIR / "raw.jsonl"
META_JSON = OUT_DIR / "run_metadata.json"
STATIC_JSON = REPO / "results" / "static-runs.json"


def rel(path: str) -> str:
    text = str(path).replace("\\", "/")
    for prefix in ("/work/", str(REPO).replace("\\", "/") + "/"):
        if text.startswith(prefix):
            return text[len(prefix):]
    return text


def load_targets(corpus: Corpus) -> tuple[list[dict], list[tuple[str, int]]]:
    import whole_file as wf

    raw_runs = json.loads(STATIC_JSON.read_text(encoding="utf-8"))
    inventory = next(run for run in raw_runs if run["detector"] == "inventory")
    rows = []
    seen: set[tuple[str, int]] = set()
    for raw in inventory["candidates"]:
        file = rel(raw["file"])
        line = int(raw["line"])
        key = (file, line)
        if key in seen:
            continue
        seen.add(key)
        for variant in corpus.attribute_all(file, line):
            rows.append({
                "file": file, "line": line, "variant": variant.id,
                "label": variant.label, "lang": variant.lang,
                "app": variant.app,
                "framework": corpus.apps[variant.app].framework,
                "guards": variant.guards,
            })
    whole_rows = wf._unique(rows)
    locations = sorted({(row["file"], row["line"]) for row in rows})
    return whole_rows, locations


def portable_metadata() -> dict:
    meta = {
        "methods": ["whole_file_generic_high", "guard_aware_high"],
        "provider": "deepseek",
        "model": os.environ.get("SSREFUSE_REPEAT_MODEL", "deepseek-flash"),
        "effort": os.environ.get("SSREFUSE_REPEAT_EFFORT", "high"),
        "temperature": 0.0,
        "cache_enabled": False,
        "max_rounds_guard": 2,
        "comments_stripped": True,
    }
    return meta


def _key(record: dict) -> str:
    return f"{record['method']}|{record['repeat']}|{record['target']}"


def load_done() -> set[str]:
    done: set[str] = set()
    if not RAW_JSONL.exists():
        return done
    for line in RAW_JSONL.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if record.get("error"):
            continue
        done.add(_key(record))
    return done


def run_whole_worker(row: dict, repeat: int, provider: str, model: str | None,
                     effort: str, temperature: float) -> dict:
    import whole_file as wf

    started = time.time()
    try:
        client = LLMClient(provider=provider, model=model,
                           temperature=temperature, reasoning_effort=effort,
                           cache=ResponseCache(enabled=False))
        client.check_ready()
        path = REPO / row["file"]
        lines = wf._strip(path, path.read_text(encoding="utf-8"))
        prompt = wf._prompt(row, lines)
        completion = client.complete(prompt, system=wf.SYSTEM)
        answer = wf._parse(completion.text)
        return {
            "method": "whole_file_generic_high", "repeat": repeat,
            "target": row["variant"], "file": row["file"], "line": row["line"],
            "variant": row["variant"], "label": row["label"],
            "verdict": answer["verdict"],
            "confidence": answer.get("confidence", 0.0),
            "reasoning": answer.get("reasoning", ""),
            "parse_error": "",
            "rounds": 1,
            "calls": client.calls,
            "reasoning_tokens": client.reasoning_tokens,
            "tokens_in": client.tokens_in,
            "tokens_out": client.tokens_out,
            "seconds": round(time.time() - started, 3),
            "cached": completion.cached,
            "text_head": completion.text[:1000],
        }
    except Exception as exc:  # noqa: BLE001 - recorded and retried on resume
        return {
            "method": "whole_file_generic_high", "repeat": repeat,
            "target": row["variant"], "file": row["file"], "line": row["line"],
            "variant": row["variant"], "label": row["label"],
            "error": f"{type(exc).__name__}: {exc}",
            "seconds": round(time.time() - started, 3),
        }


def run_guard_worker(location: tuple[str, int], corpus: Corpus, repeat: int,
                     provider: str, model: str | None, effort: str,
                     temperature: float) -> dict:
    file, line = location
    started = time.time()
    try:
        client = LLMClient(provider=provider, model=model,
                           temperature=temperature, reasoning_effort=effort,
                           cache=ResponseCache(enabled=False))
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
            "tokens_in": client.tokens_in,
            "tokens_out": client.tokens_out,
            "seconds": round(time.time() - started, 3),
            "cached": judgement.cached,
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
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--provider", default="deepseek")
    parser.add_argument("--model", default=None)
    parser.add_argument("--effort", default="high")
    parser.add_argument("--temperature", type=float, default=0.0)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--only", choices=("both", "whole", "guard"), default="both")
    args = parser.parse_args()

    env_report = env_mod.load()
    print("env:", env_mod.describe(env_report), flush=True)
    if args.provider != "mock" and "DEEPSEEK_API_KEY" not in os.environ:
        raise SystemExit("DEEPSEEK_API_KEY is not set; refusing to run")
    corpus = Corpus()
    whole_rows, locations = load_targets(corpus)
    print(f"whole targets={len(whole_rows)} guard locations={len(locations)} "
          f"repeats={args.repeats} workers={args.workers}", flush=True)
    print(f"planned sample-level evaluations: "
          f"{(len(whole_rows) + len(locations)) * args.repeats}", flush=True)

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    done = load_done()
    tasks = []
    methods = ["whole_file_generic_high", "guard_aware_high"] \
        if args.only == "both" else (["whole_file_generic_high"]
                                    if args.only == "whole" else ["guard_aware_high"])
    for repeat in range(1, args.repeats + 1):
        for method in methods:
            if method == "whole_file_generic_high":
                for row in whole_rows:
                    tasks.append((method, repeat, row["variant"], row))
            else:
                for loc in locations:
                    tasks.append((method, repeat, f"{loc[0]}:{loc[1]}", loc))
    pending = [task for task in tasks
               if f"{task[0]}|{task[1]}|{task[2]}" not in done]
    print(f"total tasks={len(tasks)} already_done={len(tasks) - len(pending)} "
          f"pending={len(pending)}", flush=True)
    if not pending:
        print("nothing to do")
        return 0

    meta = portable_metadata()
    meta.update({"provider": args.provider,
                 "model": args.model or meta["model"],
                 "effort": args.effort,
                 "temperature": args.temperature,
                 "repeats": args.repeats,
                 "whole_targets": len(whole_rows),
                 "guard_locations": len(locations)})
    META_JSON.write_text(json.dumps(meta, indent=2), encoding="utf-8")

    write_lock = threading.Lock()
    errors = 0
    finished = 0
    started = time.time()
    with RAW_JSONL.open("a", encoding="utf-8") as handle, \
            ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = {}
        for method, repeat, target, payload in pending:
            if method == "whole_file_generic_high":
                future = pool.submit(run_whole_worker, payload, repeat,
                                     args.provider, args.model, args.effort,
                                     args.temperature)
            else:
                future = pool.submit(run_guard_worker, payload, corpus, repeat,
                                     args.provider, args.model, args.effort,
                                     args.temperature)
            futures[future] = (method, repeat, target)
        for future in as_completed(futures):
            method, repeat, target = futures[future]
            try:
                record = future.result()
            except Exception as exc:  # noqa: BLE001
                record = {"method": method, "repeat": repeat, "target": target,
                          "error": f"worker exception: {exc}"}
            if record.get("error"):
                errors += 1
            with write_lock:
                handle.write(json.dumps(record) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            finished += 1
            status = record.get("verdict", "ERROR")
            print(f"[{finished}/{len(pending)}] {method} r{repeat} {target} "
                  f"-> {status} calls={record.get('calls', 0)} "
                  f"tokens={record.get('reasoning_tokens', 0)} "
                  f"sec={record.get('seconds', 0)} "
                  f"elapsed={round(time.time() - started, 1)}", flush=True)
    print(f"done={finished} errors={errors} elapsed={round(time.time() - started, 1)}")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
