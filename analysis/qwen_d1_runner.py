#!/usr/bin/env python3
"""Qwen reasoning-enabled D1 repeatability check (cache disabled).

Runs the second model family (`qwen/qwen4-35b-a3b` via OpenRouter, effort high)
on the 66 paired D1 variants for whole-file generic and guard-aware arms, three
cache-disabled repeats. Raw rows are resumable under ignored
`results/qwen_d1/raw.jsonl`; summaries go to `analysis/qwen_d1/`.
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

import repeatability_runner as rr  # noqa: E402
from factorial_runner import load_browser_headers  # noqa: E402
from whole_file import SYSTEM as WF_SYSTEM, _parse as wf_parse, _prompt as wf_prompt, _strip as wf_strip  # noqa: E402
from ssrefuse import env as env_mod  # noqa: E402
from ssrefuse.corpus import Corpus  # noqa: E402
from ssrefuse.detectors.llm_judge import LLMJudge  # noqa: E402
from ssrefuse.llm.cache import ResponseCache  # noqa: E402
from ssrefuse.llm.client import LLMClient  # noqa: E402

OUT_DIR = HERE / "qwen_d1"
RAW_DIR = REPO / "results" / "qwen_d1"
RAW_JSONL = RAW_DIR / "raw.jsonl"
META_JSON = OUT_DIR / "run_metadata.json"
_HEADERS: dict = {}
_EXTRA_BODY = {"max_tokens": 32768}


def _client(provider: str, model: str, effort: str, temperature: float) -> LLMClient:
    return LLMClient(provider=provider, model=model, temperature=temperature,
                     reasoning_effort=effort,
                     cache=ResponseCache(enabled=False),
                     extra_body=_EXTRA_BODY,
                     extra_headers=_HEADERS, timeout=300.0)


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


def run_whole(row: dict, repeat: int, provider: str, model: str,
              effort: str, temperature: float) -> dict:
    started = time.time()
    try:
        client = _client(provider, model, effort, temperature)
        client.check_ready()
        path = REPO / row["file"]
        lines = wf_strip(path, path.read_text(encoding="utf-8"))
        prompt = wf_prompt(row, lines)
        completion = client.complete(prompt, system=WF_SYSTEM)
        answer = wf_parse(completion.text)
        return {
            "method": "whole_file_generic_high", "repeat": repeat,
            "target": row["variant"], "file": row["file"], "line": row["line"],
            "variant": row["variant"], "label": row["label"],
            "lang": row["lang"], "app": row.get("app"),
            "framework": row.get("framework"),
            "provider": client.provider, "model_used": client.model,
            "verdict": answer["verdict"],
            "confidence": answer.get("confidence", 0.0),
            "reasoning": answer.get("reasoning", ""),
            "parse_error": answer.get("parse_error", ""),
            "rounds": 1, "calls": client.calls,
            "reasoning_tokens": client.reasoning_tokens,
            "tokens_in": client.tokens_in, "tokens_out": client.tokens_out,
            "seconds": round(time.time() - started, 3),
            "cached": completion.cached,
        }
    except Exception as exc:  # noqa: BLE001
        return {"method": "whole_file_generic_high", "repeat": repeat,
                "target": row["variant"], "file": row["file"],
                "line": row["line"], "variant": row["variant"],
                "label": row["label"], "lang": row.get("lang"),
                "error": f"{type(exc).__name__}: {exc}",
                "seconds": round(time.time() - started, 3)}


def run_guard(loc: tuple[str, int], corpus: Corpus, repeat: int,
              provider: str, model: str, effort: str,
              temperature: float) -> dict:
    file, line = loc
    started = time.time()
    try:
        client = _client(provider, model, effort, temperature)
        client.check_ready()
        judge = LLMJudge(client, max_rounds=2, strip_comments=True)
        variant = corpus.attribute(file, line)
        hint = {"lang": "python", "framework": "flask"}
        extra = {}
        if variant is not None:
            hint["lang"] = variant.lang
            hint["framework"] = corpus.apps[variant.app].framework
            extra = {"variant": variant.id, "label": variant.label,
                     "lang": variant.lang, "app": variant.app}
        j = judge.judge_location(file, line, "inventory", hint)
        return {
            "method": "guard_aware_high", "repeat": repeat,
            "target": f"{file}:{line}", "file": file, "line": line, **extra,
            "provider": client.provider, "model_used": client.model,
            "verdict": j.verdict, "confidence": j.confidence,
            "reasoning": j.reasoning, "parse_error": j.parse_error,
            "rounds": j.rounds, "requested": j.requested,
            "unknowns": j.unknowns,
            "calls": client.calls,
            "reasoning_tokens": client.reasoning_tokens,
            "tokens_in": client.tokens_in, "tokens_out": client.tokens_out,
            "seconds": round(time.time() - started, 3),
            "cached": j.cached, "slice_lines": j.slice_lines,
        }
    except Exception as exc:  # noqa: BLE001
        return {"method": "guard_aware_high", "repeat": repeat,
                "target": f"{file}:{line}", "file": file, "line": line,
                "error": f"{type(exc).__name__}: {exc}",
                "seconds": round(time.time() - started, 3)}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--provider", default="openrouter")
    parser.add_argument("--model", default="qwen/qwen4-35b-a3b")
    parser.add_argument("--effort", default="high")
    parser.add_argument("--temperature", type=float, default=0.0)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--repeats", default="1,2,3")
    args = parser.parse_args()
    print("env:", env_mod.describe(env_mod.load()), flush=True)
    global _HEADERS
    _HEADERS = load_browser_headers()
    print("browser headers:", ", ".join(sorted(_HEADERS)), flush=True)
    repeats = [int(x) for x in args.repeats.split(",") if x.strip()]
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    corpus = Corpus()
    whole_rows, locations = rr.load_targets(corpus)
    tasks = []
    for repeat in repeats:
        for row in whole_rows:
            tasks.append(("whole_file_generic_high", repeat, row["variant"], row))
        for loc in locations:
            tasks.append(("guard_aware_high", repeat, f"{loc[0]}:{loc[1]}", loc))
    done = load_done()
    pending = [t for t in tasks if f"{t[0]}|{t[1]}|{t[2]}" not in done]
    print(f"whole_rows={len(whole_rows)} locations={len(locations)} "
          f"tasks={len(tasks)} done={len(tasks)-len(pending)} pending={len(pending)}",
          flush=True)
    meta = {
        "provider": args.provider, "model": args.model,
        "effort": args.effort, "temperature": args.temperature,
        "cache_enabled": False, "comments_stripped": True,
        "extra_body": _EXTRA_BODY, "repeats": repeats,
        "whole_rows": len(whole_rows), "locations": len(locations),
        "browser_headers_used": sorted(_HEADERS),
        "status": "in_progress" if pending else "complete",
    }
    META_JSON.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    if not pending:
        return 0
    lock = threading.Lock()
    errors = 0
    finished = 0
    started = time.time()
    with RAW_JSONL.open("a", encoding="utf-8") as handle, \
            ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = {}
        for method, repeat, target, payload in pending:
            if method == "whole_file_generic_high":
                fut = pool.submit(run_whole, payload, repeat, args.provider,
                                  args.model, args.effort, args.temperature)
            else:
                fut = pool.submit(run_guard, payload, corpus, repeat,
                                  args.provider, args.model, args.effort,
                                  args.temperature)
            futures[fut] = (method, repeat, target)
        for fut in as_completed(futures):
            method, repeat, target = futures[fut]
            try:
                rec = fut.result()
            except Exception as exc:  # noqa: BLE001
                rec = {"method": method, "repeat": repeat, "target": target,
                       "error": f"worker exception: {exc}"}
            if rec.get("error"):
                errors += 1
            with lock:
                handle.write(json.dumps(rec) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            finished += 1
            if finished % 20 == 0 or finished == len(pending):
                print(f"[{finished}/{len(pending)}] errors={errors} "
                      f"elapsed={round(time.time()-started,1)}", flush=True)
    meta["status"] = "complete_errors" if errors else "complete"
    meta["pending_at_end"] = 0 if not errors else errors
    META_JSON.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {RAW_JSONL} ({finished} records, errors={errors})", flush=True)
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
