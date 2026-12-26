#!/usr/bin/env python3
"""Second reasoning-enabled model check on D2 and D4 (cache disabled).

Runs a second model family with reasoning enabled on the frozen D2 benchmark
(whole-file generic + local-window guard-aware) and/or the D4 multi-file tier
(four arms), using the same prompts, schemas, rounds and comments-stripped
source as the primary DeepSeek runs.  Outputs go to a separate directory so
the canonical DeepSeek artifacts are untouched.

Usage:
  UA_PY_PATH=/path/to/ua.py python analysis/second_reasoning_runner.py \
      --dataset both --provider openrouter --model qwen/qwen4-35b-a3b \
      --effort high --workers 3 --repeats 1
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

from factorial_runner import load_browser_headers  # noqa: E402
from whole_file import SYSTEM as WF_SYSTEM, _parse as wf_parse, _prompt as wf_prompt, _strip as wf_strip  # noqa: E402
from ssrefuse import env as env_mod  # noqa: E402
from ssrefuse.corpus import Corpus  # noqa: E402
from ssrefuse.detectors.llm_judge import LLMJudge  # noqa: E402
from ssrefuse.llm.cache import ResponseCache  # noqa: E402
from ssrefuse.llm.client import LLMClient  # noqa: E402
import d4_multifile_runner as d4  # noqa: E402

D2_WHOLE = REPO / "results" / "heldout" / "d2" / "whole-file-results.json"
D2_TRUTH = REPO / "corpus" / "heldout" / "d2" / "ground-truth.yaml"
OUT_DIR = HERE / "second_reasoning"
RAW_DIR = REPO / "results" / "second_reasoning"
_HEADERS: dict = {}
_EXTRA_BODY = {"max_tokens": 32768}


def _client(provider: str, model: str, effort: str, temperature: float) -> LLMClient:
    return LLMClient(provider=provider, model=model, temperature=temperature,
                     reasoning_effort=effort,
                     cache=ResponseCache(enabled=False),
                     extra_body=_EXTRA_BODY,
                     extra_headers=_HEADERS,
                     timeout=300.0)


def _error(method: str, repeat: int, target: str, started: float,
           exc: Exception, **extra) -> dict:
    return {"method": method, "repeat": repeat, "target": target,
            **extra, "error": f"{type(exc).__name__}: {exc}",
            "seconds": round(time.time() - started, 3)}


def run_d2_whole(row: dict, repeat: int, provider: str, model: str,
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
            "target": row["variant"], "variant": row["variant"],
            "file": row["file"], "line": row["line"], "label": row["label"],
            "lang": row["lang"], "app": row.get("app"),
            "provider": client.provider, "model_used": client.model,
            "verdict": answer["verdict"],
            "confidence": answer.get("confidence", 0.0),
            "reasoning": answer.get("reasoning", ""),
            "parse_error": answer.get("parse_error", ""),
            "calls": client.calls,
            "reasoning_tokens": client.reasoning_tokens,
            "tokens_in": client.tokens_in, "tokens_out": client.tokens_out,
            "seconds": round(time.time() - started, 3),
            "cached": completion.cached,
            "prompt_chars": len(prompt),
        }
    except Exception as exc:  # noqa: BLE001
        return _error("whole_file_generic_high", repeat, row["variant"],
                      started, exc, variant=row["variant"],
                      file=row["file"], line=row["line"], label=row["label"],
                      lang=row["lang"], provider=provider, model_used=model)


def run_d2_guard(loc: tuple[str, int], corpus: Corpus, repeat: int,
                 provider: str, model: str, effort: str,
                 temperature: float) -> dict:
    file, line = loc
    target = f"{file}:{line}"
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
        judgement = judge.judge_location(file, line, "inventory", hint)
        return {
            "method": "guard_aware_high", "repeat": repeat,
            "target": target, "file": file, "line": line, **extra,
            "provider": client.provider, "model_used": client.model,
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
        return _error("guard_aware_high", repeat, target, started, exc,
                      file=file, line=line, provider=provider, model_used=model)


def d4_run(method: str, row: dict, repeat: int, provider: str, model: str,
           effort: str, temperature: float) -> dict:
    # d4_multifile_runner's helpers use a fixed "high" effort; that is the
    # intended primary setting.  This second-model run uses the requested
    # effort through a local monkeypatched client factory.
    old = d4._client
    def _client_for(row_ignore=None, provider=provider, model=model,
                    temperature=temperature):
        return _client(provider, model, effort, temperature)
    # d4.run_* call _client(provider, model, temperature) positionally.
    def _factory(provider_arg, model_arg, temperature_arg):
        return _client(provider_arg, model_arg, effort, temperature_arg)
    d4._client = _factory
    try:
        if method == "whole_file_generic":
            return d4.run_whole(row, repeat, provider, model, temperature)
        if method == "whole_file_with_context":
            return d4.run_whole_with_context(row, repeat, provider, model, temperature)
        if method == "guard_no_context":
            return d4.run_guard(row, repeat, False, provider, model, temperature)
        if method == "guard_with_context":
            return d4.run_guard(row, repeat, True, provider, model, temperature)
        raise ValueError(method)
    finally:
        d4._client = old


def _append_done(raw_path: Path) -> set[str]:
    done = set()
    if raw_path.exists():
        for line in raw_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if rec.get("error"):
                continue
            done.add(f"{rec['method']}|{int(rec['repeat'])}|{rec['target']}")
    return done


def run_dataset(dataset: str, args, provider: str, model: str,
                repeats: list[int]) -> int:
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    raw_path = RAW_DIR / f"{dataset}-raw.jsonl"
    tasks = []
    if dataset == "d2":
        base = json.loads(D2_WHOLE.read_text(encoding="utf-8"))
        rows = base["whole_file"]["results"]
        locations = sorted({(r["file"], r["line"]) for r in rows})
        corpus = Corpus(D2_TRUTH)
        for repeat in repeats:
            for row in rows:
                tasks.append(("whole_file_generic_high", repeat,
                              row["variant"], row))
            for loc in locations:
                tasks.append(("guard_aware_high", repeat,
                              f"{loc[0]}:{loc[1]}", loc))
    else:
        rows = d4.load_rows()
        for repeat in repeats:
            for method in d4.METHODS:
                for row in rows:
                    target = (row["variant"] if method in
                              ("whole_file_generic", "whole_file_with_context")
                              else f"{row['file']}:{row['line']}")
                    tasks.append((method, repeat, target, row))
    done = _append_done(raw_path)
    pending = [t for t in tasks if f"{t[0]}|{t[1]}|{t[2]}" not in done]
    if args.limit:
        pending = pending[:args.limit]
        print(f"SMOKE LIMIT: {len(pending)} task(s)", flush=True)
    print(f"{dataset}: tasks={len(tasks)} done={len(tasks)-len(pending)} "
          f"pending={len(pending)}", flush=True)
    if not pending:
        return 0
    lock = threading.Lock()
    errors = 0
    finished = 0
    started = time.time()
    with raw_path.open("a", encoding="utf-8") as handle, \
            ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = {}
        for method, repeat, target, payload in pending:
            if dataset == "d2":
                if method == "whole_file_generic_high":
                    fut = pool.submit(run_d2_whole, payload, repeat, provider,
                                      model, args.effort, args.temperature)
                else:
                    fut = pool.submit(run_d2_guard, payload, corpus, repeat,
                                      provider, model, args.effort,
                                      args.temperature)
            else:
                fut = pool.submit(d4_run, method, payload, repeat, provider,
                                  model, args.effort, args.temperature)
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
            with lock:
                handle.write(json.dumps(rec) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            finished += 1
            print(f"[{finished}/{len(pending)}] {dataset} {method} r{repeat} "
                  f"{target} -> {rec.get('verdict', 'ERROR')} "
                  f"sec={rec.get('seconds', 0)} "
                  f"elapsed={round(time.time()-started, 1)}", flush=True)
    print(f"{dataset} done={finished} errors={errors} "
          f"elapsed={round(time.time()-started, 1)}", flush=True)
    return 1 if errors else 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dataset", choices=("d2", "d4", "both"), default="both")
    parser.add_argument("--provider", default="openrouter")
    parser.add_argument("--model", default="qwen/qwen4-35b-a3b")
    parser.add_argument("--effort", default="high")
    parser.add_argument("--temperature", type=float, default=0.0)
    parser.add_argument("--workers", type=int, default=3)
    parser.add_argument("--repeats", default="1")
    parser.add_argument("--limit", type=int, default=0)
    args = parser.parse_args()
    print("env:", env_mod.describe(env_mod.load()), flush=True)
    global _HEADERS
    _HEADERS = load_browser_headers()
    d4._HEADERS = _HEADERS
    print("browser headers:", ", ".join(sorted(_HEADERS)), flush=True)
    repeats = [int(x) for x in args.repeats.split(",") if x.strip()]
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    meta = {
        "provider": args.provider, "model": args.model,
        "reasoning_effort": args.effort, "temperature": args.temperature,
        "cache_enabled": False, "comments_stripped": True,
        "extra_body": _EXTRA_BODY, "repeats": repeats,
        "dataset": args.dataset,
        "browser_headers_used": sorted(_HEADERS),
    }
    (OUT_DIR / "run_metadata.json").write_text(json.dumps(meta, indent=2),
                                               encoding="utf-8")
    rc = 0
    if args.dataset in ("d2", "both"):
        rc |= run_dataset("d2", args, args.provider, args.model, repeats)
    if args.dataset in ("d4", "both"):
        rc |= run_dataset("d4", args, args.provider, args.model, repeats)
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
