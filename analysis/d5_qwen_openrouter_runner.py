#!/usr/bin/env python3
"""D5 independent single-file tier: Qwen reasoning-on clean run via OpenRouter.

Both whole-file generic and guard-aware arms, cache disabled, temperature 0,
comments stripped, reasoning effort high. Uses the 24 D5 variants and the
inventory candidate line for each variant from results/heldout/d5/static-runs.json.
The free provider endpoint was returning HTTP 503 upstream_unavailable during the
run window; this run uses the same OpenRouter Qwen model as the D1/D2/D4 checks.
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

from whole_file import SYSTEM, _parse, _prompt, _strip  # noqa: E402
from factorial_runner import load_browser_headers  # noqa: E402
from ssrefuse import env as env_mod  # noqa: E402
from ssrefuse.corpus import Corpus  # noqa: E402
from ssrefuse.detectors.llm_judge import LLMJudge  # noqa: E402
from ssrefuse.llm.cache import ResponseCache  # noqa: E402
from ssrefuse.llm.client import LLMClient  # noqa: E402

OUT_DIR = HERE / "d5_qwen_openrouter"
RAW_DIR = REPO / "results" / "d5_qwen_openrouter"
RAW = RAW_DIR / "raw.jsonl"
META = OUT_DIR / "run_metadata.json"
_HEADERS: dict = {}
_EXTRA_BODY = {"max_tokens": 32768}
_EFFORT = "high"


def _client(provider: str, model: str, temperature: float) -> LLMClient:
    return LLMClient(provider=provider, model=model, temperature=temperature,
                     reasoning_effort=_EFFORT,
                     cache=ResponseCache(enabled=False),
                     extra_body=_EXTRA_BODY, extra_headers=_HEADERS,
                     timeout=300.0)


def run_whole(row: dict, repeat: int, provider: str, model: str,
              temperature: float) -> dict:
    started = time.time()
    try:
        client = _client(provider, model, temperature)
        client.check_ready()
        path = REPO / row["file"]
        lines = _strip(path, path.read_text(encoding="utf-8"))
        prompt = _prompt(row, lines)
        completion = client.complete(prompt, system=SYSTEM)
        answer = _parse(completion.text)
        return {
            "method": "whole_file_generic_high", "repeat": repeat,
            "target": row["variant"], "variant": row["variant"],
            "file": row["file"], "line": row["line"], "label": row["label"],
            "lang": row["lang"], "verdict": answer["verdict"],
            "confidence": answer.get("confidence", 0.0),
            "reasoning": answer.get("reasoning", ""),
            "parse_error": "", "calls": client.calls,
            "reasoning_tokens": client.reasoning_tokens,
            "tokens_in": client.tokens_in, "tokens_out": client.tokens_out,
            "seconds": round(time.time() - started, 3),
            "cached": completion.cached, "prompt_chars": len(prompt),
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "method": "whole_file_generic_high", "repeat": repeat,
            "target": row["variant"], "variant": row["variant"],
            "file": row["file"], "line": row["line"], "label": row["label"],
            "lang": row["lang"], "error": f"{type(exc).__name__}: {exc}",
            "seconds": round(time.time() - started, 3),
        }


def run_guard(loc: tuple[str, int], corpus: Corpus, repeat: int,
              provider: str, model: str, temperature: float) -> dict:
    file, line = loc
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
            "provider": client.provider, "model_used": client.model,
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


def load_d5_rows(corpus: Corpus) -> list[dict]:
    """One attributed inventory candidate row per D5 variant (all 24)."""
    runs = json.loads((REPO / "results" / "heldout" / "d5" / "static-runs.json").read_text(encoding="utf-8"))
    inventory = next(run for run in runs if run["detector"] == "inventory")
    by_variant: dict[str, dict] = {}
    for raw in inventory.get("candidates", []):
        file = raw["file"]
        if file.startswith("/work/"):
            file = file[len("/work/"):]
        for variant in corpus.attribute_all(file, raw["line"]):
            by_variant.setdefault(variant.id, {
                "file": file,
                "line": raw["line"],
                "variant": variant.id,
                "label": variant.label,
                "lang": variant.lang,
                "app": variant.app,
                "framework": corpus.apps[variant.app].framework,
                "guards": list(variant.guards),
            })
    expected = {v.id for v in corpus.variants}
    missing = sorted(expected - set(by_variant))
    if missing:
        raise SystemExit(f"D5 inventory missing variants: {missing}")
    return [by_variant[vid] for vid in sorted(by_variant)]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repeats", default="1")
    parser.add_argument("--provider", default="openrouter")
    parser.add_argument("--model", default="qwen/qwen4-35b-a3b")
    parser.add_argument("--effort", default="high")
    parser.add_argument("--temperature", type=float, default=0.0)
    parser.add_argument("--workers", type=int, default=3)
    parser.add_argument("--only", choices=("both", "whole", "guard"), default="both")
    parser.add_argument("--limit", type=int, default=0)
    args = parser.parse_args()
    global _EXTRA_BODY, _EFFORT
    _EFFORT = args.effort
    _EXTRA_BODY = {"max_tokens": 32768}
    repeats = [int(x) for x in args.repeats.split(",") if x.strip()]
    print("env:", env_mod.describe(env_mod.load()), flush=True)
    global _HEADERS
    _HEADERS = load_browser_headers()
    print("browser headers:", ", ".join(sorted(_HEADERS)), flush=True)
    corpus = Corpus(REPO / "corpus" / "heldout" / "d5" / "ground-truth.yaml")
    rows = load_d5_rows(corpus)
    locations = sorted({(r["file"], r["line"]) for r in rows})
    methods = (["whole_file_generic_high", "guard_aware_high"] if args.only == "both"
               else (["whole_file_generic_high"] if args.only == "whole"
                     else ["guard_aware_high"]))
    tasks = []
    for repeat in repeats:
        for method in methods:
            if method == "whole_file_generic_high":
                for row in rows:
                    tasks.append((method, repeat, row["variant"], row))
            else:
                for loc in locations:
                    tasks.append((method, repeat, f"{loc[0]}:{loc[1]}", loc))
    done = set()
    if RAW.exists():
        for line in RAW.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not rec.get("error"):
                done.add(f"{rec['method']}|{int(rec['repeat'])}|{rec['target']}")
    pending_all = [t for t in tasks if f"{t[0]}|{t[1]}|{t[2]}" not in done]
    done_count = len(tasks) - len(pending_all)
    pending = list(pending_all)
    if args.limit:
        pending = pending[:args.limit]
        print(f"SMOKE LIMIT: {len(pending)} task(s)", flush=True)
    print(f"whole={len(rows)} locations={len(locations)} repeats={repeats} "
          f"tasks={len(tasks)} done={done_count} pending={len(pending)}", flush=True)
    if not pending:
        print("nothing to do")
        return 0
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    META.write_text(json.dumps({
        "provider": args.provider, "model": args.model,
        "effort": _EFFORT, "temperature": args.temperature,
        "cache_enabled": False, "comments_stripped": True,
        "extra_body": _EXTRA_BODY, "repeats": repeats,
        "whole_targets": len(rows), "guard_locations": len(locations),
        "browser_headers_used": sorted(_HEADERS),
    }, indent=2), encoding="utf-8")
    lock = threading.Lock()
    errors = 0
    finished = 0
    started = time.time()
    with RAW.open("a", encoding="utf-8") as handle, \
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
