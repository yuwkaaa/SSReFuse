#!/usr/bin/env python3
"""E5 cross-model runner: a second model family on the D1 paired set.

Defaults to the provider OpenAI-compatible endpoint and model, using the `.env`
key `PROVIDER_API_KEY`. Outbound requests carry the browser header set derived from
`ua.py` (pass its path in `UA_PY_PATH`, or pass `SSREFUSE_BROWSER_HEADERS_JSON`).
Every call runs with the response cache disabled.
"""
from __future__ import annotations

import argparse
import importlib.util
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

_CLIENT_CLS = None
_CACHE_CLS = None
_WF = None
_JUDGE_CLS = None
_BROWSER_HEADERS: dict = {}


def _world() -> dict:
    return {}


def rel(path: str) -> str:
    text = str(path).replace("\\", "/")
    for prefix in ("/work/", str(REPO).replace("\\", "/") + "/"):
        if text.startswith(prefix):
            return text[len(prefix):]
    return text


def load_browser_headers() -> dict:
    raw = os.environ.get("SSREFUSE_BROWSER_HEADERS_JSON")
    if raw:
        return json.loads(raw)
    ua_path = os.environ.get("UA_PY_PATH")
    if not ua_path or not Path(ua_path).exists():
        raise SystemExit(
            "browser headers required: set UA_PY_PATH to ua.py or "
            "SSREFUSE_BROWSER_HEADERS_JSON to the header JSON")
    spec = importlib.util.spec_from_file_location("ssrefuse_local_ua", ua_path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return dict(module.browser_headers())


def load_targets(corpus) -> tuple[list[dict], list[tuple[str, int]]]:
    import whole_file as wf

    raw_runs = json.loads((REPO / "results" / "static-runs.json").read_text(encoding="utf-8"))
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


def _key(record: dict) -> str:
    return f"{record['method']}|{record['repeat']}|{record['target']}"


def load_done(raw_path: Path) -> set[str]:
    done: set[str] = set()
    if not raw_path.exists():
        return done
    for line in raw_path.read_text(encoding="utf-8").splitlines():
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


def run_whole_worker(row: dict, repeat: int, provider: str, model: str,
                     temperature: float) -> dict:
    started = time.time()
    try:
        client = _CLIENT_CLS(
            provider=provider, model=model, temperature=temperature,
            reasoning_effort="none",
            cache=_CACHE_CLS(enabled=False),
            extra_body={"chat_template_kwargs": {"enable_thinking": False},
                        "max_tokens": 2048},
            extra_headers=_BROWSER_HEADERS,
        )
        client.check_ready()
        path = REPO / row["file"]
        lines = _WF._strip(path, path.read_text(encoding="utf-8"))
        prompt = _WF._prompt(row, lines)
        completion = client.complete(prompt, system=_WF.SYSTEM)
        answer = _WF._parse(completion.text)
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
            "json_mode_refused": completion.json_mode_refused,
            "text_head": completion.text[:1000],
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "method": "whole_file_generic_high", "repeat": repeat,
            "target": row["variant"], "file": row["file"], "line": row["line"],
            "variant": row["variant"], "label": row["label"],
            "error": f"{type(exc).__name__}: {exc}",
            "seconds": round(time.time() - started, 3),
        }


def run_guard_worker(location: tuple[str, int], corpus, repeat: int,
                     provider: str, model: str, temperature: float) -> dict:
    file, line = location
    started = time.time()
    try:
        client = _CLIENT_CLS(
            provider=provider, model=model, temperature=temperature,
            reasoning_effort="none",
            cache=_CACHE_CLS(enabled=False),
            extra_body={"chat_template_kwargs": {"enable_thinking": False},
                        "max_tokens": 2048},
            extra_headers=_BROWSER_HEADERS,
        )
        client.check_ready()
        judge = _JUDGE_CLS(client, max_rounds=2, strip_comments=True)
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
            "json_mode_refused": False,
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
    parser.add_argument("--provider", default="openai-compatible")
    parser.add_argument("--model", default="qwen4-35b-a3b-agx")
    parser.add_argument("--base-url", default="https://api.example.invalid/v1")
    parser.add_argument("--key-env", default="PROVIDER_API_KEY")
    parser.add_argument("--temperature", type=float, default=0.0)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--only", choices=("both", "whole", "guard"), default="both")
    parser.add_argument("--out", default=str(HERE / "e5_cross_model"))
    parser.add_argument("--limit", type=int, default=0,
                        help="smoke-test only: cap pending tasks (never use for final)")
    parser.add_argument("--sample-file", default=None,
                        help="optional whole-file-results.json with sample.ids to scope")
    args = parser.parse_args()

    # Load `.env` and configure the provider before importing ssrefuse.llm.client.
    from ssrefuse import env as env_mod
    env_report = env_mod.load()
    print("env:", env_mod.describe(env_report), flush=True)
    os.environ.setdefault("SSREFUSE_LLM_BASE_URL", args.base_url)
    os.environ.setdefault("SSREFUSE_LLM_API_KEY_ENV", args.key_env)
    os.environ.setdefault("SSREFUSE_LLM_MODEL", args.model)
    os.environ["SSREFUSE_LLM_BASE_URL"] = args.base_url
    os.environ["SSREFUSE_LLM_API_KEY_ENV"] = args.key_env
    os.environ["SSREFUSE_LLM_MODEL"] = args.model
    global _CLIENT_CLS, _CACHE_CLS, _WF, _JUDGE_CLS, _BROWSER_HEADERS
    _BROWSER_HEADERS = load_browser_headers()
    print("browser headers:",
          ", ".join(sorted(k for k in _BROWSER_HEADERS if k != "Authorization")),
          flush=True)
    from ssrefuse.corpus import Corpus
    from ssrefuse.detectors.llm_judge import LLMJudge
    from ssrefuse.llm.cache import ResponseCache
    from ssrefuse.llm.client import LLMClient
    sys.path.insert(0, str(REPO / "corpus" / "baselines"))
    import whole_file as wf
    _CLIENT_CLS = LLMClient
    _CACHE_CLS = ResponseCache
    _WF = wf
    _JUDGE_CLS = LLMJudge

    if args.key_env not in os.environ:
        raise SystemExit(f"{args.key_env} is not set; refusing to run")
    corpus = Corpus()
    whole_rows, locations = load_targets(corpus)
    sample_ids = None
    if args.sample_file:
        sample_data = json.loads(Path(args.sample_file).read_text(encoding="utf-8"))
        sample_ids = set(sample_data["sample"]["ids"])
        whole_rows = [row for row in whole_rows if row["variant"] in sample_ids]
        locations = [
            loc for loc in locations
            if any(owner.id in sample_ids for owner in corpus.attribute_all(*loc))
        ]
        print(f"sample scoped to {len(sample_ids)} ids: "
              f"whole={len(whole_rows)} locations={len(locations)}",
              flush=True)
    print(f"whole targets={len(whole_rows)} guard locations={len(locations)} "
          f"repeats={args.repeats} workers={args.workers} model={args.model}",
          flush=True)

    out_dir = Path(args.out).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    raw_path = out_dir / "raw.jsonl"
    meta_path = out_dir / "run_metadata.json"
    done = load_done(raw_path)
    methods = ["whole_file_generic_high", "guard_aware_high"] \
        if args.only == "both" else (["whole_file_generic_high"]
                                    if args.only == "whole" else ["guard_aware_high"])
    tasks = []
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
    already_done = len(tasks) - len(pending)
    if args.limit:
        pending = pending[:args.limit]
        print(f"SMOKE LIMIT: running only {len(pending)} task(s); not a final run",
              flush=True)
    print(f"total tasks={len(tasks)} already_done={already_done} "
          f"pending={len(pending)}", flush=True)
    if not pending:
        print("nothing to do")
        return 0
    meta = {
        "provider": args.provider, "model": args.model,
        "base_url": args.base_url, "key_env": args.key_env,
        "temperature": args.temperature, "cache_enabled": False,
        "max_rounds_guard": 2, "comments_stripped": True,
        "extra_body": {"chat_template_kwargs": {"enable_thinking": False}},
        "repeats": args.repeats, "whole_targets": len(whole_rows),
        "guard_locations": len(locations), "is_smoke_limit": bool(args.limit),
        "sample_file": args.sample_file,
    }
    meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")

    write_lock = threading.Lock()
    errors = 0
    finished = 0
    started = time.time()
    with raw_path.open("a", encoding="utf-8") as handle, \
            ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = {}
        for method, repeat, target, payload in pending:
            if method == "whole_file_generic_high":
                future = pool.submit(run_whole_worker, payload, repeat,
                                     args.provider, args.model, args.temperature)
            else:
                future = pool.submit(run_guard_worker, payload, corpus, repeat,
                                     args.provider, args.model, args.temperature)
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
                  f"sec={record.get('seconds', 0)} "
                  f"elapsed={round(time.time() - started, 1)}", flush=True)
    print(f"done={finished} errors={errors} elapsed={round(time.time() - started, 1)}")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
