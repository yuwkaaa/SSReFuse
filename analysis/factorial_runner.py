#!/usr/bin/env python3
"""Fresh cache-disabled LLM arms for the reviewer follow-up.

Four arms on the same 66 paired D1 inventory targets:
  whole_file_guard_high   whole comment-stripped file + guard-aware schema
  slice_generic_high      local slice + generic three-label question
  one_round_guard_high    local slice + guard-aware schema, no ask-back
  guard_aware_off         local slice + guard-aware schema, 2 rounds, thinking off

The two existing cache-disabled arms in analysis/repeatability/ are
whole_file_generic_high and guard_aware_high (three repeats each). Together
they form a pragmatic 2x2: {whole file, local slice} x {generic schema,
guard-aware schema}.

Every call runs with the response cache disabled, temperature 0, comments and
docstrings stripped, and browser headers from ua.py. Results stream to
analysis/factorial/raw.jsonl; a retry-safe key is (method, repeat, target).
"""
from __future__ import annotations

import argparse
import hashlib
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
sys.path.insert(0, str(REPO / "corpus" / "baselines"))

from ssrefuse import env as env_mod  # noqa: E402
from ssrefuse import slicing  # noqa: E402
from ssrefuse.llm import prompts  # noqa: E402
from ssrefuse.corpus import Corpus  # noqa: E402
from ssrefuse.detectors.llm_judge import LLMJudge, _extract_json  # noqa: E402
from ssrefuse.llm.cache import ResponseCache  # noqa: E402
from ssrefuse.llm.client import LLMClient  # noqa: E402

OUT_DIR = REPO / "analysis" / "factorial"
RAW_JSONL = OUT_DIR / "raw.jsonl"
META_JSON = OUT_DIR / "run_metadata.json"
STATIC_JSON = REPO / "results" / "static-runs.json"

METHODS = (
    "whole_file_guard_high",
    "slice_generic_high",
    "one_round_guard_high",
    "guard_aware_off",
)

_HEADERS: dict = {}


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


def rel(path: str) -> str:
    text = str(path).replace("\\", "/")
    for prefix in ("/work/", str(REPO).replace("\\", "/") + "/"):
        if text.startswith(prefix):
            return text[len(prefix):]
    return text


def load_targets(corpus: Corpus):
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


def _client(effort: str, provider: str, model: str | None,
            temperature: float) -> LLMClient:
    return LLMClient(
        provider=provider, model=model, temperature=temperature,
        reasoning_effort=effort, cache=ResponseCache(enabled=False),
        extra_headers=_HEADERS,
    )


def run_whole_guard(row: dict, provider: str, model: str | None,
                    temperature: float) -> dict:
    import whole_file as wf

    started = time.time()
    try:
        client = _client("high", provider, model, temperature)
        client.check_ready()
        path = REPO / row["file"]
        lines = wf._strip(path, path.read_text(encoding="utf-8"))
        rendered = "\n".join(
            (">>" if n == row["line"] else "  ") + f"{n:5d}  {line}"
            for n, line in enumerate(lines, 1))
        hint = {
            "lang": row["lang"], "framework": row["framework"],
            "detector": "inventory",
        }
        prompt = prompts.build_prompt(rendered, hint, 1, None, None)
        completion = client.complete(prompt, system=prompts.SYSTEM)
        answer, parse_note = _extract_json(completion.text)
        verdict = str(answer.get("verdict", "")).strip()
        if verdict not in ("vulnerable", "safe", "needs_dynamic_test"):
            verdict = "needs_dynamic_test"
            parse_note = (parse_note + "; " if parse_note else "") + \
                "missing or unknown verdict"
        return {
            "method": "whole_file_guard_high", "repeat": 1,
            "target": row["variant"], "file": row["file"],
            "line": row["line"], "variant": row["variant"],
            "label": row["label"],
            "verdict": verdict,
            "confidence": float(answer.get("confidence") or 0.0),
            "reasoning": str(answer.get("reasoning", ""))[:1200],
            "parse_error": parse_note,
            "rounds": 1,
            "calls": client.calls,
            "reasoning_tokens": client.reasoning_tokens,
            "tokens_in": client.tokens_in,
            "tokens_out": client.tokens_out,
            "seconds": round(time.time() - started, 3),
            "cached": completion.cached,
            "prompt_chars": len(prompt),
            "prompt_sha256": hashlib.sha256(prompt.encode("utf-8")).hexdigest(),
            "text_head": completion.text[:1000],
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "method": "whole_file_guard_high", "repeat": 1,
            "target": row["variant"], "file": row["file"],
            "line": row["line"], "variant": row["variant"],
            "label": row["label"],
            "error": f"{type(exc).__name__}: {exc}",
            "seconds": round(time.time() - started, 3),
        }


def _slice_generic_prompt(file: str, lang: str, line: int,
                          numbered: str) -> str:
    return "\n".join([
        "## Task",
        "",
        "The file below is a web application. A static detector flagged the line",
        "marked with `*`. Decide whether the flagged location is an exploitable",
        "server-side request forgery: a request-controlled value reaches an",
        "outbound request in a way that can reach an internal or arbitrary host.",
        "Judge the guard from the code; do not assume it is effective.",
        "",
        f"File: {Path(file).name}",
        f"Language: {lang}",
        f"Flagged line: {line}",
        "",
        f"```{lang}",
        numbered,
        "```",
        "",
        "## Output",
        "",
        'Return one JSON object: {"verdict": "vulnerable" | "safe" | '
        '"needs_dynamic_test", "confidence": number, "reasoning": string}',
    ])


def _render_slice_stars(code_slice) -> str:
    out: list[str] = []
    previous_end = 0
    for start, end, why in sorted(code_slice.regions):
        if start > previous_end + 1:
            out.append(f"      ... {start - previous_end - 1} line(s) omitted ...")
        out.append(f"      # [{why}]")
        for number in range(start, end + 1):
            if 1 <= number <= len(code_slice.source_lines):
                marker = "*" if number == code_slice.focus_line else " "
                out.append(f"{marker}{number:5d}  {code_slice.source_lines[number - 1]}")
        previous_end = max(previous_end, end)
    return "\n".join(out)


def run_slice_generic(location: tuple[str, int], corpus: Corpus,
                      provider: str, model: str | None,
                      temperature: float) -> dict:
    import whole_file as wf

    file, line = location
    started = time.time()
    try:
        client = _client("high", provider, model, temperature)
        client.check_ready()
        variant = corpus.attribute(file, line)
        lang = variant.lang if variant is not None else "python"
        cs = slicing.slice_source(REPO / file, line, depth=2, strip=True)
        numbered = _render_slice_stars(cs)
        prompt = _slice_generic_prompt(file, lang, line, numbered)
        completion = client.complete(prompt, system=wf.SYSTEM)
        answer = wf._parse(completion.text)
        return {
            "method": "slice_generic_high", "repeat": 1,
            "target": f"{file}:{line}", "file": file, "line": line,
            "verdict": answer["verdict"],
            "confidence": answer.get("confidence", 0.0),
            "reasoning": answer.get("reasoning", ""),
            "parse_error": "", "rounds": 1,
            "calls": client.calls,
            "reasoning_tokens": client.reasoning_tokens,
            "tokens_in": client.tokens_in,
            "tokens_out": client.tokens_out,
            "seconds": round(time.time() - started, 3),
            "cached": completion.cached,
            "slice_lines": cs.line_count(),
            "prompt_chars": len(prompt),
            "prompt_sha256": hashlib.sha256(prompt.encode("utf-8")).hexdigest(),
            "text_head": completion.text[:1000],
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "method": "slice_generic_high", "repeat": 1,
            "target": f"{file}:{line}", "file": file, "line": line,
            "error": f"{type(exc).__name__}: {exc}",
            "seconds": round(time.time() - started, 3),
        }


def run_judge(method: str, location: tuple[str, int], corpus: Corpus,
              effort: str, max_rounds: int, provider: str,
              model: str | None, temperature: float) -> dict:
    file, line = location
    started = time.time()
    try:
        client = _client(effort, provider, model, temperature)
        client.check_ready()
        judge = LLMJudge(client, max_rounds=max_rounds, strip_comments=True)
        hint = {"lang": "python", "framework": "flask"}
        variant = corpus.attribute(file, line)
        if variant is not None:
            hint["lang"] = variant.lang
            hint["framework"] = corpus.apps[variant.app].framework
        judgement = judge.judge_location(file, line, "inventory", hint)
        return {
            "method": method, "repeat": 1,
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
            "slice_lines": judgement.slice_lines,
            "raw_head": judgement.raw[:1000],
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "method": method, "repeat": 1, "target": f"{file}:{line}",
            "file": file, "line": line,
            "error": f"{type(exc).__name__}: {exc}",
            "seconds": round(time.time() - started, 3),
        }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--methods", default=",".join(METHODS))
    parser.add_argument("--provider", default="deepseek")
    parser.add_argument("--model", default="deepseek-flash")
    parser.add_argument("--temperature", type=float, default=0.0)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--limit", type=int, default=0,
                        help="debug: run at most N pending tasks per method")
    args = parser.parse_args()
    methods = tuple(m.strip() for m in args.methods.split(",") if m.strip())
    unknown = [m for m in methods if m not in METHODS]
    if unknown:
        raise SystemExit(f"unknown method(s): {unknown}")

    env_report = env_mod.load()
    print("env:", env_mod.describe(env_report), flush=True)
    global _HEADERS
    _HEADERS = load_browser_headers()
    print("browser headers:", ", ".join(sorted(_HEADERS)), flush=True)

    corpus = Corpus()
    whole_rows, locations = load_targets(corpus)
    loc_set = sorted(locations)
    tasks = []
    for method in methods:
        if method == "whole_file_guard_high":
            for row in whole_rows:
                tasks.append((method, row["variant"], row))
        elif method in ("slice_generic_high",):
            for loc in loc_set:
                tasks.append((method, f"{loc[0]}:{loc[1]}", loc))
        elif method == "one_round_guard_high":
            for loc in loc_set:
                tasks.append((method, f"{loc[0]}:{loc[1]}", loc))
        elif method == "guard_aware_off":
            for loc in loc_set:
                tasks.append((method, f"{loc[0]}:{loc[1]}", loc))
    if args.limit:
        trimmed = []
        counts: dict[str, int] = {}
        for method, target, payload in tasks:
            if counts.get(method, 0) < args.limit:
                trimmed.append((method, target, payload))
                counts[method] = counts.get(method, 0) + 1
        tasks = trimmed
    done = load_done()
    pending = [task for task in tasks if f"{task[0]}|1|{task[1]}" not in done]
    print(f"whole targets={len(whole_rows)} slice locations={len(loc_set)} "
          f"tasks={len(tasks)} already_done={len(tasks) - len(pending)} "
          f"pending={len(pending)}", flush=True)
    if not pending:
        print("nothing to do")
        return 0
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    meta = {
        "provider": args.provider, "model": args.model,
        "temperature": args.temperature, "cache_enabled": False,
        "comments_stripped": True, "methods": list(methods),
        "browser_headers_used": sorted(_HEADERS),
        "whole_targets": len(whole_rows), "slice_locations": len(loc_set),
    }
    META_JSON.write_text(json.dumps(meta, indent=2), encoding="utf-8")

    write_lock = threading.Lock()
    errors = 0
    finished = 0
    started = time.time()
    with RAW_JSONL.open("a", encoding="utf-8") as handle, \
            ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = {}
        for method, target, payload in pending:
            if method == "whole_file_guard_high":
                fut = pool.submit(run_whole_guard, payload, args.provider,
                                  args.model, args.temperature)
            elif method == "slice_generic_high":
                fut = pool.submit(run_slice_generic, payload, corpus,
                                  args.provider, args.model, args.temperature)
            elif method == "one_round_guard_high":
                fut = pool.submit(run_judge, method, payload, corpus, "high",
                                  1, args.provider, args.model,
                                  args.temperature)
            else:
                fut = pool.submit(run_judge, method, payload, corpus, "off",
                                  2, args.provider, args.model,
                                  args.temperature)
            futures[fut] = (method, target)
        for future in as_completed(futures):
            method, target = futures[future]
            try:
                record = future.result()
            except Exception as exc:  # noqa: BLE001
                record = {"method": method, "repeat": 1, "target": target,
                          "error": f"worker exception: {exc}"}
            if record.get("error"):
                errors += 1
            with write_lock:
                handle.write(json.dumps(record) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            finished += 1
            print(f"[{finished}/{len(pending)}] {method} {target} "
                  f"-> {record.get('verdict', 'ERROR')} "
                  f"calls={record.get('calls', 0)} "
                  f"tok={record.get('reasoning_tokens', 0)} "
                  f"sec={record.get('seconds', 0)} "
                  f"elapsed={round(time.time() - started, 1)}", flush=True)
    print(f"done={finished} errors={errors} elapsed={round(time.time() - started, 1)}")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
