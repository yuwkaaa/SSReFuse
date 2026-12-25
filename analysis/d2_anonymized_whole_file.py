#!/usr/bin/env python3
"""Whole-file generic baseline on D2 with route/handler identifiers anonymized.

Static route segments and handler function names are replaced with neutral
tokens (/r01, h01, ...) while param placeholders (``<job_id>``, ``:job_id``,
``([^/]+)``) and line numbers are preserved, so control flow and route
matching are unchanged. The same 36 D2 cases, prompt, model, cache-disabled
setting, and browser headers are used as the original D2 whole-file run.
"""
from __future__ import annotations

import argparse
import json
import re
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
from ssrefuse.env import describe, load  # noqa: E402
from ssrefuse.llm.cache import ResponseCache  # noqa: E402
from ssrefuse.llm.client import LLMClient  # noqa: E402

OUT = REPO / "results" / "heldout" / "d2" / "whole-file-anonymized-results.json"
MAP_OUT = HERE / "heldout" / "d2-anonymization-map.json"
_HEADERS: dict = {}
_PARAM_RE = re.compile(r"^(?:<[^>]+>|:[A-Za-z_]\w*|\(\[\^/\]\+\)|\([^)]*\))$")


def _token_route(route: str, state: dict) -> str:
    """Map a route pattern to neutral static tokens, keeping param slots."""
    if route in state["routes"]:
        return state["routes"][route]
    rid = len(state["routes"]) + 1
    groups: list[str] = []

    def _protect(m: re.Match) -> str:
        groups.append(m.group(0))
        return f"@@G{len(groups) - 1}@@"

    protected = re.sub(r"\([^)]*\)", _protect, route)
    segments = protected.split("/")
    out: list[str] = []
    for i, seg in enumerate(segments):
        if i == 0:
            out.append("")
            continue
        m = re.match(r"^@@G(\d+)@@$", seg)
        if m:
            out.append(groups[int(m.group(1))])
        elif _PARAM_RE.match(seg):
            out.append(seg)
        elif seg:
            out.append(f"r{rid:02d}" if i == 1 else f"r{rid:02d}_{i}")
        else:
            out.append("")
    token = "/".join(out)
    state["routes"][route] = token
    return token


def anonymize(text: str, lang: str, state: dict) -> str:
    if lang == "python":
        routes = re.findall(r'@app\.(?:get|post|put|delete)\("([^"]+)"\)', text)
        mapping = {r: _token_route(r, state) for r in routes}
        for route in sorted(mapping, key=len, reverse=True):
            text = text.replace(f'"{route}"', f'"{mapping[route]}"')
        funcs = re.findall(r'@app\.(?:get|post|put|delete)\("([^"]+)"\)\ndef (\w+)\(', text)
        # Route literals are replaced above, so collect handler names from the
        # original text before route replacement would have changed them.
        for _route, name in funcs:
            if name not in state["handlers"]:
                state["handlers"][name] = f"h{len(state['handlers']) + 1:02d}"
        for name in sorted(state["handlers"], key=len, reverse=True):
            text = re.sub(rf"\b{re.escape(name)}\b", state["handlers"][name], text)
    elif lang == "javascript":
        routes = re.findall(r"app\.(?:get|post|put|delete)\('([^']+)'", text)
        mapping = {r: _token_route(r, state) for r in routes}
        for route in sorted(mapping, key=len, reverse=True):
            repl = mapping[route]
            text = text.replace(f"'{route}'", f"'{repl}'")
            text = text.replace(f'"{route}"', f'"{repl}"')
    elif lang == "php":
        funcs = re.findall(r"function\s+(import_\w+)\s*\(", text)
        for name in funcs:
            if name not in state["handlers"]:
                state["handlers"][name] = f"h{len(state['handlers']) + 1:02d}"
        for name in sorted(state["handlers"], key=len, reverse=True):
            text = re.sub(rf"\b{re.escape(name)}\b", state["handlers"][name], text)
        # Regex route patterns: keep capture groups and slashes intact while
        # replacing static segments with neutral tokens.
        for body in sorted(set(re.findall(r"#\^?(/api/[^$#]+)\$?#", text)),
                           key=len, reverse=True):
            text = text.replace(body, _token_route(body, state))
        # Literal route strings in the router table and path comparisons.
        literals = re.findall(r"(['\"])(/api/[^'\"]+)\1", text)
        for _quote, route in sorted(set(literals), key=lambda q: len(q[1]), reverse=True):
            text = text.replace(route, _token_route(route, state))
    return text


def run_one(row: dict, state: dict, provider: str, model: str,
            temperature: float) -> dict:
    started = time.time()
    try:
        path = REPO / row["file"]
        raw = path.read_text(encoding="utf-8")
        anon = anonymize(raw, row["lang"], state)
        lines = _strip(path, anon)
        if len(lines) != len(raw.splitlines()):
            raise RuntimeError(f"line count changed for {row['file']}")
        prompt = _prompt(row, lines)
        client = LLMClient(provider=provider, model=model, temperature=temperature,
                           reasoning_effort="high", cache=ResponseCache(enabled=False),
                           extra_headers=_HEADERS)
        client.check_ready()
        completion = client.complete(prompt, system=SYSTEM)
        answer = _parse(completion.text)
        return {
            "variant": row["variant"], "file": row["file"], "line": row["line"],
            "label": row["label"], "lang": row["lang"],
            "verdict": answer["verdict"],
            "confidence": answer.get("confidence", 0.0),
            "reasoning": answer.get("reasoning", ""),
            "parse_error": "",
            "calls": client.calls,
            "reasoning_tokens": client.reasoning_tokens,
            "tokens_in": client.tokens_in, "tokens_out": client.tokens_out,
            "seconds": round(time.time() - started, 3),
            "cached": completion.cached,
            "prompt_chars": len(prompt),
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "variant": row["variant"], "file": row["file"], "line": row["line"],
            "label": row["label"], "lang": row["lang"],
            "error": f"{type(exc).__name__}: {exc}",
            "seconds": round(time.time() - started, 3),
        }


def main() -> int:
    import argparse as _argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--workers", type=int, default=3)
    parser.add_argument("--provider", default="deepseek")
    parser.add_argument("--model", default="deepseek-flash")
    parser.add_argument("--temperature", type=float, default=0.0)
    args = parser.parse_args()
    print("env:", describe(load()), flush=True)
    global _HEADERS
    _HEADERS = load_browser_headers()
    print("browser headers:", ", ".join(sorted(_HEADERS)), flush=True)
    base = json.loads((REPO / "results" / "heldout" / "d2" / "whole-file-results.json").read_text(encoding="utf-8"))
    rows = base["whole_file"]["results"]
    print(f"cases={len(rows)}", flush=True)
    state = {"routes": {}, "handlers": {}}
    for row in rows:
        raw = (REPO / row["file"]).read_text(encoding="utf-8")
        anonymize(raw, row["lang"], state)
    print("routes", len(state["routes"]), "handlers", len(state["handlers"]), flush=True)
    MAP_OUT.parent.mkdir(parents=True, exist_ok=True)
    MAP_OUT.write_text(json.dumps(state, indent=2, sort_keys=True), encoding="utf-8")
    results = []
    lock = threading.Lock()
    started = time.time()
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = {pool.submit(run_one, row, state, args.provider, args.model,
                               args.temperature): row for row in rows}
        for future in as_completed(futures):
            rec = future.result()
            with lock:
                results.append(rec)
            print(f"[{len(results)}/{len(rows)}] {rec['variant']} "
                  f"-> {rec.get('verdict', 'ERROR')} sec={rec.get('seconds', 0)}", flush=True)
    results.sort(key=lambda r: r["variant"])
    tp = fp = fn = tn = 0
    for r in results:
        flagged = r.get("verdict") == "vulnerable"
        if r["label"] == "vulnerable":
            tp += int(flagged); fn += int(not flagged)
        else:
            fp += int(flagged); tn += int(not flagged)
    p = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * p * rec / (p + rec) if p + rec else 0.0
    payload = {
        "baseline": "whole-file generic LLM on D2 with route/handler identifiers anonymized",
        "model": args.model, "effort": "high", "temperature": args.temperature,
        "cache_enabled": False, "sample": base.get("sample"),
        "anonymization": state,
        "scores": {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
                   "precision": p, "recall": rec, "f1": f1},
        "results": results,
        "elapsed_seconds": round(time.time() - started, 1),
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print("scores:", payload["scores"], "elapsed", payload["elapsed_seconds"], flush=True)
    print("wrote", OUT, flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
