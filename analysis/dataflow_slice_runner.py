#!/usr/bin/env python3
"""Real backward-dataflow slicing arm across D1, D2, and D4 (cache disabled).

Runs a matched set of LLM arms on the paired inventory locations of the three
benchmarks so the dataflow slice is compared with the existing local-window
heuristic and the whole-file prompt on the same model, same day, same
temperature:

  whole_file_generic      complete stripped file, generic schema (one round)
  local_slice_generic     local-window slice, generic schema (one round)
  local_slice_guard       local-window slice + guard-aware schema (<=2 rounds)
  dataflow_slice_generic  parser-backed backward dataflow slice, generic schema
  dataflow_slice_guard    parser-backed backward dataflow slice + guard-aware
                          schema (<=2 rounds)

The dataflow slice is built by ``ssrefuse.dataflow_slicing`` with tree-sitter
Python/JavaScript/PHP grammars.  It includes the sink statement, backward
data-dependence definitions, dominating early-exit guards, module constants,
and inter-procedural callees in the same file or statically imported sibling
modules (including shared-state writers and their request-input callers for
stored-flow variants).  For D4 the helper module slices are passed as related
code blocks, just as the existing whole-file/guard context arms attach helper
modules.

Outputs:
  analysis/dataflow_slice/raw.jsonl
  analysis/dataflow_slice/run_metadata.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import sys
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "analysis"))
sys.path.insert(0, str(REPO / "corpus" / "baselines"))
sys.path.insert(0, str(REPO / "corpus" / "heldout"))

import factorial_runner as fr  # noqa: E402
import whole_file as wf  # noqa: E402
from ssrefuse import env as env_mod  # noqa: E402
from ssrefuse import slicing  # noqa: E402
from ssrefuse.corpus import Corpus  # noqa: E402
from ssrefuse.dataflow_slicing import slice_dataflow  # noqa: E402
from ssrefuse.detectors.llm_judge import LLMJudge, _extract_json  # noqa: E402
from ssrefuse.llm.cache import ResponseCache  # noqa: E402
from ssrefuse.llm.client import LLMClient  # noqa: E402

OUT_DIR = HERE / "dataflow_slice"
RAW_JSONL = OUT_DIR / "raw.jsonl"
META_JSON = OUT_DIR / "run_metadata.json"

METHODS = (
    "whole_file_generic",
    "whole_file_with_context",
    "local_slice_generic",
    "local_slice_guard",
    "dataflow_slice_generic",
    "dataflow_slice_guard",
)
_HEADERS: dict = {}


def _client(effort: str, provider: str, model: str | None,
            temperature: float) -> LLMClient:
    return LLMClient(
        provider=provider, model=model, temperature=temperature,
        reasoning_effort=effort, cache=ResponseCache(enabled=False),
        extra_headers=_HEADERS,
    )


def _key(rec: dict) -> str:
    return (f"{rec['dataset']}|{rec['method']}|{int(rec['repeat'])}|"
            f"{rec['target']}")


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


# ---------------------------------------------------------------------------
# Dataset loaders


def _d1_targets():
    corpus = Corpus()
    rows, _ = fr.load_targets(corpus)
    whole_rows = wf._unique(rows)
    locations = sorted({(r["file"], r["line"]) for r in rows})
    return corpus, whole_rows, locations


def _d2_targets():
    import run_heldout
    corpus = run_heldout.load_d2()
    rows = run_heldout._unique_rows(run_heldout._inventory_rows(corpus))
    locations = sorted({(r["file"], r["line"]) for r in rows})
    return corpus, rows, locations


def _d4_targets():
    import d4_multifile_runner as d4
    corpus = Corpus(REPO / "corpus" / "heldout" / "d4" / "ground-truth.yaml")
    rows = d4.load_rows()
    locations = sorted({(r["file"], r["line"]) for r in rows})
    return corpus, rows, locations


DATASETS = {"d1": _d1_targets, "d2": _d2_targets, "d4": _d4_targets}


def _target_rows(dataset: str):
    corpus, whole_rows, locations = DATASETS[dataset]()
    by_loc: dict[tuple[str, int], list[str]] = {}
    for row in whole_rows:
        by_loc.setdefault((row["file"], row["line"]), []).append(row["variant"])
    return corpus, whole_rows, locations, by_loc


# ---------------------------------------------------------------------------
# Prompt renderers for slice arms


def _render_stars(code_slice) -> str:
    out: list[str] = []
    if getattr(code_slice, "stripped", False):
        out.append("      # comments and docstrings removed before slicing")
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


def _render_context_block(ctx) -> str:
    return ctx.render()


def _generic_slice_prompt(file: str, lang: str, line: int,
                          numbered: str, related: list[tuple[str, str]]) -> str:
    parts = [
        "## Task",
        "",
        "The code below is a web application. A static detector flagged the line",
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
    ]
    if related:
        parts += [
            "## Related code from the same revision",
            "",
            "The flagged file depends on these imported helper modules.",
            "Line numbers restart in each block.",
            "",
        ]
        for label, text in related:
            parts += [f"### {label}", "", f"```{lang}", text, "```", ""]
    parts += [
        "## Output",
        "",
        'Return one JSON object: {"verdict": "vulnerable" | "safe" | '
        '"needs_dynamic_test", "confidence": number, "reasoning": string}',
    ]
    return "\n".join(parts)


# ---------------------------------------------------------------------------
# Arms


def run_whole(row: dict, dataset: str, repeat: int, provider: str,
              model: str | None, temperature: float) -> dict:
    started = time.time()
    try:
        client = _client("high", provider, model, temperature)
        client.check_ready()
        path = REPO / row["file"]
        lines = wf._strip(path, path.read_text(encoding="utf-8"))
        prompt = wf._prompt(row, lines)
        completion = client.complete(prompt, system=wf.SYSTEM)
        answer = wf._parse(completion.text)
        return {
            "dataset": dataset, "method": "whole_file_generic",
            "repeat": repeat, "target": row["variant"],
            "file": row["file"], "line": row["line"],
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
            "cached": completion.cached, "prompt_chars": len(prompt),
            "prompt_sha256": hashlib.sha256(prompt.encode("utf-8")).hexdigest(),
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "dataset": dataset, "method": "whole_file_generic",
            "repeat": repeat, "target": row["variant"],
            "file": row["file"], "line": row["line"],
            "variant": row["variant"], "label": row["label"],
            "lang": row["lang"], "error": f"{type(exc).__name__}: {exc}",
            "seconds": round(time.time() - started, 3),
        }


def _hint_for(corpus: Corpus, file: str, line: int) -> dict:
    variant = corpus.attribute(file, line)
    hint = {"lang": "python", "framework": "flask", "detector": "inventory"}
    if variant is not None:
        hint["lang"] = variant.lang
        hint["framework"] = corpus.apps[variant.app].framework
    return hint


def _helper_blocks(file: str, lang: str) -> list[tuple[str, str]]:
    """Full comment-stripped helper modules for the D4 context-matched arms."""
    import d4_multifile_runner as d4
    blocks: list[tuple[str, str]] = []
    for item in d4.helper_context(file):
        path = REPO / item["path"]
        lines = wf._strip(path, path.read_text(encoding="utf-8"))
        numbered = "\n".join(
            f"  {number:5d}  {line}"
            for number, line in enumerate(lines, 1))
        blocks.append((item["label"], numbered))
    return blocks


def run_whole_with_context(row: dict, dataset: str, repeat: int,
                           provider: str, model: str | None,
                           temperature: float) -> dict:
    started = time.time()
    try:
        client = _client("high", provider, model, temperature)
        client.check_ready()
        path = REPO / row["file"]
        lines = wf._strip(path, path.read_text(encoding="utf-8"))
        route_prompt = wf._prompt(row, lines)
        blocks = _helper_blocks(row["file"], row["lang"])
        related = [
            "## Related code from the same revision",
            "",
            "The flagged route file imports these helper modules from the same",
            "revision. Comments and docstrings have been removed; line numbers are",
            "the real line numbers of each helper file.",
            "",
        ]
        for label, text in blocks:
            related += [f"### {label}", "", f"```{row['lang']}", text, "```", ""]
        marker = "\n## Output\n"
        if marker not in route_prompt:
            raise ValueError("whole-file prompt is missing the Output section")
        prompt = route_prompt.replace(marker, "\n" + "\n".join(related) + marker, 1)
        completion = client.complete(prompt, system=wf.SYSTEM)
        answer = wf._parse(completion.text)
        return {
            "dataset": dataset, "method": "whole_file_with_context",
            "repeat": repeat, "target": row["variant"],
            "file": row["file"], "line": row["line"],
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
            "cached": completion.cached, "prompt_chars": len(prompt),
            "prompt_sha256": hashlib.sha256(prompt.encode("utf-8")).hexdigest(),
            "slice_lines": sum(len(text.splitlines()) for _label, text in blocks),
            "context_files": [label.split(" ")[0] for label, _ in blocks],
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "dataset": dataset, "method": "whole_file_with_context",
            "repeat": repeat, "target": row["variant"],
            "file": row["file"], "line": row["line"],
            "variant": row["variant"], "label": row["label"],
            "lang": row["lang"], "error": f"{type(exc).__name__}: {exc}",
            "seconds": round(time.time() - started, 3),
        }


def run_slice_generic(location: tuple[str, int], corpus: Corpus, dataset: str,
                      repeat: int, mode: str, provider: str,
                      model: str | None, temperature: float) -> dict:
    file, line = location
    method = f"{mode}_slice_generic"
    started = time.time()
    try:
        client = _client("high", provider, model, temperature)
        client.check_ready()
        variant = corpus.attribute(file, line)
        lang = variant.lang if variant is not None else "python"
        if mode == "local":
            cs = slicing.slice_source(REPO / file, line, depth=2, strip=True)
            numbered = _render_stars(cs)
            related = _helper_blocks(file, lang) if dataset == "d4" else []
            prompt = _generic_slice_prompt(file, lang, line, numbered, related)
            slice_lines = cs.line_count() + sum(
                len(text.splitlines()) for _label, text in related)
            slice_files = [label.split(" ")[0] for label, _ in related]
        else:
            df = slice_dataflow(REPO / file, line, strip=True)
            numbered = _render_stars(df.primary)
            related = [(ctx.label, _render_context_block(ctx.slice))
                       for ctx in df.contexts]
            prompt = _generic_slice_prompt(file, lang, line, numbered, related)
            slice_lines = df.primary.line_count() + sum(
                ctx.slice.line_count() for ctx in df.contexts)
            slice_files = [ctx.path.name for ctx in df.contexts]
        completion = client.complete(prompt, system=wf.SYSTEM)
        answer = wf._parse(completion.text)
        return {
            "dataset": dataset, "method": method, "repeat": repeat,
            "target": f"{file}:{line}", "file": file, "line": line,
            "variant": variant.id if variant is not None else None,
            "label": variant.label if variant is not None else None,
            "lang": lang, "app": variant.app if variant is not None else None,
            "provider": client.provider, "model_used": client.model,
            "verdict": answer["verdict"],
            "confidence": answer.get("confidence", 0.0),
            "reasoning": answer.get("reasoning", ""),
            "parse_error": answer.get("parse_error", ""),
            "rounds": 1, "calls": client.calls,
            "reasoning_tokens": client.reasoning_tokens,
            "tokens_in": client.tokens_in, "tokens_out": client.tokens_out,
            "seconds": round(time.time() - started, 3),
            "cached": completion.cached, "prompt_chars": len(prompt),
            "prompt_sha256": hashlib.sha256(prompt.encode("utf-8")).hexdigest(),
            "slice_lines": slice_lines, "slice_files": slice_files,
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "dataset": dataset, "method": method, "repeat": repeat,
            "target": f"{file}:{line}", "file": file, "line": line,
            "error": f"{type(exc).__name__}: {exc}",
            "seconds": round(time.time() - started, 3),
        }


def run_judge(location: tuple[str, int], corpus: Corpus, dataset: str,
              repeat: int, mode: str, provider: str, model: str | None,
              temperature: float) -> dict:
    file, line = location
    method = f"{mode}_slice_guard"
    started = time.time()
    try:
        client = _client("high", provider, model, temperature)
        client.check_ready()
        judge = LLMJudge(client, max_rounds=2, strip_comments=True,
                         slice_mode="dataflow" if mode == "dataflow" else "heuristic")
        hint = _hint_for(corpus, file, line)
        variant = corpus.attribute(file, line)
        context = None
        if dataset == "d4" and mode == "local":
            import d4_multifile_runner as d4
            context = d4.helper_context(file)
        judgement = judge.judge_location(file, line, "inventory", hint,
                                         context=context)
        rec = {
            "dataset": dataset, "method": method, "repeat": repeat,
            "target": f"{file}:{line}", "file": file, "line": line,
            "variant": variant.id if variant is not None else None,
            "label": variant.label if variant is not None else None,
            "lang": hint["lang"], "app": variant.app if variant is not None else None,
            "framework": hint["framework"],
            "provider": client.provider, "model_used": client.model,
            "verdict": judgement.verdict,
            "confidence": judgement.confidence,
            "reasoning": judgement.reasoning,
            "parse_error": judgement.parse_error,
            "rounds": judgement.rounds,
            "requested": judgement.requested,
            "unknowns": judgement.unknowns,
            "bypass_families": judgement.bypass_families,
            "calls": client.calls,
            "reasoning_tokens": client.reasoning_tokens,
            "tokens_in": client.tokens_in, "tokens_out": client.tokens_out,
            "seconds": round(time.time() - started, 3),
            "cached": judgement.cached,
            "slice_lines": judgement.slice_lines,
            "slice_mode": judgement.slice_mode,
            "slice_files": judgement.slice_files,
        }
        return rec
    except Exception as exc:  # noqa: BLE001
        return {
            "dataset": dataset, "method": method, "repeat": repeat,
            "target": f"{file}:{line}", "file": file, "line": line,
            "error": f"{type(exc).__name__}: {exc}",
            "seconds": round(time.time() - started, 3),
        }


# ---------------------------------------------------------------------------


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--datasets", default="d1,d2,d4")
    parser.add_argument("--methods", default=",".join(METHODS))
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--provider", default="deepseek")
    parser.add_argument("--model", default="deepseek-flash")
    parser.add_argument("--temperature", type=float, default=0.0)
    parser.add_argument("--workers", type=int, default=6)
    parser.add_argument("--append-meta", action="store_true")
    args = parser.parse_args()
    methods = [m.strip() for m in args.methods.split(",") if m.strip()]
    unknown = [m for m in methods if m not in METHODS]
    if unknown:
        raise SystemExit(f"unknown methods: {unknown}")
    global _HEADERS
    print("env:", env_mod.describe(env_mod.load()), flush=True)
    fr._HEADERS = fr.load_browser_headers()
    _HEADERS = fr._HEADERS
    print("browser headers:", ", ".join(sorted(_HEADERS)), flush=True)
    print("provider/model:", args.provider, args.model, "repeat", args.repeat,
          "workers", args.workers, "methods", methods, flush=True)

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    tasks: list[tuple[str, tuple, dict]] = []
    dataset_counts = {}
    for dataset in [d.strip() for d in args.datasets.split(",") if d.strip()]:
        corpus, whole_rows, locations, _ = _target_rows(dataset)
        dataset_counts[dataset] = {"whole_rows": len(whole_rows),
                                   "locations": len(locations)}
        print(f"{dataset}: whole_rows={len(whole_rows)} locations={len(locations)}",
              flush=True)
        for row in whole_rows:
            if "whole_file_generic" in methods:
                tasks.append(("whole", dataset, row))
            if dataset == "d4" and "whole_file_with_context" in methods:
                tasks.append(("whole_context", dataset, row))
        for loc in locations:
            if "local_slice_generic" in methods:
                tasks.append(("local_generic", dataset, loc))
            if "dataflow_slice_generic" in methods:
                tasks.append(("dataflow_generic", dataset, loc))
            if "local_slice_guard" in methods:
                tasks.append(("local_guard", dataset, loc))
            if "dataflow_slice_guard" in methods:
                tasks.append(("dataflow_guard", dataset, loc))

    done = load_done()
    # Corpi are cheap to load again per task; preload for thread safety/read-only.
    corpora = {ds: _target_rows(ds)[0]
               for ds in [d.strip() for d in args.datasets.split(",") if d.strip()]}
    pending = []
    for kind, dataset, payload in tasks:
        if kind == "whole":
            target = payload["variant"]
            method = "whole_file_generic"
        elif kind == "whole_context":
            target = payload["variant"]
            method = "whole_file_with_context"
        else:
            target = f"{payload[0]}:{payload[1]}"
            method = {
                "local_generic": "local_slice_generic",
                "dataflow_generic": "dataflow_slice_generic",
                "local_guard": "local_slice_guard",
                "dataflow_guard": "dataflow_slice_guard",
            }[kind]
        key = f"{dataset}|{method}|{args.repeat}|{target}"
        if key not in done:
            pending.append((kind, dataset, payload, key))
    print(f"tasks={len(tasks)} done={len(tasks)-len(pending)} pending={len(pending)}",
          flush=True)
    if not pending:
        return 0

    lock = threading.Lock()
    errors = 0
    finished = 0
    started_all = time.time()
    with RAW_JSONL.open("a", encoding="utf-8") as handle, \
            ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = {}
        for kind, dataset, payload, _key in pending:
            corpus = corpora[dataset]
            if kind == "whole":
                fut = pool.submit(run_whole, payload, dataset, args.repeat,
                                  args.provider, args.model, args.temperature)
            elif kind == "whole_context":
                fut = pool.submit(run_whole_with_context, payload, dataset,
                                  args.repeat, args.provider, args.model,
                                  args.temperature)
            elif kind in ("local_generic", "dataflow_generic"):
                fut = pool.submit(run_slice_generic, payload, corpus, dataset,
                                  args.repeat, "local" if kind == "local_generic" else "dataflow",
                                  args.provider, args.model, args.temperature)
            else:
                fut = pool.submit(run_judge, payload, corpus, dataset,
                                  args.repeat, "local" if kind == "local_guard" else "dataflow",
                                  args.provider, args.model, args.temperature)
            futures[fut] = (kind, dataset, payload)
        for fut in as_completed(futures):
            kind, dataset, payload = futures[fut]
            try:
                rec = fut.result()
            except Exception as exc:  # noqa: BLE001
                method_name = {
                    "whole": "whole_file_generic",
                    "whole_context": "whole_file_with_context",
                    "local_generic": "local_slice_generic",
                    "local_guard": "local_slice_guard",
                    "dataflow_generic": "dataflow_slice_generic",
                    "dataflow_guard": "dataflow_slice_guard",
                }[kind]
                rec = {"dataset": dataset, "method": method_name,
                       "repeat": args.repeat, "error": repr(exc)}
            with lock:
                handle.write(json.dumps(rec) + "\n")
                handle.flush()
                finished += 1
                if rec.get("error"):
                    errors += 1
                    print(f"[err {finished}/{len(pending)}] {rec.get('method')} "
                          f"{rec.get('error')}", flush=True)
                elif finished % 20 == 0 or finished == len(pending):
                    print(f"[{finished}/{len(pending)}] errors={errors}", flush=True)

    meta = {
        "provider": args.provider, "model": args.model,
        "effort": "high", "temperature": args.temperature,
        "cache_enabled": False, "comments_stripped": True,
        "slice_mode": "tree-sitter backward dataflow slice",
        "repeats": [args.repeat],
        "datasets": dataset_counts,
        "methods": methods,
        "tasks_total": len(tasks),
        "tasks_this_invocation": len(pending),
        "successful_this_invocation": len(pending) - errors,
        "errors_this_invocation": errors,
        "elapsed_s": round(time.time() - started_all, 1),
    }
    if args.append_meta and META_JSON.exists():
        prev = json.loads(META_JSON.read_text(encoding="utf-8"))
        prev.setdefault("invocations", []).append(meta)
        prev["repeats"] = sorted(set(prev.get("repeats", [])) | {args.repeat})
        prev["methods"] = sorted(set(prev.get("methods", [])) | set(methods))
        META_JSON.write_text(json.dumps(prev, indent=2), encoding="utf-8")
    else:
        meta["invocations"] = [dict(meta)]
        META_JSON.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(f"wrote {RAW_JSONL} ({finished} records this invocation, errors={errors})",
          flush=True)
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
