#!/usr/bin/env python3
"""Orchestration-free baseline: whole-file, single-shot, generic LLM prompt.

The guarded judge uses an AST slice, stripped comments, a guard-aware schema
and up to two rounds. This baseline removes that orchestration: the model sees
the whole file (comments stripped), the flagged line, and one generic question
about SSRF. Same model, same high thinking budget, same inventory candidates.

By default the baseline runs on a paired sample of 24 inventory-flagged
variants: all 12 safe variants the inventory flags, plus 4 vulnerable variants
from each language chosen deterministically. The existing sliced high-arm
result is scored on the same sample for comparison. Use --all for the full 66.

Run from the repository root with the key in .env:

    python corpus/baselines/whole_file.py --dry
    python corpus/baselines/whole_file.py
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from ssrefuse import slicing, slicing_js, slicing_php  # noqa: E402
from ssrefuse.corpus import Corpus  # noqa: E402
from ssrefuse.env import describe, load  # noqa: E402
from ssrefuse.llm.cache import ResponseCache  # noqa: E402
from ssrefuse.llm.client import LLMClient  # noqa: E402

STATIC = REPO / "results" / "static-runs.json"
HIGH = REPO / "results" / "llm-judgements.json"
OUT = Path(__file__).resolve().parent / "whole-file-results.json"
SYSTEM = ("You are a security reviewer. You answer only with a single JSON "
          "object matching the requested schema, with no prose outside it.")


def _strip(path: Path, text: str) -> list[str]:
    suffix = path.suffix
    if suffix in (".py", ".pyi"):
        return slicing.strip_annotations(text)[0]
    if suffix in (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts"):
        return slicing_js.strip_annotations(text)[0]
    if suffix in (".php", ".phtml"):
        return slicing_php.strip_annotations(text)[0]
    return text.splitlines()


def _inventory(corpus: Corpus) -> list[dict]:
    runs = json.loads(STATIC.read_text(encoding="utf-8"))
    inventory = next(run for run in runs if run["detector"] == "inventory")
    rows = []
    seen: set[tuple[str, int]] = set()
    for raw in inventory["candidates"]:
        file = raw["file"]
        if file.startswith("/work/"):
            file = file[len("/work/"):]
        key = (file, raw["line"])
        if key in seen:
            continue
        seen.add(key)
        owners = corpus.attribute_all(file, raw["line"])
        if not owners:
            continue
        for variant in owners:
            rows.append({
                "file": file,
                "line": raw["line"],
                "variant": variant.id,
                "label": variant.label,
                "lang": variant.lang,
                "app": variant.app,
                "framework": corpus.apps[variant.app].framework,
                "guards": variant.guards,
            })
    return rows


def _unique(rows: list[dict]) -> list[dict]:
    by_variant = {}
    for row in rows:
        by_variant.setdefault(row["variant"], row)
    return sorted(by_variant.values(), key=lambda row: row["variant"])


def _sample(rows: list[dict], size: int) -> list[dict]:
    unique = _unique(rows)
    safe = [row for row in unique if row["label"] == "safe"]
    vulnerable = [row for row in unique if row["label"] == "vulnerable"]
    chosen = list(safe)
    for lang in ("python", "javascript", "php"):
        pool = [row for row in vulnerable if row["lang"] == lang]
        if not pool:
            continue
        if len(pool) <= 4:
            picked = pool
        else:
            indexes = [round(i * (len(pool) - 1) / 3) for i in range(4)]
            picked = [pool[index] for index in sorted(set(indexes))]
        chosen.extend(picked)
    return sorted(chosen, key=lambda row: row["variant"])


def _prompt(row: dict, lines: list[str]) -> str:
    numbered = "\n".join(
        ("*" if number == row["line"] else " ") + f"{number:5d}  {line}"
        for number, line in enumerate(lines, 1))
    return "\n".join([
        "## Task",
        "",
        "The file below is a web application. A static detector flagged the line",
        "marked with `*`. Decide whether the flagged location is an exploitable",
        "server-side request forgery: a request-controlled value reaches an",
        "outbound request in a way that can reach an internal or arbitrary host.",
        "Judge the guard from the code; do not assume it is effective.",
        "",
        f"File: {Path(row['file']).name}",
        f"Language: {row['lang']}",
        f"Flagged line: {row['line']}",
        "",
        f"```{row['lang']}",
        numbered,
        "```",
        "",
        "## Output",
        "",
        'Return one JSON object: {"verdict": "vulnerable" | "safe" | '
        '"needs_dynamic_test", "confidence": number, "reasoning": string}',
    ])


def _parse(text: str) -> dict:
    try:
        answer = json.loads(text)
    except json.JSONDecodeError:
        match = re.search(r"\{.*\}", text, re.DOTALL)
        if not match:
            return {"verdict": "parse_error", "confidence": 0.0,
                    "reasoning": text[:300]}
        try:
            answer = json.loads(match.group(0))
        except json.JSONDecodeError:
            return {"verdict": "parse_error", "confidence": 0.0,
                    "reasoning": text[:300]}
    verdict = str(answer.get("verdict", "")).strip()
    if verdict not in ("vulnerable", "safe", "needs_dynamic_test"):
        verdict = "parse_error"
    return {"verdict": verdict,
            "confidence": answer.get("confidence", 0.0),
            "reasoning": str(answer.get("reasoning", ""))[:1200]}


def _scores(rows: list[dict], verdicts: dict[str, str]) -> dict:
    tp = fp = fn = tn = 0
    for row in rows:
        flagged = verdicts.get(row["variant"]) == "vulnerable"
        if row["label"] == "vulnerable":
            tp += int(flagged)
            fn += int(not flagged)
        else:
            fp += int(flagged)
            tn += int(not flagged)
    precision = tp / (tp + fp) if (tp + fp) else None
    recall = tp / (tp + fn) if (tp + fn) else None
    f1 = (2 * precision * recall / (precision + recall)
          if precision and recall else None)
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": precision, "recall": recall, "f1": f1}


def _existing_high(corpus: Corpus) -> dict[str, str]:
    if not HIGH.exists():
        return {}
    raw = json.loads(HIGH.read_text(encoding="utf-8"))
    verdicts = {}
    for judgement in raw.get("judgements", []):
        file = judgement["file"]
        if file.startswith("/work/"):
            file = file[len("/work/"):]
        for variant in corpus.attribute_all(file, judgement["line"]):
            current = verdicts.get(variant.id)
            rank = {"vulnerable": 2, "needs_dynamic_test": 1, "safe": 0}
            candidate = judgement.get("verdict", "safe")
            if current is None or rank.get(candidate, 0) > rank.get(current, 0):
                verdicts[variant.id] = candidate
    return verdicts


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--all", action="store_true",
                        help="use all inventory-flagged variants, not the 24 sample")
    parser.add_argument("--dry", action="store_true")
    parser.add_argument("--no-cache", action="store_true")
    parser.add_argument("--out", default=str(OUT))
    args = parser.parse_args()
    corpus = Corpus()
    rows = _inventory(corpus)
    sample = _unique(rows) if args.all else _sample(rows, 24)
    print(f"inventory candidates {len(rows)}; selected {len(sample)}: "
          f"{', '.join(row['variant'] for row in sample)}")
    if args.dry:
        return 0
    print("env:", describe(load()))
    print("wrote", args.out)

    cache = ResponseCache(enabled=not args.no_cache)
    client = LLMClient(provider="deepseek", model="deepseek-flash",
                       reasoning_effort="high", cache=cache)
    client.check_ready()
    started = time.time()
    results = []
    verdicts = {}
    for row in sample:
        path = REPO / row["file"]
        lines = _strip(path, path.read_text(encoding="utf-8"))
        prompt = _prompt(row, lines)
        completion = client.complete(prompt, system=SYSTEM)
        answer = _parse(completion.text)
        verdicts[row["variant"]] = answer["verdict"]
        results.append({**row, **answer,
                        "cached": completion.cached,
                        "reasoning_tokens": completion.reasoning_tokens,
                        "rounds": 1,
                        "prompt_chars": len(prompt)})
        print(f"{row['variant']:<8} {row['label']:<10} "
              f"{answer['verdict']:<18} cached={completion.cached}")
    high = _existing_high(corpus)
    high_verdicts = {row["variant"]: high.get(row["variant"], "missing")
                     for row in sample}
    result = {
        "baseline": "whole-file single-shot generic LLM, comments stripped",
        "model": client.model,
        "effort": client.reasoning_effort,
        "sample": {
            "size": len(sample),
            "ids": [row["variant"] for row in sample],
            "labels": {"vulnerable": sum(1 for r in sample if r["label"] == "vulnerable"),
                       "safe": sum(1 for r in sample if r["label"] == "safe")},
        },
        "whole_file": {
            "scores": _scores(sample, verdicts),
            "verdicts": verdicts,
            "results": results,
        },
        "existing_slice_guard_high": {
            "scores": _scores(sample, high_verdicts),
            "verdicts": high_verdicts,
        },
        "cost": {
            "calls": client.calls,
            "reasoning_tokens": client.reasoning_tokens,
            "seconds": round(time.time() - started, 1),
            "cache": cache.stats(),
        },
        "client": client.describe(),
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print("whole-file:", result["whole_file"]["scores"])
    print("slice+guard:", result["existing_slice_guard_high"]["scores"])
    print("cost:", result["cost"])
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
