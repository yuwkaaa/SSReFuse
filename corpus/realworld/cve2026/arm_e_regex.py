#!/usr/bin/env python3
"""Arm E: a non-Semgrep candidate generator on the same four CVE files.

Semgrep returned zero candidates for these files. Arm D replaced it with an LLM
locator; this arm replaces it with a handful of plain-line regular expressions
for outbound-request calls. The regexes are deliberately a small, auditable
list, not a parser: the question is whether the guard-aware judge transfers
when the backend is a different candidate generator, and what the generator's
own recall and false-candidate load look like.

Run from the repository root with the key in .env:

    python corpus/realworld/cve2026/arm_e_regex.py

Writes `corpus/realworld/cve2026/arm-e-results.json`.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))

from agent_fallback import CASES, SRC, _judgement, _with_context  # noqa: E402
from ssrefuse.detectors.llm_judge import LLMJudge  # noqa: E402
from ssrefuse.env import describe, load  # noqa: E402
from ssrefuse.llm.cache import ResponseCache  # noqa: E402
from ssrefuse.llm.client import LLMClient  # noqa: E402

OUT = Path(__file__).resolve().parent / "arm-e-results.json"
MAX_CANDIDATES = 10

PYTHON_PATTERNS = [
    r"\b[_\w]*session\.(?:get|post|put|patch|delete|request)\(",
    r"\bfetch_token\(",
    r"\brequests\.(?:get|post|put|request)\(",
    r"\bhttpx\.(?:get|post|put|request)\(",
    r"\burlopen\(",
]
JS_PATTERNS = [
    r"\.goto\(",
    r"\bproxyRequest\)?\s*\(",
    r"\bfetch\(",
    r"\broute\.continue\(",
    r"\b(?:axios|http|https)\.(?:get|post|request)\(",
]
PHP_PATTERNS = [
    r"\bfile_get_contents\(",
    r"\bcurl_exec\(",
    r"\bcurl_init\(",
    r"\breadfile\(",
    r"\bfopen\(",
]


def regex_candidates(path: Path, lang: str) -> list[dict]:
    if lang == "python":
        patterns = PYTHON_PATTERNS
    elif lang == "php":
        patterns = PHP_PATTERNS
    else:
        patterns = JS_PATTERNS
    compiled = [re.compile(pattern) for pattern in patterns]
    out: list[dict] = []
    seen: set[int] = set()
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", "*", "/*")):
            continue
        for pattern, regex in zip(patterns, compiled):
            if regex.search(line):
                if number not in seen:
                    seen.add(number)
                    out.append({"line": number, "call": stripped[:200],
                                "pattern": pattern})
                break
        if len(out) >= MAX_CANDIDATES:
            break
    return out


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dry", action="store_true",
                        help="print regex candidates without calling the model")
    args = parser.parse_args()
    if args.dry:
        for case in CASES:
            path = SRC / case["file"]
            candidates = regex_candidates(path, case["lang"])
            print(f"{case['cve']:<18} {case['revision']:<24} "
                  f"count={len(candidates)} lines={[c['line'] for c in candidates]}")
        return 0
    print("env:", describe(load()))
    client = LLMClient(provider="deepseek", model="deepseek-flash",
                       reasoning_effort="high",
                       cache=ResponseCache(enabled=True))
    client.check_ready()
    judge = LLMJudge(client, max_rounds=2, slice_depth=2, strip_comments=True)
    rows = []
    for case in CASES:
        path = SRC / case["file"]
        if not path.exists():
            rows.append({**case, "status": "source missing"})
            continue
        source = path.read_text(encoding="utf-8")
        candidates = regex_candidates(path, case["lang"])
        discovered = []
        for candidate in candidates:
            judgement = _judgement(judge, path, candidate["line"],
                                   case["lang"], case["framework"])
            second = _with_context(judge, path, source, judgement,
                                   case["lang"], case["framework"])
            entry = {**candidate, **judgement}
            if second is not None:
                entry["context_verdict"] = second
            discovered.append(entry)
        near = [entry for entry in discovered
                if abs(entry["line"] - case["sink_line"]) <= 5]
        judged_vulnerable = any(
            entry["verdict"] == "vulnerable"
            or (entry.get("context_verdict") or {}).get("verdict") == "vulnerable"
            for entry in discovered)
        rows.append({
            **case,
            "status": "ok",
            "generator": "regex",
            "candidate_count": len(discovered),
            "candidates": [entry["line"] for entry in discovered],
            "sink_hit": bool(near),
            "sink_candidates": [entry["line"] for entry in near],
            "judged_vulnerable": judged_vulnerable,
            "details": [
                {
                    "line": entry["line"],
                    "verdict": entry["verdict"],
                    "context_verdict": (entry.get("context_verdict") or {}).get(
                        "verdict"),
                    "context": (entry.get("context_verdict") or {}).get("context"),
                    "pattern": entry["pattern"],
                }
                for entry in discovered
            ],
        })
        print(f"{case['cve']:<18} {case['revision']:<24} "
              f"candidates={[e['line'] for e in discovered]} "
              f"sink_hit={rows[-1]['sink_hit']} "
              f"judged_vuln={judged_vulnerable}")

    ok = [row for row in rows if row.get("status") == "ok"]
    summary = {
        "files": len(ok),
        "generator": "plain regex (no Semgrep)",
        "semgrep_hits": 0,
        "candidate_count": sum(row["candidate_count"] for row in ok),
        "sink_hits": sum(1 for row in ok if row["sink_hit"]),
        "judged_vulnerable": sum(
            1 for row in ok if row["judged_vulnerable"]),
        "reasoning_tokens": client.reasoning_tokens,
    }
    result = {
        "arm": "E: regex candidate generator, no Semgrep",
        "model": client.model,
        "effort": client.reasoning_effort,
        "summary": summary,
        "rows": rows,
        "client": client.describe(),
    }
    OUT.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))
    print(f"wrote {OUT}")
    print("thinking control:", client.describe()["thinking_control"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
