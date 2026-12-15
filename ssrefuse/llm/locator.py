"""Candidate discovery for the fallback path.

Semgrep is the default candidate generator, and on the CVE-2026 sources it
returned zero sink hits for all five fetched shapes. The fallback asks the model
to locate outbound-request calls itself, then hands each proposed line to the
existing guard-aware judge. Locating and judging are separate prompts on
purpose: a locator that also decides vulnerability is just a less structured
judge, and the experiment needs to know which stage failed.

This module only builds and parses the locator answer. The CVE harness owns the
calls and the evidence file.
"""
from __future__ import annotations

import json
import re

LOCATOR_SYSTEM = (
    "You locate outbound-request sinks in source code. You answer only with a "
    "single JSON object and no prose. You do not decide whether the code is "
    "vulnerable; you name calls that can make the process send a request."
)

SCHEMA = """{
  "sinks": [
    {
      "line": 123,
      "call": "the call expression as written",
      "why": "one sentence: why this call can make an outbound request"
    }
  ],
  "notes": "what you could not decide from the file, or an empty string"
}"""


def build_locator_prompt(path: str, source: str, lang: str,
                         limit: int = 8) -> str:
    numbered = "\n".join(f"{number:5d}  {line}"
                         for number, line in enumerate(source.splitlines(), 1))
    return "\n".join([
        "## Task",
        "",
        "Find the lines that can make this process send a request to a URL. "
        "Include ordinary HTTP clients, session-object methods, OAuth token "
        "requests, browser/Playwright navigations, proxy hops and raw socket "
        "clients. A line that only stores or forwards a URL is not a sink.",
        "",
        f"File: {path}",
        f"Language: {lang}",
        f"Return at most {limit} candidates, best first.",
        "",
        "## File with real line numbers",
        "",
        f"```{lang}",
        numbered,
        "```",
        "",
        "## Output",
        "",
        "One JSON object, this shape, nothing else:",
        "",
        SCHEMA,
    ])


def parse_locator_answer(text: str, line_count: int,
                         limit: int = 8) -> tuple[list[dict], str]:
    """Return validated candidates and a parse note.

    A line outside the file is dropped rather than clamped: a model that
    invents line 900 for a 300-line file has not located anything.
    """
    try:
        answer = json.loads(text)
    except json.JSONDecodeError:
        match = re.search(r"\{.*\}", text, re.DOTALL)
        if not match:
            return [], "no JSON object in the answer"
        try:
            answer = json.loads(match.group(0))
        except json.JSONDecodeError as exc:
            return [], f"unparsable JSON: {exc}"
    if not isinstance(answer, dict):
        return [], "answer is not a JSON object"
    raw = answer.get("sinks")
    if not isinstance(raw, list):
        return [], "answer has no sinks list"
    out: list[dict] = []
    seen: set[int] = set()
    for item in raw:
        if not isinstance(item, dict):
            continue
        try:
            line = int(item.get("line"))
        except (TypeError, ValueError):
            continue
        if not 1 <= line <= line_count or line in seen:
            continue
        seen.add(line)
        out.append({
            "line": line,
            "call": str(item.get("call") or "")[:200],
            "why": str(item.get("why") or "")[:300],
        })
        if len(out) >= limit:
            break
    if not out:
        return [], "no valid sink lines in the answer"
    return out, ""
