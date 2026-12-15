"""Arm D: judge on an oracle candidate list, and a fallback when Semgrep fails.

The static smoke test found 0/5 real-world sink shapes. Arm D asks the judge at
the hand-known sink line, which isolates judgement from candidate generation.
The fallback asks the model to locate sinks in the same file, then sends each
proposed line through the same judge. That is the "agent can call and check
itself" path: no Semgrep candidate is needed for either stage.

Run from the repository root with the key in .env:

    python corpus/realworld/cve2026/agent_fallback.py

Writes `corpus/realworld/cve2026/agent-fallback-results.json`.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))

from ssrefuse.detectors.llm_judge import LLMJudge  # noqa: E402
from ssrefuse.env import describe, load  # noqa: E402
from ssrefuse.llm.cache import ResponseCache  # noqa: E402
from ssrefuse.llm.client import LLMClient  # noqa: E402
from ssrefuse.llm.locator import (  # noqa: E402
    LOCATOR_SYSTEM, build_locator_prompt, parse_locator_answer,
)

SRC = REPO / "corpus" / "realworld" / "_src"
STATIC = REPO / "corpus" / "realworld" / "cve2026" / "static-results.json"
OUT = REPO / "corpus" / "realworld" / "cve2026" / "agent-fallback-results.json"

# Vulnerable source, the sink line the static smoke test looked for, and the
# language/framework hint the judge uses. Semgrep returned no candidate near
# any of these lines; that is the condition the fallback exists for.
CASES = [
    {
        "cve": "CVE-2026-27826/27825",
        "revision": "mcp-atlassian 0.16.1",
        "file": "mcp-atlassian-0.16.1/mcp_atlassian/confluence/attachments.py",
        "sink_line": 194, "lang": "python", "framework": "mcp-atlassian",
    },
    {
        "cve": "CVE-2026-89111",
        "revision": "sap-cloud-sdk 0.45.1",
        "file": "sap-cloud-sdk-0.45.1/sap_cloud_sdk/destination/_http.py",
        "sink_line": 69, "lang": "python", "framework": "sap-cloud-sdk",
        "static_lookup_file": (
            "sap-cloud-sdk-0.45.1/sap_cloud_sdk/agent_memory/_http_transport.py"),
        "static_note": (
            "the base smoke test scanned the sibling agent-memory transport "
            "and returned 0; this destination sink was not in its file list, "
            "so the CVE base result remains 0/5"),
    },
    {
        "cve": "CVE-2026-116066",
        "revision": "firecrawl v2.11.585",
        "file": "firecrawl-v2.11.585/apps/playwright-service-ts/api.ts",
        "sink_line": 299, "lang": "typescript", "framework": "playwright",
    },
    {
        "cve": "CVE-2026-44578",
        "revision": "next.js 15.5.15",
        "file": "next-15.5.15/dist/server/lib/router-server.js",
        "sink_line": 628, "lang": "javascript", "framework": "next.js",
    },
]

CANDIDATES_PER_FILE = 2


def _static_hits() -> dict[str, bool]:
    if not STATIC.exists():
        return {}
    rows = json.loads(STATIC.read_text(encoding="utf-8"))
    return {f"{row['version']}|{row['sink_file']}": row.get("sink_hit", False)
            for row in rows if row.get("sink_line", 0) > 0}


def _judgement(judge: LLMJudge, path: Path, line: int, lang: str,
               framework: str, context: list[dict] | None = None) -> dict:
    result = judge.judge_location(
        str(path), line, "realworld-patch-diff",
        hint={"lang": lang, "framework": framework},
        context=context)
    return {
        "line": line,
        "verdict": result.verdict,
        "confidence": result.confidence,
        "same_value": result.same_value_validated_and_fetched,
        "guard_survives": result.guard_survives,
        "reasoning": result.reasoning,
        "unknowns": result.unknowns,
        "requested": result.requested,
        "rounds": result.rounds,
        "reasoning_tokens": result.reasoning_tokens,
        "cached": result.cached,
        "context": [item["label"] for item in context or []],
    }


def _imported_files(path: Path, source: str) -> list[Path]:
    """Resolve the relative imports a file names, with common extensions."""
    files: list[Path] = []
    pattern = re.compile(
        r"""(?:require\(|from\s+|import\s*)['"](\.{1,2}/[^'"]+)['"]""")
    for match in pattern.finditer(source):
        base = (path.parent / match.group(1)).resolve()
        for suffix in ("", ".js", ".ts", ".mjs", ".cjs", "/index.js", "/index.ts"):
            candidate = Path(str(base) + suffix)
            if candidate.is_file() and candidate not in files:
                files.append(candidate)
    return files


def _definition_line(path: Path, name: str) -> int | None:
    patterns = [
        rf"^\s*(?:async\s+)?def\s+{re.escape(name)}\s*\(",
        rf"^\s*(?:async\s+)?function\s+{re.escape(name)}\s*\(",
        rf"^\s*(?:const|let|var)\s+{re.escape(name)}\s*=",
        rf"^\s*{re.escape(name)}\s*[:=]\s*(?:async\s*)?\(",
    ]
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    for number, line in enumerate(lines, 1):
        if any(re.search(pattern, line) for pattern in patterns):
            return number
    return None


def _resolve_context(path: Path, source: str, judgement: dict) -> list[dict]:
    """Turn the judge's request for names into code blocks from its imports.

    The judge cannot leave the file by itself: the slicer only expands names in
    the same module. This is the agent step that follows an import, finds the
    definition and sends it back. It is deliberately limited to relative
    imports and simple identifiers; a name it cannot resolve stays unresolved
    and is reported as such.
    """
    requested = judgement.get("requested") or {}
    names = [str(name) for name in (requested.get("functions") or [])
             if re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", str(name))]
    if not names:
        return []
    imports = _imported_files(path, source)
    context: list[dict] = []
    used: set[Path] = set()
    for name in names:
        for candidate in imports:
            if candidate in used:
                continue
            line = _definition_line(candidate, name)
            if line is None:
                continue
            used.add(candidate)
            context.append({
                "path": str(candidate),
                "line": line,
                "label": f"{name} (agent-resolved from an import)",
            })
            break
        if len(context) >= 2:
            break
    return context


def _with_context(judge: LLMJudge, path: Path, source: str, judgement: dict,
                  lang: str, framework: str) -> dict | None:
    if judgement["verdict"] != "needs_dynamic_test":
        return None
    context = _resolve_context(path, source, judgement)
    if not context:
        return None
    return _judgement(judge, path, judgement["line"], lang, framework,
                      context=context)


def main() -> int:
    print("env:", describe(load()))
    client = LLMClient(provider="deepseek", model="deepseek-flash",
                       reasoning_effort="high",
                       cache=ResponseCache(enabled=True))
    client.check_ready()
    judge = LLMJudge(client, max_rounds=2, slice_depth=2, strip_comments=True)
    static_hits = _static_hits()
    rows = []
    for case in CASES:
        path = SRC / case["file"]
        if not path.exists():
            rows.append({**case, "status": "source missing"})
            continue
        source = path.read_text(encoding="utf-8")
        lookup_file = case.get("static_lookup_file") or case["file"]
        key = f"{case['revision']}|{lookup_file}"
        semgrep_hit = static_hits.get(key)
        oracle = _judgement(judge, path, case["sink_line"],
                            case["lang"], case["framework"])
        oracle_context = _with_context(judge, path, source, oracle,
                                       case["lang"], case["framework"])

        prompt = build_locator_prompt(case["file"], source, case["lang"])
        completion = client.complete(prompt, system=LOCATOR_SYSTEM)
        candidates, parse_note = parse_locator_answer(
            completion.text, len(source.splitlines()), limit=CANDIDATES_PER_FILE)
        discovered = []
        for candidate in candidates:
            if candidate["line"] == case["sink_line"]:
                judgement = dict(oracle)
                judgement["reused_oracle"] = True
                second = oracle_context
            else:
                judgement = _judgement(judge, path, candidate["line"],
                                       case["lang"], case["framework"])
                judgement["reused_oracle"] = False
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
        row = {
            **case,
            "status": "ok",
            "semgrep_sink_hit": semgrep_hit,
            "oracle": oracle,
            "oracle_context": oracle_context,
            "locator": {
                "parse_note": parse_note,
                "candidates": discovered,
                "sink_hit": bool(near),
                "sink_candidates": [entry["line"] for entry in near],
                "judged_vulnerable": judged_vulnerable,
                "reasoning_tokens": completion.reasoning_tokens,
                "cached": completion.cached,
            },
        }
        rows.append(row)
        print(f"{case['cve']:<18} {case['revision']:<24} "
              f"semgrep={semgrep_hit} oracle={oracle['verdict']:<18} "
              f"locator={[e['line'] for e in discovered]} "
              f"sink_hit={row['locator']['sink_hit']} "
              f"judged_vuln={judged_vulnerable}")

    ok = [row for row in rows if row.get("status") == "ok"]
    summary = {
        "files": len(ok),
        "semgrep_hits": sum(1 for row in ok if row.get("semgrep_sink_hit")),
        "oracle_vulnerable": sum(
            1 for row in ok if row["oracle"]["verdict"] == "vulnerable"),
        "oracle_context_vulnerable": sum(
            1 for row in ok
            if row["oracle"]["verdict"] == "vulnerable"
            or (row.get("oracle_context") or {}).get("verdict") == "vulnerable"),
        "locator_sink_hits": sum(
            1 for row in ok if row["locator"]["sink_hit"]),
        "locator_judged_vulnerable": sum(
            1 for row in ok if row["locator"]["judged_vulnerable"]),
        "locator_parse_errors": sum(
            1 for row in ok if row["locator"]["parse_note"]),
        # The client counter is the accounting for the calls this run served,
        # including cached answers. Summing row objects double-counts a reused
        # oracle judgement and its context pass.
        "reasoning_tokens": client.reasoning_tokens,
    }
    result = {
        "arm": "D: oracle candidates, with LLM locator fallback",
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
