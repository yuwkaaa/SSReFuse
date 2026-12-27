#!/usr/bin/env python3
"""Patch-differential test on the CVE pairs that have both source versions.

The question is not "does a rule see a sink" but "does the judge distinguish the
vulnerable source from the fixed source at the line the fix touches?" The same
model, prompt and thinking budget are used for both sides of each pair.

A fix usually calls a guard that lives in another module, and the vulnerable
side's problem may only be visible at the fetch rather than at the check. A
single-line slice therefore cannot answer the question, and the first run
returned ``needs_dynamic_test`` on every fixed side. Each case now carries the
related code from its own revision: guard definitions on the fixed side, and
the check-then-fetch call site on the vulnerable side. The context is code, not
a label: the judge still has to decide whether the guard constrains the value
that is fetched.

Run from the repository root with the real API key in .env:

    python corpus/realworld/cve2026/patch_diff.py

The CVE sources are fetched into corpus/realworld/_src (gitignored). The output
is written to results/patch-diff.json and printed as a table.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))

from ssrefuse.detectors.llm_judge import LLMJudge  # noqa: E402
from ssrefuse.env import describe, load  # noqa: E402
from ssrefuse.llm.client import LLMClient  # noqa: E402

SRC = REPO / "corpus" / "realworld" / "_src"
OUT = REPO / "results" / "patch-diff.json"

# The guard context names a file and a line inside the guard definition. Paths
# are relative to SRC. A revision without the guard has no context.
CASES = [
    {
        "cve": "CVE-2026-27826/27825",
        "vulnerable": ("mcp-atlassian-0.16.1/mcp_atlassian/servers/main.py", 486),
        "fixed": ("mcp-atlassian-0.17.0/mcp_atlassian/servers/main.py", 504),
        "vulnerable_context": [],
        "fixed_context": [{
            "path": "mcp-atlassian-0.17.0/mcp_atlassian/utils/urls.py",
            "line": 48,
            "label": "validate_url_for_ssrf (fixed revision)",
        }],
        "lang": "python", "framework": "mcp-atlassian",
    },
    {
        "cve": "CVE-2026-89111",
        "vulnerable": ("sap-cloud-sdk-0.45.1/sap_cloud_sdk/destination/_http.py", 69),
        "fixed": ("sap-cloud-sdk-0.45.2/sap_cloud_sdk/destination/_http.py", 71),
        "vulnerable_context": [],
        "fixed_context": [{
            "path": "sap-cloud-sdk-0.45.2/sap_cloud_sdk/core/_tenant.py",
            "line": 7,
            "label": "_validate_tenant_subdomain (fixed revision)",
        }],
        "lang": "python", "framework": "sap-cloud-sdk",
    },
    {
        "cve": "CVE-2026-116066",
        "vulnerable": ("firecrawl-v2.11.585/apps/playwright-service-ts/api.ts", 299),
        "fixed": ("firecrawl-v2.11.586/apps/playwright-service-ts/api.ts", 273),
        "vulnerable_context": [{
            "path": "firecrawl-v2.11.585/apps/playwright-service-ts/api.ts",
            "line": 406,
            "label": "route handler: assertSafeTargetUrl(url) before scrapePage(url) "
                     "(vulnerable revision)",
        }],
        "fixed_context": [
            {
                "path": "firecrawl-v2.11.586/apps/playwright-service-ts/api.ts",
                "line": 198,
                "label": "browser context uses the local SSRF proxy (fixed revision)",
            },
            {
                "path": "firecrawl-v2.11.586/apps/playwright-service-ts/api.ts",
                "line": 82,
                "label": "ssrfPrepareRequest installed on the proxy (fixed revision)",
            },
            {
                "path": "firecrawl-v2.11.586/apps/playwright-service-ts/helpers/ssrf.ts",
                "line": 15,
                "label": "resolvePublicAddresses (fixed revision)",
            },
            {
                "path": "firecrawl-v2.11.586/apps/playwright-service-ts/helpers/ssrf.ts",
                "line": 52,
                "label": "pinnedLookup (fixed revision)",
            },
            {
                "path": "firecrawl-v2.11.586/apps/playwright-service-ts/helpers/ssrf.ts",
                "line": 83,
                "label": "ssrfPrepareRequest (fixed revision)",
            },
        ],
        "lang": "typescript", "framework": "playwright",
    },
    {
        "cve": "CVE-2026-44578",
        "vulnerable": ("next-15.5.15/dist/server/lib/router-server.js", 628),
        "fixed": ("next-15.5.16/dist/server/lib/router-server.js", 629),
        "vulnerable_context": [{
            "path": "next-15.5.15/dist/server/lib/router-utils/resolve-routes.js",
            "line": 82,
            "label": "resolveRoutes (same resolver in the vulnerable revision)",
        }],
        "fixed_context": [{
            "path": "next-15.5.16/dist/server/lib/router-utils/resolve-routes.js",
            "line": 82,
            "label": "resolveRoutes (fixed revision)",
        }],
        "lang": "javascript", "framework": "next.js",
    },
    {
        "cve": "CVE-2026-55096",
        "vulnerable": ("fast-mcp-telegram-0.30.0/src/tools/messages/file_handling.py", 221),
        "fixed": ("fast-mcp-telegram-0.30.1/src/tools/messages/file_handling.py", 221),
        "vulnerable_context": [{
            "path": "fast-mcp-telegram-0.30.0/src/tools/messages/security.py",
            "line": 67,
            "label": "literal host checks only, no DNS resolution (vulnerable revision)",
        }],
        "fixed_context": [{
            "path": "fast-mcp-telegram-0.30.1/src/tools/messages/security.py",
            "line": 74,
            "label": "DNS resolution and address validation added (fixed revision)",
        }],
        "lang": "python", "framework": "fast-mcp-telegram",
    },
    {
        "cve": "CVE-2026-117552",
        "vulnerable": ("typecho-v1.3.0/var/IXR/Pingback.php", 40),
        "fixed": ("typecho-v1.3.1-rc/var/IXR/Pingback.php", 42),
        "vulnerable_context": [{
            "path": "typecho-v1.3.0/var/Typecho/Http/Client.php",
            "line": 337,
            "label": "Client::send curls resolved URL with no safe mode (vulnerable revision)",
        }],
        "fixed_context": [
            {
                "path": "typecho-v1.3.1-rc/var/Typecho/Http/Client.php",
                "line": 261,
                "label": "setSafeMode switch (fixed revision)",
            },
            {
                "path": "typecho-v1.3.1-rc/var/Typecho/Http/Client.php",
                "line": 412,
                "label": "safe mode pins the resolved address (fixed revision)",
            },
        ],
        "lang": "php", "framework": "typecho",
    },
    {
        "cve": "CVE-2026-55232",
        "vulnerable": ("vvveb-1.0.8.5/admin/controller/editor/editor.php", 66),
        "fixed": ("vvveb-1.0.8.6/admin/controller/editor/editor.php", 66),
        "vulnerable_context": [{
            "path": "vvveb-1.0.8.5/system/functions.php",
            "line": 1775,
            "label": "IPv4-only validateUrl returns URL unchanged (vulnerable revision)",
        }],
        "fixed_context": [{
            "path": "vvveb-1.0.8.6/system/functions.php",
            "line": 1800,
            "label": "getUrl calls validateUrl and applies CURLOPT_RESOLVE (fixed revision)",
        }],
        "lang": "php", "framework": "vvveb",
    },
    {
        "cve": "CVE-2026-158899",
        "vulnerable": ("smallcode-v1.0.2/src/tools/builtin/web_browse.js", 156),
        "fixed": ("smallcode-v1.1.0/src/tools/builtin/web_browse.js", 170),
        "vulnerable_context": [{
            "path": "smallcode-v1.0.2/src/compiled/providers/ssrf_guard.js",
            "line": 41,
            "label": "IPv4-only metadata/loopback guard (vulnerable revision)",
        }],
        "fixed_context": [{
            "path": "smallcode-v1.1.0/src/compiled/providers/ssrf_guard.js",
            "line": 117,
            "label": "full assertEndpointAllowed + hostVariants guard (fixed revision)",
        }],
        "lang": "javascript", "framework": "smallcode",
    },
]


def _one(judge: LLMJudge, file: str, line: int, lang: str, framework: str,
         context: list[dict]) -> dict:
    judgement = judge.judge_location(
        str(SRC / file), line, "realworld-patch-diff",
        hint={"lang": lang, "framework": framework},
        context=[{"path": str(SRC / item["path"]), "line": item["line"],
                  "label": item.get("label", "")} for item in context],
    )
    return {
        "file": file,
        "line": line,
        "verdict": judgement.verdict,
        "confidence": judgement.confidence,
        "reasoning": judgement.reasoning,
        "destination_expression": judgement.destination_expression,
        "source_chain": judgement.source_chain,
        "attacker_controls_authority": judgement.attacker_controls_authority,
        "validated_expression": judgement.validated_expression,
        "same_value_validated_and_fetched": (
            judgement.same_value_validated_and_fetched),
        "guard_survives": judgement.guard_survives,
        "bypass_families": judgement.bypass_families,
        "unknowns": judgement.unknowns,
        "rounds": judgement.rounds,
        "slice_lines": judgement.slice_lines,
        "context": [item["label"] for item in context],
        "requested": judgement.requested,
        "parse_error": judgement.parse_error,
        "reasoning_tokens": judgement.reasoning_tokens,
        "reasoning_chars": judgement.reasoning_chars,
    }


def main() -> int:
    print("env:", describe(load()))
    client = LLMClient(provider="deepseek", model="deepseek-flash",
                       reasoning_effort="high")
    client.check_ready()
    judge = LLMJudge(client, max_rounds=2, slice_depth=2, strip_comments=True)
    rows = []
    for case in CASES:
        vfile, vline = case["vulnerable"]
        ffile, fline = case["fixed"]
        if not (SRC / vfile).exists() or not (SRC / ffile).exists():
            rows.append({"cve": case["cve"], "status": "source missing"})
            continue
        vuln = _one(judge, vfile, vline, case["lang"], case["framework"],
                    case["vulnerable_context"])
        fixed = _one(judge, ffile, fline, case["lang"], case["framework"],
                     case["fixed_context"])
        rows.append({
            "cve": case["cve"],
            "vulnerable": vuln,
            "fixed": fixed,
            "guard_recognized": (
                bool(fixed["validated_expression"])
                and fixed["same_value_validated_and_fetched"] is True
            ),
            "discriminated": (
                vuln["verdict"] == "vulnerable" and fixed["verdict"] == "safe"
            ),
        })
        print(f"{case['cve']:<20} vuln={vuln['verdict']:<18} "
              f"fixed={fixed['verdict']:<18} "
              f"guard={rows[-1]['guard_recognized']} "
              f"discriminated={rows[-1]['discriminated']}")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps({
        "model": client.model,
        "effort": client.reasoning_effort,
        "rows": rows,
        "client": client.describe(),
    }, indent=2), encoding="utf-8")
    print(f"\nwrote {OUT}")
    print("thinking control:", client.describe()["thinking_control"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
