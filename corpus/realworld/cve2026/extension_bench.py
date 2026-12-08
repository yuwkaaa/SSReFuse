#!/usr/bin/env python3
"""Run the real-world sink extension over the CVE sources.

The base inventory sees none of the five fetched CVE sink shapes (see
results.md). This script measures the supplementary realworld-inventory rules on
the same files. It is a recall check, not a vulnerability verdict: the fixed
version still contains the sink, and only the patch-differential test asks
whether the guard is effective.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, "/work")

from ssrefuse.detectors.semgrep_runner import run_semgrep  # noqa: E402

SRC = Path("/src")
RULES = Path("/work/rules/semgrep")
FIXTURES = Path("/work/tests/fixtures")
OUT = Path("/work/results/extension-results.json")

CASES = [
    ("CVE-2026-27826/27825", "mcp-atlassian 0.16.1",
     "mcp-atlassian-0.16.1/mcp_atlassian/confluence/attachments.py", 194),
    ("CVE-2026-27826/27825", "mcp-atlassian 0.17.0",
     "mcp-atlassian-0.17.0/mcp_atlassian/confluence/attachments.py", 194),
    ("CVE-2026-89111", "sap-cloud-sdk 0.45.1",
     "sap-cloud-sdk-0.45.1/sap_cloud_sdk/destination/_http.py", 73),
    ("CVE-2026-89111", "sap-cloud-sdk 0.45.2",
     "sap-cloud-sdk-0.45.2/sap_cloud_sdk/destination/_http.py", 73),
    ("CVE-2026-116066", "firecrawl v2.11.585",
     "firecrawl-v2.11.585/apps/playwright-service-ts/api.ts", 299),
    ("CVE-2026-116066", "firecrawl v2.11.586",
     "firecrawl-v2.11.586/apps/playwright-service-ts/api.ts", 273),
    ("CVE-2026-44578", "next.js 15.5.15",
     "next-15.5.15/dist/server/lib/router-utils/proxy-request.js", 26),
    ("CVE-2026-44578", "next.js 15.5.16",
     "next-15.5.16/dist/server/lib/router-utils/proxy-request.js", 26),
]


def main() -> int:
    controls = [FIXTURES / "realworld_control.py", FIXTURES / "realworld_control.ts"]
    rows = []
    for cve, version, file, sink_line in CASES:
        target = SRC / file
        if not target.exists():
            rows.append({"cve": cve, "version": version, "status": "source missing"})
            continue
        run = run_semgrep(
            "realworld-inventory", [RULES / "realworld-inventory.yaml"],
            [target], controls=controls,
        )
        near = [
            c for c in run.candidates
            if Path(c.file).resolve() == target.resolve()
            and abs(c.line - sink_line) <= 5
        ]
        rows.append({
            "cve": cve, "version": version, "file": file,
            "status": run.status(), "candidates": len(run.candidates),
            "sink_line": sink_line, "sink_hit": bool(near),
            "sink_candidates": [
                {"line": c.line, "rule": c.rule_id, "sink": c.sink}
                for c in near
            ],
        })
        print(f"{cve:<20} {version:<24} candidates={len(run.candidates):<3} "
              f"sink_hit={rows[-1]['sink_hit']} status={run.status()}")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(rows, indent=2), encoding="utf-8")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
