#!/usr/bin/env python3
"""Static smoke test over the seven CVE targets.

This is deliberately not a scored corpus: the CVE targets have no per-variant
ground truth and some are closed source. It answers a narrower question: do the
repository's Semgrep tiers see the sink named by the CVE in the vulnerable
version?

Run it inside the bench image with the fetched sources mounted at /src and the
repository at /work:

    docker run --rm --network none --user 1000:1000 --cap-drop ALL \
      --security-opt seccomp=unconfined --read-only \
      --tmpfs /tmp:rw,noexec,nosuid,size=512m \
      -v "$PWD/corpus/realworld/_src:/src:ro" \
      -v "$PWD/ssrefuse:/work/ssrefuse:ro" \
      -v "$PWD/rules:/work/rules:ro" \
      -v "$PWD/tests:/work/tests:ro" \
      -v "$PWD/results:/work/results:rw" \
      -w /work -e PYTHONPATH=/work ssrefuse-bench:local \
      python /work/corpus/realworld/cve2026/static_bench.py

The sources are fetched by fetch.sh; they are gitignored under _src/.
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
OUT = Path("/work/results/cve-static.json")

# (cve, version, language, files, sink_file, sink_line, configs)
CASES = [
    (
        "CVE-2026-27826/27825",
        "mcp-atlassian 0.16.1",
        "python",
        [
            "mcp-atlassian-0.16.1/mcp_atlassian/confluence/attachments.py",
            "mcp-atlassian-0.16.1/mcp_atlassian/jira/attachments.py",
            "mcp-atlassian-0.16.1/mcp_atlassian/servers/main.py",
        ],
        "mcp-atlassian-0.16.1/mcp_atlassian/confluence/attachments.py",
        194,
        ["python-inventory.yaml", "python-taint-nosan.yaml"],
    ),
    (
        "CVE-2026-27826/27825",
        "mcp-atlassian 0.17.0",
        "python",
        [
            "mcp-atlassian-0.17.0/mcp_atlassian/confluence/attachments.py",
            "mcp-atlassian-0.17.0/mcp_atlassian/jira/attachments.py",
            "mcp-atlassian-0.17.0/mcp_atlassian/servers/main.py",
        ],
        "mcp-atlassian-0.17.0/mcp_atlassian/confluence/attachments.py",
        0,
        ["python-inventory.yaml", "python-taint-nosan.yaml"],
    ),
    (
        "CVE-2026-89111",
        "sap-cloud-sdk 0.45.1",
        "python",
        ["sap-cloud-sdk-0.45.1/sap_cloud_sdk/agent_memory/_http_transport.py"],
        "sap-cloud-sdk-0.45.1/sap_cloud_sdk/agent_memory/_http_transport.py",
        191,
        ["python-inventory.yaml", "python-taint-nosan.yaml"],
    ),
    (
        "CVE-2026-89111",
        "sap-cloud-sdk 0.45.2",
        "python",
        ["sap-cloud-sdk-0.45.2/sap_cloud_sdk/agent_memory/_http_transport.py"],
        "sap-cloud-sdk-0.45.2/sap_cloud_sdk/agent_memory/_http_transport.py",
        0,
        ["python-inventory.yaml", "python-taint-nosan.yaml"],
    ),
    (
        "CVE-2026-116066",
        "firecrawl v2.11.585",
        "javascript",
        ["firecrawl-v2.11.585/apps/playwright-service-ts/api.ts"],
        "firecrawl-v2.11.585/apps/playwright-service-ts/api.ts",
        299,
        ["js-inventory.yaml", "js-taint-nosan.yaml"],
    ),
    (
        "CVE-2026-116066",
        "firecrawl v2.11.586",
        "javascript",
        ["firecrawl-v2.11.586/apps/playwright-service-ts/api.ts"],
        "firecrawl-v2.11.586/apps/playwright-service-ts/api.ts",
        0,
        ["js-inventory.yaml", "js-taint-nosan.yaml"],
    ),
    (
        "CVE-2026-44578",
        "next.js 15.5.15",
        "javascript",
        [
            "next-15.5.15/dist/server/lib/router-server.js",
            "next-15.5.15/dist/server/lib/router-utils/proxy-request.js",
        ],
        "next-15.5.15/dist/server/lib/router-server.js",
        628,
        ["js-inventory.yaml", "js-taint-nosan.yaml"],
    ),
    (
        "CVE-2026-44578",
        "next.js 15.5.16",
        "javascript",
        [
            "next-15.5.16/dist/server/lib/router-server.js",
            "next-15.5.16/dist/server/lib/router-utils/proxy-request.js",
        ],
        "next-15.5.16/dist/server/lib/router-server.js",
        0,
        ["js-inventory.yaml", "js-taint-nosan.yaml"],
    ),
    (
        "CVE-2026-55096",
        "fast-mcp-telegram 0.30.0",
        "python",
        [
            "fast-mcp-telegram-0.30.0/src/tools/messages/file_handling.py",
            "fast-mcp-telegram-0.30.0/src/tools/messages/security.py",
        ],
        "fast-mcp-telegram-0.30.0/src/tools/messages/file_handling.py",
        221,
        ["python-inventory.yaml", "python-taint-nosan.yaml"],
    ),
    (
        "CVE-2026-55096",
        "fast-mcp-telegram 0.30.1",
        "python",
        [
            "fast-mcp-telegram-0.30.1/src/tools/messages/file_handling.py",
            "fast-mcp-telegram-0.30.1/src/tools/messages/security.py",
        ],
        "fast-mcp-telegram-0.30.1/src/tools/messages/file_handling.py",
        0,
        ["python-inventory.yaml", "python-taint-nosan.yaml"],
    ),
    (
        "CVE-2026-117552",
        "typecho v1.3.0",
        "php",
        [
            "typecho-v1.3.0/var/IXR/Pingback.php",
            "typecho-v1.3.0/var/Typecho/Http/Client.php",
            "typecho-v1.3.0/var/Typecho/Common.php",
        ],
        "typecho-v1.3.0/var/IXR/Pingback.php",
        40,
        ["php-inventory.yaml", "php-taint-nosan.yaml"],
    ),
    (
        "CVE-2026-117552",
        "typecho v1.3.1-rc",
        "php",
        [
            "typecho-v1.3.1-rc/var/IXR/Pingback.php",
            "typecho-v1.3.1-rc/var/Typecho/Http/Client.php",
            "typecho-v1.3.1-rc/var/Typecho/Common.php",
        ],
        "typecho-v1.3.1-rc/var/IXR/Pingback.php",
        0,
        ["php-inventory.yaml", "php-taint-nosan.yaml"],
    ),
    (
        "CVE-2026-55232",
        "vvveb 1.0.8.5",
        "php",
        [
            "vvveb-1.0.8.5/admin/controller/editor/editor.php",
            "vvveb-1.0.8.5/system/functions.php",
        ],
        "vvveb-1.0.8.5/admin/controller/editor/editor.php",
        66,
        ["php-inventory.yaml", "php-taint-nosan.yaml"],
    ),
    (
        "CVE-2026-55232",
        "vvveb 1.0.8.6",
        "php",
        [
            "vvveb-1.0.8.6/admin/controller/editor/editor.php",
            "vvveb-1.0.8.6/system/functions.php",
        ],
        "vvveb-1.0.8.6/admin/controller/editor/editor.php",
        0,
        ["php-inventory.yaml", "php-taint-nosan.yaml"],
    ),
    (
        "CVE-2026-158899",
        "smallcode v1.0.2",
        "javascript",
        [
            "smallcode-v1.0.2/src/tools/builtin/web_browse.js",
            "smallcode-v1.0.2/src/compiled/providers/ssrf_guard.js",
        ],
        "smallcode-v1.0.2/src/tools/builtin/web_browse.js",
        156,
        ["js-inventory.yaml", "js-taint-nosan.yaml"],
    ),
    (
        "CVE-2026-158899",
        "smallcode v1.1.0",
        "javascript",
        [
            "smallcode-v1.1.0/src/tools/builtin/web_browse.js",
            "smallcode-v1.1.0/src/compiled/providers/ssrf_guard.js",
        ],
        "smallcode-v1.1.0/src/tools/builtin/web_browse.js",
        0,
        ["js-inventory.yaml", "js-taint-nosan.yaml"],
    ),
]


def main() -> int:
    rows = []
    for cve, version, lang, files, sink_file, sink_line, configs in CASES:
        targets = [SRC / f for f in files]
        missing = [str(t) for t in targets if not t.exists()]
        if missing:
            rows.append({
                "cve": cve, "version": version, "lang": lang,
                "configs": configs, "status": "source missing",
                "missing": missing, "candidates": 0, "sink_hit": False,
            })
            continue
        control = FIXTURES / {
            "python": "positive_control_python.py",
            "php": "positive_control_php.php",
        }.get(lang, "positive_control_javascript.js")
        for config in configs:
            run = run_semgrep(
                config.replace(".yaml", ""), [RULES / config], targets,
                controls=[control],
            )
            sink_path = SRC / sink_file
            near_sink = [
                c for c in run.candidates
                if Path(c.file).resolve() == sink_path.resolve()
                and sink_line > 0 and abs(c.line - sink_line) <= 5
            ]
            rows.append({
                "cve": cve, "version": version, "lang": lang,
                "config": config, "status": run.status(),
                "candidates": len(run.candidates),
                "files": files,
                "sink_file": sink_file,
                "sink_line": sink_line,
                "sink_hit": bool(near_sink),
                "sink_candidates": [
                    {"line": c.line, "rule": c.rule_id, "sink": c.sink}
                    for c in near_sink
                ],
            })
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(rows, indent=2))
    print(f"wrote {OUT}")
    for row in rows:
        print(
            f"{row['cve']:<20} {row['version']:<24} {row.get('config', ''):<28} "
            f"candidates={row.get('candidates', 0):<3} sink_hit={row.get('sink_hit', False)}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
