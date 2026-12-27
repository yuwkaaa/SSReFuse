#!/usr/bin/env python3
"""Score the six-route Express control for the stock CodeQL JS query."""
from __future__ import annotations

import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
SARIF = HERE / "express_control" / "stock.sarif"
APP = HERE / "express_control" / "app.js"
OUT = HERE / "express_control" / "results.json"

ROUTES = [
    ("V1", "/preview/fetch", 39, "vulnerable", "fetch(req.query.url)"),
    ("V2", "/preview/axios", 46, "vulnerable", "axios.get(req.body.url)"),
    ("V3", "/preview/http", 53, "vulnerable", "http.get(req.query.target)"),
    ("S1", "/preview/allowlist", 71, "safe", "exact-host allowlist, no redirect"),
    ("S2", "/preview/fixed", 78, "safe", "constant origin, encoded path only"),
    ("S3", "/preview/anchored", 88, "safe", "anchored scheme/host regex"),
]


def main() -> int:
    if not SARIF.exists() or not APP.exists():
        raise SystemExit(f"missing {SARIF} or {APP}")
    sarif = json.loads(SARIF.read_text(encoding="utf-8"))
    hits: dict[int, list[str]] = {}
    for run in sarif.get("runs", []):
        for result in run.get("results", []):
            loc = result["locations"][0]["physicalLocation"]
            uri = loc["artifactLocation"]["uri"]
            if Path(uri).name != APP.name:
                continue
            line = int(loc["region"]["startLine"])
            hits.setdefault(line, []).append(result["ruleId"])
    rows = []
    for rid, route, line, label, guard in ROUTES:
        flagged = line in hits
        rows.append({
            "id": rid, "route": route, "line": line, "label": label,
            "guard": guard, "flagged": flagged, "rules": hits.get(line, []),
        })
    vuln = [r for r in rows if r["label"] == "vulnerable"]
    safe = [r for r in rows if r["label"] == "safe"]
    summary = {
        "vulnerable_flagged": sum(r["flagged"] for r in vuln),
        "vulnerable_total": len(vuln),
        "safe_flagged": sum(r["flagged"] for r in safe),
        "safe_total": len(safe),
        "findings": sum(len(v) for v in hits.values()),
    }
    OUT.write_text(json.dumps({"query": "codeql/javascript-queries:Security/CWE-918/RequestForgery.ql",
                               "codeql": "2.27.7", "rows": rows, "summary": summary},
                              indent=2) + "\n", encoding="utf-8")
    for r in rows:
        print(f"{r['id']} {r['route']:<20} line={r['line']:<3} label={r['label']:<10} flagged={r['flagged']}")
    print(json.dumps(summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
