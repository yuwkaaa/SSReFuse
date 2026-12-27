#!/usr/bin/env python3
"""Build de-identified D3 evidence CSVs from the saved fresh judge runs.

Outputs (tracked; copied into the replication package under results/):
  corpus/realworld/cve2026/d3-fresh-verdicts.csv
  corpus/realworld/cve2026/d3-extension-matches.csv
Only verdicts/versions/endpoints are written; raw model text is not copied.
"""
from __future__ import annotations

import csv
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
RES = REPO / "results"
OUT_DIR = REPO / "corpus" / "realworld" / "cve2026"

OLD_REVISIONS = {
    "CVE-2026-27826/27825": ("0.16.1", "0.17.0"),
    "CVE-2026-89111": ("0.45.1", "0.45.2"),
    "CVE-2026-116066": ("v2.11.585", "v2.11.586"),
    "CVE-2026-44578": ("15.5.15", "15.5.16"),
}
NEW_REVISIONS = {
    "CVE-2026-55096": ("0.30.0", "0.30.1"),
    "CVE-2026-117552": ("v1.3.0", "v1.3.1-rc"),
    "CVE-2026-55232": ("1.0.8.5", "1.0.8.6"),
    "CVE-2026-158899": ("v1.0.2", "v1.1.0"),
}


def main() -> int:
    rows = []
    clean_path = RES / "patch-diff-clean.json"
    if clean_path.exists():
        clean = json.loads(clean_path.read_text(encoding="utf-8"))
        for row in clean["rows"]:
            cve = row["cve"]
            revs = OLD_REVISIONS.get(cve) or NEW_REVISIONS[cve]
            vuln_rev, fixed_rev = revs
            for side, rev in (("vulnerable", vuln_rev), ("fixed", fixed_rev)):
                rows.append({
                    "pair": cve, "revision": rev, "side": side,
                    "verdict": row[side]["verdict"],
                    "run": "2026-12-27-clean-labels",
                    "endpoint": clean.get("provider", "openrouter"),
                    "model": clean.get("model", "deepseek/deepseek-v4.1-flash-1214"),
                })
    else:
        fresh = json.loads((RES / "patch-diff-fresh.json").read_text(encoding="utf-8"))
        for row in fresh["rows"]:
            cve = row["cve"]
            vuln_rev, fixed_rev = OLD_REVISIONS[cve]
            for side, rev in (("vulnerable", vuln_rev), ("fixed", fixed_rev)):
                rows.append({
                    "pair": cve, "revision": rev, "side": side,
                    "verdict": row[side]["verdict"],
                    "run": "2026-12-25-fresh", "endpoint": "deepseek-direct",
                    "model": "deepseek-flash",
                })
        expansion = json.loads((RES / "patch-diff-fresh-expansion.json").read_text(encoding="utf-8"))
        retry = json.loads((RES / "patch-diff-fresh-expansion-retry.json").read_text(encoding="utf-8"))
        retry_fixed = {r["cve"]: r["fixed"] for r in retry["rows"]}
        for row in expansion["rows"]:
            cve = row["cve"]
            vuln_rev, fixed_rev = NEW_REVISIONS[cve]
            fixed_obj = retry_fixed.get(cve, row["fixed"])
            fixed_run = ("2026-12-27-retry" if cve in retry_fixed else "2026-12-27-expansion")
            for side, rev, obj, run in (
                    ("vulnerable", vuln_rev, row["vulnerable"], "2026-12-27-expansion"),
                    ("fixed", fixed_rev, fixed_obj, fixed_run)):
                rows.append({
                    "pair": cve, "revision": rev, "side": side,
                    "verdict": obj["verdict"],
                    "run": run, "endpoint": "openrouter",
                    "model": "deepseek/deepseek-v4.1-flash-1214",
                })
    with (OUT_DIR / "d3-fresh-verdicts.csv").open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=["pair", "revision", "side", "verdict",
                                                "run", "endpoint", "model"])
        writer.writeheader()
        writer.writerows(rows)

    ext = json.loads((OUT_DIR / "extension-results.json").read_text(encoding="utf-8"))
    ext_rows = []
    for row in ext:
        ext_rows.append({
            "cve": row["cve"], "version": row["version"], "file": row["file"],
            "declared_line": row["sink_line"], "matched_line": row.get("matched_line"),
            "offset": row.get("offset"), "match_kind": row.get("match_kind"),
            "sink_hit": row.get("sink_hit"), "candidates": row.get("candidates"),
        })
    with (OUT_DIR / "d3-extension-matches.csv").open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=["cve", "version", "file", "declared_line",
                                                "matched_line", "offset", "match_kind",
                                                "sink_hit", "candidates"])
        writer.writeheader()
        writer.writerows(ext_rows)
    print(f"wrote {len(rows)} verdict rows and {len(ext_rows)} extension rows")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
