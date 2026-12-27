#!/usr/bin/env python3
"""Measure tree-sitter dataflow-slicer containment on the D3 CVE pairs.

For each vulnerable/fixed patch-diff location, run the existing backward
dataflow slicer and record:
  - primary slice lines, contexts, unresolved calls, notes;
  - whether each explicit context file/line used by patch_diff.py is reached
    automatically by the slicer (same file primary or discovered context);
  - slice sizes and contained context count.

Writes results/d3-slicer-containment.json.
"""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(REPO))

from ssrefuse.dataflow_slicing import slice_dataflow  # noqa: E402

PD_PATH = REPO / "corpus" / "realworld" / "cve2026" / "patch_diff.py"
OUT = REPO / "results" / "d3-slicer-containment.json"


def _contained(df, path: Path, line: int) -> bool:
    path = path.resolve()
    candidates = [(df.primary.file, df.primary)]
    candidates.extend((str(ctx.path), ctx.slice) for ctx in df.contexts)
    for file_str, sl in candidates:
        if Path(file_str).resolve() != path:
            continue
        for start, end, _why in sl.regions:
            if start <= line <= end:
                return True
    return False


def main() -> int:
    spec = importlib.util.spec_from_file_location("patch_diff", PD_PATH)
    pd = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pd)
    rows = []
    for case in pd.CASES:
        row = {"cve": case["cve"], "lang": case["lang"]}
        for side in ("vulnerable", "fixed"):
            rel, line = case[side]
            path = pd.SRC / rel
            context = case.get(f"{side}_context", [])
            try:
                df = slice_dataflow(path, line, strip=True)
            except Exception as exc:  # noqa: BLE001
                row[side] = {
                    "file": rel, "line": line, "error": f"{type(exc).__name__}: {exc}",
                    "context_total": len(context), "context_contained": 0,
                    "context_missing": [c["path"] for c in context],
                }
                continue
            contained = []
            missing = []
            for item in context:
                cp = pd.SRC / item["path"]
                if _contained(df, cp, int(item["line"])):
                    contained.append({"path": item["path"], "line": item["line"]})
                else:
                    missing.append({"path": item["path"], "line": item["line"]})
            row[side] = {
                "file": rel,
                "line": line,
                "primary_lines": df.primary.line_count(),
                "contexts": [
                    {"path": str(ctx.path.relative_to(REPO)) if str(ctx.path).startswith(str(REPO)) else str(ctx.path),
                     "lines": ctx.slice.line_count(), "label": ctx.label}
                    for ctx in df.contexts
                ],
                "context_lines": sum(ctx.slice.line_count() for ctx in df.contexts),
                "total_lines": df.primary.line_count() + sum(ctx.slice.line_count() for ctx in df.contexts),
                "unresolved_calls": df.unresolved_calls,
                "notes": df.notes,
                "context_total": len(context),
                "context_contained": len(contained),
                "context_missing": missing,
            }
        rows.append(row)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps({"rows": rows}, indent=2), encoding="utf-8")
    for row in rows:
        for side in ("vulnerable", "fixed"):
            item = row[side]
            if "error" in item:
                print(f"{row['cve']:<20} {side:<10} ERROR {item['error'][:80]}")
                continue
            print(
                f"{row['cve']:<20} {side:<10} lines={item['primary_lines']}+"
                f"{item['context_lines']} ctx_reached={item['context_contained']}/"
                f"{item['context_total']} unresolved={len(item['unresolved_calls'])}"
            )
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
