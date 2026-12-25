#!/usr/bin/env python3
"""Compute reproducible D4-to-D1/D2 5-token identifier-shingle containment.

Tokenizer matches analysis/d2_overlap.py: strip full-line // and # comments, then
extract identifiers [A-Za-z_][A-Za-z0-9_]*. A 5-token shingle is five
consecutive identifiers. Containment is |D4 intersect baseline| / |D4|.

D4 adds sibling helper modules to the route file. We report route files
separately from the complete multi-file app because the route files reuse the
generic request-dispatch boilerplate also present in D1/D2.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
PAIRS = {
    "python": {
        "d1": ["corpus/labs/flask_ssrf/app.py"],
        "d2": ["corpus/heldout/d2/py_service/app.py"],
        "route": "corpus/heldout/d4/py_worker/app.py",
        "helpers": ["corpus/heldout/d4/py_worker/url_policy.py",
                    "corpus/heldout/d4/py_worker/job_store.py"],
    },
    "javascript": {
        "d1": ["corpus/labs/node_ssrf/app.js"],
        "d2": ["corpus/heldout/d2/node_gateway/server.js"],
        "route": "corpus/heldout/d4/node_router/server.js",
        "helpers": ["corpus/heldout/d4/node_router/url_policy.js",
                    "corpus/heldout/d4/node_router/job_store.js"],
    },
    "php": {
        "d1": ["corpus/labs/php_ssrf/app.php"],
        "d2": ["corpus/heldout/d2/php_importer/index.php"],
        "route": "corpus/heldout/d4/php_dispatcher/index.php",
        "helpers": ["corpus/heldout/d4/php_dispatcher/url_policy.php",
                    "corpus/heldout/d4/php_dispatcher/job_store.php"],
    },
}
OUT = REPO / "analysis" / "heldout" / "d4_overlap.json"


def shingles(text: str) -> set[tuple[str, ...]]:
    text = re.sub(r"^\s*(?://|#).*$", "", text, flags=re.M)
    tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", text)
    return {tuple(tokens[i:i + 5]) for i in range(max(0, len(tokens) - 4))}


def merged(paths: list[str]) -> set[tuple[str, ...]]:
    out: set[tuple[str, ...]] = set()
    for path in paths:
        out |= shingles((REPO / path).read_text(encoding="utf-8"))
    return out


def containment(subject: set, baseline: set) -> float:
    return round(len(subject & baseline) / len(subject), 4) if subject else 0.0


def main() -> int:
    result = {}
    for lang, spec in PAIRS.items():
        d1 = merged(spec["d1"])
        d2 = merged(spec["d2"])
        route = merged([spec["route"]])
        helpers = merged(spec["helpers"])
        all_files = route | helpers
        result[lang] = {
            "route_file": spec["route"],
            "helper_files": spec["helpers"],
            "route_shingles": len(route),
            "helper_shingles": len(helpers),
            "app_shingles": len(all_files),
            "route_vs_d1": containment(route, d1),
            "route_vs_d2": containment(route, d2),
            "helpers_vs_d1": containment(helpers, d1),
            "helpers_vs_d2": containment(helpers, d2),
            "app_vs_d1": containment(all_files, d1),
            "app_vs_d2": containment(all_files, d2),
        }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
