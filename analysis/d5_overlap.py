#!/usr/bin/env python3
"""Compute reproducible D5-to-D1/D2/D4 5-token identifier-shingle containment.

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
        "d4": ["corpus/heldout/d4/py_worker/app.py",
               "corpus/heldout/d4/py_worker/url_policy.py",
               "corpus/heldout/d4/py_worker/job_store.py"],
        "route": "corpus/heldout/d5/py_digest/app.py",
        "helpers": [],
    },
    "javascript": {
        "d1": ["corpus/labs/node_ssrf/app.js"],
        "d2": ["corpus/heldout/d2/node_gateway/server.js"],
        "d4": ["corpus/heldout/d4/node_router/server.js",
               "corpus/heldout/d4/node_router/url_policy.js",
               "corpus/heldout/d4/node_router/job_store.js"],
        "route": "corpus/heldout/d5/node_relay/server.js",
        "helpers": [],
    },
    "php": {
        "d1": ["corpus/labs/php_ssrf/app.php"],
        "d2": ["corpus/heldout/d2/php_importer/index.php"],
        "d4": ["corpus/heldout/d4/php_dispatcher/index.php",
               "corpus/heldout/d4/php_dispatcher/url_policy.php",
               "corpus/heldout/d4/php_dispatcher/job_store.php"],
        "route": "corpus/heldout/d5/php_gatherer/index.php",
        "helpers": [],
    },
}
OUT = REPO / "analysis" / "heldout" / "d5_overlap.json"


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
        d4 = merged(spec["d4"])
        route = merged([spec["route"]])
        result[lang] = {
            "route_file": spec["route"],
            "shingles": len(route),
            "vs_d1": containment(route, d1),
            "vs_d2": containment(route, d2),
            "vs_d4": containment(route, d4),
        }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
