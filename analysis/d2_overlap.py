#!/usr/bin/env python3
"""Compute reproducible D2-to-D1 5-token identifier-shingle containment.

Tokenizer: strip full-line // and # comments, then extract identifiers matching
[A-Za-z_][A-Za-z0-9_]*. A 5-token shingle is any consecutive five identifiers.
Containment is |shingles(D2) intersect shingles(D1)| / |shingles(D2)|.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
PAIRS = {
    "python": ("corpus/labs/flask_ssrf/app.py", "corpus/heldout/d2/py_service/app.py"),
    "javascript": ("corpus/labs/node_ssrf/app.js", "corpus/heldout/d2/node_gateway/server.js"),
    "php": ("corpus/labs/php_ssrf/app.php", "corpus/heldout/d2/php_importer/index.php"),
}
OUT = REPO / "analysis" / "heldout" / "d2_overlap.json"


def shingles(text: str) -> set[tuple[str, ...]]:
    text = re.sub(r"^\s*(?://|#).*$", "", text, flags=re.M)
    tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", text)
    return {tuple(tokens[i:i + 5]) for i in range(max(0, len(tokens) - 4))}


def main() -> int:
    result = {}
    for lang, (d1, d2) in PAIRS.items():
        a = shingles((REPO / d1).read_text(encoding="utf-8"))
        b = shingles((REPO / d2).read_text(encoding="utf-8"))
        result[lang] = {
            "d1": d1, "d2": d2, "d1_shingles": len(a), "d2_shingles": len(b),
            "shared": len(a & b),
            "d2_in_d1_containment": round(len(a & b) / len(b), 4) if b else 0.0,
        }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
