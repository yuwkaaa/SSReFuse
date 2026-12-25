#!/usr/bin/env python3
"""Score Psalm taint-analysis output against D1/D2 PHP variants.

Reads the raw JSON produced by analysis/static_tools/run_psalm.sh and maps each
TaintedSSRF issue line to the corpus variant marker range containing it.
"""
from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(REPO))

from ssrefuse.corpus import Corpus  # noqa: E402


def score(raw_path: Path, corpus: Corpus, app: str, ids: list[str], out_csv: Path):
    issues = json.loads(raw_path.read_text(encoding="utf-8"))
    ssrf = [i for i in issues if i.get("type") == "TaintedSSRF"]
    variant_file = corpus.apps[app].file
    lines = sorted({int(i["line_from"]) for i in ssrf})
    hit_variants: dict[str, list[int]] = {}
    unattributed: list[int] = []
    for line in lines:
        owners = corpus.attribute_all(variant_file, line)
        owners = [v for v in owners if v.id in ids]
        if not owners:
            unattributed.append(line)
        for v in owners:
            hit_variants.setdefault(v.id, []).append(line)
    rows = []
    for v in corpus.variants:
        if v.id not in ids:
            continue
        rows.append({
            "variant": v.id,
            "label": v.label,
            "psalm_positive": str(v.id in hit_variants).lower(),
            "psalm_lines": ";".join(str(x) for x in sorted(hit_variants.get(v.id, []))),
        })
    with out_csv.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=["variant", "label", "psalm_positive", "psalm_lines"])
        writer.writeheader()
        writer.writerows(rows)
    tp = sum(1 for r in rows if r["label"] == "vulnerable" and r["psalm_positive"] == "true")
    fn = sum(1 for r in rows if r["label"] == "vulnerable" and r["psalm_positive"] == "false")
    fp = sum(1 for r in rows if r["label"] == "safe" and r["psalm_positive"] == "true")
    tn = sum(1 for r in rows if r["label"] == "safe" and r["psalm_positive"] == "false")
    print(f"{app}: TaintedSSRF issues={len(ssrf)} unique_lines={len(lines)} "
          f"unattributed_lines={unattributed}")
    print(f"  variants={len(rows)} TP={tp} FP={fp} FN={fn} TN={tn}")
    for r in rows:
        print(f"  {r['variant']:<10} {r['label']:<10} {r['psalm_positive']:<5} {r['psalm_lines']}")


def main() -> int:
    d1 = Corpus()
    ids1 = [v.id for v in d1.variants if v.app == "php_ssrf"]
    score(HERE / "psalm" / "d1_php_raw.json", d1, "php_ssrf", ids1,
          HERE / "psalm" / "d1_php_predictions.csv")
    d2 = Corpus(REPO / "corpus" / "heldout" / "d2" / "ground-truth.yaml")
    ids2 = [v.id for v in d2.variants if v.app == "d2_php_importer"]
    score(HERE / "psalm" / "d2_php_raw.json", d2, "d2_php_importer", ids2,
          HERE / "psalm" / "d2_php_predictions.csv")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
