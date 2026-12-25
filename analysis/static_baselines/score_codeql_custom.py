#!/usr/bin/env python3
"""Score the custom-router CodeQL source-model SARIF on D1/D2 JavaScript.

Reads analysis/static_baselines/codeql/custom/d1-javascript-custom.sarif and
d2-javascript-custom.sarif, attributes each finding to its corpus variant,
writes custom_predictions.csv, and prints precision/recall/F1 for JavaScript.
"""
from __future__ import annotations

import csv
import json
import sys
from pathlib import Path
from urllib.parse import unquote

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(REPO))

from ssrefuse.corpus import Corpus  # noqa: E402


def load_results(path: Path):
    data = json.loads(path.read_text(encoding="utf-8"))
    out = []
    for run in data.get("runs", []):
        for result in run.get("results", []):
            loc = result["locations"][0]["physicalLocation"]
            out.append({
                "rule": result.get("ruleId", ""),
                "uri": unquote(loc["artifactLocation"]["uri"]).replace("\\", "/"),
                "line": int(loc["region"]["startLine"]),
            })
    return out


def score(d1: bool):
    if d1:
        corpus = Corpus()
        prefix = "corpus/labs/"
        sarif = HERE / "codeql" / "custom" / "d1-javascript-custom.sarif"
        out_csv = HERE / "codeql" / "custom" / "d1_js_custom_predictions.csv"
    else:
        corpus = Corpus(REPO / "corpus" / "heldout" / "d2" / "ground-truth.yaml")
        prefix = "corpus/heldout/d2/"
        sarif = HERE / "codeql" / "custom" / "d2-javascript-custom.sarif"
        out_csv = HERE / "codeql" / "custom" / "d2_js_custom_predictions.csv"
    variants = [v for v in corpus.variants if v.lang == "javascript"]
    ids = {v.id for v in variants}
    hits: dict[str, list[tuple[int, str]]] = {}
    unattributed = []
    results = load_results(sarif)
    for r in results:
        rel = r["uri"]
        repo_rel = prefix + rel if not rel.startswith("corpus/") else rel
        owners = [v for v in corpus.attribute_all(repo_rel, r["line"]) if v.id in ids]
        if not owners:
            unattributed.append((rel, r["line"], r["rule"]))
        for v in owners:
            hits.setdefault(v.id, []).append((r["line"], r["rule"]))
    rows = []
    for v in sorted(variants, key=lambda v: v.id):
        rows.append({
            "variant": v.id, "label": v.label, "lang": v.lang,
            "custom_positive": str(v.id in hits).lower(),
            "custom_lines": ";".join(f"{ln}:{rule}" for ln, rule in sorted(hits.get(v.id, []))),
        })
    out_csv.parent.mkdir(parents=True, exist_ok=True)
    with out_csv.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["variant", "label", "lang",
                                           "custom_positive", "custom_lines"])
        w.writeheader()
        w.writerows(rows)
    tp = sum(1 for r in rows if r["label"] == "vulnerable" and r["custom_positive"] == "true")
    fn = sum(1 for r in rows if r["label"] == "vulnerable" and r["custom_positive"] == "false")
    fp = sum(1 for r in rows if r["label"] == "safe" and r["custom_positive"] == "true")
    tn = sum(1 for r in rows if r["label"] == "safe" and r["custom_positive"] == "false")
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    print(f"{'D1' if d1 else 'D2'} JS variants={len(rows)} findings={len(results)} "
          f"TP={tp} FP={fp} FN={fn} TN={tn} precision={prec:.3f} recall={rec:.3f} F1={f1:.3f} "
          f"unattributed={unattributed}")
    for r in rows:
        if r["label"] == "safe" and r["custom_positive"] == "true":
            print("  FP", r["variant"], r["custom_lines"])
        if r["label"] == "vulnerable" and r["custom_positive"] == "false":
            print("  FN", r["variant"])


def main() -> int:
    score(True)
    score(False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
