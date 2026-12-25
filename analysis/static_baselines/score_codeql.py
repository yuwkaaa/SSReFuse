#!/usr/bin/env python3
"""Score CodeQL CWE-918 SARIF files against D1/D2 variants (Python + JS)."""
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


def load_results(sarif_path: Path):
    data = json.loads(sarif_path.read_text(encoding="utf-8"))
    out = []
    for run in data.get("runs", []):
        for result in run.get("results", []):
            loc = result["locations"][0]["physicalLocation"]
            out.append({
                "rule": result.get("ruleId", ""),
                "uri": unquote(loc["artifactLocation"]["uri"]).replace("\\", "/"),
                "line": int(loc["region"]["startLine"]),
                "message": result.get("message", {}).get("text", "")[:200],
            })
    return out


def score(d1: bool):
    if d1:
        corpus = Corpus()
        prefix = "corpus/labs/"
        app_langs = ("python", "javascript")
        files = [
            ("python", HERE / "codeql" / "d1-python.sarif"),
            ("javascript", HERE / "codeql" / "d1-javascript.sarif"),
        ]
        out_csv = HERE / "codeql" / "d1_predictions.csv"
    else:
        corpus = Corpus(REPO / "corpus" / "heldout" / "d2" / "ground-truth.yaml")
        prefix = "corpus/heldout/d2/"
        app_langs = ("python", "javascript")
        files = [
            ("python", HERE / "codeql" / "d2-python.sarif"),
            ("javascript", HERE / "codeql" / "d2-javascript.sarif"),
        ]
        out_csv = HERE / "codeql" / "d2_predictions.csv"
    variants = [v for v in corpus.variants if v.lang in app_langs]
    ids = {v.id for v in variants}
    hits: dict[str, list[tuple[int, str]]] = {}
    unattributed = []
    all_results = []
    for lang, path in files:
        results = load_results(path)
        all_results.extend((lang, r) for r in results)
        for r in results:
            rel = r["uri"]
            # SARIF URI is relative to the source root; map to repo-relative.
            repo_rel = prefix + rel if not rel.startswith("corpus/") else rel
            owners = corpus.attribute_all(repo_rel, r["line"])
            owners = [v for v in owners if v.id in ids]
            if not owners:
                unattributed.append((lang, rel, r["line"], r["rule"]))
            for v in owners:
                hits.setdefault(v.id, []).append((r["line"], r["rule"]))
    rows = []
    for v in sorted(variants, key=lambda v: v.id):
        rows.append({
            "variant": v.id,
            "label": v.label,
            "lang": v.lang,
            "codeql_positive": str(v.id in hits).lower(),
            "codeql_lines": ";".join(f"{ln}:{rule}" for ln, rule in sorted(hits.get(v.id, []))),
        })
    with out_csv.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=["variant", "label", "lang",
                                                "codeql_positive", "codeql_lines"])
        writer.writeheader()
        writer.writerows(rows)
    tp = sum(1 for r in rows if r["label"] == "vulnerable" and r["codeql_positive"] == "true")
    fn = sum(1 for r in rows if r["label"] == "vulnerable" and r["codeql_positive"] == "false")
    fp = sum(1 for r in rows if r["label"] == "safe" and r["codeql_positive"] == "true")
    tn = sum(1 for r in rows if r["label"] == "safe" and r["codeql_positive"] == "false")
    print(f"{'D1' if d1 else 'D2'} Python+JS variants={len(rows)} "
          f"TP={tp} FP={fp} FN={fn} TN={tn} "
          f"findings={len(all_results)} unattributed={unattributed}")
    for lang in app_langs:
        sub = [r for r in rows if r["lang"] == lang]
        stp = sum(1 for r in sub if r["label"] == "vulnerable" and r["codeql_positive"] == "true")
        sfn = sum(1 for r in sub if r["label"] == "vulnerable" and r["codeql_positive"] == "false")
        sfp = sum(1 for r in sub if r["label"] == "safe" and r["codeql_positive"] == "true")
        stn = sum(1 for r in sub if r["label"] == "safe" and r["codeql_positive"] == "false")
        print(f"  {lang:<10} n={len(sub)} TP={stp} FP={sfp} FN={sfn} TN={stn}")


def main() -> int:
    score(True)
    score(False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
