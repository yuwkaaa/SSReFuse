#!/usr/bin/env python3
"""Score static baselines on the D5 independent single-file benchmark."""
from __future__ import annotations

import csv
import json
import math
import sys
from pathlib import Path
from urllib.parse import unquote

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO))

from ssrefuse.corpus import Corpus  # noqa: E402

D5_TRUTH = REPO / "corpus" / "heldout" / "d5" / "ground-truth.yaml"
RESULTS = REPO / "results" / "heldout" / "d5"
ENTRY = HERE / "d5_static_metrics.json"
PRED_CSV = HERE / "d5_static_predictions.csv"
RULES_COMMIT = "bcee624f7732fd29d7fea9a3256a4aa9d3a9bbe3"


def metrics(tp: int, fp: int, fn: int, tn: int) -> dict:
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * tp / (2 * tp + fp + fn) if (2 * tp + fp + fn) else 0.0
    denom = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    mcc = (tp * tn - fp * fn) / denom if denom else 0.0
    spec = tn / (tn + fp) if tn + fp else 0.0
    ba = (recall + spec) / 2
    return {"n": tp + fp + fn + tn, "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": precision, "recall": recall, "f1": f1, "mcc": mcc,
            "balanced_accuracy": ba, "specificity": spec,
            "coverage": 1.0, "abstention_rate": 0.0}


def load_codeql(path: Path):
    out = []
    data = json.loads(path.read_text(encoding="utf-8"))
    for run in data.get("runs", []):
        for result in run.get("results", []):
            loc = result["locations"][0]["physicalLocation"]
            uri = unquote(loc["artifactLocation"]["uri"]).replace("\\", "/")
            out.append({"uri": uri, "line": int(loc["region"]["startLine"]),
                        "rule": result.get("ruleId", "")})
    return out


def attribute(corpus: Corpus, rows: list[dict], ids: set[str]) -> tuple[dict[str, list[int]], list]:
    hits: dict[str, list[int]] = {}
    unattributed = []
    for row in rows:
        uri = row["uri"]
        if not uri.startswith("corpus/"):
            uri = "corpus/heldout/d5/" + uri
        owners = [v for v in corpus.attribute_all(uri, row["line"]) if v.id in ids]
        if not owners:
            unattributed.append((uri, row["line"], row.get("rule", "")))
        for owner in owners:
            hits.setdefault(owner.id, []).append(row["line"])
    return hits, unattributed


def write_pred_csv(path: Path, rows: list[dict], cols: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=cols)
        writer.writeheader()
        writer.writerows(rows)


def main() -> int:
    corpus = Corpus(D5_TRUTH)
    variants = sorted(corpus.variants, key=lambda v: v.id)
    methods: dict[str, dict[str, bool | None]] = {}

    methods["always_positive"] = {v.id: True for v in variants}
    runs = {r["detector"]: r for r in json.loads(
        (RESULTS / "static-runs.json").read_text(encoding="utf-8"))}
    for key, run_name in (("custom_inventory", "inventory"),
                          ("custom_taint", "taint-nosan")):
        run = runs[run_name]
        if not str(run.get("status", "")).startswith("ok"):
            raise SystemExit(f"static run {run_name} not ok")
        flagged: set[str] = set()
        for cand in run.get("candidates", []):
            for owner in corpus.attribute_all(cand["file"], cand["line"]):
                flagged.add(owner.id)
        methods[key] = {v.id: v.id in flagged for v in variants}

    raw = json.loads((RESULTS / "semgrep-upstream-raw.json").read_text(encoding="utf-8"))
    controls = json.loads((RESULTS / "semgrep-upstream-controls.json").read_text(encoding="utf-8"))
    upstream_rows = []
    for result in raw.get("results", []):
        path = result["path"].replace("\\", "/")
        idx = path.find("corpus/heldout/d5/")
        rel = path[idx:] if idx >= 0 else path
        upstream_rows.append({"uri": rel, "line": int(result["start"]["line"]),
                              "rule": result["check_id"].split(".")[-1]})
    upstream_hits, upstream_unattr = attribute(corpus, upstream_rows, {v.id for v in variants})
    methods["semgrep_upstream"] = {v.id: v.id in upstream_hits for v in variants}

    py_ids = {v.id for v in variants if v.lang == "python"}
    js_ids = {v.id for v in variants if v.lang == "javascript"}
    php_ids = {v.id for v in variants if v.lang == "php"}
    py_hits, py_unattr = attribute(
        corpus, load_codeql(REPO / "analysis/static_baselines/codeql/d5-python.sarif"), py_ids)
    js_hits, js_unattr = attribute(
        corpus, load_codeql(REPO / "analysis/static_baselines/codeql/d5-javascript.sarif"), js_ids)
    js_custom_hits, js_custom_unattr = attribute(
        corpus, load_codeql(REPO / "analysis/static_baselines/codeql/custom/d5-javascript-custom.sarif"), js_ids)
    methods["codeql_python"] = {v.id: v.id in py_hits for v in variants}
    methods["codeql_js"] = {v.id: v.id in js_hits for v in variants}
    methods["codeql_js_custom"] = {v.id: v.id in js_custom_hits for v in variants}

    psalm_issues = json.loads(
        (REPO / "analysis/static_baselines/psalm/d5_php_raw.json").read_text(
            encoding="utf-8", errors="replace"))
    ssrf = [i for i in psalm_issues if i.get("type") == "TaintedSSRF"]
    psalm_rows = []
    for issue in ssrf:
        rel = "corpus/heldout/d5/php_gatherer/" + Path(issue["file_name"]).name
        psalm_rows.append({"uri": rel, "line": int(issue["line_from"]), "rule": "TaintedSSRF"})
    psalm_hits, psalm_unattr = attribute(corpus, psalm_rows, php_ids)
    methods["psalm_php"] = {v.id: v.id in psalm_hits for v in variants}

    labels = {
        "always_positive": "Always-positive",
        "semgrep_upstream": "Semgrep upstream",
        "custom_inventory": "Custom static inventory",
        "custom_taint": "Custom taint analysis",
        "codeql_python": "CodeQL (Python)",
        "codeql_js": "CodeQL (JS, out-of-box)",
        "codeql_js_custom": "CodeQL (JS, custom model)",
        "psalm_php": "Psalm 7.51.1 (PHP)",
    }
    summary = {}
    for key, flag_map in methods.items():
        subset = variants
        if key == "codeql_python":
            subset = [v for v in variants if v.id in py_ids]
        elif key in ("codeql_js", "codeql_js_custom"):
            subset = [v for v in variants if v.id in js_ids]
        elif key == "psalm_php":
            subset = [v for v in variants if v.id in php_ids]
        tp = sum(1 for v in subset if v.label == "vulnerable" and flag_map.get(v.id))
        fn = sum(1 for v in subset if v.label == "vulnerable" and not flag_map.get(v.id))
        fp = sum(1 for v in subset if v.label == "safe" and flag_map.get(v.id))
        tn = sum(1 for v in subset if v.label == "safe" and not flag_map.get(v.id))
        summary[key] = {"label": labels[key], "subset": len(subset),
                        **metrics(tp, fp, fn, tn)}
    summary["_provenance"] = {
        "rules_commit": RULES_COMMIT,
        "semgrep_controls": controls,
        "semgrep_errors": raw.get("errors", []),
        "unattributed": {
            "semgrep_upstream": upstream_unattr,
            "codeql_python": py_unattr,
            "codeql_js": js_unattr,
            "codeql_js_custom": js_custom_unattr,
            "psalm_php": psalm_unattr,
        },
    }
    ENTRY.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    pred_rows = []
    for key, flag_map in methods.items():
        for v in variants:
            pred_rows.append({
                "method": key, "variant": v.id, "label": v.label, "lang": v.lang,
                "predicted_positive": str(bool(flag_map.get(v.id))).lower()})
    write_pred_csv(PRED_CSV, pred_rows,
                   ["method", "variant", "label", "lang", "predicted_positive"])
    for key in labels:
        row = summary[key]
        print(f"{labels[key]:34s} n={row['subset']:2d} "
              f"TP={row['tp']:2d} FP={row['fp']:2d} FN={row['fn']:2d} TN={row['tn']:2d} "
              f"P={row['precision'] if row['precision'] is None else round(row['precision'],3)} "
              f"R={row['recall']:.3f} F1={row['f1']:.3f} MCC={row['mcc']:.3f}")
    print("unattributed:", json.dumps(summary["_provenance"]["unattributed"]))
    print("wrote", ENTRY)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
