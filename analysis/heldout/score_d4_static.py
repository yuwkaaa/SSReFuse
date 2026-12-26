#!/usr/bin/env python3
"""Score static baselines on the D4 multi-file benchmark.

Inputs (results/ and analysis/static_baselines/ artifacts):
  results/heldout/d4/static-runs.json            custom inventory / taint
  results/heldout/d4/semgrep-upstream-raw.json   pinned upstream Semgrep run
  analysis/static_baselines/codeql/d4-python.sarif
  analysis/static_baselines/codeql/d4-javascript.sarif
  analysis/static_baselines/codeql/custom/d4-javascript-custom.sarif
  analysis/static_baselines/psalm/d4_php_raw.json
  results/heldout/d4/semgrep-upstream-controls.json

Writes committed summaries under analysis/heldout/ and baseline prediction
CSVs under analysis/static_baselines/.
"""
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

D4_TRUTH = REPO / "corpus" / "heldout" / "d4" / "ground-truth.yaml"
RESULTS = REPO / "results" / "heldout" / "d4"
ENTRY = HERE / "d4_static_metrics.json"
PRED_CSV = HERE / "d4_static_predictions.csv"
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


def attribute_sarif(corpus: Corpus, rows: list[dict], ids: set[str]):
    hits: dict[str, list[int]] = {}
    unattributed = []
    for row in rows:
        uri = row["uri"]
        if not uri.startswith("corpus/"):
            uri = "corpus/heldout/d4/" + uri
        owners = [v for v in corpus.attribute_all(uri, row["line"]) if v.id in ids]
        if not owners:
            unattributed.append((uri, row["line"], row["rule"]))
        for owner in owners:
            hits.setdefault(owner.id, []).append(row["line"])
    return hits, unattributed


def write_pred_csv(path: Path, rows: list[dict], cols: list[str]):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)


def main() -> int:
    corpus = Corpus(D4_TRUTH)
    variants = sorted(corpus.variants, key=lambda v: v.id)
    methods: dict[str, dict[str, bool | None]] = {}

    def binary_scores(flag_map: dict[str, bool]) -> dict:
        tp = fp = fn = tn = 0
        for v in variants:
            pos = bool(flag_map.get(v.id, False))
            if v.label == "vulnerable":
                tp += int(pos); fn += int(not pos)
            else:
                fp += int(pos); tn += int(not pos)
        return metrics(tp, fp, fn, tn)

    # Always positive.
    methods["always_positive"] = {v.id: True for v in variants}

    # Custom inventory / taint from saved static-runs.json.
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

    # Upstream Semgrep on all 9 D4 files.
    raw = json.loads((RESULTS / "semgrep-upstream-raw.json").read_text(encoding="utf-8"))
    controls_raw = json.loads(
        (RESULTS / "semgrep-upstream-controls.json").read_text(encoding="utf-8"))
    upstream_hits: dict[str, list[int]] = {}
    upstream_unattributed = []
    finding_rows = []
    for result in raw.get("results", []):
        path = result["path"].replace("\\", "/")
        idx = path.find("corpus/heldout/d4/")
        rel = path[idx:] if idx >= 0 else path
        line = int(result["start"]["line"])
        rule = result["check_id"].split(".")[-1]
        owners = [v for v in corpus.attribute_all(rel, line)]
        finding_rows.append({"path": rel, "line": line, "rule": rule,
                             "variants": [v.id for v in owners]})
        if not owners:
            upstream_unattributed.append({"path": rel, "line": line, "rule": rule})
        for owner in owners:
            upstream_hits.setdefault(owner.id, []).append(line)
    upstream_flagged = set(upstream_hits)
    methods["semgrep_upstream"] = {v.id: v.id in upstream_flagged for v in variants}
    upstream_summary = {
        "baseline": "upstream semgrep/semgrep-rules SSRF rules on D4",
        "rules_commit": RULES_COMMIT,
        "rule_controls": controls_raw,
        "semgrep_errors": raw.get("errors", []),
        "findings": len(finding_rows),
        "flagged_variants": sorted(upstream_flagged),
        "unattributed": upstream_unattributed,
        "finding_rows": finding_rows,
        "scores": {k: binary_scores(methods["semgrep_upstream"])[k]
                   for k in ("tp", "fp", "fn", "tn", "precision", "recall", "f1")},
    }
    (RESULTS / "semgrep-upstream-results.json").write_text(
        json.dumps(upstream_summary, indent=2), encoding="utf-8")

    # CodeQL Python + JavaScript (out-of-box) and custom JS model.
    py_ids = {v.id for v in variants if v.lang == "python"}
    js_ids = {v.id for v in variants if v.lang == "javascript"}
    php_ids = {v.id for v in variants if v.lang == "php"}
    py_rows = load_codeql(REPO / "analysis/static_baselines/codeql/d4-python.sarif")
    js_rows = load_codeql(REPO / "analysis/static_baselines/codeql/d4-javascript.sarif")
    py_hits, py_unattr = attribute_sarif(corpus, py_rows, py_ids)
    js_hits, js_unattr = attribute_sarif(corpus, js_rows, js_ids)
    methods["codeql_python"] = {v.id: v.id in py_hits for v in variants}
    methods["codeql_js_out_of_box"] = {v.id: v.id in js_hits for v in variants}
    cq_rows = []
    for v in variants:
        if v.lang not in ("python", "javascript"):
            continue
        hits = py_hits if v.lang == "python" else js_hits
        cq_rows.append({"variant": v.id, "label": v.label, "lang": v.lang,
                        "codeql_positive": str(v.id in hits).lower(),
                        "codeql_lines": ";".join(str(x) for x in sorted(hits.get(v.id, [])))})
    write_pred_csv(REPO / "analysis/static_baselines/codeql/d4_predictions.csv",
                   cq_rows, ["variant", "label", "lang", "codeql_positive", "codeql_lines"])

    custom_rows = load_codeql(
        REPO / "analysis/static_baselines/codeql/custom/d4-javascript-custom.sarif")
    custom_hits, custom_unattr = attribute_sarif(corpus, custom_rows, js_ids)
    methods["codeql_js_custom"] = {v.id: v.id in custom_hits for v in variants}
    custom_csv = []
    for v in variants:
        if v.lang != "javascript":
            continue
        custom_csv.append({
            "variant": v.id, "label": v.label, "lang": v.lang,
            "custom_positive": str(v.id in custom_hits).lower(),
            "custom_lines": ";".join(str(x) for x in sorted(custom_hits.get(v.id, [])))})
    write_pred_csv(
        REPO / "analysis/static_baselines/codeql/custom/d4_js_custom_predictions.csv",
        custom_csv, ["variant", "label", "lang", "custom_positive", "custom_lines"])

    # Psalm taint analysis over index.php + both helper modules.
    psalm_issues = json.loads(
        (REPO / "analysis/static_baselines/psalm/d4_php_raw.json").read_text(
            encoding="utf-8", errors="replace"))
    ssrf = [i for i in psalm_issues if i.get("type") == "TaintedSSRF"]
    psalm_hits: dict[str, list[int]] = {}
    psalm_unattr = []
    for issue in ssrf:
        rel = "corpus/heldout/d4/php_dispatcher/" + Path(issue["file_name"]).name
        line = int(issue["line_from"])
        owners = [v for v in corpus.attribute_all(rel, line) if v.id in php_ids]
        if not owners:
            psalm_unattr.append((rel, line))
        for owner in owners:
            psalm_hits.setdefault(owner.id, []).append(line)
    methods["psalm_php"] = {v.id: v.id in psalm_hits for v in variants}
    psalm_csv = []
    for v in variants:
        if v.lang != "php":
            continue
        psalm_csv.append({
            "variant": v.id, "label": v.label,
            "psalm_positive": str(v.id in psalm_hits).lower(),
            "psalm_lines": ";".join(str(x) for x in sorted(psalm_hits.get(v.id, [])))})
    write_pred_csv(REPO / "analysis/static_baselines/psalm/d4_php_predictions.csv",
                   psalm_csv, ["variant", "label", "psalm_positive", "psalm_lines"])

    summary = {}
    labels = {
        "always_positive": "Always-positive",
        "semgrep_upstream": "Semgrep upstream",
        "custom_inventory": "Custom static inventory",
        "custom_taint": "Custom taint analysis",
        "codeql_python": "CodeQL (Python)",
        "codeql_js_out_of_box": "CodeQL (JS, out-of-box)",
        "codeql_js_custom": "CodeQL (JS, custom model)",
        "psalm_php": "Psalm 7.51.1 (PHP)",
    }
    for key, flag_map in methods.items():
        subset = variants
        if key in ("codeql_python", "codeql_js_out_of_box", "codeql_js_custom",
                   "psalm_php"):
            allowed = (py_ids if key == "codeql_python" else
                       php_ids if key == "psalm_php" else js_ids)
            subset = [v for v in variants if v.id in allowed]
        tp = sum(1 for v in subset if v.label == "vulnerable" and flag_map.get(v.id))
        fn = sum(1 for v in subset if v.label == "vulnerable" and not flag_map.get(v.id))
        fp = sum(1 for v in subset if v.label == "safe" and flag_map.get(v.id))
        tn = sum(1 for v in subset if v.label == "safe" and not flag_map.get(v.id))
        summary[key] = {"label": labels[key], "subset": len(subset),
                        **metrics(tp, fp, fn, tn)}
    summary["_unattributed"] = {
        "semgrep_upstream": upstream_unattributed,
        "codeql_python": py_unattr,
        "codeql_js": js_unattr,
        "codeql_js_custom": custom_unattr,
        "psalm_php": psalm_unattr,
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
              f"R={row['recall']:.3f} F1={row['f1']:.3f} MCC={row['mcc']:.3f} "
              f"BA={row['balanced_accuracy']:.3f} Spec={row['specificity']:.3f}")
    print("unattributed:", json.dumps(summary["_unattributed"]))
    print("wrote", ENTRY)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
