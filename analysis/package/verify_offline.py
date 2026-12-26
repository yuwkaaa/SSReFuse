#!/usr/bin/env python3
"""Clean-room offline verification for the replication package."""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=".")
    args = parser.parse_args()
    root = Path(args.root).resolve()
    failures = []

    required = [
        "README.md", "LICENSE", "MANIFEST.json", "CHECKSUMS.sha256",
        "environment/requirements-lock.txt", "environment/versions.json",
        "data/cases.csv", "data/labels.csv", "data/partitions.csv",
        "data/provenance.csv", "results/predictions.csv",
        "results/repeatability.csv", "results/costs.csv",
        "results/exclusions.csv", "analysis/compute_metrics.py",
        "analysis/statistical_analysis.py", "analysis/generate_tables.py",
        "analysis/generate_fresh_tables.py", "analysis/generate_figures.py",
        "results/factorial_summary.csv", "results/factorial_costs.csv",
        "results/clean_factorial_summary.csv",
        "results/repeatability_flip_split.csv",
        "results/d1_variant_status.csv", "results/d2_variant_status.csv",
        "results/d2_repeatability_summary.csv", "results/d2_repeatability_costs.csv",
        "results/d2_repeatability_flip_rates.csv",
        "results/coverage_common_definite.csv",
        "results/static_baseline_summary.csv",
        "results/static_codeql_d1_predictions.csv",
        "results/static_codeql_d1_js_custom_predictions.csv",
        "results/static_psalm_d1_php_predictions.csv",
        "results/e5_d2_summary.json", "results/e5_d2_agreement.json",
        "results/dataflow_slice_summary.json",
        "results/dataflow_slice_stats.csv",
        "results/second_reasoning_summary.json",
        "results/second_reasoning_d2_predictions.csv",
        "results/second_reasoning_d4_predictions.csv",
        "results/second_reasoning_d2_repeat_status.csv",
        "results/second_reasoning_d4_repeat_status.csv",
        "results/d2_whole_file_anonymized.json",
        "results/d1_probe_result.json", "results/d2_probe_result.json",
        "results/d4_probe_result.json", "results/d4_static_runs.json",
        "results/d4_summary.json", "results/d4_report.md",
        "results/d4_metrics.csv", "results/d4_predictions.csv",
        "results/d4_repeatability.csv", "results/d4_repeat_status.csv",
        "results/d4_static_metrics.json", "results/d4_overlap.json",
        "expected/tables/paper/attack_families.tex",
        "expected/tables/paper/e2_metrics.tex", "expected/tables/paper/e3_d2.tex",
        "expected/tables/paper/d4_multifile.tex",
        "expected/tables/paper/e4_statistics.tex",
        "expected/tables/paper/e5_cross_model.tex",
        "expected/tables/paper/factorial.tex",
        "expected/tables/paper/factorial_clean.tex",
        "expected/tables/paper/coverage_common.tex",
        "expected/tables/paper/cost_summary.tex",
        "expected/tables/paper/runtime_divergence.tex",
        "documentation/experimental_protocol.md",
        "documentation/labeling_guidelines.md",
        "documentation/threats_to_validity.md",
    ]
    for rel in required:
        if not (root / rel).exists():
            failures.append(f"missing required file: {rel}")

    cases = list(csv.DictReader((root / "data" / "cases.csv").open(encoding="utf-8")))
    partitions = list(csv.DictReader((root / "data" / "partitions.csv").open(encoding="utf-8")))
    predictions = list(csv.DictReader((root / "results" / "predictions.csv").open(encoding="utf-8")))
    repeatability = list(csv.DictReader((root / "results" / "repeatability.csv").open(encoding="utf-8")))
    if len(cases) != 72:
        failures.append(f"cases.csv has {len(cases)} rows, expected 72")
    vuln = sum(1 for row in cases if row["label"] == "vulnerable")
    safe = sum(1 for row in cases if row["label"] == "safe")
    if (vuln, safe) != (54, 18):
        failures.append(f"label counts {vuln}/{safe}, expected 54/18")
    paired = sum(1 for row in partitions if str(row.get("paired_inventory", "")).lower()
                 in ("1", "true"))
    if paired != 66:
        failures.append(f"paired_inventory count {paired}, expected 66")
    methods = {row["method"] for row in predictions}
    if len(predictions) != len(methods) * 72:
        failures.append(f"predictions rows {len(predictions)} != methods*72")
    if not repeatability:
        failures.append("repeatability.csv is empty")

    # New 2026-12-25 result artifacts: row-count sanity checks.
    fact = list(csv.DictReader((root / "results" / "factorial_summary.csv").open(encoding="utf-8")))
    if len(fact) != 14:
        failures.append(f"factorial_summary.csv has {len(fact)} rows, expected 14")
    d2rep = list(csv.DictReader((root / "results" / "d2_repeatability_summary.csv").open(encoding="utf-8")))
    if len(d2rep) != 6:
        failures.append(f"d2_repeatability_summary.csv has {len(d2rep)} rows, expected 6")
    cov = list(csv.DictReader((root / "results" / "coverage_common_definite.csv").open(encoding="utf-8")))
    if len(cov) != 6:
        failures.append(f"coverage_common_definite.csv has {len(cov)} rows, expected 6")
    sb = list(csv.DictReader((root / "results" / "static_baseline_summary.csv").open(encoding="utf-8")))
    if len(sb) != 12:
        failures.append(f"static_baseline_summary.csv has {len(sb)} rows, expected 12")
    # D4 multi-file external-validity tier sanity checks.
    try:
        d4_pred = list(csv.DictReader(
            (root / "results" / "d4_predictions.csv").open(encoding="utf-8")))
        d4_metrics = list(csv.DictReader(
            (root / "results" / "d4_metrics.csv").open(encoding="utf-8")))
        d4_summary = json.loads(
            (root / "results" / "d4_summary.json").read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        failures.append(f"cannot read D4 result artifacts: {exc}")
    else:
        if len(d4_pred) != 18:
            failures.append(f"d4_predictions.csv has {len(d4_pred)} rows, expected 18")
        d4_vuln = sum(1 for row in d4_pred if row.get("label") == "vulnerable")
        d4_safe = sum(1 for row in d4_pred if row.get("label") == "safe")
        if (d4_vuln, d4_safe) != (12, 6):
            failures.append(f"D4 label counts {d4_vuln}/{d4_safe}, expected 12/6")
        if len(d4_metrics) != 12:
            failures.append(f"d4_metrics.csv has {len(d4_metrics)} rows, expected 12")
        if d4_summary.get("residual_errors"):
            failures.append(f"D4 residual errors: {d4_summary['residual_errors']}")
        if d4_summary.get("successful_rows") != 216:
            failures.append(f"D4 successful rows {d4_summary.get('successful_rows')}, expected 216")
        for method in d4_summary.get("methods", {}).values():
            if method.get("repeats") != [1, 2, 3]:
                failures.append(f"D4 arm repeats {method.get('repeats')} != [1, 2, 3]")

    # Dataflow-slice arm sanity checks.
    try:
        df_summary = json.loads(
            (root / "results" / "dataflow_slice_summary.json").read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        failures.append(f"cannot read dataflow-slice summary: {exc}")
    else:
        expected_keys = {
            f"{ds}|{m}"
            for ds in ("d1", "d2", "d4")
            for m in ("whole_file_generic", "local_slice_generic",
                      "local_slice_guard", "dataflow_slice_generic",
                      "dataflow_slice_guard")
        }
        missing = sorted(expected_keys - set(df_summary.get("aggregate", {})))
        if missing:
            failures.append(f"dataflow-slice summary missing arms: {missing}")
        if df_summary.get("residual_missing"):
            failures.append(
                f"dataflow-slice summary has residual missing: "
                f"{df_summary['residual_missing']}")

    # Recompute tables and figures in a clean temporary root and compare.
    with tempfile.TemporaryDirectory() as tmp:
        troot = Path(tmp)
        (troot / "data").mkdir(parents=True)
        (troot / "results").mkdir(parents=True)
        (troot / "analysis").mkdir(parents=True)
        for name in ("cases.csv", "partitions.csv"):
            shutil.copy2(root / "data" / name, troot / "data" / name)
        copied_results = [
            "predictions.csv", "repeatability.csv", "repeatability_summary.csv",
            "repeatability_costs.csv", "flip_rates.csv",
            "d1_variant_status.csv", "d2_variant_status.csv",
            "d2_metrics.csv", "d2_repeatability_summary.csv",
            "d2_repeatability_costs.csv", "d2_repeatability_flip_rates.csv",
            "factorial_summary.csv", "factorial_costs.csv",
            "clean_factorial_summary.csv", "repeatability_flip_split.csv",
            "coverage_common_definite.csv", "static_baseline_summary.csv",
            "static_codeql_d1_predictions.csv",
            "static_codeql_d1_js_custom_predictions.csv",
            "static_psalm_d1_php_predictions.csv",
            "e5_d2_summary.json", "e5_d2_agreement.json",
            "dataflow_slice_summary.json", "dataflow_slice_stats.csv",
            "second_reasoning_summary.json",
            "d1_probe_result.json", "d4_metrics.csv", "d4_summary.json",
        ]
        for name in copied_results:
            src = root / "results" / name
            if src.exists():
                shutil.copy2(src, troot / "results" / name)
            else:
                failures.append(f"missing result needed for fresh table generation: {name}")
        for name in ("compute_metrics.py", "statistical_analysis.py",
                     "generate_tables.py", "generate_fresh_tables.py",
                     "generate_figures.py"):
            shutil.copy2(root / "analysis" / name, troot / "analysis" / name)
        if failures:
            for item in failures:
                print("FAIL:", item)
            return 1
        subprocess.run([
            sys.executable, str(troot / "analysis" / "generate_tables.py"),
            "--root", str(troot),
        ], check=True)
        subprocess.run([
            sys.executable, str(troot / "analysis" / "generate_fresh_tables.py"),
            "--root", str(troot),
        ], check=True)
        subprocess.run([
            sys.executable, str(troot / "analysis" / "generate_figures.py"),
            "--root", str(troot),
        ], check=True)
        for name in ("e2_metrics.md", "e2_metrics.tex",
                     "e4_statistics.md", "e4_statistics.tex",
                     "e3_d2.tex"):
            got_path = troot / "expected" / "tables" / name
            want_path = root / "expected" / "tables" / name
            if not want_path.exists() or got_path.read_bytes() != want_path.read_bytes():
                failures.append(f"stored offline regeneration differs from expected/tables/{name}")
            else:
                print(f"stored table match: expected/tables/{name} sha256={_sha(got_path)[:16]}")
        # Fresh paper tables: regenerate every data-driven table from the saved
        # CSV/JSON artifacts and compare byte-for-byte with expected/tables/paper.
        fresh_names = [
            "e2_metrics.tex", "e3_d2.tex", "e4_statistics.tex",
            "e5_cross_model.tex", "d4_multifile.tex", "factorial.tex",
            "factorial_clean.tex",
            "coverage_common.tex", "cost_summary.tex", "runtime_divergence.tex",
        ]
        for name in fresh_names:
            got_path = troot / "expected" / "tables" / "fresh" / name
            want_path = root / "expected" / "tables" / "paper" / name
            if not want_path.exists() or not got_path.exists() or (
                    got_path.read_bytes() != want_path.read_bytes()):
                failures.append(f"fresh regeneration differs from expected/tables/paper/{name}")
            else:
                print(f"fresh table match: expected/tables/paper/{name} "
                      f"sha256={_sha(got_path)[:16]}")
        for fig in sorted((troot / "expected" / "figures").glob("*.svg")):
            want_path = root / "expected" / "figures" / fig.name
            if not want_path.exists() or fig.read_bytes() != want_path.read_bytes():
                failures.append(f"offline regeneration differs from expected/figures/{fig.name}")
            else:
                print(f"figure match: expected/figures/{fig.name} "
                      f"sha256={_sha(fig)[:16]}")

    # Identity/path scan, built from pieces so this script doesn't match itself.
    tokens = [
        "Users" + "/" + "N" + "am",
        "Users\\" + "N" + "am",
        "yuw" + "kaaa",
        "/mnt/c/" + "Users",
        "uith" + "acking",
        "U" + "IT_" + "API_KEY",
        "Qwen " + "U" + "IT",
    ]
    hits = []
    for path in root.rglob("*"):
        if not path.is_file() or path.suffix.lower() in (".png", ".jpg", ".gif", ".pdf", ".zip", ".gz"):
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for token in tokens:
            if token in text:
                hits.append((str(path.relative_to(root)), token))
        if re.search(r"\b" + "U" + "IT" + r"\b", text):
            hits.append((str(path.relative_to(root)), "standalone U" + "IT"))
    # Positive control for the standalone-initialism rule, built from pieces so
    # this checker does not match itself.
    assert re.search(r"\b" + "U" + "IT" + r"\b",
                     "via " + "U" + "IT" + " endpoint")
    if hits:
        failures.append(f"identity/path tokens remain: {hits[:5]}")

    if failures:
        for item in failures:
            print("FAIL:", item)
        return 1
    print("OFFLINE VERIFICATION PASSED: required files, counts, regenerated tables, anonymity scan")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
