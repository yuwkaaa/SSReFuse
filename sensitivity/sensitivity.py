"""Post-hoc sensitivity analyses for the SSReFuse SecDev 2027 submission.

The analyses use only saved per-variant predictions.  They implement the two
post-hoc analyses described in the working guide:

  S1  leave-one-template-out omissions (D1, D2, D2-M, D4-W, D4-G), and
  S2  leave-one-application-out and leave-one-repeat-out omissions.

For completeness we also include the matched-batch controls D1-M and D4-M-W and
the DeepSeek D5 arm (D5-DS) in the full machine-readable outputs.  The paper's
Table 18 selects nine rows from the summary.

Inputs expected in a replication-package extraction (or downloaded separately):

  results/repeatability.csv
  results/d2_variant_status.csv
  results/d4_repeat_status.csv
  results/d5_deepseek_predictions.csv
  results/d5_qwen_predictions.csv
  results/dataflow_slice_variant_status.csv
  analysis/template_map.json
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import sys
from collections import OrderedDict
from pathlib import Path

F1 = "F1"
F1AI = "F1_ai"
METRICS = (F1, F1AI)

# (comparison, source, dataset filter, A, B, axes)
# A minus B is the reported delta.
COMPARISONS = (
    ("D1", "d1", None, "whole_file_generic_high", "guard_aware_high",
     ("template", "application", "repeat")),
    ("D2", "d2", None, "whole_file_generic_high", "guard_aware_high",
     ("template", "application", "repeat")),
    ("D2-M", "matched", "d2", "whole_file_generic", "local_slice_guard",
     ("template", "application", "repeat")),
    ("D1-M", "matched", "d1", "whole_file_generic", "local_slice_guard",
     ("template", "application", "repeat")),
    ("D4-W", "d4", None, "whole_file_with_context", "whole_file_generic",
     ("template", "application", "repeat")),
    ("D4-G", "d4", None, "guard_with_context", "guard_no_context",
     ("template", "application", "repeat")),
    ("D4-M-W", "matched", "d4", "whole_file_with_context", "whole_file_generic",
     ("template", "application", "repeat")),
    ("D5-Q", "d5q", None, "whole_file_generic_high", "guard_aware_high",
     ("application", "repeat")),
    ("D5-DS", "d5ds", None, "whole_file_generic_high", "guard_aware_high",
     ("application", "repeat")),
)
COMPARISON_META = {
    c[0]: {"A": c[3], "B": c[4], "axes": c[5]} for c in COMPARISONS
}

# Table 18 row selection: (comparison, axis, metric, contrast label, unit, score label)
TABLE_ROWS = (
    ("D1", "template", F1, "D1", "Template", "F1"),
    ("D2", "template", F1, "D2", "Template", "F1"),
    ("D2", "template", F1AI, "D2", "Template", "F1$_{ai}$"),
    ("D2-M", "template", F1, "D2-M", "Template", "F1"),
    ("D4-W", "template", F1, "D4-W", "Template", "F1"),
    ("D4-G", "template", F1, "D4-G", "Template", "F1"),
    ("D1", "application", F1, "D1", "Application", "F1"),
    ("D2", "application", F1, "D2", "Application", "F1"),
    ("D5-Q", "repeat", F1, "D5-Q", "Repeat", "F1"),
)

TABLE_HEADER = (
    "\\begin{table}[tbp]\n"
    "\\caption{Post-hoc omissions. $\\Delta$ is the difference in mean scores\n"
    "(A minus B). For D1, D2 and D5-Q, A uses the whole file and B a local\n"
    "guard-aware slice. D2-M uses the matched OpenRouter batch. D5-Q uses\n"
    "Qwen. All other rows use DeepSeek. D4 compares added helper context\n"
    "against its omission within whole-file (W) and guard-aware (G) arms.\n"
    "Min and max are observed extremes. The last column counts positive\n"
    "differences across overlapping subsets.}\n"
    "\\label{tab:omission}\n"
    "\\centering\n"
    "\\small\n"
    "\\begin{tabular}{@{}llcrrrr@{}}\n"
    "\\toprule\n"
    "Contrast & Omitted unit & Score & Full $\\Delta$ & Min & Max & $\\Delta>0$ \\\\\n"
    "\\midrule\n"
)
TABLE_FOOTER = (
    "\\bottomrule\n"
    "\\end{tabular}\n"
    "\\end{table}\n"
)


def _read_csv(path: Path):
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def _lang_from_id(variant_id: str) -> str:
    token = variant_id.split("-")[1]
    return {"py": "python", "js": "javascript", "php": "php"}.get(token, token)


def resolve_package_inputs(package: Path) -> dict:
    """Locate the seven saved inputs inside a replication-package tree."""
    package = Path(package)
    paths = {
        "repeatability": package / "results" / "repeatability.csv",
        "d2": package / "results" / "d2_variant_status.csv",
        "d4": package / "results" / "d4_repeat_status.csv",
        "d5q": package / "results" / "d5_qwen_predictions.csv",
        "d5ds": package / "results" / "d5_deepseek_predictions.csv",
        "matched": package / "results" / "dataflow_slice_variant_status.csv",
        "template_map": package / "analysis" / "template_map.json",
    }
    missing = [str(p) for p in paths.values() if not p.exists()]
    if missing:
        raise FileNotFoundError("missing inputs:\n  " + "\n  ".join(missing))
    return paths


def _load_datasets(inputs: dict) -> dict:
    datasets = {}

    # D1 repeatability: only inventory-covered variants are scored (66).
    rows = [r for r in _read_csv(inputs["repeatability"]) if r["covered"] == "true"]
    rec = {}
    meta = {}
    for r in rows:
        vid = r["variant_id"]
        rec[(r["method"], str(r["repeat"]), vid)] = {
            "label": r["label"], "status": r["status"],
        }
        meta[vid] = {"language": r["language"]}
    datasets["d1"] = {"records": rec, "meta": meta}

    rows = _read_csv(inputs["d2"])
    rec, meta = {}, {}
    for r in rows:
        vid = r["variant"]
        rec[(r["method"], str(r["repeat"]), vid)] = {
            "label": r["label"], "status": r["status"],
        }
        meta[vid] = {"language": _lang_from_id(vid)}
    datasets["d2"] = {"records": rec, "meta": meta}

    rows = _read_csv(inputs["d4"])
    rec, meta = {}, {}
    for r in rows:
        vid = r["variant"]
        rec[(r["method"], str(r["repeat"]), vid)] = {
            "label": r["label"], "status": r["status"],
        }
        meta[vid] = {"language": _lang_from_id(vid)}
    datasets["d4"] = {"records": rec, "meta": meta}

    for key, name in (("d5q", "d5_qwen_predictions.csv"),
                      ("d5ds", "d5_deepseek_predictions.csv")):
        rows = _read_csv(inputs["d5q"] if key == "d5q" else inputs["d5ds"])
        rec, meta = {}, {}
        for r in rows:
            vid = r["variant"]
            rec[(r["method"], str(r["repeat"]), vid)] = {
                "label": r["label"], "status": r["verdict"],
            }
            meta[vid] = {"language": r["lang"]}
        datasets[key] = {"records": rec, "meta": meta}

    matched_rows = _read_csv(inputs["matched"])
    for dataset in ("d1", "d2", "d4"):
        rec, meta = {}, {}
        for r in matched_rows:
            if r["dataset"] != dataset:
                continue
            vid = r["variant"]
            rec[(r["method"], str(r["repeat"]), vid)] = {
                "label": r["label"], "status": r["verdict"],
            }
            meta[vid] = {"language": r["lang"]}
        datasets["matched_" + dataset] = {"records": rec, "meta": meta}

    template_map = json.loads(Path(inputs["template_map"]).read_text(encoding="utf-8"))
    datasets["template_map"] = template_map
    return datasets


def _template_groups(dataset_name: str, records: dict, template_map: dict) -> dict:
    """Return variant -> 1-based template index for template_map-covered tiers."""
    if dataset_name.startswith("d5"):
        return {}
    variants = sorted({k[2] for k in records})
    keyed = {}
    for vid in variants:
        entry = template_map.get(vid)
        if entry is None:
            raise KeyError(f"variant {vid} missing from template_map.json")
        tier = entry[0]
        if tier == "d1":
            guards = tuple(entry[1]) if isinstance(entry[1], list) else (entry[1],)
            key = (guards, entry[2], entry[3])
        elif tier in ("d2", "d4"):
            key = entry[1]
        else:
            raise ValueError(f"unexpected tier {tier!r} for {vid}")
        keyed[vid] = key
    if dataset_name.startswith("d1"):
        # Sort by a stable textual form so indices are deterministic.
        unique = sorted(set(keyed.values()), key=lambda x: repr(x))
    else:
        unique = sorted(set(keyed.values()))
    index = {key: i + 1 for i, key in enumerate(unique)}
    return {vid: index[keyed[vid]] for vid in variants}


def _score_counts(records: dict, variants: list, method: str, repeat: str) -> dict:
    tp = fp = fn = tn = upos = uneg = 0
    for vid in variants:
        row = records.get((method, repeat, vid))
        if row is None:
            raise KeyError(f"missing prediction for {method}/{repeat}/{vid}")
        label, status = row["label"], row["status"]
        if status == "vulnerable":
            if label == "vulnerable":
                tp += 1
            else:
                fp += 1
        elif status == "safe":
            if label == "safe":
                tn += 1
            else:
                fn += 1
        else:
            if label == "vulnerable":
                upos += 1
            else:
                uneg += 1
    assert tp + fp + fn + tn + upos + uneg == len(variants)
    return {"TP": tp, "FP": fp, "FN": fn, "TN": tn, "Upos": upos, "Uneg": uneg}


def _metric(counts: dict, metric: str) -> float:
    tp = counts["TP"]
    fp = counts["FP"]
    fn = counts["FN"]
    upos = counts["Upos"]
    uneg = counts["Uneg"]
    denom = 2 * tp + fp + fn + upos
    if metric == F1AI:
        denom += uneg
    return (2.0 * tp / denom) if denom else 0.0


def _subset_specs(name: str, dataset_name: str, ds: dict, template_map: dict,
                  axes: tuple) -> list:
    records = ds["records"]
    meta = ds["meta"]
    variants = sorted({k[2] for k in records})
    template_groups = _template_groups(dataset_name, records, template_map)
    specs = []

    for axis in axes:
        if axis == "template":
            groups = template_groups
            if not groups:
                raise ValueError(f"no template map for {name}")
            keys = sorted({str(g) for g in groups.values()}, key=lambda s: int(s))
            for key in keys:
                remaining = [v for v in variants if str(groups[v]) != key]
                specs.append({"axis": "template", "omit": key,
                              "variants": remaining,
                              "repeats": sorted({k[1] for k in records})})
        elif axis == "application":
            apps = {v: meta[v]["language"] for v in variants}
            for key in sorted(set(apps.values())):
                remaining = [v for v in variants if apps[v] != key]
                specs.append({"axis": "application", "omit": key,
                              "variants": remaining,
                              "repeats": sorted({k[1] for k in records})})
        elif axis == "repeat":
            repeats = sorted({k[1] for k in records})
            for key in repeats:
                specs.append({"axis": "repeat", "omit": key,
                              "variants": variants,
                              "repeats": [r for r in repeats if r != key]})
        else:
            raise ValueError(axis)
    return specs


def build_counts_rows(inputs: dict) -> list:
    datasets = _load_datasets(inputs)
    template_map = datasets["template_map"]
    rows = []
    for name, source, dataset_filter, method_a, method_b, axes in COMPARISONS:
        if source == "d1":
            dataset_name = "d1"
            ds = datasets["d1"]
        elif source == "d2":
            dataset_name = "d2"
            ds = datasets["d2"]
        elif source == "d4":
            dataset_name = "d4"
            ds = datasets["d4"]
        elif source == "d5q":
            dataset_name = "d5q"
            ds = datasets["d5q"]
        elif source == "d5ds":
            dataset_name = "d5ds"
            ds = datasets["d5ds"]
        elif source == "matched":
            dataset_name = "matched_" + dataset_filter
            ds = datasets[dataset_name]
        else:
            raise ValueError(source)

        records = ds["records"]
        variants = sorted({k[2] for k in records})
        repeats = sorted({k[1] for k in records})
        specs = [{"axis": "full", "omit": "full", "variants": variants,
                  "repeats": repeats}]
        specs.extend(_subset_specs(name, dataset_name, ds, template_map, axes))

        for spec in specs:
            for method in (method_a, method_b):
                if not any(k[0] == method for k in records):
                    raise KeyError(f"method {method} not present in {dataset_name}")
                for repeat in spec["repeats"]:
                    c = _score_counts(records, spec["variants"], method, repeat)
                    rows.append({
                        "comparison": name, "axis": spec["axis"],
                        "omit": spec["omit"], "method": method,
                        "repeat": str(repeat),
                        "n_variants": len(spec["variants"]),
                        "TP": c["TP"], "FP": c["FP"], "FN": c["FN"],
                        "TN": c["TN"], "Upos": c["Upos"], "Uneg": c["Uneg"],
                    })
    return rows


def _format_num(value: float) -> str:
    return f"{value:.12f}"


def derive_from_counts_rows(count_rows: list) -> dict:
    """Derive counts/folds/summary/table from counts rows (shared with counts-only)."""
    # Preserve first-seen subset order within each comparison from counts rows.
    subset_order = OrderedDict()  # (comparison, axis, omit) -> metadata
    counts_by_key = {}
    for row in count_rows:
        key = (row["comparison"], row["axis"], row["omit"])
        if key not in subset_order:
            subset_order[key] = {
                "n_variants": int(row["n_variants"]),
                "methods": OrderedDict(),
            }
        meta = subset_order[key]
        method = row["method"]
        counts = {k: int(row[k]) for k in ("TP", "FP", "FN", "TN", "Upos", "Uneg")}
        if sum(counts.values()) != int(row["n_variants"]):
            raise ValueError(
                f"counts do not sum to n_variants for {key} {method}: {counts}"
            )
        meta["methods"].setdefault(method, {})[str(row["repeat"])] = counts
        counts_by_key.setdefault(key, []).append(row)

    folds_rows = []
    for key, meta in subset_order.items():
        comparison, axis, omit = key
        cm = COMPARISON_META[comparison]
        methods = cm["A"], cm["B"]
        if set(meta["methods"]) != set(methods):
            raise ValueError(f"method set mismatch for {key}: {list(meta['methods'])}")
        n_variants = meta["n_variants"]
        n_repeats = len(next(iter(meta["methods"].values())))
        if any(len(v) != n_repeats for v in meta["methods"].values()):
            raise ValueError(f"repeat count mismatch for {key}")
        for metric in METRICS:
            means = {}
            for method in methods:
                vals = []
                for repeat in sorted(meta["methods"][method]):
                    vals.append(_metric(meta["methods"][method][repeat], metric))
                means[method] = sum(vals) / len(vals)
            folds_rows.append({
                "comparison": comparison, "axis": axis, "omit": omit,
                "metric": metric,
                "mean_A": means[methods[0]], "mean_B": means[methods[1]],
                "delta_A_minus_B": means[methods[0]] - means[methods[1]],
                "n_variants": n_variants, "n_repeats": n_repeats,
            })

    fold_lookup = {
        (r["comparison"], r["axis"], r["omit"], r["metric"]): r
        for r in folds_rows
    }
    summary_rows = []
    for name, source, dataset_filter, method_a, method_b, axes in COMPARISONS:
        for axis in axes:
            for metric in METRICS:
                full = fold_lookup[(name, "full", "full", metric)]
                omissions = [
                    r for r in folds_rows
                    if r["comparison"] == name and r["axis"] == axis and r["metric"] == metric
                ]
                if not omissions:
                    raise ValueError(f"no omission folds for {name}/{axis}/{metric}")
                deltas = [r["delta_A_minus_B"] for r in omissions]
                positive = sum(1 for x in deltas if x > 0)
                negative = sum(1 for x in deltas if x < 0)
                zero = len(deltas) - positive - negative
                assert positive + zero + negative == len(deltas)
                summary_rows.append({
                    "comparison": name, "axis": axis, "metric": metric,
                    "full_delta": full["delta_A_minus_B"],
                    "min": min(deltas), "max": max(deltas),
                    "positive": positive, "zero": zero, "negative": negative,
                    "omissions": len(deltas),
                })

    # CSV serialization (LF line endings, deterministic column order).
    counts_fields = ["comparison", "axis", "omit", "method", "repeat",
                     "n_variants", "TP", "FP", "FN", "TN", "Upos", "Uneg"]
    folds_fields = ["comparison", "axis", "omit", "metric", "mean_A", "mean_B",
                    "delta_A_minus_B", "n_variants", "n_repeats"]
    summary_fields = ["comparison", "axis", "metric", "full_delta", "min", "max",
                      "positive", "zero", "negative", "omissions"]

    def csv_bytes(fields, rows, float_fields=()):
        buf = io.StringIO(newline="")
        writer = csv.DictWriter(buf, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        for row in rows:
            out = {}
            for field in fields:
                val = row[field]
                if field in float_fields:
                    val = _format_num(val)
                out[field] = val
            writer.writerow(out)
        return buf.getvalue().encode("utf-8")

    counts_bytes = csv_bytes(counts_fields, count_rows)
    folds_bytes = csv_bytes(folds_fields, folds_rows,
                            ("mean_A", "mean_B", "delta_A_minus_B"))
    summary_bytes = csv_bytes(summary_fields, summary_rows,
                              ("full_delta", "min", "max"))

    lookup = {
        (r["comparison"], r["axis"], r["metric"]): r for r in summary_rows
    }
    table_rows = []
    for idx, (comparison, axis, metric, label, unit, score) in enumerate(TABLE_ROWS):
        if idx == 6:
            table_rows.append("\\midrule")
        row = lookup[(comparison, axis, metric)]
        def signed(x):
            return f"{x:+.3f}"
        table_rows.append(
            f"{label} & {unit} & {score} & ${signed(row['full_delta'])}$ & "
            f"${signed(row['min'])}$ & ${signed(row['max'])}$ & "
            f"{row['positive']}/{row['omissions']} \\\\"
        )
    table_text = TABLE_HEADER + "\n".join(table_rows) + "\n" + TABLE_FOOTER
    table_bytes = table_text.encode("utf-8")

    return {
        "counts_rows": len(count_rows),
        "folds_rows": len(folds_rows),
        "summary_rows": len(summary_rows),
        "counts.csv": counts_bytes,
        "folds.csv": folds_bytes,
        "summary.csv": summary_bytes,
        "sensitivity_omissions.tex": table_bytes,
        "summary": summary_rows,
    }


def run_from_inputs(inputs: dict) -> dict:
    count_rows = build_counts_rows(inputs)
    return derive_from_counts_rows(count_rows)


def read_counts_csv(path: Path) -> list:
    rows = _read_csv(Path(path))
    int_fields = ("n_variants", "TP", "FP", "FN", "TN", "Upos", "Uneg")
    for row in rows:
        for field in int_fields:
            row[field] = int(row[field])
    return rows


def run_from_counts_csv(path: Path) -> dict:
    return derive_from_counts_rows(read_counts_csv(path))


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("--package", "--counts"):
        raise SystemExit(
            "usage: sensitivity.py --package <replication-package> | --counts <counts.csv>"
        )
    if sys.argv[1] == "--package":
        result = run_from_inputs(resolve_package_inputs(Path(sys.argv[2])))
    else:
        result = run_from_counts_csv(Path(sys.argv[2]))
    out = Path("sensitivity-out")
    out.mkdir(exist_ok=True)
    for name in ("counts.csv", "folds.csv", "summary.csv",
                 "sensitivity_omissions.tex"):
        (out / name).write_bytes(result[name])
    print(
        f"rows: counts={result['counts_rows']} folds={result['folds_rows']} "
        f"summary={result['summary_rows']}"
    )
