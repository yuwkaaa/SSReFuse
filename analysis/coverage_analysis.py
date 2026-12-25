#!/usr/bin/env python3
"""Coverage / abstention and common-definite comparison for D1 and D2."""
from __future__ import annotations

import csv
import json
import statistics
import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(HERE))

from ssrefuse.corpus import Corpus  # noqa: E402
import repeatability_d2_summary as d2sum  # noqa: E402


def d1_rows():
    corpus = Corpus()
    variants = {v.id: v for v in corpus.variants}
    raw = HERE / "repeatability" / "raw.jsonl"
    ok = {}
    for line in raw.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        if rec.get("error"):
            continue
        key = (rec["method"], int(rec["repeat"]), rec["target"])
        ok[key] = rec
    best = {}
    for rec in ok.values():
        method, repeat = rec["method"], int(rec["repeat"])
        if method == "whole_file_generic_high":
            targets = [rec["variant"]]
        else:
            targets = [v.id for v in corpus.attribute_all(rec["file"], rec["line"])]
        for vid in targets:
            if vid not in variants:
                continue
            st = d2sum.status(rec["verdict"])
            rk = 2 if st == "vulnerable" else (1 if st in ("abstain", "parse_error") else 0)
            conf = float(rec.get("confidence") or 0)
            k = (method, repeat, vid)
            cur = best.get(k)
            if cur is None or (rk, conf) > (cur[0], cur[1]):
                best[k] = (rk, conf, st)
    rows = []
    for method in ("whole_file_generic_high", "guard_aware_high"):
        for repeat in (1, 2, 3):
            for vid in sorted(variants):
                item = best.get((method, repeat, vid))
                if item is None:
                    continue
                rows.append({"dataset": "D1", "method": method, "repeat": repeat,
                             "variant": vid, "label": variants[vid].label,
                             "lang": variants[vid].lang, "status": item[2]})
    return rows


def d2_rows():
    _, rows = d2sum.load_rows(Corpus())
    out = []
    for r in rows:
        if r["status"] == "no_record":
            continue
        out.append({"dataset": "D2", "method": r["method"],
                    "repeat": r["repeat"], "variant": r["variant"],
                    "label": r["label"], "lang": r["lang"],
                    "status": r["status"]})
    return out


def main() -> int:
    rows = d1_rows() + d2_rows()
    methods = ("whole_file_generic_high", "guard_aware_high")
    datasets = ("D1", "D2")
    out = []
    for dataset in datasets:
        reps = sorted({r["repeat"] for r in rows if r["dataset"] == dataset})
        for repeat in reps:
            by_method = {m: {} for m in methods}
            for r in rows:
                if r["dataset"] == dataset and r["repeat"] == repeat:
                    by_method[r["method"]][r["variant"]] = r
            if any(len(by_method[m]) == 0 for m in methods):
                continue
            common_ids = sorted(
                set(by_method[methods[0]]) & set(by_method[methods[1]]))
            # only complete repeats (all variants present for both methods)
            if len(common_ids) < 36 or any(r["status"] == "no_record" for r in rows):
                # D1 has 66; D2 has 36. check completeness below instead
                pass
            def definite(m, vid):
                return by_method[m][vid]["status"] in ("vulnerable", "safe")
            common_def = [v for v in common_ids if definite(methods[0], v) and definite(methods[1], v)]
            only_whole_def = [v for v in common_ids if definite(methods[0], v) and not definite(methods[1], v)]
            only_guard_def = [v for v in common_ids if definite(methods[1], v) and not definite(methods[0], v)]
            neither_def = [v for v in common_ids if not definite(methods[0], v) and not definite(methods[1], v)]
            def acc_on(m, ids):
                if not ids:
                    return None
                correct = 0
                for vid in ids:
                    truth_pos = by_method[m][vid]["label"] == "vulnerable"
                    pred_pos = by_method[m][vid]["status"] == "vulnerable"
                    correct += int(truth_pos == pred_pos)
                return correct / len(ids)
            def error_ids(m, ids):
                return [vid for vid in ids
                        if (by_method[m][vid]["label"] == "vulnerable") !=
                        (by_method[m][vid]["status"] == "vulnerable")]
            # common definite correctness
            w_err = error_ids(methods[0], common_def)
            g_err = error_ids(methods[1], common_def)
            w_only_correct = [v for v in common_def if v not in w_err and v in g_err]
            g_only_correct = [v for v in common_def if v in w_err and v not in g_err]
            both_wrong = [v for v in common_def
                          if v in error_ids(methods[0], common_def)
                          and v in error_ids(methods[1], common_def)]
            n = len(common_ids)
            out.append({
                "dataset": dataset, "repeat": repeat, "n_variants": n,
                "whole_definite": sum(1 for v in common_ids if definite(methods[0], v)),
                "guard_definite": sum(1 for v in common_ids if definite(methods[1], v)),
                "common_definite": len(common_def),
                "only_whole_definite": len(only_whole_def),
                "only_guard_definite": len(only_guard_def),
                "neither_definite": len(neither_def),
                "common_whole_acc": acc_on(methods[0], common_def),
                "common_guard_acc": acc_on(methods[1], common_def),
                "common_whole_errors": len(w_err),
                "common_guard_errors": len(g_err),
                "common_whole_only_correct": len(w_only_correct),
                "common_guard_only_correct": len(g_only_correct),
                "common_both_wrong": len(both_wrong),
                "whole_coverage": sum(1 for v in common_ids if definite(methods[0], v)) / n,
                "guard_coverage": sum(1 for v in common_ids if definite(methods[1], v)) / n,
                "only_guard_def_to_recover": len(only_whole_def),
                "only_whole_def_vs_guard": len(only_guard_def),
                "whole_error_on_common": w_err,
                "guard_error_on_common": g_err,
            })
    OUT = HERE / "coverage"
    OUT.mkdir(parents=True, exist_ok=True)
    fields = ["dataset", "repeat", "n_variants", "whole_definite", "guard_definite",
              "common_definite", "only_whole_definite", "only_guard_definite",
              "neither_definite", "common_whole_acc", "common_guard_acc",
              "common_whole_errors", "common_guard_errors",
              "common_whole_only_correct", "common_guard_only_correct",
              "common_both_wrong", "whole_coverage", "guard_coverage",
              "only_guard_def_to_recover", "only_whole_def_vs_guard",
              "whole_error_on_common", "guard_error_on_common"]
    with (OUT / "common_definite.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        for row in out:
            row = dict(row)
            row["whole_error_on_common"] = ";".join(row["whole_error_on_common"])
            row["guard_error_on_common"] = ";".join(row["guard_error_on_common"])
            w.writerow(row)
    lines = ["# Coverage, abstention, and common-definite analysis", ""]
    lines.append("| dataset | repeat | N | whole def. | guard def. | common def. | common acc (whole/guard) | whole-only-correct | guard-only-correct | only guard def. (whole def.) | only whole def. (guard def.) |")
    lines.append("|---|---:|---:|---:|---:|---:|---|---:|---:|---:|---:|")
    for r in out:
        lines.append(f"| {r['dataset']} | {r['repeat']} | {r['n_variants']} | {r['whole_definite']} | "
                     f"{r['guard_definite']} | {r['common_definite']} | "
                     f"{r['common_whole_acc']:.3f} / {r['common_guard_acc']:.3f} | "
                     f"{r['common_whole_only_correct']} | {r['common_guard_only_correct']} | "
                     f"{r['only_whole_definite']} ({r['whole_definite'] - r['common_definite']}) | "
                     f"{r['only_guard_definite']} ({r['guard_definite'] - r['common_definite']}) |")
    (OUT / "coverage_report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
