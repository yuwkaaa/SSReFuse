#!/usr/bin/env python3
"""Template-level (clustered) view of D1/D2/D4 matched-batch comparisons.

D1's 66 paired variants collapse to 27 templates by (guards, flow, label);
D2's 36 cases are 12 route templates (numeric ID suffix) across three
runtimes; D4's 18 variants are 6 route templates across three runtimes.
Variant-level McNemar tests treat language replicas of the same template as
independent. This script reports a template-level sign test: each template is
counted once when its variants are discordant in one direction, ties/conflicts
are not counted as either direction, and the two-sided exact binomial p-value
is computed over discordant templates.
"""
from __future__ import annotations

import csv
import json
from collections import defaultdict
from math import comb
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
OUT = HERE / "template_level_stats.json"


def exact_two_sided(b: int, c: int) -> float:
    n = b + c
    if n == 0:
        return 1.0
    tail = sum(comb(n, k) for k in range(0, min(b, c) + 1)) / (2 ** n)
    return min(1.0, 2 * tail)


def load_templates() -> dict[str, tuple]:
    templates: dict[str, tuple] = {}
    d = yaml.safe_load((REPO / "corpus" / "ground-truth.yaml").read_text(encoding="utf-8"))
    for v in d["variants"]:
        templates[v["id"]] = ("d1", tuple(v.get("guards", [])), v.get("flow"),
                              v.get("label"))
    for tag, rel in (("d2", "corpus/heldout/d2/ground-truth.yaml"),
                     ("d4", "corpus/heldout/d4/ground-truth.yaml")):
        d = yaml.safe_load((REPO / rel).read_text(encoding="utf-8"))
        for v in d["variants"]:
            # matched route template across the three runtimes by ID ordinal
            templates[v["id"]] = (tag, v["id"].split("-")[-1])
    return templates


def modal_correct(rows: list[dict], dataset: str, method: str) -> dict[str, int]:
    vals: dict[str, list[int]] = defaultdict(list)
    for r in rows:
        if r["dataset"] == dataset and r["method"] == method:
            ok = 1 if (r["definite"] == "1" and r["verdict"] == r["label"]) else 0
            vals[r["variant"]].append(ok)
    return {v: (1 if sum(xs) * 2 > len(xs) else 0)
            for v, xs in vals.items() if xs}


PAIRS = {
    "d1": [("local_slice_guard", "dataflow_slice_guard"),
           ("whole_file_generic", "dataflow_slice_guard"),
           ("local_slice_generic", "dataflow_slice_generic")],
    "d2": [("local_slice_guard", "dataflow_slice_guard"),
           ("whole_file_generic", "dataflow_slice_guard"),
           ("local_slice_generic", "dataflow_slice_generic")],
    "d4": [("local_slice_guard", "dataflow_slice_guard"),
           ("whole_file_generic", "dataflow_slice_guard"),
           ("whole_file_with_context", "dataflow_slice_guard")],
}


def main() -> int:
    templates = load_templates()
    (HERE / "template_map.json").write_text(
        json.dumps({k: list(v) for k, v in templates.items()}, indent=2) + "\n",
        encoding="utf-8")
    with (REPO / "analysis" / "dataflow_slice" / "variant_status.csv").open(
            encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    out = {"note": "template-level sign test (D1: guards/flow/label templates; "
                   "D2/D4: matched route-ID ordinals); variant-level McNemar tests in "
                   "Table 16 treat language replicas as independent and are descriptive",
           "methods": {}, "comparisons": {}}
    for ds in ("d1", "d2", "d4"):
        variants = {r["variant"] for r in rows if r["dataset"] == ds and r["variant"] in templates}
        out["methods"][ds] = {"variants": len(variants),
                              "templates": len({templates[v][1:] for v in variants})}
    for ds, pairs in PAIRS.items():
        for a, b in pairs:
            ca = modal_correct(rows, ds, a)
            cb = modal_correct(rows, ds, b)
            common = sorted(set(ca) & set(cb))
            a_only = [v for v in common if ca[v] == 1 and cb[v] == 0]
            b_only = [v for v in common if ca[v] == 0 and cb[v] == 1]
            tdirs: dict[tuple, list[int]] = defaultdict(lambda: [0, 0])
            for v in common:
                key = templates[v][1:]
                if ca[v] == 1 and cb[v] == 0:
                    tdirs[key][0] += 1
                elif ca[v] == 0 and cb[v] == 1:
                    tdirs[key][1] += 1
            t_a = sum(1 for x in tdirs.values() if x[0] > 0 and x[1] == 0)
            t_b = sum(1 for x in tdirs.values() if x[1] > 0 and x[0] == 0)
            t_conf = sum(1 for x in tdirs.values() if x[0] > 0 and x[1] > 0)
            out["comparisons"][f"{ds}|{a}_vs_{b}"] = {
                "variant_a_only_correct": len(a_only),
                "variant_b_only_correct": len(b_only),
                "variant_discordant_n": len(a_only) + len(b_only),
                "variant_exact_mcnemar_p": round(exact_two_sided(len(a_only), len(b_only)), 6),
                "template_a_only_correct": t_a,
                "template_b_only_correct": t_b,
                "template_conflicting": t_conf,
                "template_exact_sign_p": round(exact_two_sided(t_a, t_b), 6),
                "template_count": len(tdirs),
            }
    OUT.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(f"templates: {out['methods']}")
    for key, row in out["comparisons"].items():
        print(f"{key}: variant A/B={row['variant_a_only_correct']}/"
              f"{row['variant_b_only_correct']} p={row['variant_exact_mcnemar_p']}; "
              f"template A/B={row['template_a_only_correct']}/"
              f"{row['template_b_only_correct']} p={row['template_exact_sign_p']}")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
