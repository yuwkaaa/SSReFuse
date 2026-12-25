#!/usr/bin/env python3
"""Summarise D2 repeatability (repeat 1 from saved run + repeats 2-3 from raw)."""
from __future__ import annotations

import csv
import json
import math
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(REPO))

from ssrefuse.corpus import Corpus  # noqa: E402

OUT = HERE / "repeatability_d2"
RAW = OUT / "raw.jsonl"
D2_DIR = REPO / "results" / "heldout" / "d2"


def status(v: str) -> str:
    if v in ("vulnerable", "safe"):
        return v
    if v == "needs_dynamic_test":
        return "abstain"
    return "parse_error"


def rank(v: str) -> int:
    s = status(v)
    return 2 if s == "vulnerable" else (1 if s in ("abstain", "parse_error") else 0)


def metrics(rows):
    tp = sum(1 for r in rows if r["label"] == "vulnerable" and r["status"] == "vulnerable")
    fn = sum(1 for r in rows if r["label"] == "vulnerable" and r["status"] != "vulnerable")
    fp = sum(1 for r in rows if r["label"] == "safe" and r["status"] == "vulnerable")
    tn = sum(1 for r in rows if r["label"] == "safe" and r["status"] != "vulnerable")
    p = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * p * rec / (p + rec) if (p + rec) else 0.0
    denom = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    mcc = (tp * tn - fp * fn) / denom if denom else 0.0
    tpr = tp / (tp + fn) if (tp + fn) else 0.0
    tnr = tn / (tn + fp) if (tn + fp) else 0.0
    n = len(rows)
    definite = sum(1 for r in rows if r["status"] in ("vulnerable", "safe"))
    return {"n": n, "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": p, "recall": rec, "f1": f1, "accuracy": (tp + tn) / n if n else 0,
            "mcc": mcc, "ba": (tpr + tnr) / 2, "specificity": tnr,
            "coverage": definite / n if n else 0,
            "abstention": (n - definite) / n if n else 0,
            "definite": definite, "abstain": n - definite}


def load_rows(corpus: Corpus):
    d2 = Corpus(REPO / "corpus" / "heldout" / "d2" / "ground-truth.yaml")
    variants = {v.id: v for v in d2.variants}
    rows = []  # method, repeat, variant, label, status, lang, cached
    # repeat 1: whole-file
    w = json.loads((D2_DIR / "whole-file-results.json").read_text(encoding="utf-8"))
    for vid, verdict in w["whole_file"]["verdicts"].items():
        v = variants[vid]
        rows.append({"method": "whole_file_generic_high", "repeat": 1,
                     "variant": vid, "label": v.label, "lang": v.lang,
                     "status": status(verdict), "verdict": verdict})
    # repeat 1: guard-aware
    g = json.loads((D2_DIR / "llm-judgements.json").read_text(encoding="utf-8"))
    best = {}
    for j in g["judgements"]:
        owners = d2.attribute_all(j["file"], j["line"])
        for v in owners:
            key = ("guard_aware_high", 1, v.id)
            cur = best.get(key)
            cand = (rank(j["verdict"]), float(j.get("confidence") or 0))
            if cur is None or cand > (cur[0], cur[1]):
                best[key] = (cand[0], cand[1], j["verdict"])
    for (_, _, vid), (_, _, verdict) in best.items():
        v = variants[vid]
        rows.append({"method": "guard_aware_high", "repeat": 1,
                     "variant": vid, "label": v.label, "lang": v.lang,
                     "status": status(verdict), "verdict": verdict})
    # repeats 2+: raw.jsonl
    if RAW.exists():
        ok = {}
        for line in RAW.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            rec = json.loads(line)
            if rec.get("error"):
                continue
            ok[(rec["method"], int(rec["repeat"]), rec["target"])] = rec
        # map targets
        for rec in ok.values():
            method = rec["method"]
            repeat = int(rec["repeat"])
            if method == "whole_file_generic_high":
                targets = [rec["variant"]]
            else:
                targets = [v.id for v in d2.attribute_all(rec["file"], rec["line"])]
            for vid in targets:
                if vid not in variants:
                    continue
                rows.append({"method": method, "repeat": repeat,
                             "variant": vid, "label": variants[vid].label,
                             "lang": variants[vid].lang,
                             "status": status(rec["verdict"]),
                             "verdict": rec["verdict"]})
    # dedupe & fill missing with no_record
    by_key = {}
    for r in rows:
        by_key[(r["method"], r["repeat"], r["variant"])] = r
    all_rows = []
    for method in ("whole_file_generic_high", "guard_aware_high"):
        for repeat in sorted({r["repeat"] for r in rows}):
            for vid in sorted(variants):
                item = by_key.get((method, repeat, vid))
                if item is None:
                    v = variants[vid]
                    item = {"method": method, "repeat": repeat, "variant": vid,
                            "label": v.label, "lang": v.lang,
                            "status": "no_record", "verdict": ""}
                all_rows.append(item)
    return d2, all_rows


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    d2, rows = load_rows(Corpus())
    methods = sorted({r["method"] for r in rows})
    repeats = sorted({r["repeat"] for r in rows})
    # per-method-repeat metrics
    summary = []
    for method in methods:
        for repeat in repeats:
            sub = [r for r in rows if r["method"] == method and r["repeat"] == repeat]
            if any(r["status"] == "no_record" for r in sub):
                print(f"MISSING records for {method} repeat {repeat}")
            m = metrics([r for r in sub if r["status"] != "no_record"])
            m.update({"method": method, "repeat": repeat})
            summary.append(m)
    with (OUT / "summary.csv").open("w", newline="", encoding="utf-8") as fh:
        fields = ["method", "repeat", "n", "tp", "fp", "fn", "tn", "precision",
                  "recall", "f1", "accuracy", "mcc", "ba", "specificity",
                  "coverage", "abstention", "definite", "abstain"]
        w = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(summary)
    # aggregate mean/SD by method
    agg = []
    for method in methods:
        sub = [r for r in summary if r["method"] == method]
        if not sub:
            continue
        agg.append({
            "method": method, "repeats": len(sub),
            "f1_mean": statistics.mean(x["f1"] for x in sub),
            "f1_sd": statistics.stdev(x["f1"] for x in sub) if len(sub) > 1 else 0.0,
            "precision_mean": statistics.mean(x["precision"] for x in sub),
            "recall_mean": statistics.mean(x["recall"] for x in sub),
            "coverage_mean": statistics.mean(x["coverage"] for x in sub),
            "abstention_mean": statistics.mean(x["abstention"] for x in sub),
            "mcc_mean": statistics.mean(x["mcc"] for x in sub),
            "accuracy_mean": statistics.mean(x["accuracy"] for x in sub),
        })
    # flip rates: a variant flips if it has >1 distinct verdict across repeats
    # (use statuses; also positive flips: predicted positive changes)
    flip_rows = []
    for method in methods:
        # collect available repeats for this method
        reps = [rep for rep in repeats
                if all(not any(r["status"] == "no_record"
                               and r["method"] == method
                               and r["repeat"] == rep for r in rows)
                       for rep in [rep])
                and any(r["method"] == method and r["repeat"] == rep for r in rows)]
        # only variants complete across all repeats
        by_variant = defaultdict(dict)
        for r in rows:
            if r["method"] == method and r["repeat"] in reps:
                by_variant[r["variant"]][r["repeat"]] = r
        complete = {vid: d for vid, d in by_variant.items()
                    if all(rep in d for rep in reps)}
        def count_flips(subset):
            vf = pf = 0
            for vid, d in subset.items():
                verdicts = [d[rep]["verdict"] for rep in reps]
                statuses = [d[rep]["status"] for rep in reps]
                if len(set(verdicts)) > 1:
                    vf += 1
                positives = {s == "vulnerable" for s in statuses}
                if len(positives) > 1:
                    pf += 1
            return vf, pf
        vf, pf = count_flips(complete)
        flip_rows.append({"method": method, "scope": "all", "group": "all",
                          "variants": len(complete), "verdict_flips": vf,
                          "verdict_rate": vf / len(complete) if complete else 0,
                          "positive_flips": pf,
                          "positive_rate": pf / len(complete) if complete else 0})
        for lang in ("python", "javascript", "php"):
            sub = {vid: d for vid, d in complete.items() if d[reps[0]]["lang"] == lang}
            vf, pf = count_flips(sub)
            flip_rows.append({"method": method, "scope": "language", "group": lang,
                              "variants": len(sub), "verdict_flips": vf,
                              "verdict_rate": vf / len(sub) if sub else 0,
                              "positive_flips": pf,
                              "positive_rate": pf / len(sub) if sub else 0})
        for lab in ("safe", "vulnerable"):
            sub = {vid: d for vid, d in complete.items() if d[reps[0]]["label"] == lab}
            vf, pf = count_flips(sub)
            flip_rows.append({"method": method, "scope": "label", "group": lab,
                              "variants": len(sub), "verdict_flips": vf,
                              "verdict_rate": vf / len(sub) if sub else 0,
                              "positive_flips": pf,
                              "positive_rate": pf / len(sub) if sub else 0})
    with (OUT / "flip_rates.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(flip_rows[0].keys()))
        w.writeheader()
        w.writerows(flip_rows)
    # exact McNemar on modal predictions if we have >=2 repeats
    def modal_correct(method):
        reps = [rep for rep in repeats
                if any(r["method"] == method and r["repeat"] == rep for r in rows)]
        by_variant = defaultdict(list)
        for r in rows:
            if r["method"] == method and r["repeat"] in reps and r["status"] != "no_record":
                by_variant[r["variant"]].append(r)
        out = {}
        for vid, items in by_variant.items():
            item = items[0]
            # majority status; ties -> worse (abstain/negative)
            counts = Counter(x["status"] for x in items)
            top = max(counts.values())
            winners = [s for s, c in counts.items() if c == top]
            st = "vulnerable" if "vulnerable" in winners else (
                "safe" if "safe" in winners else winners[0])
            pred = st == "vulnerable"
            out[vid] = {"label": item["label"], "status": st, "predicted": pred}
        return out
    mn = []
    if len(repeats) >= 2:
        wm = modal_correct("whole_file_generic_high")
        gm = modal_correct("guard_aware_high")
        common = sorted(set(wm) & set(gm))
        w_only = g_only = both = neither = 0
        for vid in common:
            wc = wm[vid]["predicted"] == (wm[vid]["label"] == "vulnerable")
            gc = gm[vid]["predicted"] == (gm[vid]["label"] == "vulnerable")
            if wc and gc:
                both += 1
            elif wc:
                w_only += 1
            elif gc:
                g_only += 1
            else:
                neither += 1
        # exact two-sided binomial p on discordant pairs
        n_disc = w_only + g_only
        if n_disc:
            from math import comb
            tail = sum(comb(n_disc, k) for k in range(0, min(w_only, g_only) + 1)) / (2 ** n_disc)
            p = min(1.0, 2 * tail)
        else:
            p = 1.0
        mn.append({"scope": "modal", "A": "whole_file_generic_high",
                   "B": "guard_aware_high", "A_only_correct": w_only,
                   "B_only_correct": g_only, "both_correct": both,
                   "neither_correct": neither, "exact_p": p})
        # per repeat
        for rep in repeats:
            wa = {r["variant"]: r["status"] == "vulnerable"
                  for r in rows if r["method"] == "whole_file_generic_high" and r["repeat"] == rep}
            ga = {r["variant"]: r["status"] == "vulnerable"
                  for r in rows if r["method"] == "guard_aware_high" and r["repeat"] == rep}
            labels = {r["variant"]: r["label"] for r in rows if r["repeat"] == rep}
            wo = go = bo = ne = 0
            for vid in sorted(set(wa) & set(ga)):
                truth = labels[vid] == "vulnerable"
                wc, gc = wa[vid] == truth, ga[vid] == truth
                if wc and gc:
                    bo += 1
                elif wc:
                    wo += 1
                elif gc:
                    go += 1
                else:
                    ne += 1
            nd = wo + go
            if nd:
                from math import comb
                tail = sum(comb(nd, k) for k in range(0, min(wo, go) + 1)) / (2 ** nd)
                p = min(1.0, 2 * tail)
            else:
                p = 1.0
            mn.append({"scope": f"repeat_{rep}", "A": "whole_file_generic_high",
                       "B": "guard_aware_high", "A_only_correct": wo,
                       "B_only_correct": go, "both_correct": bo,
                       "neither_correct": ne, "exact_p": p})
    if mn:
        with (OUT / "mcnemar.csv").open("w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=list(mn[0].keys()))
            w.writeheader()
            w.writerows(mn)
    # costs
    costs = []
    w = json.loads((D2_DIR / "whole-file-results.json").read_text(encoding="utf-8"))
    c = w.get("client", {})
    costs.append({"method": "whole_file_generic_high", "repeat": 1, "tasks": 36,
                  "calls": w["cost"]["calls"], "reasoning_tokens": w["cost"]["reasoning_tokens"],
                  "tokens_in": c.get("tokens_in"), "tokens_out": c.get("tokens_out"),
                  "seconds": w["cost"]["seconds"]})
    g = json.loads((D2_DIR / "llm-judgements.json").read_text(encoding="utf-8"))
    gc = g.get("client", {})
    costs.append({"method": "guard_aware_high", "repeat": 1, "tasks": 36,
                  "calls": gc.get("calls"), "reasoning_tokens": gc.get("reasoning_tokens"),
                  "tokens_in": gc.get("tokens_in"), "tokens_out": gc.get("tokens_out"),
                  "seconds": g.get("duration_s")})
    if RAW.exists():
        recs = [json.loads(line) for line in RAW.read_text(encoding="utf-8").splitlines()
                if line.strip() and not json.loads(line).get("error")]
        for method in ("whole_file_generic_high", "guard_aware_high"):
            for repeat in sorted({int(r["repeat"]) for r in recs}):
                sub = [r for r in recs if r["method"] == method and int(r["repeat"]) == repeat]
                if not sub:
                    continue
                costs.append({"method": method, "repeat": repeat, "tasks": len(sub),
                              "calls": sum(int(r.get("calls") or 0) for r in sub),
                              "reasoning_tokens": sum(int(r.get("reasoning_tokens") or 0) for r in sub),
                              "tokens_in": sum(int(r.get("tokens_in") or 0) for r in sub),
                              "tokens_out": sum(int(r.get("tokens_out") or 0) for r in sub),
                              "seconds": round(sum(float(r.get("seconds") or 0) for r in sub), 2)})
    with (OUT / "costs.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["method", "repeat", "tasks", "calls",
                                           "reasoning_tokens", "tokens_in",
                                           "tokens_out", "seconds"])
        w.writeheader()
        w.writerows(costs)
    # report
    lines = ["# D2 repeatability (frozen 36-case held-out set)", ""]
    lines.append("Protocol: temperature 0, high reasoning effort, cache disabled, comments stripped.")
    lines.append("")
    lines.append("## Per-repeat metrics")
    lines.append("")
    lines.append("| method | repeat | TP | FP | FN | TN | P | R | F1 | MCC | Cov | Abst |")
    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for m in summary:
        lines.append(f"| {m['method']} | {m['repeat']} | {m['tp']} | {m['fp']} | {m['fn']} | {m['tn']} | "
                     f"{m['precision']:.3f} | {m['recall']:.3f} | {m['f1']:.3f} | {m['mcc']:.3f} | "
                     f"{m['coverage']:.3f} | {m['abstention']:.3f} |")
    lines.append("")
    lines.append("## Mean across repeats")
    lines.append("")
    lines.append("| method | repeats | F1 mean ± SD | accuracy | coverage | abstention |")
    lines.append("|---|---:|---:|---:|---:|---:|")
    for a in agg:
        lines.append(f"| {a['method']} | {a['repeats']} | {a['f1_mean']:.3f} ± {a['f1_sd']:.3f} | "
                     f"{a['accuracy_mean']:.3f} | {a['coverage_mean']:.3f} | {a['abstention_mean']:.3f} |")
    lines.append("")
    lines.append("## Flip rates across repeats")
    lines.append("")
    lines.append("| method | scope | group | variants | verdict flips | rate | positive flips | rate |")
    lines.append("|---|---|---|---:|---:|---:|---:|---:|")
    for f in flip_rows:
        lines.append(f"| {f['method']} | {f['scope']} | {f['group']} | {f['variants']} | "
                     f"{f['verdict_flips']} | {f['verdict_rate']:.3f} | {f['positive_flips']} | "
                     f"{f['positive_rate']:.3f} |")
    if mn:
        lines.append("")
        lines.append("## Exact McNemar (paired correctness)")
        lines.append("")
        lines.append("| scope | A only correct | B only correct | both correct | neither | exact p |")
        lines.append("|---|---:|---:|---:|---:|---:|")
        for r in mn:
            lines.append(f"| {r['scope']} | {r['A_only_correct']} | {r['B_only_correct']} | "
                         f"{r['both_correct']} | {r['neither_correct']} | {r['exact_p']:.6f} |")
    lines.append("")
    lines.append("## Costs")
    lines.append("")
    lines.append("| method | repeat | tasks | calls | reasoning | in | out | seconds |")
    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|")
    for c in costs:
        lines.append(f"| {c['method']} | {c['repeat']} | {c['tasks']} | {c['calls']} | "
                     f"{c['reasoning_tokens']} | {c['tokens_in']} | {c['tokens_out']} | {c['seconds']} |")
    (OUT / "statistics.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines[:35]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
