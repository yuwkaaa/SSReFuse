"""Shared loaders and metric calculations for E1/E2 analysis.

The scripts in this directory read the committed corpus and the local run
artifacts under results/ (which are gitignored) and materialise a
variant-level table that can recompute every number in the paper without
calling a model. E1 fixes the shared-helper attribution and the sample
denominators; E2 compares the baselines under three views.
"""
from __future__ import annotations

import csv
import json
import math
from pathlib import Path

from ssrefuse.corpus import Corpus
from ssrefuse.evaluation.dynamic import evaluate

REPO = Path(__file__).resolve().parents[1]
RESULTS = REPO / "results"
BASELINE_DIR = REPO / "corpus" / "baselines"
DATA_DIR = Path(__file__).resolve().parent / "data"
OUT_DIR = Path(__file__).resolve().parent / "results"
EXPECTED_DIR = Path(__file__).resolve().parent / "expected" / "tables"
TRANSCRIPT_DIR = Path(__file__).resolve().parent / "transcripts"

METHODS = [
    "always_positive",
    "semgrep_upstream",
    "custom_inventory",
    "custom_taint",
    "llm_whole_file_generic_high",
    "llm_one_round_high",
    "llm_guard_aware_high",
    "cascade_high",
]

METHOD_LABELS = {
    "always_positive": "Always-positive",
    "semgrep_upstream": "Semgrep upstream",
    "custom_inventory": "Custom static inventory",
    "custom_taint": "Custom taint analysis",
    "llm_whole_file_generic_high": "Whole-file generic LLM",
    "llm_one_round_high": "LLM one-round",
    "llm_guard_aware_high": "LLM guard-aware",
    "cascade_high": "Full cascade",
}


def load_corpus() -> Corpus:
    return Corpus()


def load_probe_dynamic(corpus: Corpus):
    path = RESULTS / "probe" / "result.json"
    if not path.exists():
        return None
    return evaluate(corpus, json.loads(path.read_text(encoding="utf-8")))


def load_static_runs() -> dict[str, dict]:
    path = RESULTS / "static-runs.json"
    if not path.exists():
        return {}
    runs = json.loads(path.read_text(encoding="utf-8"))
    return {run["detector"]: run for run in runs}


def inventory_proposed(corpus: Corpus) -> set[str]:
    runs = load_static_runs()
    if "inventory" not in runs:
        return set()
    return _flagged_from_candidates(corpus, runs["inventory"]["candidates"])


def _flagged_from_candidates(corpus: Corpus, candidates: list[dict]) -> set[str]:
    flagged: set[str] = set()
    for raw in candidates:
        for variant in corpus.attribute_all(raw["file"], raw["line"]):
            flagged.add(variant.id)
    return flagged


def _best_judgements(corpus: Corpus, judgements: list[dict]) -> dict[str, dict]:
    """Mirror ssrefuse.detectors.fuse._judgement_map: vulnerable wins, then needs."""
    rank = {"vulnerable": 2, "needs_dynamic_test": 1, "safe": 0}
    best: dict[str, dict] = {}
    for judgement in judgements:
        verdict = str(judgement.get("verdict", ""))
        if verdict not in rank:
            verdict = "parse_error"
        for variant in corpus.attribute_all(judgement["file"], judgement["line"]):
            current = best.get(variant.id)
            current_rank = rank.get(current["verdict"], -1) if current else -1
            cand_rank = rank.get(verdict, -1)
            cand_conf = float(judgement.get("confidence") or 0.0)
            cur_conf = float(current.get("confidence") or 0.0) if current else 0.0
            if current is None or (cand_rank, cand_conf) > (current_rank, cur_conf):
                best[variant.id] = {
                    "verdict": verdict,
                    "confidence": cand_conf,
                    "line": judgement.get("line"),
                    "source_verdict": verdict,
                }
    return best


def _status_from_verdict(verdict: str) -> str:
    if verdict in ("vulnerable", "safe"):
        return verdict
    if verdict == "needs_dynamic_test":
        return "abstain"
    return "parse_error"


def _llm_predictions(corpus: Corpus, judgements: list[dict]) -> dict[str, dict]:
    best = _best_judgements(corpus, judgements)
    out: dict[str, dict] = {}
    for variant in corpus.variants:
        item = best.get(variant.id)
        if item is None:
            out[variant.id] = {
                "status": "no_candidate", "predicted_positive": False,
                "covered": False, "definite": False, "prober_resolved": False,
                "source_line": None,
            }
            continue
        status = _status_from_verdict(item["verdict"])
        out[variant.id] = {
            "status": status,
            "predicted_positive": status == "vulnerable",
            "covered": True,
            "definite": status in ("vulnerable", "safe"),
            "prober_resolved": False,
            "source_line": item["line"],
        }
    return out


def build_predictions(corpus: Corpus, dyn) -> dict[str, dict[str, dict]]:
    methods: dict[str, dict[str, dict]] = {name: {} for name in METHODS}

    # Always-positive: every variant predicted vulnerable.
    for variant in corpus.variants:
        methods["always_positive"][variant.id] = {
            "status": "vulnerable", "predicted_positive": True,
            "covered": True, "definite": True, "prober_resolved": False,
            "source_line": None,
        }

    # Static methods: all 72 variants have a prediction; no abstention.
    runs = load_static_runs()
    upstream_path = BASELINE_DIR / "semgrep-official-results.json"
    if upstream_path.exists():
        upstream = json.loads(upstream_path.read_text(encoding="utf-8"))
        flagged_upstream = set()
        for row in upstream.get("finding_rows", []):
            for variant in corpus.attribute_all(row["path"], row["line"]):
                flagged_upstream.add(variant.id)
    else:
        flagged_upstream = set()
    if "inventory" in runs:
        flagged_inventory = _flagged_from_candidates(
            corpus, runs["inventory"]["candidates"])
    else:
        flagged_inventory = set()
    if "taint-nosan" in runs:
        flagged_taint = _flagged_from_candidates(
            corpus, runs["taint-nosan"]["candidates"])
    else:
        flagged_taint = set()

    for method, flagged in (
            ("semgrep_upstream", flagged_upstream),
            ("custom_inventory", flagged_inventory),
            ("custom_taint", flagged_taint)):
        for variant in corpus.variants:
            flag = variant.id in flagged
            methods[method][variant.id] = {
                "status": "vulnerable" if flag else "safe",
                "predicted_positive": flag,
                "covered": True, "definite": True, "prober_resolved": False,
                "source_line": None,
            }

    # Whole-file generic LLM baseline.
    wf_path = BASELINE_DIR / "whole-file-all-results.json"
    if wf_path.exists():
        wf = json.loads(wf_path.read_text(encoding="utf-8"))
        wf_rows = wf.get("whole_file", {}).get("results", [])
        wf_by_variant = {}
        for row in wf_rows:
            verdict = str(row.get("verdict", "parse_error"))
            if verdict not in ("vulnerable", "safe", "needs_dynamic_test"):
                verdict = "parse_error"
            status = _status_from_verdict(verdict)
            wf_by_variant[row["variant"]] = {
                "status": status,
                "predicted_positive": status == "vulnerable",
                "covered": True,
                "definite": status in ("vulnerable", "safe"),
                "prober_resolved": False,
                "source_line": row.get("line"),
            }
        for variant in corpus.variants:
            methods["llm_whole_file_generic_high"][variant.id] = (
                wf_by_variant.get(variant.id, {
                    "status": "no_candidate", "predicted_positive": False,
                    "covered": False, "definite": False,
                    "prober_resolved": False, "source_line": None,
                }))
    else:
        for variant in corpus.variants:
            methods["llm_whole_file_generic_high"][variant.id] = {
                "status": "no_candidate", "predicted_positive": False,
                "covered": False, "definite": False,
                "prober_resolved": False, "source_line": None,
            }

    # One-round and guard-aware sliced LLM runs.
    rounds_path = BASELINE_DIR / "rounds-1-results.json"
    if rounds_path.exists():
        rounds = json.loads(rounds_path.read_text(encoding="utf-8"))
        methods["llm_one_round_high"] = _llm_predictions(
            corpus, rounds.get("judgements", []))
    else:
        methods["llm_one_round_high"] = {
            v.id: {"status": "no_candidate", "predicted_positive": False,
                    "covered": False, "definite": False,
                    "prober_resolved": False, "source_line": None}
            for v in corpus.variants
        }

    high_path = RESULTS / "llm-judgements.json"
    high_judgements = []
    if high_path.exists():
        high_judgements = json.loads(high_path.read_text(encoding="utf-8")).get(
            "judgements", [])
    methods["llm_guard_aware_high"] = _llm_predictions(corpus, high_judgements)

    # Full cascade: inventory proposes, guard-aware judge disposes, prober
    # settles needs_dynamic_test. This reproduces fuse.run_strategies.
    best_high = _best_judgements(corpus, high_judgements)
    for variant in corpus.variants:
        item = best_high.get(variant.id)
        if variant.id not in flagged_inventory:
            methods["cascade_high"][variant.id] = {
                "status": "no_candidate", "predicted_positive": False,
                "covered": False, "definite": False,
                "prober_resolved": False, "source_line": None,
            }
            continue
        if item is None:
            methods["cascade_high"][variant.id] = {
                "status": "abstain", "predicted_positive": False,
                "covered": True, "definite": False,
                "prober_resolved": False, "source_line": None,
            }
            continue
        verdict = item["verdict"]
        if verdict == "vulnerable":
            methods["cascade_high"][variant.id] = {
                "status": "vulnerable", "predicted_positive": True,
                "covered": True, "definite": True,
                "prober_resolved": False, "source_line": item["line"],
            }
        elif verdict == "safe":
            methods["cascade_high"][variant.id] = {
                "status": "safe", "predicted_positive": False,
                "covered": True, "definite": True,
                "prober_resolved": False, "source_line": item["line"],
            }
        else:
            positive = bool(dyn is not None and dyn.bypass_count(variant.id) > 0)
            methods["cascade_high"][variant.id] = {
                "status": "prober_resolved",
                "predicted_positive": positive,
                "covered": True, "definite": False,
                "prober_resolved": True, "source_line": item["line"],
            }
    for method, method_rows in methods.items():
        for vid, entry in method_rows.items():
            entry["label"] = corpus.by_id(vid).label
    return methods


def confusion(rows: list[dict], method: str, variant_ids: list[str]) -> dict:
    tp = fp = fn = tn = 0
    for vid in variant_ids:
        entry = rows[method][vid]
        label = entry["label"]
        hit = bool(entry["predicted_positive"])
        if label == "vulnerable":
            tp += int(hit)
            fn += int(not hit)
        else:
            fp += int(hit)
            tn += int(not hit)
    return {"n": len(variant_ids), "tp": tp, "fp": fp, "fn": fn, "tn": tn}


def metrics_from_confusion(conf: dict) -> dict:
    tp, fp, fn, tn = conf["tp"], conf["fp"], conf["fn"], conf["tn"]
    precision = tp / (tp + fp) if (tp + fp) else None
    recall = tp / (tp + fn) if (tp + fn) else None
    f1 = (2 * precision * recall / (precision + recall)
          if precision and recall else None)
    specificity = tn / (tn + fp) if (tn + fp) else None
    balanced = ((recall or 0.0) + (specificity or 0.0)) / 2
    denom = (tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)
    mcc = ((tp * tn - fp * fn) / math.sqrt(denom)) if denom else 0.0
    return {
        **conf,
        "precision": precision, "recall": recall, "f1": f1,
        "specificity": specificity, "balanced_accuracy": balanced,
        "mcc": mcc,
    }


def write_csv(path: Path, fieldnames: list[str], rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow({key: row.get(key, "") for key in fieldnames})
