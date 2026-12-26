#!/usr/bin/env python3
"""D4 multi-file held-out LLM experiment (cache-disabled).

Four arms over the 18 D4 variants:
  whole_file_generic     route file only, full route file, generic SSRF prompt
  whole_file_with_context  same generic whole-file prompt plus imported helpers
  guard_no_context       local-window guard-aware judge, no helper modules
  guard_with_context     same judge, imported sibling helper modules attached

The whole-file generic prompt is identical to the D2 baseline. The two
guard-aware arms use the same model, prompt schema, rounds and settings; only
the attached imported helper-module context differs, so the pair isolates
cross-file context.  whole_file_with_context adds the same helper modules to
the whole-file generic prompt, giving a context-controlled comparison for the
whole-file arm as well.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import math
import os
import re
import sys
import threading
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "corpus" / "baselines"))
sys.path.insert(0, str(HERE))

from factorial_runner import load_browser_headers  # noqa: E402
from whole_file import SYSTEM as WF_SYSTEM  # noqa: E402
from whole_file import _parse as wf_parse  # noqa: E402
from whole_file import _prompt as wf_prompt  # noqa: E402
from whole_file import _strip as wf_strip  # noqa: E402
from ssrefuse import env as env_mod  # noqa: E402
from ssrefuse.corpus import Corpus  # noqa: E402
from ssrefuse.detectors.llm_judge import LLMJudge  # noqa: E402
from ssrefuse.llm.cache import ResponseCache  # noqa: E402
from ssrefuse.llm.client import LLMClient  # noqa: E402

D4_TRUTH = REPO / "corpus" / "heldout" / "d4" / "ground-truth.yaml"
D4_RESULTS = REPO / "results" / "heldout" / "d4"
STATIC_JSON = D4_RESULTS / "static-runs.json"
RAW_JSONL = D4_RESULTS / "llm-raw.jsonl"
OUT_DIR = HERE / "d4_multifile"
SUMMARY_JSON = OUT_DIR / "summary.json"
SUMMARY_MD = OUT_DIR / "summary.md"
META_JSON = OUT_DIR / "run_metadata.json"

METHODS = ("whole_file_generic", "whole_file_with_context",
           "guard_no_context", "guard_with_context")
_HEADERS: dict = {}


def rel(path: str | Path) -> str:
    text = str(path).replace("\\", "/")
    for prefix in ("/work/", str(REPO).replace("\\", "/") + "/"):
        if text.startswith(prefix):
            return text[len(prefix):]
    return text


def load_rows() -> list[dict]:
    corpus = Corpus(D4_TRUTH)
    raw_runs = json.loads(STATIC_JSON.read_text(encoding="utf-8"))
    inventory = next(run for run in raw_runs if run["detector"] == "inventory")
    rows = []
    seen: set[tuple[str, int]] = set()
    for cand in inventory.get("candidates", []):
        file = rel(cand["file"])
        line = int(cand["line"])
        key = (file, line)
        if key in seen:
            continue
        seen.add(key)
        for variant in corpus.attribute_all(file, line):
            rows.append({
                "file": file,
                "line": line,
                "variant": variant.id,
                "label": variant.label,
                "lang": variant.lang,
                "app": variant.app,
                "framework": corpus.apps[variant.app].framework,
                "guards": list(variant.guards),
            })
    by_variant = {}
    for row in sorted(rows, key=lambda r: r["variant"]):
        by_variant.setdefault(row["variant"], row)
    rows = sorted(by_variant.values(), key=lambda r: r["variant"])
    expected = {v.id for v in corpus.variants}
    if set(by_variant) != expected:
        missing = sorted(expected - set(by_variant))
        extra = sorted(set(by_variant) - expected)
        raise SystemExit(f"inventory mapping mismatch: missing={missing} extra={extra}")
    return rows


def _imported_siblings(app_file: str) -> list[Path]:
    route_path = REPO / app_file
    app_dir = route_path.parent
    source = route_path.read_text(encoding="utf-8")
    candidates: list[Path] = []
    suffix = route_path.suffix.lower()
    if suffix == ".py":
        tree = ast.parse(source)
        for node in tree.body:
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [alias.name.split(".")[0] for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module.split(".")[0]]
            for name in names:
                found = app_dir / f"{name}.py"
                if found.is_file():
                    candidates.append(found)
    elif suffix in (".js", ".mjs", ".cjs"):
        for name in re.findall(r"require\(\s*['\"]\./([^'\"]+)['\"]\s*\)", source):
            found = app_dir / (name if Path(name).suffix else f"{name}.js")
            if found.is_file():
                candidates.append(found)
    elif suffix == ".php":
        for name in re.findall(
                r"(?:require|require_once|include|include_once)\s*\(?\s*"
                r"__DIR__\s*\.\s*['\"]/([^'\"]+)['\"]", source):
            found = app_dir / name
            if found.is_file():
                candidates.append(found)
    unique: list[Path] = []
    seen: set[Path] = set()
    for path in sorted(candidates):
        if path not in seen:
            seen.add(path)
            unique.append(path)
    return unique


def helper_context(app_file: str) -> list[dict]:
    return [{
        "path": rel(path),
        "full_file": True,
        "label": f"{path.name} (imported helper module)",
    } for path in _imported_siblings(app_file)]


def _client(provider: str, model: str | None, temperature: float) -> LLMClient:
    return LLMClient(provider=provider, model=model, temperature=temperature,
                     reasoning_effort="high",
                     cache=ResponseCache(enabled=False),
                     extra_headers=_HEADERS)


def run_whole(row: dict, repeat: int, provider: str, model: str | None,
              temperature: float) -> dict:
    started = time.time()
    try:
        client = _client(provider, model, temperature)
        client.check_ready()
        path = REPO / row["file"]
        lines = wf_strip(path, path.read_text(encoding="utf-8"))
        prompt = wf_prompt(row, lines)
        completion = client.complete(prompt, system=WF_SYSTEM)
        answer = wf_parse(completion.text)
        return {
            "method": "whole_file_generic", "repeat": repeat,
            "target": row["variant"], "variant": row["variant"],
            **row,
            "provider": client.provider, "model_used": client.model,
            "verdict": answer["verdict"],
            "confidence": answer.get("confidence", 0.0),
            "reasoning": answer.get("reasoning", ""),
            "parse_error": answer.get("parse_error", ""),
            "calls": client.calls,
            "reasoning_tokens": client.reasoning_tokens,
            "tokens_in": client.tokens_in, "tokens_out": client.tokens_out,
            "seconds": round(time.time() - started, 3),
            "cached": completion.cached,
            "prompt_chars": len(prompt),
            "prompt_sha256": hashlib.sha256(prompt.encode("utf-8")).hexdigest(),
            "context_files": [],
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "method": "whole_file_generic", "repeat": repeat,
            "target": row["variant"], "variant": row["variant"], **row,
            "provider": provider, "model_used": model or "provider-default",
            "error": f"{type(exc).__name__}: {exc}",
            "seconds": round(time.time() - started, 3),
        }


def _render_whole_context(app_file: str, lang: str) -> list[tuple[str, str]]:
    blocks: list[tuple[str, str]] = []
    fence = "javascript" if lang.startswith(("js", "javascript", "node")) else lang
    for item in helper_context(app_file):
        path = REPO / item["path"]
        lines = wf_strip(path, path.read_text(encoding="utf-8"))
        numbered = "\n".join(
            ("*" if False else " ") + f"{number:5d}  {line}"
            for number, line in enumerate(lines, 1))
        blocks.append((item["label"], numbered))
    return blocks


def _whole_context_prompt(row: dict, route_prompt: str,
                          blocks: list[tuple[str, str]]) -> str:
    fence = "javascript" if row["lang"].startswith(("js", "javascript", "node")) else row["lang"]
    related = [
        "## Related code from the same revision",
        "",
        "The flagged route file imports these helper modules from the same",
        "revision. Comments and docstrings have been removed; line numbers are",
        "the real line numbers of each helper file.",
        "",
    ]
    for label, text in blocks:
        related += [f"### {label}", "", f"```{fence}", text, "```", ""]
    marker = "\n## Output\n"
    if marker not in route_prompt:
        raise ValueError("whole-file prompt is missing the Output section")
    return route_prompt.replace(marker, "\n" + "\n".join(related) + marker, 1)


def run_whole_with_context(row: dict, repeat: int, provider: str,
                           model: str | None, temperature: float) -> dict:
    started = time.time()
    try:
        client = _client(provider, model, temperature)
        client.check_ready()
        path = REPO / row["file"]
        lines = wf_strip(path, path.read_text(encoding="utf-8"))
        blocks = _render_whole_context(row["file"], row["lang"])
        prompt = _whole_context_prompt(row, wf_prompt(row, lines), blocks)
        completion = client.complete(prompt, system=WF_SYSTEM)
        answer = wf_parse(completion.text)
        return {
            "method": "whole_file_with_context", "repeat": repeat,
            "target": row["variant"], "variant": row["variant"],
            **row,
            "provider": client.provider, "model_used": client.model,
            "verdict": answer["verdict"],
            "confidence": answer.get("confidence", 0.0),
            "reasoning": answer.get("reasoning", ""),
            "parse_error": answer.get("parse_error", ""),
            "calls": client.calls,
            "reasoning_tokens": client.reasoning_tokens,
            "tokens_in": client.tokens_in, "tokens_out": client.tokens_out,
            "seconds": round(time.time() - started, 3),
            "cached": completion.cached,
            "prompt_chars": len(prompt),
            "prompt_sha256": hashlib.sha256(prompt.encode("utf-8")).hexdigest(),
            "context_files": [item["path"] for item in helper_context(row["file"])],
            "context_labels": [label for label, _ in blocks],
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "method": "whole_file_with_context", "repeat": repeat,
            "target": row["variant"], "variant": row["variant"], **row,
            "provider": provider, "model_used": model or "provider-default",
            "error": f"{type(exc).__name__}: {exc}",
            "seconds": round(time.time() - started, 3),
        }


def run_guard(row: dict, repeat: int, with_context: bool,
              provider: str, model: str | None, temperature: float) -> dict:
    method = "guard_with_context" if with_context else "guard_no_context"
    started = time.time()
    try:
        client = _client(provider, model, temperature)
        client.check_ready()
        judge = LLMJudge(client, max_rounds=2, strip_comments=True)
        hint = {
            "lang": row["lang"],
            "framework": row["framework"],
            "detector": "inventory",
        }
        context = helper_context(row["file"]) if with_context else []
        judgement = judge.judge_location(row["file"], row["line"], "inventory",
                                         hint, context=context)
        return {
            "method": method, "repeat": repeat,
            "target": f"{row['file']}:{row['line']}", "variant": row["variant"],
            **row,
            "provider": client.provider, "model_used": client.model,
            "verdict": judgement.verdict,
            "confidence": judgement.confidence,
            "reasoning": judgement.reasoning,
            "parse_error": judgement.parse_error,
            "rounds": judgement.rounds,
            "requested": judgement.requested,
            "unknowns": judgement.unknowns,
            "destination_expression": judgement.destination_expression,
            "source_chain": judgement.source_chain,
            "attacker_controls_authority": judgement.attacker_controls_authority,
            "validated_expression": judgement.validated_expression,
            "same_value_validated_and_fetched": (
                judgement.same_value_validated_and_fetched),
            "guard_survives": judgement.guard_survives,
            "calls": client.calls,
            "reasoning_tokens": client.reasoning_tokens,
            "tokens_in": client.tokens_in, "tokens_out": client.tokens_out,
            "seconds": round(time.time() - started, 3),
            "cached": judgement.cached,
            "slice_lines": judgement.slice_lines,
            "context_files": [item["path"] for item in context],
            "context_labels": [item["label"] for item in context],
            "raw_head": judgement.raw[:1000],
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "method": method, "repeat": repeat,
            "target": f"{row['file']}:{row['line']}", "variant": row["variant"],
            **row,
            "provider": provider, "model_used": model or "provider-default",
            "error": f"{type(exc).__name__}: {exc}",
            "seconds": round(time.time() - started, 3),
        }


def _mcc(tp: int, fp: int, fn: int, tn: int) -> float:
    denom = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    if denom == 0:
        return 0.0
    return (tp * tn - fp * fn) / denom


def _prf_ai(tp: int, fp: int, fn: int, tn: int) -> dict:
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * p * r / (p + r) if p + r else 0.0
    spec = tn / (tn + fp) if tn + fp else 0.0
    ba = (r + spec) / 2
    return {
        "precision_ai": round(p, 4), "recall_ai": round(r, 4),
        "f1_ai": round(f1, 4), "mcc_ai": round(_mcc(tp, fp, fn, tn), 4),
        "balanced_accuracy_ai": round(ba, 4),
        "specificity_ai": round(spec, 4),
    }


def score_rows(rows: list[dict]) -> dict:
    # End-to-end convention: abstention/parse error counts as no alert
    # (vulnerable row -> FN, safe row -> TN).  Definite counts and the
    # abstention-as-incorrect view are kept separately so an abstention on a
    # safe control is never reported as a definite true negative.
    d_tp = d_fp = d_fn = d_tn = 0
    abstain_vuln = abstain_safe = 0
    other_vuln = other_safe = 0
    parse_err = 0
    per_lang = defaultdict(Counter)
    verdicts = {}
    for row in rows:
        label = row["label"]
        verdict = row.get("verdict", "")
        lang = row["lang"]
        verdicts[row["variant"]] = verdict
        c = per_lang[lang]
        c[f"n={label}"] += 1
        if verdict == "vulnerable":
            if label == "vulnerable":
                d_tp += 1; c["tp"] += 1
            else:
                d_fp += 1; c["fp"] += 1
        elif verdict == "safe":
            if label == "vulnerable":
                d_fn += 1; c["fn"] += 1
            else:
                d_tn += 1; c["tn"] += 1
        elif verdict == "needs_dynamic_test":
            if label == "vulnerable":
                abstain_vuln += 1; c["abstain_vuln"] += 1
            else:
                abstain_safe += 1; c["abstain_safe"] += 1
        else:
            parse_err += 1
            if label == "vulnerable":
                other_vuln += 1; c["other_vuln"] += 1
            else:
                other_safe += 1; c["other_safe"] += 1
    abstain = abstain_vuln + abstain_safe
    nondef_vuln = abstain_vuln + other_vuln
    nondef_safe = abstain_safe + other_safe
    # Abstention-as-negative (end-to-end) counts.
    tp, fp = d_tp, d_fp
    fn, tn = d_fn + nondef_vuln, d_tn + nondef_safe
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * p * r / (p + r) if p + r else 0.0
    n = len(rows)
    # Selective definite: abstentions and parse errors are excluded from the
    # denominator; recompute on definite rows only.
    dp = d_tp / (d_tp + d_fp) if d_tp + d_fp else 0.0
    dr = d_tp / (d_tp + d_fn) if d_tp + d_fn else 0.0
    df1 = 2 * dp * dr / (dp + dr) if dp + dr else 0.0
    # Abstention-as-incorrect: vulnerable non-definite -> FN, safe
    # non-definite -> FP; only a definite safe verdict is a TN.
    ai = _prf_ai(d_tp, d_fp + nondef_safe, d_fn + nondef_vuln, d_tn)
    return {
        "n": n, "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "definite_tp": d_tp, "definite_fp": d_fp,
        "definite_fn": d_fn, "definite_tn": d_tn,
        "abstain": abstain, "abstain_vuln": abstain_vuln,
        "abstain_safe": abstain_safe, "parse_error": parse_err,
        "other_vuln": other_vuln, "other_safe": other_safe,
        "precision": round(p, 4), "recall": round(r, 4), "f1": round(f1, 4),
        "mcc": round(_mcc(tp, fp, fn, tn), 4),
        **ai,
        "coverage": round(1 - (abstain + parse_err) / n, 4) if n else 0.0,
        "abstention_rate": round(abstain / n, 4) if n else 0.0,
        "selective_definite": {
            "n": d_tp + d_fp + d_fn + d_tn,
            "tp": d_tp, "fp": d_fp, "fn": d_fn, "tn": d_tn,
            "precision": round(dp, 4), "recall": round(dr, 4),
            "f1": round(df1, 4),
        },
        "verdicts": verdicts,
        "per_lang": {k: dict(v) for k, v in sorted(per_lang.items())},
    }


def summarize() -> dict:
    if not RAW_JSONL.exists():
        raise SystemExit(f"missing {RAW_JSONL}")
    all_rows = [json.loads(line) for line in RAW_JSONL.read_text(encoding="utf-8").splitlines()
                if line.strip()]
    ok = [r for r in all_rows if not r.get("error")]
    errors = [r for r in all_rows if r.get("error")]
    def _error_tag(message: str) -> str:
        if "Insufficient Balance" in message:
            return "direct API HTTP 402: insufficient balance"
        if "is not on PATH" in message:
            return "OpenCode server discovery failed (CLI not on PATH)"
        if "ModelNotFoundError" in message:
            return "OpenCode initial model resolution 404"
        return message.splitlines()[0][:120]

    out = {
        "raw_rows": len(all_rows),
        "successful_rows": len(ok),
        "error_attempts": len(errors),
        "errors": [
            {"method": r.get("method"), "repeat": r.get("repeat"),
             "variant": r.get("variant"), "target": r.get("target"),
             "error_tag": _error_tag(str(r.get("error", "")))}
            for r in errors
        ],
        "methods": {},
    }
    expected_variants = {r["variant"] for r in ok if r.get("method") == "whole_file_generic"}
    if not expected_variants:
        expected_variants = {r["variant"] for r in load_rows()}
    for method in METHODS:
        rows = [r for r in ok if r["method"] == method]
        # Use repeat 1 for the headline if only one repeat exists; if multiple,
        # report each repeat separately and mean F1.
        repeats = sorted({int(r.get("repeat", 1)) for r in rows})
        if not rows:
            continue
        by_rep = {}
        rep_f1s = []
        for rep in repeats:
            rep_rows = [r for r in rows if int(r.get("repeat", 1)) == rep]
            if len(rep_rows) != len(expected_variants):
                by_rep[str(rep)] = {
                    "n": len(rep_rows),
                    "missing": sorted(expected_variants - {r["variant"] for r in rep_rows}),
                }
                continue
            sc = score_rows(rep_rows)
            by_rep[str(rep)] = sc
            rep_f1s.append(sc["f1"])
        complete = [rep for rep in repeats if "tp" in by_rep.get(str(rep), {})]
        headline = (by_rep[str(complete[0])] if complete
                    else {"missing": sorted(expected_variants)})
        mean_fields = (
            "tp", "fp", "fn", "tn", "definite_tp", "definite_fp",
            "definite_fn", "definite_tn", "abstain", "abstain_vuln",
            "abstain_safe", "precision", "recall", "f1", "precision_ai",
            "recall_ai", "f1_ai", "mcc", "mcc_ai", "balanced_accuracy_ai",
            "specificity_ai", "coverage", "abstention_rate")
        mean = {}
        if complete:
            for field in mean_fields:
                vals = [by_rep[str(rep)][field] for rep in complete
                        if field in by_rep[str(rep)]]
                if vals:
                    mean[field] = round(sum(vals) / len(vals), 4)
            mean["n"] = by_rep[str(complete[0])].get("n")
            mean["repeats"] = len(complete)
        # Verdict/status flip counts across complete repeats.
        flips = {}
        if len(complete) > 1:
            status_by_variant: dict[str, list[str]] = defaultdict(list)
            for rep in complete:
                for row in rows:
                    if int(row.get("repeat", 1)) != rep:
                        continue
                    v = row.get("verdict", "")
                    status = v if v in ("vulnerable", "safe") else "abstain"
                    status_by_variant[row["variant"]].append(status)
            changed = [vid for vid, sts in status_by_variant.items()
                       if len(set(sts)) > 1]
            pos_changed = [vid for vid, sts in status_by_variant.items()
                           if ("vulnerable" in sts and
                               any(st != "vulnerable" for st in sts))]
            flips = {
                "variants": len(status_by_variant),
                "verdict_flips": len(changed),
                "verdict_flip_rate": round(
                    len(changed) / len(status_by_variant), 4)
                if status_by_variant else 0.0,
                "positive_flips": len(pos_changed),
            }
        out["methods"][method] = {
            "repeats": repeats,
            "headline_repeat": complete[0] if complete else repeats[0],
            "headline": headline,
            "mean_f1": round(sum(rep_f1s) / len(rep_f1s), 4) if rep_f1s else None,
            "mean": mean,
            "flips": flips,
            "all_repeats": by_rep,
            "calls": sum(int(r.get("calls") or 0) for r in rows),
            "tokens_in": sum(int(r.get("tokens_in") or 0) for r in rows),
            "tokens_out": sum(int(r.get("tokens_out") or 0) for r in rows),
            "reasoning_tokens": sum(int(r.get("reasoning_tokens") or 0) for r in rows),
            "seconds_sum": round(sum(float(r.get("seconds") or 0) for r in rows), 1),
            "providers_used": dict(sorted(Counter(
                f"{r.get('provider') or 'unknown'}/{r.get('model_used') or 'unknown'}"
                for r in rows).items())),
            "missing_provider_rows": sum(
                1 for r in rows if not r.get("provider")),
            "usage_unreported_rows": sum(
                1 for r in rows if r.get("provider") == "opencode"),
            "direct_api_rows": sum(
                1 for r in rows if r.get("provider") in
                ("deepseek", "openrouter", "openai-compatible")),
            "context_files": sorted({f for r in rows for f in r.get("context_files", [])}),
        }
    residual = {}
    for method in METHODS:
        seen = {(int(r.get("repeat", 1)), r["variant"])
                for r in ok if r["method"] == method}
        repeats_for = {int(r.get("repeat", 1)) for r in ok if r["method"] == method}
        missing = []
        for rep in sorted(repeats_for):
            for variant in sorted(expected_variants):
                if (rep, variant) not in seen:
                    missing.append(f"r{rep}:{variant}")
        if missing:
            residual[method] = missing
    out["residual_errors"] = residual
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    SUMMARY_JSON.write_text(json.dumps(out, indent=2), encoding="utf-8")
    lines = ["# D4 multi-file held-out results", "",
             f"raw_rows={out['raw_rows']} successful_rows={out['successful_rows']} "
             f"error_attempts={out['error_attempts']} residual_errors={len(residual)}",
             f"variants={len(expected_variants)}", ""]
    for method, data in out["methods"].items():
        h = data["headline"]
        lines.append(f"## {method}")
        if "tp" not in h:
            lines += [f"- INCOMPLETE: {h}", ""]
        else:
            lines += [
                f"- repeat {data['headline_repeat']}: TP={h['tp']} FP={h['fp']} "
                f"FN={h['fn']} TN={h['tn']} abstain={h['abstain']} "
                f"parse_error={h['parse_error']}",
                f"- P={h['precision']} R={h['recall']} F1={h['f1']} MCC={h['mcc']} "
                f"F1_ai={h.get('f1_ai')} coverage={h['coverage']} "
                f"abstention={h['abstention_rate']}",
                f"- selective definite: {h['selective_definite']}",
            ]
            if data.get("mean"):
                m = data["mean"]
                lines.append(
                    f"- mean over {m.get('repeats', len(data['repeats']))} repeats: "
                    f"definite TP/FP/FN/TN={m.get('definite_tp')}/{m.get('definite_fp')}/"
                    f"{m.get('definite_fn')}/{m.get('definite_tn')} "
                    f"abstain V/S={m.get('abstain_vuln')}/{m.get('abstain_safe')} "
                    f"F1={m.get('f1')} F1_ai={m.get('f1_ai')} "
                    f"MCC_ai={m.get('mcc_ai')} coverage={m.get('coverage')}")
            if data.get("flips"):
                lines.append(f"- flips: {data['flips']}")
            lines += [
                f"- calls={data['calls']} tokens_in={data['tokens_in']} "
                f"tokens_out={data['tokens_out']} reasoning_tokens={data['reasoning_tokens']} "
                f"seconds_sum={data['seconds_sum']}",
                f"- providers: {data.get('providers_used', {})} "
                f"(usage-unreported rows: {data.get('usage_unreported_rows', 0)})",
                f"- context files: {data['context_files']}",
                "",
            ]
    if errors:
        lines += ["## Error attempts (resolved targets may appear here)",
                  json.dumps(out["errors"], indent=2), ""]
    if residual:
        lines += ["## Residual errors", json.dumps(residual, indent=2), ""]
    SUMMARY_MD.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps({
        m: ({"f1": d["headline"]["f1"],
             "tp": d["headline"]["tp"], "fp": d["headline"]["fp"],
             "fn": d["headline"]["fn"], "tn": d["headline"]["tn"],
             "abstain": d["headline"]["abstain"]}
            if "tp" in d["headline"] else {"incomplete": d["headline"]})
        for m, d in out["methods"].items()
    }, indent=2))
    print("error_attempts:", len(errors), "residual_errors:", len(residual),
          "wrote", SUMMARY_JSON)
    return out


def dry_context() -> int:
    corpus = Corpus(D4_TRUTH)
    rows = load_rows()
    print(f"inventory rows: {len(rows)} variants")
    for app, app_spec in sorted(corpus.apps.items()):
        ctx = helper_context(app_spec.file)
        print(f"{app}: route={app_spec.file} -> helpers={len(ctx)}")
        for item in ctx:
            path = REPO / item["path"]
            lines = path.read_text(encoding="utf-8").splitlines()
            print(f"  {item['path']} ({len(lines)} lines) label={item['label']!r}")
    for row in rows:
        print(f"  {row['variant']} {row['label']:<10} {row['file']}:{row['line']}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--only", default=",".join(METHODS))
    parser.add_argument("--provider", default="deepseek")
    parser.add_argument("--model", default=None)
    parser.add_argument("--temperature", type=float, default=0.0)
    parser.add_argument("--workers", type=int, default=3)
    parser.add_argument("--repeats", default="1")
    parser.add_argument("--dry-context", action="store_true")
    parser.add_argument("--summarize-only", action="store_true")
    args = parser.parse_args()
    if args.dry_context:
        return dry_context()
    if args.summarize_only:
        summarize()
        return 0
    methods = tuple(m.strip() for m in args.only.split(",") if m.strip())
    unknown = [m for m in methods if m not in METHODS]
    if unknown:
        raise SystemExit(f"unknown methods: {unknown}")
    print("env:", env_mod.describe(env_mod.load()), flush=True)
    global _HEADERS
    _HEADERS = load_browser_headers()
    print("browser headers:", ", ".join(sorted(_HEADERS)), flush=True)
    rows = load_rows()
    repeats = [int(x) for x in args.repeats.split(",") if x.strip()]
    tasks = []
    for repeat in repeats:
        for method in methods:
            for row in rows:
                target = (row["variant"] if method in
                          ("whole_file_generic", "whole_file_with_context")
                          else f"{row['file']}:{row['line']}")
                tasks.append((method, repeat, target, row))
    done = set()
    if RAW_JSONL.exists():
        for line in RAW_JSONL.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not rec.get("error"):
                done.add(f"{rec['method']}|{int(rec['repeat'])}|{rec['target']}")
    pending = [t for t in tasks if f"{t[0]}|{t[1]}|{t[2]}" not in done]
    print(f"rows={len(rows)} tasks={len(tasks)} done={len(tasks)-len(pending)} "
          f"pending={len(pending)}", flush=True)
    if not pending:
        summarize()
        return 0
    D4_RESULTS.mkdir(parents=True, exist_ok=True)
    META_JSON.parent.mkdir(parents=True, exist_ok=True)
    META_JSON.write_text(json.dumps({
        "provider": args.provider, "model": args.model or "provider-default",
        "temperature": args.temperature, "reasoning_effort": "high",
        "cache_enabled": False, "comments_stripped": True,
        "methods": list(methods), "repeats": repeats,
        "variant_count": len(rows),
        "labels": {
            "vulnerable": sum(1 for r in rows if r["label"] == "vulnerable"),
            "safe": sum(1 for r in rows if r["label"] == "safe"),
        },
        "browser_headers_used": sorted(_HEADERS),
        "context_policy": (
            "guard_with_context attaches every sibling module imported by the "
            "route file as a full comment-stripped context block; helper names "
            "and route names are neutral."
        ),
    }, indent=2), encoding="utf-8")
    lock = threading.Lock()
    errors = 0
    finished = 0
    started = time.time()
    with RAW_JSONL.open("a", encoding="utf-8") as handle, \
            ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = {}
        for method, repeat, target, row in pending:
            if method == "whole_file_generic":
                fut = pool.submit(run_whole, row, repeat, args.provider,
                                  args.model, args.temperature)
            elif method == "whole_file_with_context":
                fut = pool.submit(run_whole_with_context, row, repeat,
                                  args.provider, args.model, args.temperature)
            else:
                fut = pool.submit(run_guard, row, repeat,
                                  method == "guard_with_context",
                                  args.provider, args.model, args.temperature)
            futures[fut] = (method, repeat, target)
        for future in as_completed(futures):
            method, repeat, target = futures[future]
            try:
                rec = future.result()
            except Exception as exc:  # noqa: BLE001
                rec = {"method": method, "repeat": repeat, "target": target,
                       "error": f"worker exception: {exc}"}
            if rec.get("error"):
                errors += 1
            with lock:
                handle.write(json.dumps(rec) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            finished += 1
            print(f"[{finished}/{len(pending)}] {method} r{repeat} {target} "
                  f"-> {rec.get('verdict', 'ERROR')} "
                  f"sec={rec.get('seconds', 0)} "
                  f"elapsed={round(time.time()-started, 1)}", flush=True)
    print(f"done={finished} errors={errors} elapsed={round(time.time()-started, 1)}",
          flush=True)
    summarize()
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
