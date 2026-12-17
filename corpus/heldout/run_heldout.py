#!/usr/bin/env python3
"""Held-out E3 benchmark runner (D2 controlled apps).

This script is intentionally separate from the D1 pipeline so running it never
touches results/ or the scored corpus. It supports:

  validate  validate corpus/heldout/d2/ground-truth.yaml against source markers
  probe     run the dynamic prober inside the hermetic sandbox and summarize
            measured labels against the declared labels
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from ssrefuse.corpus import Corpus  # noqa: E402
from ssrefuse.harness.payloads import FAMILY_BY_ID  # noqa: E402

D2_TRUTH = REPO / "corpus" / "heldout" / "d2" / "ground-truth.yaml"
D2_DIR = REPO / "corpus" / "heldout" / "d2"
D2_RESULTS = REPO / "results" / "heldout" / "d2"
PROBE_JSON = D2_RESULTS / "probe.json"
STATIC_JSON = D2_RESULTS / "static-runs.json"
UPSTREAM_JSON = D2_RESULTS / "semgrep-upstream-results.json"
WF_SYSTEM = ("You are a security reviewer. You answer only with a single JSON "
             "object matching the requested schema, with no prose outside it.")


def _relative(path: str) -> str:
    text = str(path)
    for prefix in ("/work/", str(REPO) + "/", str(REPO) + "\\"):
        if text.startswith(prefix):
            return text[len(prefix):].replace("\\", "/")
    return text.replace("\\", "/")


def load_d2() -> Corpus:
    return Corpus(D2_TRUTH)


def cmd_validate(_args) -> int:
    corpus = load_d2()
    report = corpus.validate(set(FAMILY_BY_ID))
    print(report.render())
    print("counts:", corpus.counts())
    return 1 if report.problems else 0


def _attack_bypasses(corpus: Corpus, payload: dict) -> dict[str, list[str]]:
    families = {fam.id: fam for fam in FAMILY_BY_ID.values()}
    by_variant: dict[str, list[str]] = {v.id: [] for v in corpus.variants}
    for run in payload.get("runs", []):
        for outcome in run.get("outcomes", []):
            vid = outcome["variant"]
            fam = families.get(outcome["family"])
            if fam is None or fam.instrument or outcome["family"] == "B00_benign_allowed":
                continue
            if outcome["verdict"] in ("reached_internal", "oob_confirmed"):
                by_variant.setdefault(vid, []).append(
                    f"{outcome['family']}:{outcome['payload'][:80]}")
    return by_variant


def cmd_probe(args) -> int:
    from ssrefuse.harness.sandbox import run_in_sandbox

    D2_RESULTS.mkdir(parents=True, exist_ok=True)
    plan = {
        "job": "probe",
        "python": args.python or sys.executable,
        "ground_truth": str(D2_TRUTH),
        "result_path": str(PROBE_JSON),
    }
    if args.apps:
        plan["apps"] = args.apps
    print("running sandbox probe for held-out D2...")
    result = run_in_sandbox(plan, D2_RESULTS / "probe", timeout=args.timeout)
    if not result.get("ok"):
        print("probe failed:", result.get("error"), file=sys.stderr)
        print(result.get("traceback", "")[-3000:], file=sys.stderr)
        return 1
    corpus = load_d2()
    bypasses = _attack_bypasses(corpus, result)
    mismatches = []
    print("\napp / lab identity")
    for run in result.get("runs", []):
        lab = run["lab"]
        control = run.get("self_admin_control", {})
        print(f"  {run['app']}: ready={lab.get('ready_line')!r} "
              f"port_owner={lab.get('port_owner_pid')} "
              f"self_admin_control_ok={control.get('ok')}")
        for outcome in run.get("outcomes", []):
            pass
    print("\nvariant  label       measured  bypass_families")
    for variant in corpus.variants:
        hits = bypasses.get(variant.id, [])
        measured = "vulnerable" if hits else "safe"
        mark = "" if measured == variant.label else "  <-- MISMATCH"
        if mark:
            mismatches.append((variant.id, variant.label, measured))
        fams = sorted({item.split(":", 1)[0] for item in hits})
        print(f"{variant.id:<10} {variant.label:<11} {measured:<9} "
              f"{','.join(fams) if fams else '-'}{mark}")
    print(f"\ncounts: declared_vulnerable="
          f"{sum(1 for v in corpus.variants if v.label == 'vulnerable')} "
          f"declared_safe={sum(1 for v in corpus.variants if v.label == 'safe')} "
          f"label_mismatches={len(mismatches)}")
    print(f"wrote {PROBE_JSON}")
    if mismatches:
        print("REFUSING: declared labels do not match the dynamic measurement",
              file=sys.stderr)
        return 1
    return 0


def cmd_static(_args) -> int:
    from ssrefuse.detectors.semgrep_runner import run_all

    D2_RESULTS.mkdir(parents=True, exist_ok=True)
    runs = run_all(targets=[Path("corpus/heldout/d2")])
    payload = []
    for run in runs:
        data = run.as_dict()
        for candidate in data.get("candidates", []):
            candidate["file"] = _relative(candidate["file"])
        payload.append(data)
        print(f"{run.detector:12} status={run.status()} "
              f"controls={run.control_by_file} candidates={len(run.candidates)}")
    STATIC_JSON.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"wrote {STATIC_JSON} ({len(payload)} detector runs)")
    return 0


def cmd_upstream(args) -> int:
    sys.path.insert(0, str(REPO / "corpus" / "baselines"))
    from semgrep_official import RULE_FILES, _rule_test, _run_semgrep

    corpus = load_d2()
    rules_dir = Path(args.rules)
    if not rules_dir.exists():
        raise SystemExit(f"rules checkout not found: {rules_dir}")
    binary = args.semgrep
    commit = subprocess.run(["git", "-C", str(rules_dir), "rev-parse", "HEAD"],
                            capture_output=True, text=True).stdout.strip()
    rule_paths = [rules_dir / rule for rule in RULE_FILES
                  if (rules_dir / rule).exists()]
    missing = [rule for rule in RULE_FILES if not (rules_dir / rule).exists()]
    targets = sorted({REPO / app.file for app in corpus.apps.values()})
    data = _run_semgrep(binary, rule_paths, targets)
    controls = _rule_test(binary, rules_dir)
    findings = []
    flagged: set[str] = set()
    unattributed = []
    for result in data.get("results", []):
        rel = _relative(result["path"])
        line = result["start"]["line"]
        check = result["check_id"].split(".")[-1]
        owners = corpus.attribute_all(rel, line)
        entry = {"path": rel, "line": line, "rule": check,
                 "variants": [v.id for v in owners]}
        findings.append(entry)
        if not owners:
            unattributed.append(entry)
        for owner in owners:
            flagged.add(owner.id)
    vulnerable = {v.id for v in corpus.variants if v.label == "vulnerable"}
    safe = {v.id for v in corpus.variants if v.label == "safe"}
    tp = len(flagged & vulnerable)
    fp = len(flagged & safe)
    fn = len(vulnerable - flagged)
    tn = len(safe - flagged)
    payload = {
        "baseline": "upstream semgrep/semgrep-rules SSRF rules on D2",
        "rules_commit": commit,
        "missing_rule_files": missing,
        "rule_controls": controls,
        "semgrep_exit": data.get("_exit"),
        "semgrep_errors": data.get("errors", []),
        "findings": len(findings),
        "finding_rows": findings,
        "unattributed": unattributed,
        "flagged_variants": sorted(flagged),
        "scores": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
    }
    D2_RESULTS.mkdir(parents=True, exist_ok=True)
    UPSTREAM_JSON.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"upstream findings={len(findings)} flagged={len(flagged)} "
          f"unattributed={len(unattributed)}")
    print(f"TP={tp} FP={fp} FN={fn} TN={tn}")
    print("controls:", {k: v.get("status") for k, v in controls.items()})
    print(f"wrote {UPSTREAM_JSON}")
    return 0


def _load_static_runs() -> dict:
    from ssrefuse.detectors.base import Candidate, DetectorRun

    raw_runs = json.loads(STATIC_JSON.read_text(encoding="utf-8"))
    runs = {}
    for raw in raw_runs:
        run = DetectorRun(detector=raw["detector"], config=raw["config"],
                          control_by_file=raw.get("control_by_file", {}),
                          errors=raw.get("errors", []),
                          duration_s=raw.get("duration_s", 0.0),
                          scanned_files=raw.get("scanned_files", 0))
        run.candidates = [Candidate(**item) for item in raw.get("candidates", [])]
        runs[run.detector] = run
    return runs


def _inventory_rows(corpus: Corpus) -> list[dict]:
    runs = _load_static_runs()
    inventory = runs.get("inventory")
    if inventory is None or not inventory.usable:
        raise SystemExit("inventory run missing or unusable; run `static` first")
    rows = []
    seen: set[tuple[str, int]] = set()
    for cand in inventory.candidates:
        key = (cand.file, cand.line)
        if key in seen:
            continue
        seen.add(key)
        owners = corpus.attribute_all(cand.file, cand.line)
        for variant in owners:
            rows.append({
                "file": cand.file,
                "line": cand.line,
                "variant": variant.id,
                "label": variant.label,
                "lang": variant.lang,
                "app": variant.app,
                "framework": corpus.apps[variant.app].framework,
                "guards": variant.guards,
            })
    return rows


def _unique_rows(rows: list[dict]) -> list[dict]:
    by_variant = {}
    for row in rows:
        by_variant.setdefault(row["variant"], row)
    return sorted(by_variant.values(), key=lambda row: row["variant"])


def _strip_source(path: Path, text: str) -> list[str]:
    from ssrefuse import slicing, slicing_js, slicing_php

    suffix = path.suffix
    if suffix in (".py", ".pyi"):
        return slicing.strip_annotations(text)[0]
    if suffix in (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts"):
        return slicing_js.strip_annotations(text)[0]
    if suffix in (".php", ".phtml"):
        return slicing_php.strip_annotations(text)[0]
    return text.splitlines()


def _whole_file_prompt(row: dict, lines: list[str]) -> str:
    numbered = "\n".join(
        ("*" if number == row["line"] else " ") + f"{number:5d}  {line}"
        for number, line in enumerate(lines, 1))
    return "\n".join([
        "## Task",
        "",
        "The file below is a web application. A static detector flagged the line",
        "marked with `*`. Decide whether the flagged location is an exploitable",
        "server-side request forgery: a request-controlled value reaches an",
        "outbound request in a way that can reach an internal or arbitrary host.",
        "Judge the guard from the code; do not assume it is effective.",
        "",
        f"File: {Path(row['file']).name}",
        f"Language: {row['lang']}",
        f"Flagged line: {row['line']}",
        "",
        f"```{row['lang']}",
        numbered,
        "```",
        "",
        "## Output",
        "",
        'Return one JSON object: {"verdict": "vulnerable" | "safe" | '
        '"needs_dynamic_test", "confidence": number, "reasoning": string}',
    ])


def _parse_answer(text: str) -> dict:
    import re

    try:
        answer = json.loads(text)
    except json.JSONDecodeError:
        match = re.search(r"\{.*\}", text, re.DOTALL)
        if not match:
            return {"verdict": "parse_error", "confidence": 0.0,
                    "reasoning": text[:300]}
        try:
            answer = json.loads(match.group(0))
        except json.JSONDecodeError:
            return {"verdict": "parse_error", "confidence": 0.0,
                    "reasoning": text[:300]}
    verdict = str(answer.get("verdict", "")).strip()
    if verdict not in ("vulnerable", "safe", "needs_dynamic_test"):
        verdict = "parse_error"
    return {"verdict": verdict,
            "confidence": answer.get("confidence", 0.0),
            "reasoning": str(answer.get("reasoning", ""))[:1200]}


def _scores(rows: list[dict], verdicts: dict[str, str]) -> dict:
    tp = fp = fn = tn = 0
    for row in rows:
        flagged = verdicts.get(row["variant"]) == "vulnerable"
        if row["label"] == "vulnerable":
            tp += int(flagged)
            fn += int(not flagged)
        else:
            fp += int(flagged)
            tn += int(not flagged)
    precision = tp / (tp + fp) if (tp + fp) else None
    recall = tp / (tp + fn) if (tp + fn) else None
    f1 = (2 * precision * recall / (precision + recall)
          if precision and recall else None)
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": precision, "recall": recall, "f1": f1}


def cmd_llm(args) -> int:
    from ssrefuse.detectors.base import Candidate
    from ssrefuse.detectors.llm_judge import LLMJudge
    from ssrefuse.llm.cache import ResponseCache
    from ssrefuse.llm.client import LLMClient

    corpus = load_d2()
    rows = _inventory_rows(corpus)
    unique = _unique_rows(rows)
    print(f"D2 inventory candidate locations -> {len(unique)} unique variants")
    if args.only in ("whole", "both"):
        client = LLMClient(provider=args.provider, model=args.model,
                           temperature=args.temperature,
                           reasoning_effort=args.effort,
                           cache=ResponseCache(enabled=False))
        client.check_ready()
        started = time.time()
        results = []
        verdicts = {}
        out_path = D2_RESULTS / "whole-file-results.json"
        for index, row in enumerate(unique, start=1):
            path = REPO / row["file"]
            lines = _strip_source(path, path.read_text(encoding="utf-8"))
            prompt = _whole_file_prompt(row, lines)
            completion = client.complete(prompt, system=WF_SYSTEM)
            answer = _parse_answer(completion.text)
            verdicts[row["variant"]] = answer["verdict"]
            results.append({**row, **answer,
                            "cached": completion.cached,
                            "reasoning_tokens": completion.reasoning_tokens,
                            "rounds": 1,
                            "prompt_chars": len(prompt)})
            print(f"[whole {index}/{len(unique)}] {row['variant']:<10} "
                  f"{row['label']:<10} {answer['verdict']:<18} "
                  f"tokens={completion.reasoning_tokens}", flush=True)
            payload = {
                "baseline": "whole-file single-shot generic LLM on D2 (no cache)",
                "model": client.model,
                "effort": client.reasoning_effort,
                "sample": {
                    "size": len(unique),
                    "ids": [r["variant"] for r in unique],
                    "labels": {
                        "vulnerable": sum(1 for r in unique if r["label"] == "vulnerable"),
                        "safe": sum(1 for r in unique if r["label"] == "safe"),
                    },
                },
                "whole_file": {
                    "scores": _scores(unique, verdicts),
                    "verdicts": verdicts,
                    "results": results,
                },
                "cost": {
                    "calls": client.calls,
                    "reasoning_tokens": client.reasoning_tokens,
                    "seconds": round(time.time() - started, 1),
                    "cache": {"hits": 0, "misses": len(results), "enabled": False},
                },
                "client": client.describe(),
            }
            out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print("whole-file scores:", payload["whole_file"]["scores"])
        print("whole-file cost:", payload["cost"])
        print(f"wrote {out_path}")

    if args.only in ("guard", "both"):
        client = LLMClient(provider=args.provider, model=args.model,
                           temperature=args.temperature,
                           reasoning_effort=args.effort,
                           cache=ResponseCache(enabled=False))
        client.check_ready()
        judge = LLMJudge(client, max_rounds=2, strip_comments=True)
        candidates = [
            Candidate(detector="inventory", rule_id="d2-inventory",
                      file=row["file"], line=row["line"])
            for row in rows
        ]
        started = time.time()
        seen: set[tuple[str, int]] = set()
        judgements = []
        out_path = D2_RESULTS / "llm-judgements.json"
        unique_locations = []
        for cand in sorted(candidates, key=lambda c: (c.file, c.line)):
            key = (cand.file, cand.line)
            if key in seen:
                continue
            seen.add(key)
            unique_locations.append(cand)
        for index, cand in enumerate(unique_locations, start=1):
            hint = {"lang": "python", "framework": "flask"}
            variant = corpus.attribute(cand.file, cand.line)
            if variant is not None:
                hint["lang"] = variant.lang
                hint["framework"] = corpus.apps[variant.app].framework
            judgement = judge.judge_location(cand.file, cand.line,
                                             cand.detector, hint)
            judgements.append(judgement)
            print(f"[guard {index}/{len(unique_locations)}] "
                  f"{cand.file}:{cand.line} {judgement.verdict:<18} "
                  f"rounds={judgement.rounds} "
                  f"tokens={judgement.reasoning_tokens}", flush=True)
            payload = {
                "client": client.describe(),
                "thinking_control": client.describe()["thinking_control"],
                "candidates_from": "inventory",
                "candidates_judged": len(judgements),
                "candidates_available": len(unique_locations),
                "is_sample": False,
                "duration_s": round(time.time() - started, 1),
                "max_rounds": 2,
                "reasoning_effort": args.effort,
                "comments_stripped": True,
                "judgements": [j.as_dict() for j in judgements],
            }
            out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"guard-aware judged {len(judgements)} locations; "
              f"calls={client.calls}; tokens={client.reasoning_tokens}; "
              f"seconds={round(time.time() - started, 1)}")
        print(f"wrote {out_path}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    p_validate = sub.add_parser("validate")
    p_validate.set_defaults(func=cmd_validate)
    p_probe = sub.add_parser("probe")
    p_probe.add_argument("--python", default=None)
    p_probe.add_argument("--apps", nargs="*", default=None)
    p_probe.add_argument("--timeout", type=float, default=900.0)
    p_probe.set_defaults(func=cmd_probe)
    p_static = sub.add_parser("static")
    p_static.set_defaults(func=cmd_static)
    p_upstream = sub.add_parser("upstream")
    p_upstream.add_argument("--rules", default="/tmp/semgrep-rules")
    p_upstream.add_argument("--semgrep", default="semgrep")
    p_upstream.set_defaults(func=cmd_upstream)
    p_llm = sub.add_parser("llm")
    p_llm.add_argument("--only", choices=("whole", "guard", "both"), default="both")
    p_llm.add_argument("--provider", default="deepseek")
    p_llm.add_argument("--model", default=None)
    p_llm.add_argument("--effort", default="high")
    p_llm.add_argument("--temperature", type=float, default=0.0)
    p_llm.set_defaults(func=cmd_llm)
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
