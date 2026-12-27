#!/usr/bin/env python3
"""Held-out D5 independent single-file benchmark runner: validate and dynamic probe."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from ssrefuse.corpus import Corpus  # noqa: E402
from ssrefuse.harness.payloads import FAMILY_BY_ID  # noqa: E402

D5_TRUTH = REPO / "corpus" / "heldout" / "d5" / "ground-truth.yaml"
D5DIR = REPO / "corpus" / "heldout" / "d5"
D5_RESULTS = REPO / "results" / "heldout" / "d5"
PROBE_JSON = D5_RESULTS / "probe.json"
STATIC_JSON = D5_RESULTS / "static-runs.json"


def load_d5() -> Corpus:
    return Corpus(D5_TRUTH)


def cmd_validate(_args) -> int:
    corpus = load_d5()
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

    D5_RESULTS.mkdir(parents=True, exist_ok=True)
    plan = {
        "job": "probe",
        "python": args.python or sys.executable,
        "ground_truth": str(D5_TRUTH),
        "result_path": str(PROBE_JSON),
    }
    if args.apps:
        plan["apps"] = args.apps
    print("running sandbox probe for held-out D5 independent...")
    result = run_in_sandbox(plan, D5_RESULTS / "probe", timeout=args.timeout)
    if not result.get("ok"):
        print("probe failed:", result.get("error"), file=sys.stderr)
        print(result.get("traceback", "")[-3000:], file=sys.stderr)
        return 1
    corpus = load_d5()
    bypasses = _attack_bypasses(corpus, result)
    mismatches = []
    measured_apps = {run["app"] for run in result.get("runs", [])}
    measured_variants = [v for v in corpus.variants if v.app in measured_apps]
    skipped = [v.id for v in corpus.variants if v.app not in measured_apps]
    print("\napp / lab identity")
    for run in result.get("runs", []):
        lab = run["lab"]
        control = run.get("self_admin_control", {})
        print(f"  {run['app']}: ready={lab.get('ready_line')!r} "
              f"port_owner={lab.get('port_owner_pid')} "
              f"self_admin_control_ok={control.get('ok')}")
    print("\nvariant  label       measured  bypass_families")
    for variant in measured_variants:
        hits = bypasses.get(variant.id, [])
        measured = "vulnerable" if hits else "safe"
        mark = "" if measured == variant.label else "  <-- MISMATCH"
        if mark:
            mismatches.append((variant.id, variant.label, measured))
        fams = sorted({item.split(":", 1)[0] for item in hits})
        print(f"{variant.id:<10} {variant.label:<11} {measured:<9} "
              f"{','.join(fams) if fams else '-'}{mark}")
    print(f"\ncounts: declared_vulnerable="
          f"{sum(1 for v in measured_variants if v.label == 'vulnerable')} "
          f"declared_safe={sum(1 for v in measured_variants if v.label == 'safe')} "
          f"label_mismatches={len(mismatches)}"
          + (f" not_probed={len(skipped)}" if skipped else ""))
    print(f"wrote {PROBE_JSON}")
    if mismatches:
        print("REFUSING: declared labels do not match the dynamic measurement",
              file=sys.stderr)
        return 1
    return 0


def _relative(path: str) -> str:
    text = str(path)
    for prefix in ("/work/", str(REPO) + "/", str(REPO) + "\\"):
        if text.startswith(prefix):
            return text[len(prefix):].replace("\\", "/")
    return text.replace("\\", "/")


def cmd_static(_args) -> int:
    from ssrefuse.detectors.semgrep_runner import run_all

    D5_RESULTS.mkdir(parents=True, exist_ok=True)
    runs = run_all(targets=[Path("corpus/heldout/d5")])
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


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("validate")
    p = sub.add_parser("probe")
    p.add_argument("--python", default=None)
    p.add_argument("--apps", nargs="*", default=None)
    p.add_argument("--timeout", type=float, default=1800.0)
    sub.add_parser("static")
    args = parser.parse_args()
    if args.cmd == "validate":
        return cmd_validate(args)
    if args.cmd == "static":
        return cmd_static(args)
    return cmd_probe(args)


if __name__ == "__main__":
    raise SystemExit(main())
