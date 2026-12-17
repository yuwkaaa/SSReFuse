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
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from ssrefuse.corpus import Corpus  # noqa: E402
from ssrefuse.harness.payloads import FAMILY_BY_ID  # noqa: E402

D2_TRUTH = REPO / "corpus" / "heldout" / "d2" / "ground-truth.yaml"
D2_RESULTS = REPO / "results" / "heldout" / "d2"
PROBE_JSON = D2_RESULTS / "probe.json"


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
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
