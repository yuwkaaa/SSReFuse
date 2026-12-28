#!/usr/bin/env python3
"""Verify the post-hoc sensitivity supplement.

Two modes:

  verify_sensitivity.py --package <replication-package> --output <dir>
      Recompute counts, folds, summary, and Table 18 from the saved inputs in
      the base replication package, write the recomputed outputs to <dir>,
      and compare them byte-for-byte with the references in this supplement.

  verify_sensitivity.py --counts-only --output <dir>
      Recompute folds, summary, and Table 18 from the aggregate counts shipped
      in this supplement.  This checks the arithmetic from aggregate counts,
      not the selection/grouping from individual observations.
"""
from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import sensitivity as sens  # noqa: E402


def _write_outputs(out_dir: Path, result: dict, include_counts: bool) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    names = ["folds.csv", "summary.csv", "sensitivity_omissions.tex"]
    if include_counts:
        names.insert(0, "counts.csv")
    for name in names:
        (out_dir / name).write_bytes(result[name])


def _compare(out_dir: Path, reference_dir: Path, names: list) -> bool:
    all_ok = True
    for name in names:
        got = (out_dir / name).read_bytes()
        want_path = reference_dir / name
        if not want_path.exists():
            print(f"MISSING reference: sensitivity/reference/{name}")
            all_ok = False
            continue
        want = want_path.read_bytes()
        if got != want:
            print(f"MISMATCH: sensitivity/reference/{name} "
                  f"(got sha256={sens.sha256_hex(got)[:16]}, "
                  f"want sha256={sens.sha256_hex(want)[:16]})")
            all_ok = False
        else:
            print(f"MATCH {name} sha256={sens.sha256_hex(got)[:16]}")
    return all_ok


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--package", help="extracted replication-package directory")
    parser.add_argument("--counts-only", action="store_true",
                        help="recompute only from the packaged counts.csv")
    parser.add_argument("--output", required=True,
                        help="directory for recomputed outputs")
    args = parser.parse_args()

    if bool(args.package) == bool(args.counts_only):
        parser.error("use exactly one of --package or --counts-only")

    out_dir = Path(args.output)
    reference_dir = HERE / "reference"

    if args.package:
        package = Path(args.package)
        try:
            inputs = sens.resolve_package_inputs(package)
            result = sens.run_from_inputs(inputs)
        except Exception as exc:  # noqa: BLE001 - report clean failure
            print(f"SENSITIVITY FAILED: {exc}")
            return 1
        _write_outputs(out_dir, result, include_counts=True)
        print(f"rows: counts={result['counts_rows']} folds={result['folds_rows']} "
              f"summary={result['summary_rows']}")
        names = ["counts.csv", "folds.csv", "summary.csv",
                 "sensitivity_omissions.tex"]
        if _compare(out_dir, reference_dir, names):
            print("SENSITIVITY PASSED FROM PACKAGE")
            return 0
        print("SENSITIVITY FAILED FROM PACKAGE")
        return 1

    counts_path = HERE / "counts.csv"
    if not counts_path.exists():
        print(f"SENSITIVITY FAILED: missing {counts_path}")
        return 1
    try:
        result = sens.run_from_counts_csv(counts_path)
    except Exception as exc:  # noqa: BLE001
        print(f"COUNTS-ONLY CHECK FAILED: {exc}")
        return 1
    _write_outputs(out_dir, result, include_counts=False)
    shutil.copy2(counts_path, out_dir / "counts.csv")
    print(f"rows: counts={result['counts_rows']} folds={result['folds_rows']} "
          f"summary={result['summary_rows']}")
    names = ["counts.csv", "folds.csv", "summary.csv",
             "sensitivity_omissions.tex"]
    if _compare(out_dir, reference_dir, names):
        print("COUNTS-ONLY CHECK PASSED")
        return 0
    print("COUNTS-ONLY CHECK FAILED")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
