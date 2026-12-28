#!/usr/bin/env python3
"""Build the sensitivity-supplement.zip companion to the replication package.

The supplement contains the post-hoc sensitivity analyses used for Table 18,
the aggregate counts for the counts-only check, reference outputs, and the
standalone verifier.  The base replication package is not modified.
"""
from __future__ import annotations

import argparse
import hashlib
import shutil
import sys
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SUPP_SRC = REPO / "sensitivity"
TABLE = REPO / "tables" / "sensitivity_omissions.tex"
DEFAULT_PACKAGE = REPO / "results" / "replication-package"
DEFAULT_ZIP = REPO / "results" / "sensitivity-supplement.zip"

sys.path.insert(0, str(SUPP_SRC))
import sensitivity as sens  # noqa: E402


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


README = """# SSReFuse sensitivity supplement (anonymous)

Companion to `ssrefuse-replication-package.tar.gz` for the post-hoc analyses
reported in Table 18 (`sensitivity_omissions.tex`).  No network or API key is
needed.

## Contents

- `verify_sensitivity.py` - verifier with `--package` and `--counts-only` modes.
- `sensitivity.py` - implementation of the omission computations.
- `counts.csv` - aggregate counts used by `--counts-only` (900 rows:
  comparison x axis x subset x method x repeat; six counts sum to the remaining
  variant count in that cell).
- `reference/counts.csv`, `reference/folds.csv`, `reference/summary.csv`,
  `reference/sensitivity_omissions.tex` - byte-for-byte reference outputs.
  `folds.csv` has 318 rows (159 subsets x 2 metrics: F1 and F1_ai);
  `summary.csv` has 50 rows (25 comparison/axis combinations x 2 metrics).

## Full verification from the base package

```sh
python3 -I sensitivity/verify_sensitivity.py \
  --package /path/to/replication-package --output recomputed
```

Exit 0 requires four `MATCH` lines and `SENSITIVITY PASSED FROM PACKAGE`.
The base package supplies six CSVs under `results/` and
`analysis/template_map.json`; the verifier does not read the reference files as
inputs.

## Counts-only check

```sh
python3 -I sensitivity/verify_sensitivity.py --counts-only --output reduced
```

Prints `COUNTS-ONLY CHECK PASSED`.  This mode checks the arithmetic from
aggregate counts only; it does not re-check sample selection or grouping from
individual observations.

## Definitions

- D1 uses `repeatability.csv` filtered to `covered=true` (66 paired variants);
  D2 uses the 36 frozen cases; D4 uses `d4_repeat_status.csv` (18 variants);
  D5-Q/D5-DS use the 24-variant Qwen/DeepSeek CSVs; matched controls
  (D1-M, D2-M, D4-M-W) use `dataflow_slice_variant_status.csv`.
- A minus B: D1/D1-M/D2/D2-M/D5-Q/D5-DS compare whole-file generic against
  guard-aware/local-slice guard; D4-W compares whole-file+helpers against
  route-only whole-file; D4-G compares guard-aware+helpers against guard-aware
  without imports; D5-Q is Qwen and D5-DS is DeepSeek.
- F1 treats unresolved verdicts on positive labels as false negatives; F1_ai
  counts unresolved verdicts on positive and negative labels as errors.  Each
  repeat is scored separately and repeat scores are averaged before subtracting
  arms; counts are never pooled across repeats.
- Template groups come from `analysis/template_map.json`: D1 uses sorted unique
  (guard tags, flow, label) triples (27 on the paired set); D2/D2-M/D4/D4-G use
  the sorted route-ID ordinal (12/6).  D5 has no template map and uses
  application/repeat axes only.
"""


def build(package: Path, stage: Path, zip_path: Path) -> Path:
    inputs = sens.resolve_package_inputs(package)
    result = sens.run_from_inputs(inputs)
    if result["counts_rows"] != 900 or result["folds_rows"] != 318 or result["summary_rows"] != 50:
        raise SystemExit(
            f"unexpected row counts: counts={result['counts_rows']} "
            f"folds={result['folds_rows']} summary={result['summary_rows']}"
        )
    if result["sensitivity_omissions.tex"] != TABLE.read_bytes():
        raise SystemExit("generated Table 18 differs from tables/sensitivity_omissions.tex")

    if stage.exists():
        shutil.rmtree(stage)
    supp = stage / "sensitivity"
    ref = supp / "reference"
    ref.mkdir(parents=True)

    for name in ("sensitivity.py", "verify_sensitivity.py"):
        shutil.copy2(SUPP_SRC / name, supp / name)
    (supp / "counts.csv").write_bytes(result["counts.csv"])
    (supp / "README.md").write_text(README, encoding="utf-8", newline="\n")
    for name in ("counts.csv", "folds.csv", "summary.csv",
                 "sensitivity_omissions.tex"):
        (ref / name).write_bytes(result[name])

    zip_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(p for p in stage.rglob("*") if p.is_file()):
            arc = str(path.relative_to(stage)).replace("\\", "/")
            zf.write(path, arcname=arc)
    digest = _sha(zip_path)
    zip_path.with_suffix(zip_path.suffix + ".sha256").write_text(
        f"{digest}  {zip_path.name}\n", encoding="utf-8", newline="\n"
    )
    return zip_path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--package", default=str(DEFAULT_PACKAGE))
    parser.add_argument("--stage", default=str(REPO / "results" / "sensitivity-supplement"))
    parser.add_argument("--zip", default=str(DEFAULT_ZIP))
    args = parser.parse_args()
    out = build(Path(args.package), Path(args.stage), Path(args.zip))
    print(f"wrote {out}\nsha256 {_sha(out)}  {out.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
