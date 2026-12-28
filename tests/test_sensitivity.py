from pathlib import Path
import sys

import pytest

REPO = Path(__file__).resolve().parents[1]
PKG = REPO / "results" / "replication-package"


def _sens():
    if not PKG.exists():
        pytest.skip("local replication package not built")
    sys.path.insert(0, str(REPO / "sensitivity"))
    import sensitivity  # noqa: F401
    return sensitivity


def test_sensitivity_outputs_match_paper_table_and_guide_values():
    sens = _sens()
    inputs = sens.resolve_package_inputs(PKG)
    result = sens.run_from_inputs(inputs)
    assert result["counts_rows"] == 900
    assert result["folds_rows"] == 318
    assert result["summary_rows"] == 50
    assert result["sensitivity_omissions.tex"] == (
        REPO / "tables" / "sensitivity_omissions.tex"
    ).read_bytes()

    by_key = {
        (r["comparison"], r["axis"], r["metric"]): r for r in result["summary"]
    }
    d2 = by_key[("D2", "template", "F1")]
    assert abs(d2["full_delta"] - 0.051845) < 1e-6
    assert abs(d2["min"] - (-0.008130081300813016)) < 1e-12
    assert d2["positive"] == 11 and d2["omissions"] == 12

    d2ai = by_key[("D2", "template", "F1_ai")]
    assert abs(d2ai["full_delta"] - 0.065392) < 1e-6
    assert abs(d2ai["min"] - 0.007374) < 1e-6
    assert d2ai["positive"] == 12 and d2ai["omissions"] == 12

    d4w = by_key[("D4-W", "template", "F1")]
    assert abs(d4w["min"] - 0.291641) < 1e-6
    assert d4w["positive"] == 6 and d4w["omissions"] == 6
    d4g = by_key[("D4-G", "template", "F1")]
    assert abs(d4g["min"] - 0.298319) < 1e-6

    d5q = by_key[("D5-Q", "repeat", "F1")]
    assert abs(d5q["full_delta"] - 0.010753) < 1e-6
    assert abs(d5q["min"] - (-0.0011123470522802492)) < 1e-12
    assert d5q["positive"] == 2 and d5q["omissions"] == 3

    # Application omissions match the guide's ranges.
    d1a = by_key[("D1", "application", "F1")]
    d2a = by_key[("D2", "application", "F1")]
    assert abs(d1a["min"] - 0.063655) < 1e-5
    assert abs(d1a["max"] - 0.097326) < 1e-5
    assert abs(d2a["min"] - 0.044444) < 1e-5
    assert abs(d2a["max"] - 0.066667) < 1e-5
    for row in result["summary"]:
        assert row["positive"] + row["zero"] + row["negative"] == row["omissions"]


def test_counts_roundtrip_matches_direct_computation():
    sens = _sens()
    inputs = sens.resolve_package_inputs(PKG)
    result = sens.run_from_inputs(inputs)
    import csv
    import io
    rows = list(csv.DictReader(io.StringIO(result["counts.csv"].decode("utf-8"))))
    for row in rows:
        for field in ("n_variants", "TP", "FP", "FN", "TN", "Upos", "Uneg"):
            row[field] = int(row[field])
    again = sens.derive_from_counts_rows(rows)
    for name in ("counts.csv", "folds.csv", "summary.csv",
                 "sensitivity_omissions.tex"):
        assert again[name] == result[name]
