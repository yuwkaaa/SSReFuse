"""D3 patch-diff context headings must stay neutral (no answer labels)."""
from __future__ import annotations

import importlib.util
from pathlib import Path

PD = Path(__file__).resolve().parents[1] / "corpus" / "realworld" / "cve2026" / "patch_diff.py"


def test_context_labels_are_neutral_revision_relative_paths():
    spec = importlib.util.spec_from_file_location("patch_diff_test", PD)
    pd = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(pd)
    labels = []
    for case in pd.CASES:
        for side in ("vulnerable_context", "fixed_context"):
            for item in case[side]:
                label = pd._context_label(item["path"])
                labels.append(label)
                assert "fixed" not in label.lower()
                assert "vulnerable" not in label.lower()
                assert label == item["path"].split("/", 1)[1]
    assert labels
    assert "mcp_atlassian/utils/urls.py" in labels
