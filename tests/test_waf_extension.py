"""The WAF extension must stay outside the scored 72-variant corpus.

The extension is evidence for a different layer. A test that only checks the
YAML would miss the failure mode that matters: an extension file being picked
up by the default corpus loader and changing the scored table.
"""
from pathlib import Path

import yaml

from ssrefuse.corpus import Corpus

REPO = Path(__file__).resolve().parents[1]
EXTENSION = REPO / "corpus" / "extensions" / "waf"


def test_the_scored_corpus_still_has_72_variants():
    corpus = Corpus()
    assert len(corpus.variants) == 72
    assert not any(variant.id.startswith("waf-") for variant in corpus.variants)


def test_the_extension_declares_cases_and_expected_outcomes():
    data = yaml.safe_load((EXTENSION / "ground-truth.yaml").read_text(encoding="utf-8"))
    assert data["meta"]["scored"] is False
    cases = data["cases"]
    assert len(cases) == 4
    ids = {case["id"] for case in cases}
    assert ids == {"waf-js-tab", "waf-py-tab", "waf-py-source", "waf-js-hpp"}
    assert all(case["expected"] for case in cases)
    for case in cases:
        assert (EXTENSION / "apps").exists()
        assert case["app"] in {"node", "flask"}


def test_the_extension_runner_exists_and_is_not_a_scored_command():
    runner = EXTENSION / "run.py"
    assert runner.exists()
    text = runner.read_text(encoding="utf-8")
    assert "scored" in text.lower()
    assert "72-variant" in text
