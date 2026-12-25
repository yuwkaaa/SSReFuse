"""The corpus audit must find duplication and annotation leakage it is given.

The fixture has a deliberate exact duplicate with different labels, a renamed
near-duplicate, one unrelated variant and a comment that names the label. The
audit is a measurement, so the test asserts both the finding and the fields a
reader would use to judge it.
"""
from pathlib import Path

import ssrefuse.corpus as corpus_module
import ssrefuse.evaluation.leakage as leakage
from ssrefuse.corpus import Corpus


SOURCE = '''\
import requests
from flask import Flask, request

app = Flask(__name__)


# @ssrefuse:begin v1
def v1():
    # this route is vulnerable to SSRF
    url = request.args.get("url")
    return requests.get(url).text
# @ssrefuse:end v1


# @ssrefuse:begin v2
def v2():
    # this route is vulnerable to SSRF
    url = request.args.get("url")
    return requests.get(url).text
# @ssrefuse:end v2


# @ssrefuse:begin v3
def v3():
    # this route is vulnerable to SSRF
    target = request.args.get("url")
    return requests.get(target).text
# @ssrefuse:end v3


# @ssrefuse:begin v4
def v4():
    return "ok"
# @ssrefuse:end v4
'''


APP2 = '''\
import requests
from flask import Flask, request

app = Flask(__name__)


# @ssrefuse:begin w1
def v1():
    url = request.args.get("url")
    return requests.get(url).text
# @ssrefuse:end w1
'''


YAML = '''\
meta:
  version: 1
apps:
  demo:
    lang: python
    file: app.py
    start: ["python", "app.py"]
    ready_marker: READY
  demo2:
    lang: python
    file: app2.py
    start: ["python", "app2.py"]
    ready_marker: READY
variants:
  - {id: v1, app: demo, label: vulnerable}
  - {id: v2, app: demo, label: safe}
  - {id: v3, app: demo, label: vulnerable}
  - {id: v4, app: demo, label: safe, why_safe: "no fetch"}
  - {id: w1, app: demo2, label: vulnerable}
'''


def _corpus(tmp_path: Path, monkeypatch) -> Corpus:
    (tmp_path / "app.py").write_text(SOURCE, encoding="utf-8")
    (tmp_path / "app2.py").write_text(APP2, encoding="utf-8")
    (tmp_path / "ground-truth.yaml").write_text(YAML, encoding="utf-8")
    monkeypatch.setattr(corpus_module, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(leakage, "REPO_ROOT", tmp_path)
    return Corpus(tmp_path / "ground-truth.yaml")


def test_the_audit_finds_an_exact_duplicate_and_a_near_pair(tmp_path, monkeypatch):
    report = leakage.analyze(_corpus(tmp_path, monkeypatch), threshold=0.80)
    assert ["v1", "w1"] in report.exact_groups
    pairs = {(pair.a, pair.b) for pair in report.near_pairs}
    assert ("v1", "v3") in pairs
    assert report.distinct_behavioural_variants < report.variants
    assert any(pair.structure == 1.0 for pair in report.near_pairs)


def test_cross_label_pairs_are_reported_separately(tmp_path, monkeypatch):
    report = leakage.analyze(_corpus(tmp_path, monkeypatch), threshold=0.80)
    cross = {(pair.a, pair.b) for pair in report.cross_label_pairs}
    assert ("v1", "v2") in cross or ("v2", "v1") in cross
    assert any(not pair.same_label for pair in report.cross_label_pairs)


def test_annotation_leakage_is_located_and_named(tmp_path, monkeypatch):
    report = leakage.analyze(_corpus(tmp_path, monkeypatch), threshold=0.80)
    leaked = {(leak.variant, leak.line) for leak in report.annotation_leaks}
    assert any(variant == "v1" for variant, _line in leaked)
    v1 = [leak for leak in report.annotation_leaks if leak.variant == "v1"]
    assert v1 and "vulnerable" in v1[0].words
    assert "ssrf" in v1[0].words
