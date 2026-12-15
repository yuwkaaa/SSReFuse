"""The perturbation must change one statement and keep the block valid."""
import pytest

from ssrefuse.evaluation.robustness import dead_statement


SOURCE = """\
def handler(url):
    check(url)
    return fetch(url)
"""


def test_dead_statement_keeps_indentation_and_moves_the_sink():
    text, new_line = dead_statement(SOURCE, 3, ".py")
    assert new_line == 4
    assert "    _ssrefuse_noop = 0\n" in text
    assert text.splitlines()[3].strip() == "return fetch(url)"


def test_each_supported_language_has_a_statement():
    for suffix in (".py", ".js", ".php"):
        text, new_line = dead_statement(SOURCE, 2, suffix)
        assert new_line == 3
        assert "ssrefuse_noop" in text


def test_unsupported_language_is_refused():
    with pytest.raises(ValueError):
        dead_statement(SOURCE, 2, ".rb")
