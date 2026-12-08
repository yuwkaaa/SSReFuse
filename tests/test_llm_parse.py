"""The judge must not throw away a usable answer because of one missing brace."""
from ssrefuse.detectors.llm_judge import _extract_json


def test_a_complete_answer_is_parsed_without_a_note():
    answer, note = _extract_json('{"verdict": "safe", "confidence": 0.9}')
    assert answer["verdict"] == "safe"
    assert note == ""


def test_one_missing_outer_brace_is_repaired():
    text = '{"verdict": "vulnerable", "request_more": {"reason": "more code"}'
    answer, note = _extract_json(text)
    assert answer["verdict"] == "vulnerable"
    assert "closed 1 missing brace" in note


def test_a_large_brace_deficit_is_not_guessed():
    text = '{"verdict": "vulnerable", "request_more": {"a": {"b": {"c": {"d": 1}'
    answer, note = _extract_json(text)
    assert answer == {}
    assert "unparsable JSON" in note
