"""The fallback locator must return line numbers that exist in the file."""
from ssrefuse.llm.locator import build_locator_prompt, parse_locator_answer


def test_prompt_numbers_the_file_and_states_the_limit():
    prompt = build_locator_prompt("app.py", "a\nb\nc", "python", limit=3)
    assert "app.py" in prompt
    assert "    3  c" in prompt
    assert "at most 3 candidates" in prompt


def test_parser_keeps_valid_lines_and_drops_invented_ones():
    answer = """{
      "sinks": [
        {"line": 3, "call": "requests.get(url)", "why": "HTTP client"},
        {"line": 0, "call": "bad", "why": "outside"},
        {"line": 99, "call": "bad", "why": "outside"},
        {"line": 3, "call": "duplicate", "why": "duplicate"}
      ],
      "notes": ""
    }"""
    candidates, note = parse_locator_answer(answer, line_count=5, limit=8)
    assert note == ""
    assert [candidate["line"] for candidate in candidates] == [3]
    assert "requests.get" in candidates[0]["call"]


def test_parser_accepts_prose_around_the_object():
    answer = 'Here is the answer:\n{"sinks": [{"line": 2, "call": "fetch(u)"}]}\n'
    candidates, note = parse_locator_answer(answer, line_count=3)
    assert note == ""
    assert candidates[0]["line"] == 2


def test_parser_reports_a_model_that_located_nothing():
    candidates, note = parse_locator_answer('{"sinks": []}', line_count=3)
    assert candidates == []
    assert "no valid sink lines" in note
