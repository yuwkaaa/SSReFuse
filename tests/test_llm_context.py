"""Imported guards must reach the judge, not just the flagged file.

The first patch-differential run refused every fixed CVE because the guard it
called was defined in another module. The judge now accepts extra code blocks
from the same revision; this test pins that they are rendered into the prompt
and counted in the slice size.
"""
from ssrefuse.detectors.llm_judge import LLMJudge
from ssrefuse.llm.client import Completion


class FakeClient:
    provider = "fake"
    model = "fake"
    reasoning_effort = "none"
    is_mock = True

    def __init__(self):
        self.prompts = []

    def complete(self, prompt, system=""):
        self.prompts.append(prompt)
        return Completion(
            text='{"verdict": "safe", "confidence": 1.0}',
            model=self.model,
            provider=self.provider,
        )


def test_a_guard_from_another_file_is_rendered_into_the_prompt(tmp_path):
    target = tmp_path / "main.py"
    target.write_text(
        "def handler(url):\n"
        "    check(url)\n"
        "    return fetch(url)\n",
        encoding="utf-8",
    )
    guard = tmp_path / "guard.py"
    guard.write_text(
        "def check(url):\n"
        "    if not url.startswith('https://api.example.com/'):\n"
        "        raise ValueError(url)\n",
        encoding="utf-8",
    )
    client = FakeClient()
    judgement = LLMJudge(client, max_rounds=1).judge_location(
        str(target), 3, "test",
        context=[{"path": str(guard), "line": 1, "label": "check (guard)"}],
    )
    prompt = client.prompts[0]
    assert "## Related code from the same revision" in prompt
    assert "### check (guard)" in prompt
    assert "api.example.com" in prompt
    assert judgement.verdict == "safe"
    assert judgement.slice_lines >= 3
