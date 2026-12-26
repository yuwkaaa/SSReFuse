"""Backward dataflow slicing against known-answer fixtures.

The existing local-window slicers have their own tests.  These fixtures pin
the properties the dataflow arm relies on: a guard that dominates the sink is
included even when it is many lines above it, a non-dependent statement is
not, inter-procedural helper code is sliced across a local import, and the
prompt renderer sees the helper slice as related code.
"""
from pathlib import Path

from ssrefuse.dataflow_slicing import slice_dataflow
from ssrefuse.detectors.llm_judge import LLMJudge
from ssrefuse.llm.client import Completion


def _rendered(res):
    parts = [res.primary.render()]
    parts.extend(ctx.slice.render() for ctx in res.contexts)
    return "\n".join(parts)


def test_python_backward_slice_keeps_guards_and_drops_unrelated_lines(tmp_path):
    target = tmp_path / "app.py"
    target.write_text(
        "from flask import request\n"
        "import requests\n"
        "BLOCKED = {'127.0.0.1'}\n"
        "ALLOWED = 'public.example'\n"
        "\n"
        "def handler():\n"
        "    log_line = 'unrelated work'\n"
        "    url = request.args.get('url', '')\n"
        "    parsed = urllib_parse(url)\n"
        "    if parsed in BLOCKED:\n"
        "        return {'blocked': True}\n"
        "    resp = requests.get(url, timeout=2, allow_redirects=False)\n"
        "    return resp.text\n"
        "\n"
        "def other_handler():\n"
        "    return requests.get('https://fixed.example', timeout=2)\n",
        encoding="utf-8",
    )
    res = slice_dataflow(target, 12)
    text = _rendered(res)
    assert "request.args.get" in text
    assert "parsed = urllib_parse(url)" in text
    assert "BLOCKED" in text
    assert "requests.get(url" in text
    assert "allow_redirects=False" in text
    assert "log_line = 'unrelated work'" not in text
    assert "other_handler" not in text
    assert ">>   12" in res.primary.render()
    assert res.primary.line_count() < 15


def test_cross_file_helper_is_sliced_and_guard_kept(tmp_path):
    helper = tmp_path / "policy.py"
    helper.write_text(
        "ALLOWED = 'public.example'\n"
        "\n"
        "def prepare(url):\n"
        "    host = url.split('/')[2]\n"
        "    if host != ALLOWED:\n"
        "        return None\n"
        "    return url\n"
        "\n"
        "def unrelated(x):\n"
        "    return x + 1\n",
        encoding="utf-8",
    )
    route = tmp_path / "app.py"
    route.write_text(
        "import policy\n"
        "import requests\n"
        "\n"
        "def handler(request):\n"
        "    raw = request.args.get('url')\n"
        "    target = policy.prepare(raw)\n"
        "    if target is None:\n"
        "        return None\n"
        "    return requests.get(target, allow_redirects=False)\n",
        encoding="utf-8",
    )
    res = slice_dataflow(route, 9)
    text = _rendered(res)
    assert "policy.prepare(raw)" in text
    assert [ctx.path.name for ctx in res.contexts] == ["policy.py"]
    ctx_text = res.contexts[0].slice.render()
    assert "host != ALLOWED" in ctx_text
    assert "return url" in ctx_text
    assert "unrelated" not in ctx_text
    assert "requests.get(target" in res.primary.render()


def test_javascript_route_with_nested_callback_keeps_source_and_drops_other_route(tmp_path):
    target = tmp_path / "server.js"
    target.write_text(
        "const http = require('node:http');\n"
        "const BLOCKED = new Set(['127.0.0.1']);\n"
        "\n"
        "app.get('/preview', async (req, res) => {\n"
        "  const unrelated = 1 + 2;\n"
        "  const url = req.query.url || '';\n"
        "  const host = new URL(url).hostname;\n"
        "  if (BLOCKED.has(host)) {\n"
        "    return res.status(403).json({ blocked: true });\n"
        "  }\n"
        "  const result = await new Promise((resolve, reject) => {\n"
        "    const request = http.get(url, { timeout: 2000 },\n"
        "      (response) => resolve(response.status));\n"
        "    request.on('error', reject);\n"
        "  });\n"
        "  return res.status(200).json({ result });\n"
        "});\n"
        "\n"
        "app.get('/fixed', async (req, res) => {\n"
        "  return fetch('https://fixed.example/health');\n"
        "});\n",
        encoding="utf-8",
    )
    res = slice_dataflow(target, 12)
    text = res.primary.render()
    assert "req.query.url" in text
    assert "BLOCKED.has(host)" in text
    assert "http.get(url" in text
    assert "https://fixed.example/health" not in text
    assert "unrelated" not in text
    assert ">>   12" in text


def test_php_curl_options_flow_to_sink(tmp_path):
    target = tmp_path / "app.php"
    target.write_text(
        "<?php\n"
        "const ALLOWED_HOST = 'public.example';\n"
        "function handler(): void {\n"
        "    $unrelated = 42;\n"
        "    $url = $_GET['url'] ?? '';\n"
        "    $host = parse_url($url, PHP_URL_HOST);\n"
        "    if ($host !== ALLOWED_HOST) {\n"
        "        blocked('host');\n"
        "        return;\n"
        "    }\n"
        "    $ch = curl_init();\n"
        "    curl_setopt($ch, CURLOPT_URL, $url);\n"
        "    curl_setopt($ch, CURLOPT_FOLLOWLOCATION, false);\n"
        "    $body = curl_exec($ch);\n"
        "    echo $body;\n"
        "}\n"
        "function other(): void {\n"
        "    file_get_contents($_GET['x']);\n"
        "}\n",
        encoding="utf-8",
    )
    res = slice_dataflow(target, 14)
    text = res.primary.render()
    assert "$_GET['url']" in text
    assert "ALLOWED_HOST" in text
    assert "CURLOPT_URL" in text
    assert "CURLOPT_FOLLOWLOCATION, false" in text
    assert "file_get_contents($_GET" not in text
    assert "unrelated" not in text
    assert ">>   14" in text


class _FakeClient:
    provider = "fake"
    model = "fake"
    reasoning_effort = "high"
    is_mock = True

    def __init__(self):
        self.prompts = []

    def complete(self, prompt, system=""):
        self.prompts.append(prompt)
        return Completion(text='{"verdict": "vulnerable", "confidence": 0.8}',
                          model=self.model, provider=self.provider)


def test_judge_dataflow_mode_renders_helper_slice(tmp_path):
    (tmp_path / "policy.py").write_text(
        "def prepare(url):\n"
        "    if not url.startswith('https://public.example/'):\n"
        "        return None\n"
        "    return url\n",
        encoding="utf-8",
    )
    route = tmp_path / "app.py"
    route.write_text(
        "import policy\n"
        "import requests\n"
        "def handler(request):\n"
        "    raw = request.args.get('url')\n"
        "    target = policy.prepare(raw)\n"
        "    if target is None:\n"
        "        return None\n"
        "    return requests.get(target, allow_redirects=False)\n",
        encoding="utf-8",
    )
    client = _FakeClient()
    judgement = LLMJudge(client, max_rounds=1, slice_mode="dataflow").judge_location(
        str(route), 8, "inventory", {"lang": "python", "framework": "flask"})
    prompt = client.prompts[0]
    assert "## Related code from the same revision" in prompt
    assert "policy.py (backward dataflow slice)" in prompt
    assert "https://public.example/" in prompt
    assert judgement.slice_mode == "dataflow"
    assert judgement.slice_files == ["policy.py"]
    assert judgement.slice_lines >= 10
