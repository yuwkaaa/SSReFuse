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


def test_lhs_assignment_target_does_not_create_self_use_or_pull_main_block(tmp_path):
    target = tmp_path / "app.py"
    target.write_text(
        "import requests\n"
        "ALLOWED = 'public.example'\n"
        "\n"
        "def handler(request):\n"
        "    url = request.args.get('url', '')\n"
        "    target = url\n"
        "    resp = requests.get(target)\n"
        "    return resp.text\n"
        "\n"
        "if __name__ == '__main__':\n"
        "    target = 'fixed'\n"
        "    port = 8080\n",
        encoding="utf-8",
    )
    res = slice_dataflow(target, 7)
    text = res.primary.render()
    assert "request.args.get" in text
    assert "target = url" in text
    assert "requests.get(target)" in text
    assert "__main__" not in text
    assert "target = 'fixed'" not in text
    assert "port = 8080" not in text


def test_for_and_with_headers_bind_variables(tmp_path):
    target = tmp_path / "app.py"
    target.write_text(
        "import requests\n"
        "def handler(request):\n"
        "    for target in [request.args.get('url', '')]:\n"
        "        pass\n"
        "    resp = requests.get(target)\n"
        "    return resp.text\n",
        encoding="utf-8",
    )
    res = slice_dataflow(target, 5)
    text = res.primary.render()
    assert "for target in" in text
    assert "request.args.get" in text
    assert "requests.get(target)" in text


def test_string_containing_return_is_not_an_early_exit_guard(tmp_path):
    target = tmp_path / "app.py"
    target.write_text(
        "import requests\n"
        "def handler(request):\n"
        "    url = request.args.get('url', '')\n"
        "    if request.args.get('mode') == 'return':\n"
        "        unrelated = 1\n"
        "    resp = requests.get(url)\n"
        "    return resp.text\n",
        encoding="utf-8",
    )
    res = slice_dataflow(target, 6)
    text = res.primary.render()
    assert "request.args.get('url'" in text
    assert "requests.get(url)" in text
    assert "unrelated = 1" not in text
    assert "mode" not in text


def test_javascript_for_in_and_catch_headers_bind_variables(tmp_path):
    target = tmp_path / "app.js"
    target.write_text(
        "const http = require('node:http');\n"
        "function handler(req) {\n"
        "  for (const target of [req.query.url || '']) {}\n"
        "  try {}\n"
        "  catch (err) {}\n"
        "  const request = http.get(target, { timeout: 1000 });\n"
        "  return request;\n"
        "}\n",
        encoding="utf-8",
    )
    res = slice_dataflow(target, 6)
    text = res.primary.render()
    assert "for (const target of" in text
    assert "req.query.url" in text
    assert "http.get(target" in text

def test_php_foreach_header_binds_variable_and_drops_unrelated(tmp_path):
    target = tmp_path / "app.php"
    target.write_text(
        "<?php\n"
        "function handler() {\n"
        "    foreach (['http://public.example'] as $target) {\n"
        "        $noise = 1;\n"
        "    }\n"
        "    $body = file_get_contents($target);\n"
        "    return $body;\n"
        "}\n",
        encoding="utf-8",
    )
    res = slice_dataflow(target, 6)
    text = res.primary.render()
    assert "foreach" in text
    assert "$target" in text
    assert "file_get_contents($target)" in text
    assert "$noise" not in text


def test_python_with_header_binds_alias(tmp_path):
    target = tmp_path / "app.py"
    target.write_text(
        "import requests\n"
        "def handler():\n"
        "    with open('config.txt') as target:\n"
        "        pass\n"
        "    return requests.get(target)\n",
        encoding="utf-8",
    )
    res = slice_dataflow(target, 5)
    text = res.primary.render()
    assert "with open('config.txt') as target" in text
    assert "requests.get(target)" in text


def test_unresolved_call_counts_and_prompt_note(tmp_path):
    target = tmp_path / "app.py"
    target.write_text(
        "import requests\n"
        "def handler(request):\n"
        "    url = request.args.get('url', '')\n"
        "    target = external.resolve(url)\n"
        "    return requests.get(target)\n",
        encoding="utf-8",
    )
    res = slice_dataflow(target, 5)
    assert res.stats["unresolved_call_sites"] >= 2
    assert "external.resolve" in res.stats["unresolved_calls"]
    assert any("external/dynamic calls not expanded" in n for n in res.notes)

def test_php_stored_flow_keeps_request_globals_bootstrap_only(tmp_path):
    target = tmp_path / "app.php"
    target.write_text(
        "<?php\n"
        "function handler(): void {\n"
        "    $body = $GLOBALS['BODY'] ?? [];\n"
        "    $id = store_put($body['url'] ?? '');\n"
        "}\n"
        "$path = (string) parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH);\n"
        "if ($path === '/internal/admin') {\n"
        "    $caller = $_SERVER['REMOTE_ADDR'] ?? '';\n"
        "    out_json(200, ['secret' => LOCAL_SECRET, 'caller' => $caller]);\n"
        "    return;\n"
        "}\n"
        "if ($path === '/healthz') { return; }\n"
        "$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';\n"
        "$content_type = $_SERVER['CONTENT_TYPE'] ?? '';\n"
        "if ($method === 'POST' && str_contains($content_type, 'application/json')) {\n"
        "    $decoded = json_decode((string) file_get_contents('php://input'), true);\n"
        "    $GLOBALS['BODY'] = is_array($decoded) ? $decoded : [];\n"
        "}\n",
        encoding="utf-8",
    )
    res = slice_dataflow(target, 4)
    text = res.primary.render()
    assert "store_put" in text
    assert "$GLOBALS['BODY']" in text
    assert "php://input" in text
    assert "LOCAL_SECRET" not in text
    assert "/internal/admin" not in text
    assert "/healthz" not in text


def test_typescript_route_slices_with_typescript_grammar(tmp_path):
    target = tmp_path / "server.ts"
    target.write_text(
        "import fetch from 'node-fetch';\n"
        "const BLOCKED = new Set(['127.0.0.1']);\n"
        "export async function preview(req: any, res: any) {\n"
        "  const unrelated: number = 1 + 2;\n"
        "  const url: string = req.query.url || '';\n"
        "  const host = new URL(url).hostname;\n"
        "  if (BLOCKED.has(host)) {\n"
        "    return res.status(403).json({ blocked: true });\n"
        "  }\n"
        "  const response = await fetch(url, { redirect: 'manual' });\n"
        "  return res.status(200).send(await response.text());\n"
        "}\n",
        encoding="utf-8",
    )
    res = slice_dataflow(target, 10)
    text = res.primary.render()
    assert "req.query.url" in text
    assert "BLOCKED.has(host)" in text
    assert "fetch(url" in text
    assert "unrelated" not in text
    assert ">>   10" in res.primary.render()

