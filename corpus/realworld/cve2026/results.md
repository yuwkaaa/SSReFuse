# CVE-2026 real-world smoke test

This directory holds seven CVE targets. This note records what was actually
measured, what was only read, and what was blocked. It is not a scored corpus:
the targets have no per-variant ground truth, and one is closed source.

## What was run

| CVE | version | static inventory | static taint | dynamic | status |
|---|---|---|---|---|---|
| CVE-2026-27826 / 27825 | mcp-atlassian 0.16.1 | 0 | 0 | **confirmed sink** | static false negative; reduced dynamic proof |
| CVE-2026-27826 / 27825 | mcp-atlassian 0.17.0 | 0 | 0 | not run (fixed) | control version |
| CVE-2026-89111 | sap-cloud-sdk 0.45.1 | 0 | 0 | **confirmed token request** | static false negative; reduced dynamic proof |
| CVE-2026-89111 | sap-cloud-sdk 0.45.2 | 0 | 0 | not run (fixed) | control version |
| CVE-2026-116066 | firecrawl v2.11.585 | 0 | 0 | not run | static only; Playwright service not built |
| CVE-2026-116066 | firecrawl v2.11.586 | 0 | 0 | not run (fixed) | control version |
| CVE-2026-44578 | next.js 15.5.15 | 0 | 0 | not run | static only; WebSocket upgrade not built |
| CVE-2026-44578 | next.js 15.5.16 | 0 | 0 | not run (fixed) | control version |
| CVE-2026-2053 | WSO2 API Manager 4.2.0.188 | source not fetched | source not fetched | not run | Docker image only; no javac |
| CVE-2026-96652 | Plex < 1.43.3.10861 | closed source | closed source | not run | rejected for the corpus |

The static cells are candidate counts from the repository's Semgrep tiers on the
files named by the CVE, not the whole package. Every run included the language's
positive control; the control produced a finding, so a zero is a rule miss and
not a rule that failed to load. The raw counts are in `static-results.json`.

## What the zeros mean

The current rules do not see these real-world sink shapes:

- `self.confluence._session.get(url, stream=True)` — a method on a session
  object, not the `requests.get`/`httpx.get` form the inventory matches.
- `oauth.fetch_token(token_url=...)` — an OAuth token request, not an HTTP
  client call the inventory names.
- `page.goto(url)` — a Playwright navigation, not `fetch`/`http.get`.
- `proxyRequest(req, socket, parsedUrl, head)` / `new HttpProxy(...)` — a
  proxy hop in Next.js's upgrade path, not a direct fetch call.

That is a real-world false-negative result, and it is the useful part of this
smoke test: the lab corpus measures the guards the project wrote, while these
files show sink shapes it did not write. The LLM tier was not run over these
targets; the static result is the measured claim.

## Dynamic proofs (reduced)

`dynamic_bench.py` runs the two pure-Python targets with the real package
versions and a loopback canary. It does **not** reproduce the full product
wrapper, and says so in its output:

- **mcp-atlassian 0.16.1** — the Confluence attachment download fetched
  `http://127.0.0.1:18080/ssrf-proof`; the canary logged the GET and the file was
  written with the canary body. This exercises the SSRF sink and the arbitrary
  file write sink, not the MCP header entry point.
- **sap-cloud-sdk 0.45.1** — `tenant_subdomain="attacker"` changed the token URL
  from `/provider/oauth/token` to `/attacker/oauth/token`; the canary logged the
  POST with `Authorization: Basic ...` carrying the dummy client credentials.
  This exercises the tenant substitution and the credential-bearing request,
  not the full BTP tenant flow.

The dummy credentials are `cve-client` / `cve-secret`; no real secret is used.
The dynamic result is in `dynamic-results.json`.

## Not built

- **Firecrawl** — the Playwright service and DNS rebinding would need a full
  scrape stack; the source was fetched and statically scanned only.
- **Next.js** — a WebSocket upgrade against a self-hosted server is a different
  request shape from the corpus; source was fetched and statically scanned only.
- **WSO2 API Manager** — the YAML names a Docker image, not a source tag for the
  affected update level; there is no `javac` here, and the product needs a full
  deployment. Not run.
- **Plex** — closed source, rejected for the corpus in the YAML; no static
  analysis is possible, and the record is disputed.

## Reproduction

Static:

```sh
# fetch sources into corpus/realworld/_src (gitignored), then
docker run --rm --network none --user 1000:1000 --cap-drop ALL \
  --security-opt seccomp=unconfined --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=512m \
  -v "$PWD/corpus/realworld/_src:/src:ro" \
  -v "$PWD/ssrefuse:/work/ssrefuse:ro" \
  -v "$PWD/rules:/work/rules:ro" \
  -v "$PWD/tests:/work/tests:ro" \
  -v "$PWD/corpus/realworld/cve2026:/work/corpus/realworld/cve2026:ro" \
  -v "$PWD/results:/work/results:rw" \
  -w /work -e PYTHONPATH=/work ssrefuse-bench:local \
  python /work/corpus/realworld/cve2026/static_bench.py
```

Dynamic:

```sh
python3.13 -m venv /tmp/cve-venv
/tmp/cve-venv/bin/pip install mcp-atlassian==0.16.1 sap-cloud-sdk==0.45.1
/tmp/cve-venv/bin/python corpus/realworld/cve2026/dynamic_bench.py
```

The source packages are official PyPI releases at the versions named by the CVE
records; the npm/GitHub sources were fetched from the official repositories.
The `_src/` directory is gitignored, as it is third-party code.
