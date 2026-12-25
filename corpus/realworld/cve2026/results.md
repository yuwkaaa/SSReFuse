# CVE-2026 real-world smoke test

Correction (2026-12-25): the original base static smoke bench omitted SAP's
CVE sink file (`sap_cloud_sdk/destination/_http.py`) and scanned the sibling
`agent_memory/_http_transport.py` instead; a targeted rescan of
`destination/_http.py` returned 0 findings for both base configs
(`sap-base-results.json`, transcript `2026-12-25-sap-base-scan.log`). Fixed-side
entries stored `sink_line=0`, so `sink_hit` cannot be true there and fixed sides
are not valid base misses. Base recall is therefore 0/4 vulnerable revisions
(mcp-atlassian 0.16.1, SAP 0.45.1, Firecrawl 2.11.585, Next.js 15.5.15). The
extension-rule scan covers all eight revisions (8/8).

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
files show sink shapes it did not write. The base static result is the measured
claim above; the three sections below add a recall extension, an LLM
patch-differential, and an agent fallback when the static rules miss.

## Sink inventory extension

The zero above measures the base inventory, not the approach. A separate,
recall-oriented rule file (`rules/semgrep/realworld-inventory.yaml`) adds the
four missing shapes: a session-object method, an OAuth token request, a
Playwright navigation, and a proxy hop. `extension_bench.py` runs it over the
same files, with one Python and one TypeScript control.

| CVE | version | sinks found (line) |
|---|---|---|
| CVE-2026-27826 / 27825 | mcp-atlassian 0.16.1 | `_session.get` (194) |
| CVE-2026-27826 / 27825 | mcp-atlassian 0.17.0 | `_session.get` (198) |
| CVE-2026-89111 | sap-cloud-sdk 0.45.1 | `fetch_token` (74) |
| CVE-2026-89111 | sap-cloud-sdk 0.45.2 | `fetch_token` (73) |
| CVE-2026-116066 | firecrawl v2.11.585 | `page.goto` (299) |
| CVE-2026-116066 | firecrawl v2.11.586 | `page.goto` (273) |
| CVE-2026-44578 | next.js 15.5.15 | proxy hop (26) |
| CVE-2026-44578 | next.js 15.5.16 | proxy hop (26) |

All eight rows hit, including both sides of each pair. That is the expected
result for an inventory rule: the fixed source still contains the sink, and
only the guard around it changed. The extension is a recall check, not a
vulnerability verdict; the patch-differential test below is what asks whether
the guard holds. `extension-results.json` has the raw rows.

## Patch-differential judgement

The inventory measures whether a sink exists. This test measures whether the
judge can tell the vulnerable revision from the fixed one, with everything else
held constant: the same model (`deepseek-flash`), prompt and high thinking
budget on both sides. Each side is judged at the line the patch touches — or at
the fetch it guards — with related code from its own revision. The vulnerable
side gets its check-then-fetch call site; the fixed side gets the guard it
added. The extra code is not a label: the judge still has to decide whether the
guard constrains the value that is fetched.

| CVE | vulnerable | fixed | guard seen on fetched value | discriminated |
|---|---|---|---|---|
| CVE-2026-27826 / 27825 (mcp-atlassian) | vulnerable | vulnerable | yes | no (B14 confirmed) |
| CVE-2026-89111 (SAP Cloud SDK) | vulnerable | safe | yes | **yes** |
| CVE-2026-116066 (Firecrawl) | vulnerable | safe | yes | **yes** |
| CVE-2026-44578 (Next.js) | vulnerable | safe | yes | **yes** |

All four vulnerable revisions are flagged. Three of the four fixed revisions are
called safe, each for a different guard shape:

- **SAP 0.45.2** replaces a bare `str.replace` with `_validate_tenant_subdomain`,
  an RFC-1123 label regex on exactly the substituted value. No separator that
  could move the authority survives the regex.
- **Firecrawl 2.11.586** moves validation into a local proxy whose
  `prepareRequestFunction` resolves the host once and passes the result to
  `pinnedLookup`, so the socket connects to the address that was checked.
  `page.goto` goes through that proxy.
- **Next.js 15.5.16** only proxies an upgrade when `resolveRoutes` has
  `finished` and no `statusCode`. The absolute-form request target returns a 308
  before it can become a proxied destination.

The miss is **mcp-atlassian 0.17.0**. The judge sees the guard on the exact
header string (`same_value_validated_and_fetched: true`) and accepts it against
address spelling, authority confusion and percent decoding, but
`_check_dns_resolution` resolves once at validation and the later fetch resolves
again, so B14 (DNS rebinding) is still open. The judge returns `vulnerable`
rather than `safe`. That is the same second-resolution condition the lab's G7
route is built to measure, applied to a vendor fix: the fix narrows the input
but does not pin the connection. A real local rebinding proof confirms it; see
below. The full MCP server header entry point is still not started, so the
result is reduced to the validator and the attachment fetch.

The first run of this harness returned `needs_dynamic_test` on every fixed side
because the guard lived in another file. The context above is the fix for that
slicing limit, not a relaxation of the question. The raw judgements, including
the guard fields and reasoning, are in `patch-diff-results.json`.

Cost: 120,725 reasoning tokens for the eight judgements in this table, high
effort.

### B14 rebinding proof for the mcp-atlassian fix

`b14_rebind_proof.py` turns the judge's residual claim into a measurement. It
runs in a fresh root network and mount namespace, brings up loopback, and
bind-mounts a private `/etc/resolv.conf` onto a local DNS server. The server
answers A queries for `rebind.ssrefuse.test` with `93.184.216.34` first and
`127.0.0.1` second, and answers `blocked.ssrefuse.test` with `127.0.0.1` every
time. A canary HTTP server on loopback logs the requests.

| run | validation | fetch | canary |
|---|---|---|---|
| fixed 0.17.0, rebinding name | passes (first answer public) | resolves again, connects to loopback | GET `/rebind-proof`, file written |
| fixed 0.17.0, blocked name | rejects: non-global IP | not attempted | no hit |
| vulnerable 0.16.1, loopback name | no validation | connects to loopback | GET `/vuln-proof`, file written |

The fixed run is the point: the real `validate_url_for_ssrf` returned `None`
for the first answer, and the real `download_attachment` then connected to the
second answer and wrote `SSREFUSE-B14-REBIND` from the canary. The control shows
the same guard does reject a host that resolves directly to loopback, so the
result is the resolution window and not a broken validator. The raw DNS
sequence, canary hits and child results are in `rebind-results.json`.

This is a reduced proof: it calls the validator directly and then the
attachment fetch, on the same URL; it does not start the full MCP server header
entry point. That is the same reduction as the other dynamic CVE harnesses, and
it is enough to settle the patch-differential question for this pair.

## Arm D: LLM locator fallback when the static rules miss

The base static smoke scan returned zero candidates on all four vulnerable
revisions (0/4, including the targeted SAP rescan; fixed-side entries have no
target line, as noted above). Arm D isolates the two stages:
`agent_fallback.py` first asks the guard-aware judge at the known sink line
(the oracle), then — because Semgrep found nothing — asks the model to locate
sinks in the same file, and judges each proposed line. If the judge declines
and asks for a function from an imported module, the harness follows the
relative import, finds the definition, and asks again with that code.

| CVE / revision | Semgrep sink hit | oracle, first pass | locator found the sink | judge with agent context |
|---|---|---|---|---|
| mcp-atlassian 0.16.1 | no | vulnerable | yes (194) | vulnerable |
| SAP Cloud SDK 0.45.1 | no | vulnerable | yes (74) | vulnerable |
| Firecrawl 2.11.585 | no | needs_dynamic_test (299) | yes (299) | vulnerable via 263 |
| Next.js 15.5.15 | no | needs_dynamic_test (628) | yes (628) | vulnerable after resolving imports |

Summary: **Semgrep 0/4; locator 4/4 sink hits; judge (with resolved imports
where needed) 4/4 vulnerable.** The strict oracle is 2/4, and 3/4 once the
import-following pass is allowed. Cost: 122,460 reasoning tokens at high effort.

The two caveats are part of the result:

- **Firecrawl**: the oracle at `page.goto` (299) declined because the source of
  `url` is outside the slice. The locator also proposed the route-interception
  handler at 263, which the judge called vulnerable. The sink-line hit and the
  vulnerable verdict are on different lines; this is a true positive through a
  related sink, not the exact named one.
- **Next.js**: the first pass asked for `getResolveRoutes` and `proxyRequest`.
  The harness followed the relative imports to `router-utils/resolve-routes.js`
  and `router-utils/proxy-request.js`, sliced the definitions, and the second
  pass returned vulnerable. Without that context it is `needs_dynamic_test`.

This is the measured answer to "if Semgrep fails, can the agent still call and
check?": yes for candidate discovery (4/4) and yes for judgement when it can
follow imports (4/4). It does not make Semgrep unnecessary; it removes the
point where a missed sink was invisible to every later stage. The JSON is
`agent-fallback-results.json`; the prompts are in `ssrefuse/llm/locator.py` and
the judge.

The harness is still reduced: it judges four CVE files, not full products, and
the Firecrawl/Next.js dynamic builds remain unbuilt.

## Arm E: plain-regex candidate generator

`arm_e_regex.py` replaces Semgrep with a short list of plain regular expressions
for outbound calls (session methods, `fetch_token`, `requests`/`httpx`,
`page.goto`, `route.continue`, `proxyRequest`). It is a non-Semgrep generator,
not a parser and not a production detector.

| CVE / revision | regex candidates | sink hit | judge |
|---|---|---|---|
| mcp-atlassian 0.16.1 | 194, 451, 506 | yes (194) | vulnerable at 194 |
| SAP Cloud SDK 0.45.1 | 74, 140 | yes (74) | vulnerable at 74 |
| Firecrawl 2.11.585 | 263, 299 | yes (299) | vulnerable at 263 |
| next.js 15.5.15 | 349, 628 | yes (628) | vulnerable at 628, after import context |

Summary: **Semgrep 0/4; regex 4/4 sink hits with 9 candidates; judge 4/4
vulnerable.** Cost: 112,604 reasoning tokens at high effort. The raw rows are
in `arm-e-results.json`.

The caveat is the same as arm D: the regexes were written after the four sink
shapes were known and are not tested on the 72-variant lab. The result shows
the judge transfers when the generator changes; it does not make this regex
list a general replacement for Semgrep.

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
  scrape stack; the source was fetched and statically scanned, and the sink
  extension and patch-differential judgement ran, but the service was not built.
- **Next.js** — a WebSocket upgrade against a self-hosted server is a different
  request shape from the corpus; the source was fetched and statically scanned,
  and the sink extension and patch-differential judgement ran, but the server
  was not built.
- **WSO2 API Manager** — the YAML names a Docker image, not a source tag for the
  affected update level; there is no `javac` here, and the product needs a full
  deployment. Not run.
- **Plex** — closed source, rejected for the corpus in the YAML; no static
  analysis is possible, and the record is disputed.

## Whole-file generic baseline

`whole_file_baseline.py` runs the single-shot generic whole-file prompt
(comments stripped, high reasoning effort, cache disabled) on the same eight
revisions used by the patch-differential judge, in two conditions: the target
file only (`file`) and the target file followed by the same related context
files used by `patch_diff.py` (`with_context`). Results are in
`whole-file-results.json`.

| condition | vulnerable called vulnerable | fixed called safe | pairs matching both tiered labels |
|---|---:|---:|---:|
| file | 3/4 | 4/4 | 2/4 |
| with_context | 3/4 | 4/4 | 2/4 |

Under the naive public-fix label the table would read 3/4 pairs discriminated,
but that counts the mcp-atlassian pair even though calling 0.17.0 safe
contradicts the tiered residual label. Both conditions miss the Firecrawl
vulnerable revision (called safe) and clear
the mcp-atlassian 0.17.0 fixed revision (called safe, although the local
rebinding proof shows the residual); the import-attached guard-aware judge
instead flags 4/4 vulnerable revisions and 3/4 fixed revisions safe (calling
mcp-atlassian 0.17.0 vulnerable). Whole-file prompting therefore does not
dominate the import-attached judge on D3.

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

The sink extension runs in the same container as the static smoke test; the
patch-differential judgement runs on the host with the key from `.env`. Both
commands are in `docs/REPRODUCING.md`.
