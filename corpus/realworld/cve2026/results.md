# CVE-2026 real-world smoke test

Expansion (2026-12-27): four more 2026 CVE revision pairs were added
(fast-mcp-telegram 0.30.0/0.30.1, Typecho v1.3.0/v1.3.1-rc, Vvveb
1.0.8.5/1.0.8.6, smallcode v1.0.2/v1.1.0), doubling D3 to eight pairs
(16 revisions, Python/JavaScript/PHP). Base tiers remain 0/8 on the vulnerable
revisions: fast-mcp 0 inventory/0 taint candidates, Typecho 1/0, Vvveb 15/0,
smallcode 2/0, none at the declared sink line. The extension-rule scan covers
all 16/16 revisions (16/16 within five lines: 14 exact, 2 offset by 1-4
lines; Next.js is scanned at proxy-request.js:26 while the patch-diff target
is router-server.js:628/629).

Correction (2026-12-25): the original base static smoke bench omitted SAP's
CVE sink file (`sap_cloud_sdk/destination/_http.py`) and scanned the sibling
`agent_memory/_http_transport.py` instead; a targeted rescan of
`destination/_http.py` returned 0 findings for both base configs
(`sap-base-results.json`, transcript `2026-12-25-sap-base-scan.log`). Fixed-side
entries stored `sink_line=0`, so `sink_hit` cannot be true there and fixed sides
are not valid base misses. Base recall on the original four vulnerable
revisions is therefore 0/4 (mcp-atlassian 0.16.1, SAP 0.45.1, Firecrawl
2.11.585, Next.js 15.5.15), and 0/8 after the expansion.

This directory holds eleven CVE records: eight revision pairs plus two
unusable targets (WSO2 source not fetched, Plex closed source). This note
records what was actually measured, what was only read, and what was blocked.
It is not a scored corpus: the targets have no per-variant ground truth, and
one is closed source.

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
| CVE-2026-55096 | fast-mcp-telegram 0.30.0 | 0 | 0 | not run | static only; source/judgement |
| CVE-2026-55096 | fast-mcp-telegram 0.30.1 | 0 | 0 | not run (fixed) | control version |
| CVE-2026-117552 | typecho v1.3.0 | 1* | 0 | not run | static only; source/judgement |
| CVE-2026-117552 | typecho v1.3.1-rc | 1* | 0 | not run (fixed) | control version |
| CVE-2026-55232 | vvveb 1.0.8.5 | 15* | 0 | not run | static only; source/judgement |
| CVE-2026-55232 | vvveb 1.0.8.6 | 15* | 0 | not run (fixed) | control version |
| CVE-2026-158899 | smallcode v1.0.2 | 2* | 0 | not run | static only; source/judgement |
| CVE-2026-158899 | smallcode v1.1.0 | 2* | 0 | not run (fixed) | control version |
| CVE-2026-2053 | WSO2 API Manager 4.2.0.188 | source not fetched | source not fetched | not run | Docker image only; no javac |
| CVE-2026-96652 | Plex < 1.43.3.10861 | closed source | closed source | not run | rejected for the corpus |

`*`Candidates are elsewhere in the scanned CVE files, not at the declared
sink line (Typecho `Client.php` curl_exec, Vvveb `functions.php` curl calls,
smallcode `fetch` calls).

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
- `http_client.get(url)` — a method on a module-level client object in
  fast-mcp-telegram, not the `requests.get`/`httpx.get` form.
- `$client->setTimeout(5)->send($url)` — a fluent PHP client chain in Typecho,
  not a `file_get_contents`/`curl_exec` call.
- `getUrl($url)` — an application helper in Vvveb wrapping curl in another file;
  the base PHP inventory sees 15 curl candidates there but not the helper call.
- `page.goto(url)` — a Playwright navigation in smallcode (same shape as
  Firecrawl); the base JS inventory sees two `fetch` calls, not this sink.

That is a real-world false-negative result, and it is the useful part of this
smoke test: the lab corpus measures the guards the project wrote, while these
files show sink shapes it did not write. The base static result is the measured
claim above; the three sections below add a recall extension, an LLM
patch-differential, and an agent fallback when the static rules miss.

## Sink inventory extension

The zero above measures the base inventory, not the approach. A separate,
recall-oriented rule file (`rules/semgrep/realworld-inventory.yaml`) adds the
missing shapes: a session-object method, an OAuth token request, a Playwright
navigation, a proxy hop, a Python client-object `.get`, a PHP fluent `->send`,
and a PHP `getUrl` helper. `extension_bench.py` runs it over the same files,
with Python, TypeScript, and PHP controls.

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
| CVE-2026-55096 | fast-mcp-telegram 0.30.0 | `http_client.get` (221) |
| CVE-2026-55096 | fast-mcp-telegram 0.30.1 | `http_client.get` (221) |
| CVE-2026-117552 | typecho v1.3.0 | `$client->...->send` (40) |
| CVE-2026-117552 | typecho v1.3.1-rc | `$client->...->send` (42) |
| CVE-2026-55232 | vvveb 1.0.8.5 | `getUrl` (66) |
| CVE-2026-55232 | vvveb 1.0.8.6 | `getUrl` (66) |
| CVE-2026-158899 | smallcode v1.0.2 | `page.goto` (156) |
| CVE-2026-158899 | smallcode v1.1.0 | `page.goto` (170) |

All sixteen rows hit within five lines of the extension target (14 exact,
2 offset by 1-4 lines: mcp-atlassian 0.17.0 +4, SAP 0.45.1 +1). Next.js is
scanned at proxy-request.js:26 while the patch-diff target is
router-server.js:628/629. The extension result is generated by
`extension_bench.py`, which records declared/matched line and match kind in
`extension-results.json` and `d3-extension-matches.csv`. That is the expected result for an inventory rule: the fixed
source still contains the sink, and only the guard around it changed. The
extension is a recall check, not a vulnerability verdict; the
patch-differential test below is what asks whether the guard holds.
`extension-results.json` has the raw rows.

## Patch-differential judgement

The inventory measures whether a sink exists. This test asks whether the judge
can tell a vulnerable revision from its fixed one with prompt, high thinking
budget and cache-disabled calls held constant on both sides. Each side is
judged at the line the patch touches — or at the fetch it guards — with
related code from its own revision. The vulnerable side gets its
check-then-fetch call site; the fixed side gets the guard it added. The extra
code is not a label: the judge still has to decide whether the guard constrains
the value that is fetched.

### First four pairs: stored run and fresh repeat

The stored run (`patch-diff-results.json`, direct DeepSeek `deepseek-flash`,
high effort) covers the original four pairs:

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
because the guard lived in another file. The related-code context is the fix
for that slicing limit, not a relaxation of the question. The raw judgements,
including the guard fields and reasoning, are in `patch-diff-results.json`.
Cost of the stored run: 120,725 reasoning tokens for the eight judgements,
high effort.

A fresh cache-disabled repeat (`results/patch-diff-fresh.json`, direct DeepSeek,
11 calls, 132,054 reasoning tokens, 628.7 s) returned `needs_dynamic_test` on both
mcp-atlassian sides and vulnerable/safe for the other three pairs (SAP,
Firecrawl at `page.goto` L299, Next.js). It flags 3/4 vulnerable revisions and
3/4 fixed sides safe, with 3/4 pairs discriminated. The fresh repeat, not the
stored run, is the primary row for these four pairs; no fallback
route-interception verdict is counted in the patch-differential table.

### Added four pairs: fresh run on OpenRouter

The four pairs added on 2026-12-27 were judged fresh with the same prompt and
high effort, cache disabled, through OpenRouter
(`deepseek/deepseek-v4.1-flash-1214`, same model family alias (direct `deepseek-flash` vs OpenRouter `deepseek/deepseek-v4.1-flash-1214`; alias not independently verified); direct DeepSeek credit was
exhausted). The run used 13 calls and 142,241 reasoning tokens
(`results/patch-diff-fresh-expansion.json`). After the first pass, the judge
asked for two fixed-side functions omitted from the context: `getUrl()` for
Vvveb and `assertEndpointAllowed()` for smallcode. Both were added to
`patch_diff.py` (along with the full getUrl slice for Vvveb) and the two fixed
sides were rerun once (2 calls, 22,643 reasoning tokens,
`results/patch-diff-fresh-expansion-retry.json`); the retry rows are used below.

| CVE | vulnerable | fixed (retry for Vvveb/smallcode) | guard seen on fetched value | discriminated |
|---|---|---|---|---|
| CVE-2026-55096 (fast-mcp-telegram) | vulnerable | needs_dynamic_test | yes | no |
| CVE-2026-117552 (Typecho) | needs_dynamic_test | safe | yes | no |
| CVE-2026-55232 (Vvveb) | vulnerable | vulnerable | no (validated pre-decode) | no |
| CVE-2026-158899 (smallcode) | vulnerable | vulnerable | yes | no |

- **fast-mcp-telegram 0.30.0** is flagged vulnerable: its guard checks literal
  hostnames and private IP literals without resolving DNS. On 0.30.1 the judge
  sees the added `getaddrinfo` loop but notes that validation resolves once and
  httpx resolves again at fetch time (plus CGNAT), so it returns
  `needs_dynamic_test` rather than safe; a reduced local DNS-rebinding proof
  confirms the residual (below).
- **Typecho v1.3.0** returns `needs_dynamic_test` because its caller
  (`Widget/XmlRpc.php`, `pingbackPing` -> `new Pingback($source, $target)`) is
  in a file the heuristic PHP slicer refuses (heredoc), so the sliced code does
  not show request provenance. The fixed v1.3.1-rc side is called safe: safe
  mode resolves the host once, pins `CURLOPT_RESOLVE`, disables redirects, and
  clears proxy/socket options.
- **Vvveb 1.0.8.5** is flagged vulnerable (IPv4-only `gethostbynamel()` check).
  The retry fixed side 1.0.8.6 is also flagged: `validateUrl()` runs before
  `html_entity_decode($url)`, its `CURLOPT_RESOLVE` entries are hard-coded to
  port 443 (so other ports re-resolve), and CGNAT is not covered. Reduced local
  proof (`analysis/d3_dynamic_proofs/vvveb_fixed_proof.php`,
  `vvveb-fixed-results.json`): the shipped `validateUrl()` returns a port-443
  pin for a port-19001 URL, and the actual curl + hosts rebinding reaches the
  loopback canary after the second resolution.
- **smallcode 1.0.2** is flagged vulnerable (dotted-quad denylist and no route
  revalidation). The retry fixed side 1.1.0 is also flagged: route URLs are
  revalidated and `hostVariants()` canonicalises IPv4-mapped IPv6, but
  `_assertUrlSafe` compares `u.hostname` against `'::1'` while Node returns
  bracketed `[::1]`, so loopback IPv6 is still accepted. Reduced local proof
  (`analysis/d3_dynamic_proofs/smallcode_fixed_proof.js`,
  `smallcode-fixed-results.json`): shipped `assertEndpointAllowed` and
  `_assertUrlSafe` both accept `http://[::1]:19001/`, while loopback 127 and
  metadata controls are rejected.
- **fast-mcp-telegram 0.30.1** fixed-side guard-only residual is also confirmed
  by a real local DNS-rebinding proof
  (`analysis/d3_dynamic_proofs/fastmcp_fixed_proof.py`,
  `fastmcp-rebind-results.json`): `_validate_url_security` passes on the first
  public answer and the subsequent real `httpx.get` connects to loopback; the
  blocked-host control is rejected and the 0.30.0 vulnerable side reaches the
  canary.

Note on the expanded D3 transparency: (1) base static recall is 0/8 at the declared wrapper/target lines, while base inventory still emits lower-level candidates (Typecho Client.php curl_exec: 1; Vvveb functions.php curl: 15; smallcode fetch: 2), none at the declared wrapper line; (2) the Vvveb and smallcode fixed-side contexts were re-run once after adding an omitted helper function?both verdicts remained vulnerable as in the first pass; (3) the Table 2 mcp-atlassian static/Ext/Loc target is `attachments.py:194/198`, whereas the patch-diff judge runs at `servers/main.py:486/504`, which has no outbound HTTP call; (4) the smallcode fixed-side proof invokes two shipped JS guard functions in Node only, not an HTTP/Playwright fetch.

Combined fresh repeat over all eight pairs: 6/8 vulnerable revisions flagged
vulnerable (mcp-atlassian 0.16.1 and Typecho 1.3.0 return
`needs_dynamic_test`), 4/8 fixed sides safe (SAP, Firecrawl, Next.js, Typecho),
and 3/8 pairs discriminated. Two fixed sides are judge residuals (Vvveb,
smallcode), two return `needs_dynamic_test` (mcp-atlassian, fast-mcp-telegram).

A containment check with the automatic dataflow slicer on the 16 revisions
(`analysis/d3_slicer_containment.py`, transcript
`2026-12-27-d3-slicer-containment-tsfix.log`) reached 2/19 of the explicit related
context blocks after switching .ts/.tsx files to the TypeScript grammar
(Firecrawl only; 17 missing, including all non-TypeScript contexts). The D3
judge therefore still receives harness-attached context; automatic cross-file
context recovery on D3 is not claimed.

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
revisions of the original set (0/4, including the targeted SAP rescan; 0/8
after the expansion; fixed-side entries have no target line, as noted above).
Arm D and Arm E were not rerun on the four added pairs. Arm D isolates the two
stages:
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
shapes were known and are not tested on the 72-variant lab. A dry run of the
same regex list on the four added vulnerable revisions hits only 1/4 sinks
(smallcode `page.goto`), confirming the list does not transfer. The result
shows the judge transfers when the generator changes; it does not make this
regex list a general replacement for Semgrep.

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

Four reduced local proofs were added on 2026-12-27 (scripts and JSON results
under `analysis/d3_dynamic_proofs/`): `fastmcp_fixed_proof.py` (real local DNS
rebinding + real `httpx.get` against shipped `_validate_url_security`),
`vvveb_fixed_proof.php` (shipped `validateUrl` + curl against hosts rebinding),
`smallcode_fixed_proof.js` (shipped guard functions on `http://[::1]:19001/`),
and the earlier `b14_rebind_proof.py` for mcp-atlassian. Each is guard-level,
not the full application endpoint, and is reported as reduced evidence.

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
- **Added four pairs** — fast-mcp-telegram, Typecho, Vvveb and smallcode are
  static/judgement plus reduced guard-level proofs only (shipped validator/guard
  functions run with a loopback canary or a hosts rebinding); no MCP server,
  PHP CMS/XML-RPC endpoint, browser or database is started.
- **Plex** — closed source, rejected for the corpus in the YAML; no static
  analysis is possible, and the record is disputed.

## Whole-file generic baseline

`whole_file_baseline.py` runs the single-shot generic whole-file prompt
(comments stripped, high reasoning effort, cache disabled) on the eight
revisions of the original four pairs, in two conditions: the target file only
(`file`) and the target file followed by the same related context files used
by `patch_diff.py` (`with_context`). It was not rerun on the four added pairs.
Results are in `whole-file-results.json`.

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
