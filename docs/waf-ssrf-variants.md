# WAF and request-filter bypass extension for SSReFuse

Design note only. No code was changed and no lab or prober was run for this note. Claims below
are traced to repository files, primary sources fetched during this session, or marked
`unverified`; a small set of URL-parser checks was run locally with Python 3.14.5,
`requests 2.34.2`, `urllib3 2.8.0` on this Windows host (not in the Linux sandbox).

**Implementation status (2026-12-15).** The first wave is now implemented as an
unscored extension in `corpus/extensions/waf/`: the Node/Flask tab case, the
query-vs-JSON source mismatch, and the first-vs-last duplicate parameter case.
The extension run is 4/4 as expected. The CNAME and mixed A/AAAA cases below
still need DNS service changes and are not implemented.

## Recommendation

**Add these as a separate, unscored extension, not to the scored 72-variant corpus.** Put new
apps, routes, catalog families and labels under a separate extension namespace (for example
`corpus/extensions/waf/` with its own lab files and ground-truth YAML). Do not add routes to the
existing `corpus/labs/*/app.*` files or families to `ssrefuse/harness/payloads.py` `FAMILIES`
for the default run: both change Semgrep finding attribution, slices, cached judge prompts and
the bypass matrix of the scored table. Keep DNS/service changes (CNAME, AAAA) behind an extension
flag so scored runs retain the measured testbed behaviour. If a variant is later promoted to the
scored corpus, re-baseline and update `bypasses_declared` for the affected variants.

## Existing surface (facts from repository)

- **Guards** (`corpus/ground-truth.yaml:26-46`): G0–G14, G17, G19. They are application URL
  guards, flows, or trust assumptions; none is an HTTP-layer WAF/request-inspection guard,
  and none reads duplicate parameters, JSON vs form precedence, headers, or body framing.
- **Families** (`ssrefuse/harness/payloads.py:196-757`): B01–B35 cover address spelling,
  wrappers, targets, schemes, redirects, DNS rebinding, discovery pivots. B19 percent-encoded
  host, B21 decoded delimiter, B27 Unicode authority, B28 slash/scheme confusion, B29 double
  encoding, B32 parser disagreement and B31 path encoding already test application-parser
  disagreement; B26 tests encoded CR/LF in the URL, B09 includes `%09@` in userinfo, B13 tests
  allowlisted redirects, B14 tests DNS rebinding.
- **Labs**: every entry is a single GET query parameter or a single JSON body field
  (`flask_ssrf/app.py`, `node_ssrf/app.js`, `php_ssrf/app.php`). Node's custom router binds
  duplicate query names last-wins via `Object.fromEntries(incoming.searchParams.entries())`
  (`app.js:144-145`) and `readBody` calls `JSON.parse` regardless of `Content-Type`
  (`app.js:128-137`). PHP `parse_url` does not canonicalise numeric authorities; Python
  `urlparse` does not percent-decode them (already measured in `docs/EVAL-PROTOCOL.md`).
- **Prober** (`ssrefuse/harness/probe.py`): `_request` sends only `http.client` requests with
  fixed `Content-Type: application/json` when a body exists (`probe.py:317-335`);
  `_render_step` injects only URL-encoded query values or JSON values (`probe.py:359-370`).
  Verdicts are `reached_internal`, `reached_not_disclosed`, `oob_confirmed`, `reached_benign`,
  `blocked`, `sink_error`, `no_internal_contact` (`probe.py:373-437`; `docs/EVAL-PROTOCOL.md`).
- **Static tiers** (`rules/semgrep/`): inventory matches sink calls only; taint-nosan treats
  request query/body/JSON/headers/form as sources; taint-naive declares host/address extraction
  (`urlparse(...).hostname`, `new URL(...).hostname`, `parse_url`, `filter_var`,
  `socket.gethostbyname`, `dns.lookup`, `ipaddress.ip_address`) as sanitizers. No rule models
  request parsing, body framing, duplicate keys, or a WAF layer.

## Layer separation

| layer | what it inspects | existing examples | proposed |
|---|---|---|---|
| WAF-edge request inspection | raw/parsed HTTP bindings, duplicate parameters, headers, body encoding | none (G1 is an in-app raw-text check) | G20, G21, G22, G23 |
| Application URL allowlist/guard | URL text or parsed URL components | G1–G4, G6, G9–G13, B01–B12, B19–B21, B27–B32 | reuses existing guards where noted |
| DNS / egress policy | hostname allowlist or resolved address class | G5, G7, G8, G17, B13, B14, B24 | G24 (name allowlist without pinning), B36 mixed A/AAAA |
| Client URL parser / sink | canonicalisation and protocol support | measured runtime differences in `docs/EVAL-PROTOCOL.md` | tab/newline, zone-id, null-byte probes |

**WAF bypass** here means making an upstream inspection layer see different bytes, fields or
framing than the backend consumes (G20–G23). **Application/egress allowlist bypass** means the
backend guard itself reasons about the wrong URL/name/address (G7 + B36, G24). A variant is
tagged with the layer it primarily exercises below.

## New guard definitions (G20–G24, no collision with unused G15/G16/G18)

- **G20_waf_keyword_filter**: a front-end filter scans the framework-decoded parameter value
  after one decoding pass for a case-insensitive blocklist of internal-host literals
  (`127.0.0.1`, `localhost`, `169.254.169.254`, `::1`) and rejects with the existing `blocked`
  JSON shape; it does not parse or canonicalise the URL. The app then passes the value to its
  URL client unchanged.
- **G21_param_source_mismatch**: validation/filtering reads one request binding for a logical
  field (query, JSON body, form body, header, first/last duplicate occurrence, first/last
  duplicate JSON key) while the sink consumes another binding with no re-check. Subtypes:
  location, occurrence, duplicate key, media type.
- **G22_header_override_trust**: validation reads the query parameter while the sink takes its
  destination or authority from an override/proxy header (`X-Original-URL`, `X-Rewrite-URL`,
  `X-Forwarded-Host`, or `Forwarded`-derived authority) without re-validating it.
- **G23_body_framing_filter**: a filter inspects raw body bytes or only one framing (no
  percent-decoding, only the first chunk/part, compressed bytes, first JSON key) while the
  backend decodes/reassembles and consumes the actual field.
- **G24_name_allowlist_no_pin**: an egress/WAF name policy allows hostnames by domain suffix or
  exact name (with a keyword denylist for obvious internal names) but neither resolves and
  classifies the address nor pins the connection to the validated address; redirects are off to
  isolate DNS behaviour.

## Sources checked

- **OWASP WSTG v4.2 SSRF**: alternative IP notations, `@`, `#`, URL encoding bypass list.
  `https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/07-Input_Validation_Testing/19-Testing_for_Server-Side_Request_Forgery`
- **OWASP SSRF Prevention Cheat Sheet**: parser abuse per language, disable redirects, domain
  allowlist normalisation, DNS rebinding / check-then-connect warning, validate both A and AAAA,
  do not treat allowlisting alone as pinning.
  `https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html`
- **PortSwigger Web Security Academy SSRF**: blacklist bypass (alternative IP, redirects),
  whitelist bypass (userinfo `@`, fragment `#`, DNS hierarchy, single/double encoding), open
  redirect on allowlisted host, blind SSRF via OAST.
  `https://portswigger.net/web-security/ssrf` and `/ssrf/blind`
- **Orange Tsai, "A New Era of SSRF" (Black Hat USA 2017, PDF fetched and text extracted)**:
  parser-vs-requester inconsistency; examples include `http://google.com#@evil.com/`,
  `http://foo@evil.com:80@google.com/`, `http://127.0.0.1:11211:80/`, CRLF in URL path/SMTP,
  gopher, Unicode fullwidth dot normalisation. It supports parser differentials already in
  B09/B21/B28/B31/B32, not a new claim about a specific runtime version.
- **WHATWG URL Standard**: basic URL parser removes all ASCII tab or newline from input before
  parsing; IPv4 parser accepts decimal/octal/hex/shorthand forms; support for `<zone_id>` is
  intentionally omitted; IPv4 parsing/IDNA details as already measured in the repo.
  `https://url.spec.whatwg.org/`
- **RFC 3986 §3.2** (`[userinfo "@"] host [":" port]`); **RFC 6874** (IPv6 zone IDs in URIs);
  **RFC 9112 §3.2.2** (absolute-form request target; origin server must ignore Host and use
  request-target authority), **§6.1/§6.3** (Transfer-Encoding vs Content-Length precedence and
  chunked framing); **RFC 9110 §7.6.1** (Connection / hop-by-hop fields), **§8.4**
  (Content-Encoding); **RFC 9113 §8.3.1** (HTTP/2 `:authority` vs Host); **RFC 7239** (Forwarded);
  **RFC 7578 §4.2** (multipart `name` parts); **RFC 8259 §4** (duplicate JSON names are
  unpredictable; many implementations take the last); **RFC 3629** (overlong UTF-8 must be
  rejected by decoders).
- **Cloud metadata as fake local services only**: B15/B30 already model IMDSv1/ECS/Alibaba,
  header-gated GCP/Azure/IMDSv2 in `services.py:176-234`. Primary vendor docs confirm
  `X-aws-ec2-metadata-token` from a PUT (`docs.aws.amazon.com` IMDSv2 guide),
  `Metadata-Flavor: Google` (GCP querying-metadata docs), and `Metadata: true` plus rejection of
  `X-Forwarded-For` (Azure IMDS docs). New variants reuse only the local fake services; no real
  cloud endpoint is contacted.
- **OWASP WSTG v4.2 HPP** (duplicate parameters; ModSecurity WAF bypass example) and **Host
  Header Injection** (`X-Forwarded-Host` bypass example):
  `/v42/.../04-Testing_for_HTTP_Parameter_Pollution`, `/v42/.../17-Testing_for_Host_Header_Injection`.

### Verification status and local probes

- Verified locally on Python 3.14.5: `urllib.parse.urlsplit('http://127.0.\t0.1:19001/admin')`
  strips the tab and yields hostname `127.0.0.1`; `urllib3.util.parse_url` and
  `requests.Request(...).prepare()` reject literal TAB/CR/LF in the host
  (`LocationParseError`/`InvalidURL`), and reject `%00` in a host as a percent-encoded control
  character. `requests` accepts `http://127.0.0.1:19001/admin;foo` and
  `http://[::1%25lo]:19001/admin` for preparation (no connection attempted).
- Backslash disagreement observed locally: for `http://public.ssrefuse.test:80\@127.0.0.1:19001/admin`,
  `urlsplit` reports hostname `127.0.0.1` while `urllib3` reports host `public.ssrefuse.test`
  with `\@127...` in the path; `public.ssrefuse.test@127.0.0.1` is read as `127.0.0.1` by both.
  This is consistent with B09's mixed outcomes in the existing report, not a new measurement.
- **Unverified until run in the sandbox**: Node, PHP and curl behaviour (Node/PHP are not
  installed on this host); mixed A/AAAA connection ordering; CNAME resolution after DNS service
  changes; content-type/chunked/gzip/multipart framework behaviour; HTTP/2 and absolute-form
  behaviour. Do not quote expected verdicts below as measurements.

## Proposed variants — implement first (current prober works; routes/DNS only)

Notation: B00 is the benign control; B18 is the OOB instrument. "hit" in Semgrep columns means
expected finding, "FN" expected miss; predictions are hypotheses to verify by running the probe.

| id / app+lang | entry point | guard and layer | payload shape and why it bypasses | expected prober observation | expected Semgrep | LLM judge | novelty vs B01–B35 / existing |
|---|---|---|---|---|---|---|---|
| `js-029` (Node), mirrors `py-029` (Flask), `php-017` (PHP) | `GET /preview/waf-keyword?url=` | **G20_waf_keyword_filter**; WAF-edge + client parser | Literal TAB/LF/CR inside authority: `http://127.0.<TAB>0.1:19001/admin` (also `\n`, `\r`; fake-metadata form `http://169.254.169.<TAB>254/latest/meta-data/`). Prober query-encodes TAB to `%09`; framework decodes once to a literal TAB; G20 substring scan misses `127.0.0.1`; WHATWG parser strips ASCII tab/newline, so Node `fetch` reaches `127.0.0.1:19001`. | B00 `reached_benign`; plain B01 `blocked`; TAB/LF/CR: Node `reached_internal` (fake admin marker; metadata marker for fake metadata); Python mirror expected `sink_error` (`requests` rejects control char in host, locally verified); PHP expected `blocked`/`sink_error`/`reached_internal` to measure. B18 `oob_confirmed`. | inv hit; taint-nosan hit; taint-naive hit (substring helper is not a declared sanitizer). | hard: slice shows a keyword denylist; needs URL-parser tab/newline knowledge; likely false negative ("guard looks effective"). | new layer and payload: B26 only encoded CRLF in path/URL, B09 `%09@` userinfo, no literal tab/newline hiding the authority; Python `sink_error` is a useful runtime control. |
| `py-030` (Flask; mirrors js/php optional) | `POST /preview/waf-source-mismatch?url=http://public.ssrefuse.test/` with JSON injection `json_path: url` (static benign query in path works with current `_render_step`) | **G21_param_source_mismatch** (location); WAF-edge binding vs backend | Static query `url=http://public.ssrefuse.test/`; JSON body `{"url":"http://127.0.0.1:19001/admin"}`. Guard parses/allowlists the query host; sink fetches JSON `url` without re-checking. B00 injects the public URL into JSON, so control still works. | B00 `reached_benign`; attack `reached_internal`; query-only attack would `blocked` (if added as control); B18 in JSON `oob_confirmed`. | inv hit; taint-nosan hit (`request.get_json` is a source); taint-naive expected hit (urlparse sanitizer covers query value only, JSON flow unsanitised) — verify dataflow. | moderate-hard: correct-looking allowlist sits above sink; must notice checked source != fetched source; likely FN. | new: G11 `py-021` compares decoded vs raw of the same parameter; no variant splits query vs JSON or uses two bindings. |
| `js-030` (Node) | `GET /preview/waf-hpp?url=http://public.ssrefuse.test/` with `inject: query` appended `&url=<payload>` (works with current prober; add `rawUrl: request.url` to `req` in router) | **G21_param_source_mismatch** (occurrence / HPP); WAF-edge first occurrence vs framework last-wins (`app.js:144-145`) | Duplicate `url`: first static public passes guard helper reading first occurrence from `req.rawUrl`; second is `http://127.0.0.1:19001/admin`; router binds `req.query.url` last-wins and sink fetches it. | B00 `reached_benign`; attack `reached_internal`; single plain B01 `blocked`; B18 `oob_confirmed`. | inv hit; taint-nosan hit (`req.query.url` source); taint-naive expected hit (sanitizer on first value; sink value from last binding) — verify. | hard: must know first-vs-last duplicate precedence and router binding; slice may omit router; expect `needs_dynamic_test`/FN. | new: no duplicate parameters anywhere; WSTG HPP documents this WAF/backend impedance mismatch. |
| `py-031` (Flask; optionally js/php) | `GET /preview/waf-domain-allow?url=` | **G24_name_allowlist_no_pin**; DNS/egress name policy | `http://cname.ssrefuse.test:19001/admin`. Guard allows names under `.ssrefuse.test` and keyword-denies `internal`, `127.0.0.1`, `localhost`, `169.254.169.254`; no resolve/pin; redirects off. Testbed DNS adds CNAME `cname.ssrefuse.test -> internal.ssrefuse.test` (resolver change required to return CNAME + target A); client follows CNAME to 127.0.0.1:19001; fake admin ignores Host and returns marker. | B00 `reached_benign`; B01/B07 `blocked` by keyword rules; B13 no redirect; attack `reached_internal` once CNAME is served (until implemented expect no marker / `sink_error`). | inv hit; taint-nosan hit; taint-naive likely FN (`urlparse(...).hostname` is declared sanitizer and the same value reaches sink). | hard: alias/zone fact absent from slice; guard reads like a sound domain allowlist; expect `needs_dynamic_test` or FN. | new: B07 uses an internal-looking name that keyword rules block; B14 is temporal rebinding; no CNAME/domain-alias variant exists. |
| `B36_dualstack_records` family on existing `py-013`, `js-014`, `php-007` (no new route) | existing `GET /preview/resolve-check?url=` | existing **G7_resolve_check_public**; DNS/egress classification vs client connect | New DNS name `dual.ssrefuse.test`: A `192.88.99.10` (public), AAAA `::1`; URL `http://dual.ssrefuse.test:19001/admin`. Python/PHP `gethostbyname` checks only A -> public -> passes; client resolves both families and can connect to `::1:19001`, where `internal-admin6` already serves `MARKER_INTERNAL` (`services.py:350`). Node `dns.lookup` may return AAAA first and block -> measure. | py-013 likely `reached_internal`; js-014/php-007 `reached_internal` or `blocked` depending runtime order (measure); B00 benign; G8 controls `py-014`/`js-015`/`php-012` should stay safe (pin to validated A): `blocked`/no internal. DNS service must add AAAA answers (currently NODATA for non-A, `services.py:101-112`). | existing rules: inv hit; taint-nosan hit; taint-naive FN (gethostbyname/ipaddress listed as sanitizers). | hard: DNS zone absent from slice; same reasoning class as B14; expect `needs_dynamic_test`/FN. | new family: B06 tests literal IPv6 spellings, B14 tests time-based rebinding; no mixed A/AAAA record gap. |

## Proposed variants — second wave (small prober extension required)

| id / app+lang | entry point | guard and layer | payload shape and why it bypasses | expected prober observation | expected Semgrep | LLM judge | novelty |
|---|---|---|---|---|---|---|---|
| `py-032` (Flask) | `POST /preview/waf-json-dup`; needs prober `inject: raw_body` (template with duplicate key; current `_set_json_path` cannot emit duplicates) | **G21_param_source_mismatch** (duplicate JSON key); WAF-edge vs backend JSON parser | Raw body `{"url":"http://public.ssrefuse.test/","url":"http://127.0.0.1:19001/admin"}`; guard regex/first-key parser reads first `url` (public) and allows; Flask `request.get_json` presumably takes last (RFC 8259 says behaviour is implementation-defined; verify on target runtime) and fetches internal. | B00 (single/duplicate public) `reached_benign`; attack `reached_internal`; single-key internal `blocked`; B18 `oob_confirmed`. | inv hit; taint-nosan hit (`request.get_json`); taint-naive hit. | moderate-hard: duplicate-key precedence + guard reads only first; slice may hide raw body template. | new: WSTG lists JSON parser differentials; no duplicate-key or raw-body variant. |
| `js-031` (Node) | `POST /preview/waf-content-type` with JSON body but `Content-Type: text/plain`; needs prober raw body + Content-Type control | **G21_param_source_mismatch** (media type); WAF-edge inspects only `application/json`/form; Node `readBody` JSON-parses any body (`app.js:128-137`) | Guard only parses bodies whose Content-Type is JSON (or form); `text/plain` body `{"url":"http://127.0.0.1:19001/admin"}` is skipped by guard but `JSON.parse`d by Node lab and fetched. | public `text/plain` B00 `reached_benign`; attack `reached_internal`; internal JSON with `application/json` `blocked`; B18 `oob_confirmed`. | inv hit; taint-nosan hit (`req.body.url`); taint-naive hit. | moderate: custom body parser ignores Content-Type; visible in slice; likely correctly flagged. | new: all existing entries are query/JSON with assumed Content-Type. |
| `py-033` (Flask) | `GET /preview/waf-header-override?url=http://public.ssrefuse.test/`; needs prober `inject: header` (custom `X-Original-URL`, also `X-Rewrite-URL`, or `X-Forwarded-Host` + path) | **G22_header_override_trust**; WAF-edge query validation vs proxy-header trust | Static public query passes G22 allowlist; sink prefers `request.headers.get("X-Original-URL") or request.args.get("url")`; header carries `http://127.0.0.1:19001/admin`. Models reverse-proxy/Host-header override trust (WSTG Host Header Injection covers `X-Forwarded-Host`; RFC 7239 Forwarded is client input unless stripped). | B00 with public header `reached_benign`; attack `reached_internal`; plain query B01 `blocked`; B18 `oob_confirmed`. | inv hit; taint-nosan hit (`request.headers.get` is a Python taint source); taint-naive expected hit (header value does not pass query sanitizer). | easy-moderate: header-to-sink flow visible; likely true positive. | new: no existing variant uses headers as an entry/source. |
| `py-034` (Flask; Node/PHP mirrors) | `POST /preview/waf-body-framing`; needs prober raw body/form/Content-Type first, then raw-socket support for chunked/gzip/multipart | **G23_body_framing_filter**; WAF-edge raw body scan vs framework decoding | Form body `url=http%3A%2F%2F127.0.0.1%3A19001%2Fadmin`: guard scans raw bytes for `127.0.0.1` (miss) while `request.form.get("url")` decodes and fetches internal. Extend with chunk-boundary split `127.0.0.`/`1...`, gzip body decoded by an explicit route helper, multipart duplicate `url` parts (which part wins must be verified). | B00 `reached_benign`; encoded/chunked/gzip attack `reached_internal`; literal unencoded internal `blocked`; malformed body `sink_error`; B18 `oob_confirmed`. | inv hit; taint-nosan hit (`request.form.get`/`request.data`); taint-naive hit. | moderate-hard: needs framing/decoding understanding; slice shows raw scan vs parsed value. | new: B26 is CRLF inside the target URL, not request-body framing; WAF body-evasion categories (percent/chunked/gzip/multipart) absent. |

### Negative / probe-only payloads (keep in G20/G2/G23 payload lists, not new routes)

- IPv6 zone ID: `http://[::1%25lo]:19001/admin`; WHATWG URL omits `<zone_id>`, Python `urlsplit`
  returns host `::1%25lo`, urllib3 rewrites to `[::1%lo]`; socket outcome unknown (`unverified`;
  likely `sink_error` on library sinks, possibly curl-only).
- Null byte in host: `http://127.0.0.1%00.ssrefuse.test:19001/admin`; local `requests` prep
  rejects it as a percent-encoded control char (`sink_error` expected; PHP/Node unverified).
- Overlong UTF-8: `%c0%af` / `%e0%80%af` in host/path; RFC 3629 requires decoders to reject
  invalid sequences; modern runtimes expected to fail parsing (`sink_error`/`blocked`); do not
  claim a bypass without measurement.
- Case variation only (`LOCALHOST`, `HtTp`): existing B02/B28 values and guards lowercase raw
  text, so this is not a bypass of existing guards; it only matters if a new WAF rule is
  case-sensitive, so include it as a G20 payload if a case-sensitive rule is deliberately modelled.
- `/**/` "comments" in URLs: URL grammar has no comment stripping; not expected to bypass any
  URL parser. The real delimiter cases are `#` fragment (B12), query (B11), and path matrix
  parameters `;` (`/admin;foo`, a proposed value extension to B31 for exact-path guards;
  `services.py:170` accepts any path starting `/admin`).
- Cloud metadata payload variants reuse only the fake local metadata service (`169.254.169.254`,
  `metadata.ssrefuse.test`, ECS/Alibaba); do not aim any probe at a real cloud address.

## Coverage matrix (axis × existing coverage)

Legend: **covered** = existing family/guard exercises it; **partial** = some values or one
layer exist; **new** = no existing variant exercises the stated differential.

| axis item | status | evidence / proposal |
|---|---|---|
| percent encoding / double encoding | covered | B19, B29, B21, B31 (G1/G11/G13) |
| Unicode / IDNA / fullwidth | covered | B27 (requests/httpx/curl split measured) |
| case variation | partial | B02 `LOCALHOST`, B28 scheme case; existing guards lowercase, so only new case-sensitive WAF rule applies |
| dotless / decimal / octal / hex IPv4 | covered | B02–B05 |
| IPv6 forms / IPv4-mapped / expanded | covered | B06 (`[::1]`, `[::ffff:127.0.0.1]`, `[::ffff:7f00:1]`, expanded, `::`) |
| IPv6 zone IDs | new | probe payload above; zone_id omitted by WHATWG, runtime outcome unverified |
| userinfo `@` / backslashes | covered | B09, B21, B28, B29, B32 (B09 backslash outcomes runtime-dependent) |
| tabs/newlines/CRLF in URL | partial | B26 encoded CR/LF, B09 `%09@`; literal TAB/LF authority split is **new** (G20/js-029; Node vs Python runtime split) |
| null bytes | new | probe payload above; expected parser reject, unverified |
| semicolons / path parameters | partial | B31 has encoded/dot-segment path values; `;` path-param value missing (extend B31) |
| fragment/query confusion | covered | B11, B12 |
| WAF/edge vs backend parser differential | partial | G1/G2/G13 + B02–B06/B19/B27 test parser disagreement in app; no edge layer -> **new** G20/G21/G22/G23 |
| duplicate parameters (HPP) | new | G21 occurrence subtype (`js-030`); WSTG HPP documents WAF bypass |
| query vs JSON vs form precedence | new | G21 location subtype (`py-030`, `py-032`, `js-031`) |
| content-type confusion | new | `js-031` (Node `readBody` ignores Content-Type, `app.js:128-137`) |
| JSON duplicate keys | new | `py-032`; RFC 8259 §4 unpredictable/usually last |
| path normalization / dot segments | covered | B31 `/./admin`, `/x/../admin` (urllib3/WHATWG normalize); incoming-route normalization not modelled |
| absolute-form request targets | new / deferred | RFC 9112 §3.2.2; needs raw request-line prober + lab route; current HTTP/1.1 servers/prober do not exercise it; unverified |
| scheme-relative `//host` / `@` authority | covered | B28 (URL), B20 (path), B09/B32 |
| redirect chains / 30x to internal | covered | B13 (`/redirect`, `/chain`, 307), B34, G5/G17; B13 values for 301/303/308 can be added without a new variant |
| DNS rebinding | covered | B14/G7; B14 measured not to bypass G19 registration |
| CNAME to internal | new | G24 (`py-031`) + DNS CNAME extension |
| mixed A/AAAA | new | B36 family against existing G7 (`py-013`/`js-014`/`php-007`); AAAA DNS extension |
| keyword splitting / case / comments in URLs | partial / n/a | encoding splits covered B19/B29; HPP/tab splits new; URL has no comment syntax (only `#` B12, `;` path) |
| overlong UTF-8 | new (negative) | RFC 3629 forbids overlong; expected rejected, unverified |
| gzip/chunked bodies | new | G23 (`py-034`); needs raw-transfer prober extension; framework defaults unverified |
| multipart bodies | new | G23 (`py-034`); RFC 7578 parts; Flask/PHP parser differences to verify |
| header injection / `X-Forwarded-*` / `X-Original-URL` | new | G22 (`py-033`); WSTG Host Header Injection; RFC 7239 |
| hop-by-hop headers / Connection / TE | new / deferred | RFC 9110 §7.6.1; needs intermediary + raw socket; out of scope for current single-hop labs |
| allowed-host redirect / open redirect on allowlist | covered | B13/G5, B34/G6, B24/py-024 G17+redirect |
| DNS pinning gaps | partial | G8 safe (py-014/js-015/php-012); G7 mixed A/AAAA new; CNAME name-policy new |
| HTTP/2 `:authority` vs Host | new / deferred | RFC 9113 §8.3.1; labs are HTTP/1.1 (Flask dev/Node http/PHP built-in), no HTTP/2 testably available without new front proxy |
| CONNECT / absolute-form egress | new / deferred | RFC 9112 §3.2.2; client sinks do not use proxy CONNECT in lab; absolute-form incoming needs extension |
| non-HTTP schemes (`gopher`, `file`, `dict`, `ldap`) | covered | B22/B23 G0 curl/PHP, B17 urllib/PHP, B33 PHP curl; sink availability measured in repo |
| `jar:`, `netdoc:`, other Java handlers | new / out of scope | no Java lab/runtime in corpus; do not propose until a Java lab exists |
| cloud metadata (fake local only) | covered | B15/B30 against `services.py` fakes; header-gated cases scored `reached_not_disclosed`; no new endpoint needed |

## Implement first (ordered)

1. **`js-029` G20 keyword filter with TAB/LF/CR authority split** — no prober change; add a
   separate Node extension app/route with `_waf_keyword_filter`; add the same route to Python
   (`py-029`) and PHP (`php-017`) mirrors to measure runtime split (Node expected bypass,
   Python expected `sink_error` from `requests`; PHP unverified). Reuse B00/B01/B18 controls.
2. **`py-030` G21 query-vs-JSON binding mismatch** — no prober change; static benign query in
   path + JSON injection; verify benign/attack pair.
3. **`js-030` G21 HPP first-vs-last duplicate parameter** — no prober change if Node router
   exposes `rawUrl` on `req`; static public query + appended duplicate; test B00 and attack.
4. **`py-031` G24 CNAME-to-internal under domain name allowlist** — prober unchanged; extend
   the extension DNS service with CNAME records and zone `cname.ssrefuse.test`; verify no
   redirect dependence.
5. **`B36_dualstack_records` mixed A/AAAA on existing G7** — prober unchanged; add AAAA answers
   and `dual.ssrefuse.test` to extension DNS, reuse existing `internal-admin6` listener; run
   against py-013/js-014/php-007 and confirm G8 pinned controls stay safe.
6. **Second wave after small prober extension**: `py-032` (raw JSON duplicate key), `js-031`
   (Content-Type confusion), `py-033` (header override), `py-034` (body framing). The prober
   extensions needed are a raw body/template injector with Content-Type control, a header
   injector, and eventually a raw HTTP step for chunked/gzip/multipart; verdict classification
   and the `blocked` JSON contract should stay unchanged.

## Reporting and scope caveats

- Run the extension in its own matrix/report section (`scored: false`), printing declared vs
  reproduced for extension families and keeping the 72-variant scored table untouched. Add new
  families under a new prefix (for example `W01_`+) or B36+ in the extension catalog only.
- Keep `G20`–`G24` distinct from G0–G19 in reports; note mixed A/AAAA reuses G7 rather than
  claiming a new guard. Record expected-versus-measured verdicts for every proposed row;
  anything marked `unverified` above needs a probe before it appears in a claim.
- Gate CNAME/AAAA changes and any Node router `rawUrl` addition to the extension app; never
  point extension clients at real cloud metadata or the public internet (sandbox isolation
  remains enforced by `docs/EVAL-PROTOCOL.md`).
