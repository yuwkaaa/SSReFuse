# Real-world corpus

Targets taken from published CVEs, plus one intentionally vulnerable real
application (OWASP Juice Shop), kept apart from `corpus/labs/` because the two
answer different questions.

`corpus/labs/` is written here, after the fact, against a guard taxonomy. Every
variant has a label a prober reproduced, so precision and recall mean something
over it. What it cannot tell you is whether a detector works on code nobody
wrote for it.

This directory is the other half, and its value is a property of its dates. A
model may have read a 2024 CVE and its patch during training; it cannot have
read one published after its cutoff. Running the same detector, the same prompt
and the same model over both halves separates "the method found it" from "the
model remembered it" -- which is the question a benchmark on public CVEs cannot
answer on its own.

## Layout

    cve2026/manifest.csv      the index: one row per CVE target
    cve2026/<CVE>.yaml        per-target metadata, quoted from the CVE record
    cve2026/results.md        what was statically and dynamically measured
    cve2026/static_bench.py   Semgrep smoke test over the fetched sources
    cve2026/dynamic_bench.py  reduced canary harness for the two Python targets
    cve2026/extension_bench.py  recall check for real-world sink shapes
    cve2026/patch_diff.py     LLM judgement of vulnerable vs fixed revisions
    cve2026/patch-diff-results.json  the raw patch-differential judgements
    cve2026/agent_fallback.py  arm D: oracle + LLM locator + import context
    cve2026/agent-fallback-results.json  the fallback run
    cve2026/arm_e_regex.py    arm E: plain-regex generator, no Semgrep
    cve2026/arm-e-results.json  the regex-generator run
    cve2026/b14_rebind_proof.py  real local DNS-rebinding proof for mcp-atlassian 0.17.0
    cve2026/rebind-results.json  the rebinding proof's DNS, canary and child results
    juice-shop/               a self-contained real-app SSRF proof
    _src/                     checked-out vulnerable sources, gitignored

`_src/` does not exist in a fresh clone and is created on demand. The whole
path is ignored on purpose, with no `.gitkeep` exception: the sources are
large, they are someone else's code, and a benchmark that vendored vulnerable
copies of other people's software into its own history is a benchmark nobody
wants to clone. Ignoring the directory rather than its contents also means a
stray file dropped in there cannot be staged by accident. The YAML files carry
what is needed to fetch an exact version.

## Where the data comes from

Every version range and score in the YAML files is quoted from that CVE's own
record at `cveawg.mitre.org/api/cve/<id>`, with the assigning CNA named. Not
from a vulnerability aggregator and not from a vendor blog: both were checked
against the record while this list was built, and one disagreed -- see the
`disputed` note on CVE-2026-96652.

Anything not in the CVE record is marked as such. "Chains to RCE" is a claim
about two bugs together, and where the record does not say it, the YAML says
who did.

## Juice Shop

`juice-shop/` is a real application, not a CVE entry. It is a self-contained
Docker lab: the pinned official image, an internal canary, and a PoC that makes
the Juice Shop server fetch `http://canary:8080/ssrf-proof` through
`POST /profile/image/url`. The canary is not published to the host, so the log
line is proof that the server, not the client, made the request. The run also
attempts the official 6-star `ssrfChallenge` URL as a bonus; completion of that
official challenge is not established by this run.

The image is pinned by digest and was checked against its OCI labels, the
official Juice Shop README and the GitHub `v20.1.1` release before it was used.
See `juice-shop/README.md` for the provenance, isolation model and expected
output.

Juice Shop is a sanity check, not a scored corpus member: it has no per-variant
ground truth, so it does not enter the precision/recall table.

## Running the CVE targets

The eleven CVE records (eight revision pairs plus two unusable targets) have a
static smoke test over the fetched sources and two reduced dynamic harnesses;
see `cve2026/results.md`. Correction (2026-12-25): the original base smoke bench
omitted SAP's CVE sink file and scanned the sibling
`agent_memory/_http_transport.py` instead; a targeted rescan of
`destination/_http.py` returned 0 findings for both base configs, and
fixed-side entries carry `sink_line=0` so they cannot register a sink hit.
Base recall is therefore 0/4 on the original four vulnerable revisions and
0/8 after the 2026-12-27 expansion (fast-mcp-telegram, Typecho, Vvveb,
smallcode). The base tiers are real-world false negatives: the rules see the
lab's `requests.get`/`fetch`/`http.get` shapes, not the session-method,
OAuth-token, client-object, fluent PHP send, helper call, Playwright-navigation
or proxy-hop shapes these products use.

Two extensions use the same sources. A recall-oriented rule file
(`rules/semgrep/realworld-inventory.yaml`) finds all sixteen sink rows, on both
sides of each of the eight pairs (16/16 within 5 lines: 14 exact, 2 offset by
1-4 lines), because
the fixed source still contains the sink. The patch-differential harness then
asks the question the inventory cannot: with the model, prompt and thinking
budget held constant, does the judge call the vulnerable revision vulnerable
and the fixed revision safe? On the original four pairs (direct DeepSeek
endpoint) it does for SAP, Firecrawl and Next.js (3/4), while mcp-atlassian
0.17.0 remains DNS-rebinding-vulnerable by local proof. On the four added pairs
(OpenRouter DeepSeek endpoint) the judge flags fast-mcp 0.30.0, Vvveb 1.0.8.5
and smallcode 1.0.2 vulnerable, returns n.d. on Typecho's unsliced caller and
fast-mcp 0.30.1's unpinned re-resolution, and treats the Vvveb and smallcode
fixed sides as residuals; see `cve2026/results.md` for the detailed table,
context corrections and reasoning.

Arm D covers the case the reviewer will ask about: Semgrep found no sink, so
the agent located one itself and judged it. Base rules were 0/4 on the original
four files; the locator found the sink in 4/4, and the judge — following
imports when it asked for more code — called all 4 vulnerable. The harness is
`cve2026/agent_fallback.py`; the dependency analysis is `docs/REVIEW-RQ1.md`.
Arm E replaces the generator with plain regexes (`cve2026/arm_e_regex.py`):
9 candidates, 4/4 sink hits, 4/4 vulnerable judgements, no Semgrep; a dry run
of that list on the four added vulnerable files hits only 1/4 sinks
(smallcode), showing the post-hoc list does not transfer.

Full builds of Firecrawl, Next.js, and the four added targets are not done;
WSO2 and Plex are blocked as described in that file. Juice Shop is the
real-app dynamic check described above.

The CVE targets are not in `corpus/ground-truth.yaml`, and no number in the
scored 72-variant table comes from them.
