# E3 D3 — historical labeled revision pairs

D3 is the historical pair tier of E3. It now contains eight public CVE revision
pairs (16 revisions): four original pairs and four added on 2026-12-27 to cover
PHP and additional real-world sink shapes (fast-mcp-telegram, Typecho, Vvveb,
smallcode). The tier is still **preliminary and underpowered** relative to the
10--20 pair target and is reported as an exploratory case study, not a
population estimate.

Source: `corpus/realworld/cve2026/patch_diff.py`,
`corpus/realworld/cve2026/patch-diff-results.json`,
`results/patch-diff-fresh.json` (ignored raw run),
`results/patch-diff-fresh-expansion.json` and
`results/patch-diff-fresh-expansion-retry.json` (ignored raw runs),
`corpus/realworld/cve2026/manifest.csv`,
`corpus/realworld/cve2026/d3-fresh-verdicts.csv`,
`corpus/realworld/cve2026/d3-extension-matches.csv`, and
`corpus/realworld/cve2026/results.md`. The package verifier recomputes the
headline D3 counts from the two de-identified CSVs.

## Original four pairs — stored run (direct DeepSeek)

| CVE pair | vulnerable | fixed | vulnerable verdict | fixed verdict | discriminated | label confidence and limits |
|---|---|---|---:|---:|---:|---|
| CVE-2026-27826 / 27825 (mcp-atlassian) | 0.16.1 | 0.17.0 | vulnerable | vulnerable | no | **high for vulnerable side** (reduced dynamic sink proof); fixed side reclassified vulnerable after a local DNS-rebinding proof — reduced harness, not full server |
| CVE-2026-89111 (SAP Cloud SDK) | 0.45.1 | 0.45.2 | vulnerable | safe | yes | **medium-high** (vulnerable token request confirmed dynamically in reduced harness; fixed side is code-reviewed label, fixed revision not dynamically exercised) |
| CVE-2026-116066 (Firecrawl) | v2.11.585 | v2.11.586 | vulnerable | safe | yes | **medium-low** (static/source and stored judgement; full service build absent, fixed side code-reviewed) |
| CVE-2026-44578 (Next.js) | 15.5.15 | 15.5.16 | vulnerable | safe | yes | **medium-low** (static/source and stored judgement; full WebSocket-upgrade path not built, fixed side code-reviewed) |

## Original four pairs — cache-disabled fresh repeat (2026-12-25, direct)

`results/patch-diff-fresh.json` (11 calls, 132,054 reasoning tokens, 628.7 s)
returned `needs_dynamic_test` on both mcp-atlassian sides and
vulnerable/safe on SAP, Firecrawl (`page.goto` L299) and Next.js. It flags
3/4 vulnerable revisions and 3/4 fixed sides safe, with 3/4 pairs discriminated.

## Added four pairs — cache-disabled fresh run (2026-12-27, OpenRouter)

Run with the same model family alias (direct `deepseek-flash` vs OpenRouter `deepseek/deepseek-v4.1-flash-1214`; alias not independently verified) (`deepseek/deepseek-v4.1-flash-1214`) through
OpenRouter because direct credit was exhausted: 13 calls / 142,241 reasoning
tokens for the first pass. After the first pass the judge requested two omitted
fixed-side functions (`getUrl()` for Vvveb, `assertEndpointAllowed()` for
smallcode); contexts were corrected in `patch_diff.py` and the two fixed sides
rerun once (2 calls / 22,643 reasoning tokens). Final rows:

| CVE pair | vulnerable | fixed | vulnerable verdict | fixed verdict | discriminated | limits |
|---|---|---|---:|---:|---:|---|
| CVE-2026-55096 (fast-mcp-telegram) | 0.30.0 | 0.30.1 | vulnerable | needs_dynamic_test | no | fixed guard resolves once, fetch re-resolves (B14); reduced local DNS-rebinding proof confirms fixed residual and 0.30.0 canary fetch |
| CVE-2026-117552 (Typecho) | v1.3.0 | v1.3.1-rc | needs_dynamic_test | safe | no | vulnerable caller file not sliceable by heuristic PHP slicer (heredoc); fixed side pins resolved address |
| CVE-2026-55232 (Vvveb) | 1.0.8.5 | 1.0.8.6 | vulnerable | vulnerable | no | fixed validates before `html_entity_decode` and hard-codes `CURLOPT_RESOLVE` port 443; reduced local proof shows a port-19001 URL pins :443 and curl reaches the loopback canary |
| CVE-2026-158899 (smallcode) | 1.0.2 | 1.1.0 | vulnerable | vulnerable | no | fixed revalidates route URLs but `_assertUrlSafe` misses bracketed `[::1]`; reduced local guard-level proof accepts `http://[::1]:19001/` while rejecting loopback-127 and metadata controls |

## Combined fresh-repeat result (eight pairs)

- Vulnerable revisions flagged vulnerable: **6/8** (mcp-atlassian 0.16.1 and
  Typecho 1.3.0 return `needs_dynamic_test`).
- Fixed sides called safe: **4/8** (SAP, Firecrawl, Next.js, Typecho). Two
  fixed sides are judge residuals (Vvveb, smallcode); two return
  `needs_dynamic_test` (mcp-atlassian, fast-mcp-telegram).
- Pairs discriminated: **3/8** (SAP, Firecrawl, Next.js).
- Base static tiers: **0/8** sink-line candidates at the declared wrapper/target
  lines on vulnerable revisions (including targeted SAP rescan, 0 findings);
  base inventory still emits lower-level candidates away from those wrapper
  lines (Typecho `Client.php` `curl_exec`: 1; Vvveb `functions.php` curl: 15;
  smallcode fetch: 2). Extension: **16/16** sink rows within five lines (14
  exact, 2 offset by 1--4 lines; Next.js is scanned at `proxy-request.js:26`
  while the patch-diff target is `router-server.js:628/629`).
- The first-four pairs used the direct DeepSeek endpoint; added pairs used
  OpenRouter with the same model family alias (direct `deepseek-flash` vs OpenRouter `deepseek/deepseek-v4.1-flash-1214`; alias not independently verified) (endpoint mix is a limitation).
- Labels are tiered: reduced local proofs cover mcp-atlassian (residual),
  SAP-vulnerable, fast-mcp-telegram (fixed residual + vulnerable fetch),
  Vvveb (fixed residual), and smallcode (fixed-level guard proof); the remaining
  labels rely on source review/judgement. The smallcode proof invokes two
  shipped JS guard functions in Node only, not an HTTP/Playwright fetch.
  Vvveb/smallcode fixed contexts were re-run once after adding an omitted
  helper (verdicts unchanged from the first pass). mcp-atlassian static/Ext/Loc
  target `attachments.py:194/198`, while the patch-diff judge runs at
  `servers/main.py:486/504` (no outbound HTTP call). Proof scripts/results are
  under `analysis/d3_dynamic_proofs/` (plus the earlier mcp-atlassian B14 proof
  in `corpus/realworld/cve2026/b14_rebind_proof.py`).
- Automatic dataflow-slicer containment on D3 reached 2/19 explicit context
  blocks across the 16 revisions after switching .ts/.tsx files to the
  TypeScript grammar (both on Firecrawl); the other 17 blocks, including all
  non-TypeScript contexts, are attached by the harness (`analysis/d3_slicer_containment.py`,
  `results/d3-slicer-containment.json`).

## Whole-file baseline (first four pairs only)

`corpus/realworld/cve2026/whole-file-results.json` (comments stripped, with and
without related context) called 3/4 vulnerable revisions vulnerable and 4/4
fixed sides safe, but matched both tiered labels on only 2/4 pairs (SAP and
Next.js). It missed the Firecrawl vulnerable revision (called safe, crediting
three validators while the proxy re-resolved without pinning) and cleared the
mcp-atlassian 0.17.0 residual (called safe, though the local rebinding proof
confirms it). The baseline was not rerun on the four added pairs.

## Why eight pairs

The repository holds eleven CVE records: eight revision pairs plus two unusable
targets (WSO2 source not fetched / no `javac`; Plex closed source). The original
four pairs lacked PHP; Typecho and Vvveb add PHP and DNS-rebinding/address-family
guards, fast-mcp-telegram adds a Python client-object sink, and smallcode adds a
JavaScript browser-navigation/route-revalidation sink. No pair was invented to
reach a count.
