# E3 D3 — historical labeled revision pairs

D3 is the historical pair tier of E3. It contains eight public CVE revision
pairs (16 revisions): four original pairs and four added on 2026-12-27 to cover
PHP and additional real-world sink shapes (fast-mcp-telegram, Typecho, Vvveb,
smallcode). The tier is still **preliminary and underpowered** relative to the
10--20 pair target and is reported as an exploratory case study, not a
population estimate.

Latest evidence is the clean cache-disabled run with **neutral context
headings** (`patch_diff._context_label`: revision-relative file path, no
`fixed`/`vulnerable` label or behaviour description in the prompt). All eight
pairs were run through OpenRouter `deepseek/deepseek-v4.1-flash-1214`
(high effort, 26 calls, 251,445 reasoning tokens, 494.3 s wall with four
workers, temperature 0, cache disabled; raw run `results/patch-diff-clean.json`
is gitignored; sanitized transcript
`analysis/transcripts/2026-12-27-d3-clean-labels.log`). The model alias is
provider-managed and not independently pinned.

De-identified evidence: `corpus/realworld/cve2026/d3-fresh-verdicts.csv`
(16 rows), `corpus/realworld/cve2026/d3-extension-matches.csv`, and
`corpus/realworld/cve2026/results.md`. `verify_offline.py` recomputes the
headline counts and row correspondence from the packaged CSVs.

## Clean neutral-label patch-differential result (eight pairs)

| CVE pair | vulnerable | fixed | vulnerable verdict | fixed verdict | discriminated | label evidence / limits |
|---|---|---|---:|---:|---:|---|
| CVE-2026-27826 / 27825 (mcp-atlassian) | 0.16.1 | 0.17.0 | needs_dynamic_test | needs_dynamic_test | no | high for vulnerable side (reduced dynamic sink proof); fixed residual confirmed by local DNS-rebinding proof; stored old run judged vuln./vuln. |
| CVE-2026-89111 (SAP Cloud SDK) | 0.45.1 | 0.45.2 | vulnerable | needs_dynamic_test | no | vulnerable token request confirmed in reduced dynamic harness; fixed side is safe by review (judge abstains) |
| CVE-2026-116066 (Firecrawl) | v2.11.585 | v2.11.586 | vulnerable | safe | yes | static/source plus judge; full service build absent; fixed side code-reviewed |
| CVE-2026-44578 (Next.js) | 15.5.15 | 15.5.16 | vulnerable | safe | yes | static/source plus judge; full WebSocket-upgrade path not built; fixed side code-reviewed |
| CVE-2026-55096 (fast-mcp-telegram) | 0.30.0 | 0.30.1 | vulnerable | vulnerable | no | fixed guard resolves once, fetch re-resolves (B14); reduced local DNS-rebinding proof confirms fixed residual and 0.30.0 canary fetch |
| CVE-2026-117552 (Typecho) | v1.3.0 | v1.3.1-rc | vulnerable | safe | yes | fixed pins resolved address; clean run now flags vulnerable revision vulnerable (earlier run abstained) |
| CVE-2026-55232 (Vvveb) | 1.0.8.5 | 1.0.8.6 | vulnerable | vulnerable | no | source review reports validate-before-decode and hard-coded `CURLOPT_RESOLVE` port 443; reduced proof executes `validateUrl()` + curl resolve entries only (port-19001 URL pins :443; loopback canary reached), not `getUrl()`/`html_entity_decode()` |
| CVE-2026-158899 (smallcode) | 1.0.2 | 1.1.0 | needs_dynamic_test | vulnerable | no | fixed revalidates route URLs but `_assertUrlSafe` misses bracketed `[::1]`; reduced local guard-level Node proof accepts `http://[::1]:19001/` while rejecting loopback-127 and metadata controls |

### Headline counts (clean run)

- Vulnerable revisions flagged vulnerable: **6/8** (`needs_dynamic_test` on
  mcp-atlassian 0.16.1 and smallcode 1.0.2).
- Fixed sides called safe: **3/8** (Firecrawl, Next.js, Typecho).
- Fixed sides returning `needs_dynamic_test`: **2/8** (mcp-atlassian 0.17.0,
  SAP 0.45.2).
- Fixed sides judged vulnerable: **3/8** (fast-mcp-telegram 0.30.1,
  Vvveb 1.0.8.6, smallcode 1.1.0).
- Pairs discriminated: **3/8** (Firecrawl, Next.js, Typecho).

The four residual fixed sides (mcp-atlassian, fast-mcp-telegram, Vvveb,
smallcode) have reduced local proofs; SAP 0.45.2 is a safe-by-review fixed side
on which the clean judge abstains. Labels are tiered: reduced local proofs
cover mcp-atlassian (residual), SAP-vulnerable, fast-mcp-telegram (fixed
residual + vulnerable fetch), Vvveb (fixed residual), and smallcode (fixed-level
guard proof); the remaining labels rely on source review/judgement.

## Static tiers and slicer containment

- Base static tiers: **0/8** sink-line candidates at the declared
  wrapper/target lines on vulnerable revisions (including targeted SAP
  `destination/_http.py` rescan, 0 findings; fixed sides have no target line).
  Base inventory still emits lower-level candidates away from those wrapper
  lines (Typecho `Client.php` `curl_exec`: 1; Vvveb `functions.php` curl: 15;
  smallcode fetch: 2). D3 static checks are custom Semgrep rules only; CodeQL
  and Psalm were not run on D3.
- Extension: **16/16** sink rows within five lines (14 exact, 2 offset by 1--4
  lines; Next.js is scanned at `proxy-request.js:26` while the patch-diff
  target is `router-server.js:628/629`).
- Automatic dataflow-slicer containment on D3 reached **2/19** explicit context
  blocks across the 16 revisions after switching `.ts`/`.tsx` files to the
  TypeScript grammar (both on Firecrawl); the other 17 blocks, including all
  non-TypeScript contexts, are harness-attached (`analysis/d3_slicer_containment.py`,
  `results/d3-slicer-containment.json`). The slicer is a lab-tuned prototype:
  its JS import extractor handles CommonJS `require` only (not ES-module or
  `.ts` imports), and its mutator/helper hints include lab-specific patterns
  (`add_job`, D4 PHP `$GLOBALS`).
- mcp-atlassian static/Ext/Loc target is `attachments.py:194/198`, while the
  patch-diff judge runs at `servers/main.py:486/504` (no outbound HTTP call).
- Vvveb/smallcode fixed contexts were re-run once in the earlier expansion
  pass after adding omitted helper functions; the clean run uses the corrected
  contexts. The smallcode proof invokes two shipped JS guard functions in Node
  only, not an HTTP/Playwright fetch. Proof scripts/results are under
  `analysis/d3_dynamic_proofs/` (plus the earlier mcp-atlassian B14 proof in
  `corpus/realworld/cve2026/b14_rebind_proof.py`).

## Whole-file baseline (first four pairs only, historical)

`corpus/realworld/cve2026/whole-file-results.json` (comments stripped, with and
without related context; direct DeepSeek) called 3/4 vulnerable revisions
vulnerable and 4/4 fixed sides safe, but matched both tiered labels on only 2/4
pairs (SAP and Next.js). It missed the Firecrawl vulnerable revision (called
safe, crediting three validators while the proxy re-resolved without pinning)
and cleared the mcp-atlassian 0.17.0 residual (called safe, though the local
rebinding proof confirms it). The baseline was not rerun on the four added
pairs and is separate from the clean neutral-label judge run.

## Why eight pairs

The repository holds eleven CVE records: eight revision pairs plus two unusable
targets (WSO2 source not fetched / no `javac`; Plex closed source). The original
four pairs lacked PHP; Typecho and Vvveb add PHP and DNS-rebinding/address-family
guards, fast-mcp-telegram adds a Python client-object sink, and smallcode adds a
JavaScript browser-navigation/route-revalidation sink. No pair was invented to
reach a count.
