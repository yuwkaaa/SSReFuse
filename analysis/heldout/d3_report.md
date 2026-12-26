# E3 D3 — historical labeled revision pairs

D3 is the historical pair tier of E3. The repository contains four public
CVE revision pairs where both the vulnerable and fixed source are available
locally and a patch-differential judgement was already stored. This is below
the 10-20 pair target in the E3 plan, so the tier is reported as **preliminary
and underpowered** rather than padded with unverified cases.

Source: `corpus/realworld/cve2026/patch-diff-results.json`,
`corpus/realworld/cve2026/manifest.csv`, and
`corpus/realworld/cve2026/results.md`. The pair verdicts below are read from
the stored patch-differential run (same model, prompt and high thinking budget
on both revisions); no number was retyped from memory.

| CVE pair | vulnerable revision | fixed revision | vulnerable verdict | fixed verdict | discriminated | label confidence and limits |
|---|---|---|---:|---:|---:|---|
| CVE-2026-27826 / 27825 (mcp-atlassian) | 0.16.1 | 0.17.0 | vulnerable | vulnerable | no | **high for vulnerable side** (reduced dynamic sink proof); fixed side reclassified vulnerable after a local DNS-rebinding proof against the documented validator path — reduced harness, not full server |
| CVE-2026-89111 (SAP Cloud SDK) | 0.45.1 | 0.45.2 | vulnerable | safe | yes | **medium-high** (vulnerable token request confirmed dynamically in reduced harness; fixed side is code-reviewed label, fixed revision not dynamically exercised) |
| CVE-2026-116066 (Firecrawl) | v2.11.585 | v2.11.586 | vulnerable | safe | yes | **medium-low** (static/source and stored judgement; full service build absent, fixed side code-reviewed) |
| CVE-2026-44578 (Next.js) | 15.5.15 | 15.5.16 | vulnerable | safe | yes | **medium-low** (static/source and stored judgement; full WebSocket-upgrade path not built, fixed side code-reviewed) |

## Observed result

- Stored run: vulnerable revisions flagged `vulnerable`: **4/4**; fixed
  revisions flagged `safe`: **3/4** (the non-safe fixed revision is
  mcp-atlassian 0.17.0, where the judge keeps DNS rebinding open and the local
  rebinding proof confirms the second resolution); discrimination **3/4**.
- The four pairs cover two language ecosystems (Python and JavaScript/Node)
  and four different guard shapes.

## Cache-disabled judge repeat (2026-12-25)

A fresh cache-disabled rerun of the same four pairs, judge configuration, and
resolved context (`analysis/d3_patch_diff_fresh.py`, transcript
`analysis/transcripts/2026-12-25-d3-patch-diff-fresh.log`,
`results/patch-diff-fresh.json`) discriminated **3/4** pairs: SAP, Firecrawl,
and Next.js were vulnerable/safe; both mcp-atlassian sides returned
`needs_dynamic_test`. This shows run-to-run sensitivity on the exploratory
tier; the paper table and main text report this cache-disabled fresh repeat
(3/4 vulnerable revisions, 3/4 fixed sides safe, 3/4 pairs discriminated) and
note the stored run (4/4 vulnerable, 3/4 fixed safe) in the table footnote.

## Whole-file baseline error analysis

The whole-file generic baseline (`corpus/realworld/cve2026/whole-file-results.json`,
comments stripped, with and without related context) matched both tier labels
on 2/4 pairs (SAP and Next.js). It called 3/4 vulnerable revisions vulnerable
and 4/4 fixed sides safe; the two pair-level misses are cross-step flows:

- **Firecrawl 2.11.585 (vulnerable called safe, confidence 0.62 file-only /
  0.85 with context).** The baseline saw `page.goto(url)` behind
  `assertSafeTargetUrl`, a context route re-check, and a local proxy re-check,
  and credited all three. It missed that the proxy re-resolves the hostname at
  connect time without pinning, so the pre-flight DNS answer can differ from
  the connection answer (the same G7/second-resolution condition as `py-013`).
  The patch-differential judge at the same sink flagged this second resolution
  and the fixed 2.11.586 revision adds `pinnedLookup` / `ssrfPrepareRequest`.
- **mcp-atlassian 0.17.0 (fixed side called safe, confidence 0.72 / 0.82).**
  The baseline accepted `validate_url_for_ssrf` on the stored header and
  explicitly called DNS rebinding "not evidenced in this file". The
  patch-differential judge that read the validator together with the fetch saw
  that `_check_dns_resolution` resolves once for validation and the later fetch
  resolves again, kept the fixed side vulnerable, and a local rebinding proof
  confirmed it.

Both misses are the same failure mode: a single-file view can see every guard
and still miss that the validated value and the connected value differ at the
socket boundary. This is why whole-file saturation on D1/D2/D4 is reported as a
small-module result, not evidence that one file is sufficient for real code.

## Why there are only four pairs

The repository has seven CVE targets in total. Two more are unusable as
revision pairs here: the WSO2 target is source-not-fetched/Docker-only with no
`javac`, and Plex is closed source. The other targets are the four pairs in the
table above (mcp-atlassian covers two CVE identifiers on one revision pair). No
additional pair was invented to reach 10; expanding D3 requires fetching and
validating additional public fixed/vulnerable source pairs.
