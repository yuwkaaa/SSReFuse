# Independent sub-agent review round 3 (2026-12-26)

Four independent reviewers were spawned against HEAD `fa4dfa4` (paper, tables,
artifacts, docs); all four returned **Weak Reject, 4/10** (confidence 4/5).
The reviews were consistent about the core benchmark but flagged stale
artifacts/overclaims and limited external validity.

## Verdicts at `fa4dfa4`

| reviewer | focus | verdict | score |
|---|---|---|---:|
| A | statistics, repeatability, factorial, Qwen full-D2, costs | Weak Reject | 4/10 |
| B | benchmark integrity, static baselines, D3, package/reproducibility | Weak Reject | 4/10 |
| C | SecDev novelty, framing, presentation, venue fit | Weak Reject | 4/10 |
| D | contradiction/overclaim/artifact audit | Weak Reject | 4/10 |

## Issues fixed after the reports

- Cost table now reports the clean full-D2 Qwen run (36 calls / 142,391 input /
  7,591 output / 3,058.1 s and 38 calls / 117,638 / 22,465 / 4,072.3 s), not the
  old D1 24-case pilot; `analysis/costs.csv` and `analysis/build_costs.py`
  updated too.
- Qwen agreement now uses three-class Cohen's kappa (0.939 whole-file, 0.604
  guard-aware) and reports both-positive counts (23/24, 21/27); the old binary
  "positive agreement" wording was removed. Qwen reasoning tokens are labelled
  unmeasured/n/a, not zero.
- Comment-leakage false positives corrected to **1 vs 4** over 72 evaluations
  (plus 5 vs 1 safe abstentions); the safe-enriched sample is described.
- D2 template pseudo-replication disclosed: the three modal D2 discordances are
  one H9 template across three languages; template-level McNemar is 1 vs 0
  (p=1.0), so variant-level D2 tests are descriptive.
- 2x2 factorial caption/results now state batch/date aliasing and call-budget
  differences (66 vs 72-73 calls/repeat) and soften the context claim.
- D2 identifier overlap replaced with a reproducible identifier 5-token
  shingle script: `analysis/d2_overlap.py` gives 39.3% JS, 37.3% Python, 6.7%
  PHP; D2 MANIFEST hashes regenerated.
- Figure 1 workflow text now says full-D2 Qwen; Figure 3 uses three-repeat
  means for the two LLM arms (whole-file 0.993, guard-aware 0.941).
- D3 body text now states the stored run is cached and reports the
  cache-disabled repeat (3/4 discriminated, both mcp-atlassian sides
  `needs_dynamic_test`); D3 caption defines the Base column; corpus audit
  caption corrected to 67 distinct tuples; section references corrected;
  route/handler-renamed replicate wording narrowed to what was renamed.
- `analysis/static_baselines/summary.csv` now includes paired N=50 CodeQL and
  paired N=25 custom-JS rows; CodeQL denominator wording corrected.
- Replication package: `generate_tables.py`/`generate_figures.py`/metrics
  scripts force LF on all platforms; `versions.json` parsing fixed (Node
  v24.19.0, PHP 8.4.27, Python 3.13.5); README and verifier no longer claim
  paper fresh-run tables are regenerated; Docker/clean verification runs
  `verify_offline.py` only (no circular pre-generation); tar sha256 updated.
- Stale README/docs claims about CodeQL, WAF extension, second model,
  full-D2 Qwen and package counts were updated; historical sections marked.

## Remaining disclosed limitations (not closed)

1. D1/D2 are synthetic single-file labs, effectively 27 and 12 templates, and
   whole-file prompting is near saturation (0.994/0.993).
2. No external SSRF-specific tool baseline (SSRFuzz/Artemis/SSRFSeek) was run.
3. D3 has four pairs, no PHP, tiered label evidence, and run sensitivity.
4. Qwen run is one clean run per arm with reasoning disabled (endpoint exposes
   no reasoning-token field; thinking-enabled trial failed on 11/36 calls);
   no frontier model or human adjudication.
5. E8 independent human clean-room reproduction and HotCRP upload remain
   external.
