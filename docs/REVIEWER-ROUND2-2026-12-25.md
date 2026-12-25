# Independent reviewer re-check (round 2, 2026-12-25)

Three independent sub-agent reviewers read the working-tree paper/artifacts and
returned structured SecDev 2027 reviews. All three read a snapshot taken while
the working tree was being edited, so some findings were already fixed in the
same session (noted below).

| reviewer | focus | verdict | score | confidence |
|---|---|---|---:|---:|
| A | methodology, statistics, repeatability, cost, threats | Weak Reject | 4/10 | 4/5 |
| B | benchmark, ground truth, static baselines, D3, artifact | Weak Reject | 4/10 | 4/5 |
| C | novelty/positioning, clarity, venue fit, anonymity, AI disclosure | Weak Reject | 5/10 | 4/5 |

Mean score 4.3/10. Common themes: small/saturated single-file labs; D2 is 12
templates x 3 languages and shares boilerplate with D1; the 2x2 ablation is
confounded; D3 is thin and its label/scoring consistency needed fixes; static
baselines lack external SSRF-specific tools; the replication package had an
anonymity leak and missing probe evidence; several stale numbers/claims.

## Fixed after the reports (commit `b5002cc` and follow-up)

- **CodeQL denominator:** Table 2 now uses the paired subset N=50
  (17/2/25/6, MCC 0.117, BA 0.577, Spec 0.750); Python paired is 17/2/4/2.
- **Stale text:** D2 repeat count is three; D2 flip counts are whole-file 1/36
  and guard-aware 2/36 (including one safe flip); "single-run comment-kept" and
  "E3" labels removed; parse-error direction corrected; D2 mean is 0.993 (not
  1.000).
- **D2 source claim:** "zero shared source" removed from paper, D2 README,
  ground-truth comment, and package protocol; identifier 5-token shingle
  containment (reproducible via `analysis/d2_overlap.py`) is 39.3% JS / 37.3%
  Python / 6.7% PHP; D2 manifest hashes updated after the comment edits.
- **Comment leakage:** ran a matched same-batch comment-stripped arm (3 repeats,
  same 24-case sample, cache off, browser headers). Comment-kept mean F1 0.987
  vs comment-stripped 0.948 (1 vs 4 FPs over 72 evaluations, overlapping
  ranges); reported as a small, non-conclusive difference, no causal claim.
- **Template pseudo-replication:** paper reports 27 distinct guard/flow/label/
  payload templates in the 66 paired D1 variants; the eight discordant modal
  variants are four templates replicated in Python and JavaScript; template-level
  modal McNemar is 4 vs 0 (p=0.125), so variant-level p=0.0078 is descriptive.
  D2 is described as 12 templates x 3 languages.
- **D3 consistency:** targeted SAP destination/_http.py rescan returned 0
  findings, so base recall is 0/4 (not 0/3 with SAP unmeasured); whole-file
  baseline matches both tiered labels on only 2/4 pairs (missed Firecrawl
  vulnerable, cleared mcp-atlassian 0.17.0 residual), not 3/4; added notes for
  the Next.js extension hit in proxy-request.js:26 and the CVE-2026-27825
  companion flaw; label tiers now include the mcp-atlassian fixed-side reduced
  rebinding proof; `fetch.sh` added for D3 source reproduction.
- **Threats/claims:** D2 repeat 1 Docker vs repeats 2-3 host/browser-header
  protocol disclosed; 2x2 table cross-batch mix disclosed; route/handler name
  leakage limitation added; CodeQL JS cause corrected to taint loss through the
  custom router transform; SecLLMHolmes wording corrected; "independently
  written" and "mirrored" wording fixed; "never the reverse" scoped to
  abstention; Data availability and AI disclosure tightened.
- **Artifact:** sanitizer redacts provider endpoint/key-env identifiers and
  `Qwen UIT`; `verify_offline.py` scans for them and for the bare username;
  package now includes D1/D2 probe results, `fetch.sh`, SAP rescan results, and
  filled environment versions; rebuilt tar sha256
  `bd0cca7fe187120edbae66a9213e084b2645ca6dd2a26900acbdd9d89735514c`;
  clean-extraction and clean networkless Docker verifications both pass.
- **Paper length:** trimmed back to 10 pages content + Acknowledgment; references
  p.11; appendix pp.12-14; no overfull boxes.

## Remaining substantive weaknesses (disclosed, not closed)

1. External validity / saturation: D1/D2 are single-file labs; whole-file F1
   0.994/0.993; no multi-file/framework benchmark; no frontier model.
2. Template-only independence: D2 has 12 templates x 3 languages; D1 has 27
   templates; variant-level tests are descriptive.
3. Route/handler names are descriptive; an identifier-renamed D2 whole-file
   replicate (neutral static route segments and handler names, parameter
   placeholders and line numbers preserved) scores 24/0/0/12, identical to the
   original, but only the generic whole-file arm was renamed.
4. Static baselines: no runnable external SSRF-specific tool (SSRFuzz, Artemis,
   SSRFSeek), commercial SAST, or lightweight linters (Bandit/ESLint/PHPStan);
   a query-defined CodeQL source model marking `req.query`/`req.params`/
   `req.body` restores JavaScript recall to 1.000 (D1 JS 21/3/0/4, F1 0.933;
   D2 JS 8/3/0/1, F1 0.842) but yields guard-unaware false positives on safe
   routes whose custom guards the query does not model.
5. D3 has four pairs, no PHP, mixed label evidence, no full builds; whole-file
   baseline is post-hoc.
6. Independent human clean-room E8 check and HotCRP upload remain external.
