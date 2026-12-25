# Blind-review triage (SecDev 2027 submission, 2026-12-25)

Summary of the three reviewer reports (originally written for the EASE 2027
submission, now retargeted to SecDev 2027) and the status of each point in the
repository. The reports were weak reject / weak reject / reject with an
estimated acceptance probability of roughly 15-25%. Items marked **paper** were
addressed in commit `62dd66b`; items marked **experiment** were addressed in
the follow-up work of 2026-12-25 recorded below.

> Historical round-1 triage record. Later updates (clean full-D2 Qwen run,
> custom CodeQL source-model results, D2 anonymized replicate, factorial cell
> repeats 2-3, corrected comment-kept FP count 1 vs 4, and 3-class Qwen kappa)
> supersede stale E5/Qwen lines below; see `docs/SECDEV-2027-COMPLIANCE.md`.

## Already addressed in the paper (commit `62dd66b`)

| point | reviewer | status |
|---|---|---|
| Fig. 1 caption said raw prompts were excluded while prompt templates are shipped | R1 | fixed: caption says raw response logs and API keys are excluded and all prompt templates are in `source/`; prompt templates named in Section 4.2 |
| payload arithmetic in Section 3.3 (35/139 vs 34/137 + 1 OOB + 1 control) | R1 | fixed: six axes sum to 36 families / 141 values = 34 attack families / 137 payloads + 1 OOB instrument + 1 benign control, matching `ssrefuse/harness/payloads.py` |
| D2 table lacked MCC / BA / specificity / abstention | R1 | fixed in `tables/e3_d2.tex`; d2-py-012 abstention explained |
| undefined internal shorthand (E1-E8, Arm D/E, H0-H9, "below 10-20 pair goal") | R1 | fixed: work-package labels removed; H0-H9 and G0-G19 fully tabulated in the appendix |
| misleading "3-app cluster bootstrap" wording | R1 | fixed: paper states variant-level CI conditioned on three apps and that app-cluster CI touches zero |
| `reached_not_disclosed` not explained | R2 | fixed in Section 3.3: metadata service withheld the secret; no bypass credit |
| comment-leakage ablation overclaim | R3 | fixed: repeated three times per arm on same sample; small difference (1 vs 4 FPs over 72 evaluations, overlapping ranges), no effect-size/causal claim |
| cost conclusion contradicted non-reasoning Qwen | R3 | fixed: reasoning-token advantage distinguished from Qwen 2.12x wall-clock slowdown |

## Follow-up experiments and remaining limits (2026-12-25)

| # | point | reviewer(s) | outcome |
|---|---|---|---|
| X1 | E2 stale cached rows; one-round/thinking-off never cache-off | R1, R3 | **done**: fresh cache-disabled one-round F1 0.920, thinking-off 0.909, guard-aware r1 0.911, whole-file r1 0.991 in `analysis/factorial/`; `tables/e2_metrics.tex` updated |
| X2 | missing 2x2 whole-file + guard-aware schema / confounded factors | R3 | **done with caveat**: fresh 4-cell table in appendix (`tables/factorial.tex`); context effect consistent, but schema/JSON schema/rounds still co-vary, paper frames as hypothesis not isolated cause |
| X3 | only Semgrep static baseline; need CodeQL + PHP tool | R2, R3 | **done**: CodeQL 2.27.7 CWE-918 (Python+JS) and Psalm 7.51.1 taint (PHP) in `analysis/static_baselines/` with positive controls; CodeQL JS loses taint in the custom router transform (modeling limitation) |
| X4 | one model/family; E5 24-case single run no thinking; no frontier model | R3 | **partial / limited**: Qwen 24-case single repeat remains; no frontier model; stated in Threats; D2 repeatability extended to three repeats |
| X5 | single-file 600-800 line labs saturate F1; no multi-file/framework benchmark | R2, R3 | **not closed**: stated explicitly as external-validity limit; CodeQL JS model finding illustrates framework dependence; no new multi-file benchmark built |
| X6 | D3 only 4 CVE pairs, mixed denominators, fixed labels static | R2, R3 | **done as exploratory reframing**: unified to 4 pairs / 8 revisions (base 0/4 vulnerable revisions including targeted SAP rescan, extension 8/8, 4/4 vulnerable, 3/4 fixed safe + 1 confirmed residual); whole-file generic baseline matches both tiered labels on 2/4 pairs (missed Firecrawl vulnerable, cleared mcp-atlassian residual); label basis tiered and D3 explicitly exploratory; no PHP pair (stated) |
| X7 | no compact G/H taxonomy table | R2 | **done**: `tables/taxonomy.tex` in appendix |
| X8 | Juice Shop/WAF not run through detectors | R2 | **clarified**: explicitly oracle sanity checks only, not detector benchmarks |
| X9 | advisor: D2 repeatability 3 repeats | advisor | **done**: three cache-disabled repeats completed after provider balance restored; guard-aware mean F1 0.941±0.013 vs whole-file 0.993±0.012, flip 2/36 vs 1/36; transcript `2026-12-25-d2-repeat3.log` |
| X10 | advisor: comment leakage repeated or narrowed | advisor | **done**: three fresh cache-disabled repeats per arm on the same sample; comment-kept mean F1 0.987 vs stripped 0.948 (1 vs 4 FPs over 72 evaluations, overlapping ranges); small, non-conclusive signal, no causal claim |
| X11 | advisor: coverage/abstention/common definite analysis | advisor | **done**: `analysis/coverage/` and `tables/coverage_common.tex`; D1 common-definite accuracies 0.982-1.000 vs D2 1.000, gaps driven by abstention |
| X12 | advisor: statistical interpretation (modal McNemar vs mean, app-cluster CI) | advisor | **done**: clarified in Section 4.3/5.3 and abstract |
| X13 | advisor: cost aggregation by model/input/output/reasoning/time | advisor | **done**: `tables/cost_summary.tex`, updated Section 5.4; Qwen 2.12x cumulative task time reported with 7 carried-over calls/7 excluded failures caveat |
| X14 | advisor: three contributions, OWASP Benchmark, circular cascade exclusion, safe-label definition, D3 units, causal language, abstract/venue/AI disclosure | advisor | **done** in paper revision |

## Post-review verification corrections (2026-12-25, three independent reviewer passes)

Three independent sub-agent reviewers checked (A) statistics/repeatability/cost,
(B) benchmark/static/ground-truth artifacts, and (C) venue/anonymity/claims
against saved files. Fixes applied:

- Semgrep paired confusion corrected to 26/4/28/8 (end-to-end 26/4/28/14).
- D1 guard accounting fixed: 17 taxonomy codes = 16 concrete mechanisms + `G0`
  no-guard; 18 G0 variants, 48 concrete, 6 untagged, 66 tagged.
- D3 base static result corrected: SAP CVE sink file was omitted from the
  original base scan and fixed-side entries have `sink_line=0`; a targeted
  rescan of SAP's destination/_http.py returned 0 findings, so base recall is
  0/4 vulnerable revisions; extension rules remain 8/8. Initial 4-side abstention comparison dropped (no raw run);
  the stored import-attached fixed-side result (3/4 safe + one confirmed
  residual) is retained.
- Qwen cost provenance disclosed: 7 whole-file calls carried over from an
  earlier partial run, 7 failed attempts excluded; 2.12x is cumulative task
  time with caveats, not steady-state wall-clock; resumed-run-only totals
  1,112.7 s vs 1,161.5 s included.
- Cross-model agreement wording: binary positive-agreement kappa 0.833/0.583
  paired with positive agreement; exact status agreement 22/24 and 18/24.
- Comment-leakage token count corrected to 183,198 selected variant judgements
  (191,963 included extra location rows).
- Coverage table `G abst.` for D1 r3 corrected to 9; common-definite wording
  changed from "agree perfectly" to near-identical accuracy; coverage
  denominators defined explicitly.
- Juice Shop challenge-solve overclaim removed; cross-label pair noted as
  guard/label difference (same sink/flow); safe labels in `corpus/ground-truth.yaml`
  and `docs/EVAL-PROTOCOL.md` made bounded; `effective sample size` terminology
  replaced with distinct variant counts in code/docs.
- AI-use disclosure made specific (tools, sections, instruction classes);
  paper/README/compliance page/table counts corrected (14 pages total: content
  ends p.10, refs to p.11, appendix pp.12–14; 11 tables, 5 figures).
- D2 repeatability extended to three cache-disabled repeats after the provider
  balance was restored: guard-aware mean F1 0.941±0.013 vs whole-file
  0.993±0.012; flip 2/36 vs 1/36; earlier HTTP 402 failure retained in
  `analysis/transcripts/2026-12-25-d2-repeatability.log`, completed repeat 3 in
  `2026-12-25-d2-repeat3.log`.
- Comment-kept ablation repeated three times cache-disabled per arm on the same
  sample: comment-kept mean F1 0.987 vs comment-stripped 0.948 (1 vs 4 FPs over
  72 evaluations, overlapping ranges); small, non-conclusive signal
  (`analysis/transcripts/2026-12-25-keep-comments-repeats.log`,
  `2026-12-25-keep-comments-stripped-repeats.log`).
- D3 whole-file generic baseline added (8 revisions, with and without related
  context): 3/4 vulnerable called vulnerable, 4/4 fixed called safe, but only
  2/4 pairs match both tiered labels (missed Firecrawl vulnerable, cleared the
  mcp-atlassian 0.17.0 residual)
  (`analysis/transcripts/2026-12-25-d3-whole-file.log`).

## Three remaining substantive reviewer weaknesses (not fully closable here)

1. External validity / saturation: D1/D2 are single-file 600–800-line labs,
   whole-file prompting reaches 0.994/0.993 F1; D3 has four pairs, no PHP pair;
   whole-file baseline added (matches both tiered labels on 2/4 pairs).
2. Confounded slicing/whole-file comparison: 2×2 cells still co-vary context,
   prompt/JSON schema, and rounds; D1 has three apps, app-cluster CI touches 0,
   D2 has three repeats, Qwen is a 24-case single-run check.
3. Oracle/baseline fairness: safe is bounded to the finite catalog/testbed;
   static baselines have unequal language coverage (CodeQL Python/JS, Psalm PHP);
   independent human clean-room artifact check remains pending.

All above corrections were rechecked against the saved artifacts by the author
pipeline; see `docs/SECDEV-2027-COMPLIANCE.md` and
`analysis/transcripts/2026-12-25-*.log`.
