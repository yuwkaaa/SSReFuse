# Independent sub-agent review round 5 (2026-12-26)

Four zero-context, read-only sub-agent reviewers evaluated HEAD `4fb4a80`
(paper, tables, artifacts, package). None had network or LLM access; all ran
read-only checks and the offline verifier.

| reviewer | focus | verdict | score | confidence |
|---|---|---|---:|---:|
| R1 | Secure Development & Practical Benchmarking | Weak Accept | 6/10 | 4/5 |
| R2 | AppSec Program Analysis & Discovery | Weak Accept | 6/10 | 4/5 |
| R3 | LLM-Assisted AppSec & Empirical Evaluation | Weak Reject | 5/10 | 4/5 |
| R4 | Artifact / Reproduction / Contradiction & Overclaim Audit | Weak Reject | 5/10 | 4/5 |

Mean score 5.5/10. R4 called the verdict borderline ("a careful revision could
reach Weak Accept"). All four verified that the revision's structural changes
are present (body tables 1-10 in first-mention order, D3 in body, D4 static
baselines and three repeats, definite-TN/abstention columns, Figure 1 update,
offline verifier PASS, tar sha `040300f6...8b1`, content end p.10 / 14 pages
total).

## Consensus blocking issues

1. **Abstract misstates D4 static baselines (4/4 reviewers).**
   `paper/main.tex:72-74` says "CodeQL, Psalm, upstream Semgrep still score
   0.133--0.889 on covered six-case subsets because they do not model the
   imported guard semantics." Semgrep's 0.133 is N=18 (1/2/11/4), CodeQL/Psalm
   are N=6, CodeQL JS out-of-box is 0.000 (outside the stated range), and
   Semgrep misses 11/12 vulnerable cases largely for sink/candidate coverage,
   not only imported-guard semantics. Fix denominators, include 0.000 and
   inventory/taint or drop them, and soften the causal clause.
2. **D4 provenance and per-variant artifact do not support the headline means
   (R1/R2/R3/R4).** 51/216 canonical `results/heldout/d4/llm-raw.jsonl` rows
   have `provider: null`; the summariser defaults missing providers to
   `deepseek/deepseek-flash` (`analysis/d4_multifile_runner.py:537-543`), so
   "all 216 row evaluations are direct DeepSeek API calls" is not self-verifying
   from raw. `analysis/heldout/d4_predictions.csv` stores modal verdicts with a
   tie-break favoring `safe`, is labelled "Raw predictions", and scores
   differently from the reported three-repeat means (e.g. 0.571 vs 0.611 for
   route-only whole-file). The package lacks the 216-row raw JSONL and D4
   upstream-Semgrep raw/control outputs; `verify_offline.py` checks row counts
   and table rendering, not D4 metric recomputation from per-repeat verdicts.
   Fix metadata/backfill, include per-repeat predictions and normalized raw
   rows (or raw→status chain), and make the verifier recompute D4 metrics.
3. **Flip-rate headline is contradicted by D4 (R1).** Abstract/intro/discussion
   say temperature-0 safe-control flips are "up to 16.7%" / "2.8%-6.1%", but
   D4 route-only whole-file flips on 12/18 variants (66.7%), including 3/6 safe
   controls (50%). Either scope those numbers explicitly to D1/D2 and report
   D4 separately, or update the headline.
4. **2x2 factorial remains confounded; abstract still speaks causally
   (R2/R3/R4).** Cells mix 2026-12-17/25 batches, schema/JSON requirements, and
   guard-aware rounds/call budgets (66 vs 72-73 calls/repeat); D1 app-cluster
   bootstrap touches zero. "0.060 of 0.080 comes from applying the checklist"
   should be downgraded to descriptive cross-batch contrast or fixed with a
   matched batch rerun.
5. **External validity and RQ1 remain thin (R1/R2/R3/R4).**
   D1/D2/D4 are three author-written labs each; D4 route files share
   45.0%/68.0%/47.4% 5-token containment with D2; D1/D2 whole-file is saturated
   (0.994/0.993); D4 1.000/0.957 has no paired CI/test; D3 is four pairs with
   tiered labels and base scans only CVE-named files; fallback regexes were
   post-hoc and the LLM locator lacks a false-positive/full-app baseline; no
   SSRF-specific analyzer (Artemis/SSRFuzz/SSRFSeek) was run. Temper
   "external validity" to multi-file diagnostic tier and avoid population
   claims; add real multi-file evaluation or restrict claims.
6. **Label and control-definition inconsistencies (R1/R3/R4).**
   - Safe-label definition says "no internal, local-file, or out-of-band hit"
     (`paper/main.tex:376-379`), but D1 probe has `oob_confirmed` for three
     safe variants (`py-014`, `js-015`, `php-014`, B18 instrument); the code
     counts only `reached_internal` as a bypass and treats OOB as an
     instrument. Define safe explicitly and list or relabel these controls.
   - D4 CodeQL/Psalm positive controls are prior-run controls, not same-run as
     Methods claims (`paper/main.tex:473-474` vs
     `analysis/transcripts/2026-12-26-d4-static-baselines.log:35-37`); JS
     out-of-box zero cannot be distinguished from extraction failure from the
     saved D4 run alone. Re-run controls in-batch or qualify.
   - D3 artifact docs conflict: paper/table report the cache-disabled repeat
     (3/4;3/4, mcp-atlassian n.d.), while `analysis/heldout/d3_report.md:40`,
     `docs/SECDEV-2027-COMPLIANCE.md:74`, and packaged protocol still say
     stored run 4/4 vulnerable. Sync all docs/package.
   - Table count columns are definite-only but only TN is labelled `TN_d`;
     prose often quotes end-to-end counts (e.g. one-round `46/0/8/12` vs table
     `46/0/0/10`). D2 caption says "the one safe guard-aware abstention
     d2-py-012" but it abstains in repeats 1 and 2 (mean 0.7). Leakage ablation
     still scores safe abstentions as TN without F1_ai/MCC_ai.
7. **Package anonymity and hygiene (R4, R1).** `verify_offline.py` PASS missed
   standalone `provider` in package `source/README.md:408` and
   `source/analysis/e5_cross_model.py:4` (endpoint/institution hint); scanner
   only checks `"Qwen"`, `"PROVIDER_API_KEY"`, `"provider"`. Add a
   word-boundary `provider` rule with positive control, scrub source wording, rebuild
   package/checksum/docs. Package README has mojibake and stale counts
   (`paper/README.md` says 11 tables; package README says 8x66 predictions);
   `corpus/heldout/d4/__pycache__` is present; independent E8 human clean-room
   is still unchecked.
8. **Qwen cross-model check is one reasoning-disabled run per arm (R3; R1/R4
   note).** Honest as descriptive ordering check, but cannot establish model
   transfer; add repeats/CIs or explicitly label exploratory single-run.

## Minor issues

- "16 concrete guard mechanisms" includes flow/placement codes (G12/G14/G19);
  call them guard/flow mechanisms.
- "Stored cached runs" is imprecise: stored high run had 29/66 cached and 37
  live answers (`results/llm-judgements.json`).
- "All same-run controls fire" is false for D4 static baselines (prior-run
  controls).
- Label-mismatch citations point at `MANIFEST.sha256`, which contains only
  hashes; cite probe JSON/logs.
- D1 probe accounting prose omits `no_internal_contact=950` and the 60 benign
  rows from the listed categories.
- D3 table column "Residual" contains fix descriptions for SAP/Firecrawl/
  Next.js; rename/split.
- 216 row evaluations vs 266 API calls (guard ask-back rounds) should be
  distinguished.
- D4 path-only safe variants have only 6 blocked path payloads and 34
  `not_applicable` rows; report per-variant payload counts.
- D4 table mean-count arithmetic does not exactly reconstruct mean-of-metric
  F1 (0.5306/0.3886 vs 0.5255/0.3851); caption says both are means, but label
  the distinction.

## Verification actually performed by reviewers

- R1/R2/R3/R4 all recomputed probe counts, D1/D2/D4 means/flips/McNemar/Qwen
  as applicable; verified D2/D4 manifests; confirmed content end p.10 and
  14 pages total; all ran or inspected `verify_offline.py` (PASS); R4 verified
  all 463 package checksums and diffed all 12 paper tables against package.
- Not verified: live prober/LLM/SAST reruns, CVE advisory records, D3 reduced
  proofs, independent E8 human clean-room, full citation/related-work audit.

## Suggested priority before the next external review

P0 factual/metadata fixes: abstract static sentence + flip-rate scope; D4
provider metadata/backfill and per-repeat predictions/package raw; same-run
D4 controls; safe/OOB definition; D3 doc sync; 2x2 causal-language downshift;
package `provider` scrub + verifier rule; package README/hygiene fixes.
P1 evidence strengthening if time/budget: D4 paired CIs/tests, matched-batch
2x2 or matched rounds/schema, Qwen repeats, at least one SSRF-specific baseline
or broader real multi-file tier; narrow claims where not run.

## Fixes applied after round 5 / Gemini review (2026-12-26)

- Corrected D4 static-baseline abstract/body denominators (Semgrep N=18 0.133;
  CodeQL/Psalm N=6 subsets; JS out-of-box 0.000), flip-rate scope (D1/D2 16.7%
  vs D4 route-only 3/6 safe, 66.7% overall), MCC vs MCC_ai wording, D2 repeat
  counts/safe abstentions, D3 table labels/footnotes/total (Ext 7/8 exact + 1
  adjacent; 1/4 residual), Table 10 cross-reference, B17 in Sec 3.2, Figure 3b
  skipped vs executed instrument split, D4 helper static-discovery wording,
  and guard-aware terminology.
- Added second reasoning-enabled Qwen run (`qwen/qwen4-35b-a3b`, OpenRouter,
  effort high, cache disabled, one run per arm): D2 whole-file F1 1.000 vs
  guard-aware 0.909 (zero safe FPs vs four reasoning-off safe FPs; D2 safe
  abstention noted); D4 route-only whole-file 0.353 vs +helpers 1.000,
  guard-aware 0.400 vs +helpers 0.957. Added to Table 7 and D2/D4/cost text.
- Added attack-family legend table (Table 13), CodeQL/Psalm/D4 static timings,
  anonymous artifact URL placeholder, refs for CWE-918/OWASP/Semgrep/CodeQL/
  Psalm; strengthened D3 docs sync, OOB-safe definition, same-run control
  wording, D4 provider metadata backfill and per-repeat status CSV, and
  package standalone-`provider` scanner rule.
- Added a clean same-day fixed-round 2x2 ablation (one repeat per cell, one
  LLM round everywhere; `analysis/clean_factorial/`, 264 tasks): whole-file
  generic 1.000, whole-file guard-aware 0.991, local-slice generic 0.981,
  local-slice guard-aware 0.911; 0.061/0.080 guard-aware drop coincides with the
  checklist on context-poor slices (0.019 context loss). This replaces Table 4
  in the body; the old three-repeat mixed-batch table is Appendix Table 14.
- Upgraded the second reasoning-enabled Qwen check to three cache-disabled
  repeats per arm on D2/D4 (432 rows, zero residual missing rows): D2 whole-file
  1.000 vs guard-aware 0.956 +/- 0.040; D4 route-only whole-file 0.545 +/- 0.218
  -> +helpers 0.986 +/- 0.025; guard-aware 0.552 +/- 0.137 -> +helpers
  0.971 +/- 0.025.
- Final paper: 14 pages total, content + Acknowledgment end p.10, references
  p.11, appendix pp.12-14, 14 tables, 5 figures, no overfull boxes. Package sha256
  `12dbf4bb1e6c820b988b8d0821825e06e812725dee29b206f2cc2a7ecb421532`;
  clean-extraction and networkless Docker verification pass.
