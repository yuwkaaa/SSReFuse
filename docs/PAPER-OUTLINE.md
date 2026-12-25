# SSReFuse paper outline (draft)

Working title: **SSReFuse: Guard-Aware SSRF Detection with an Execution Oracle
and LLM Judgement**

This outline follows the structure observed in the A*/A-venue benchmark papers
in `docs/paper-research.md` (Gleipner, PrimeVul, IRIS, KNighter, MALOSS,
CyberGym). Numbers below are the measured run; update them only from the
generated report and evidence files.

## Abstract (draft, ~180 words)

Server-side request forgery detection is usually framed as reachability: does
request input reach an outbound-request sink? The framing misses the failure
that dominates real code. The code often validates the URL, and the real
question is whether that validation constrains the value that is fetched and
survives redirects, a second DNS resolution, address spelling and parser
differences. SSReFuse is a benchmark and a detector that separates sink
inventory, taint, guard-aware LLM judgement and dynamic confirmation. The
benchmark has 72 labelled variants across Python, Node and PHP, 34 attack
families and 18 safe controls, with every label confirmed by a hermetic prober
with internal, out-of-band and DNS-rebinding services. Sink inventory reaches
0.818 precision at 1.000 recall; the guard-aware judge raises precision to
0.980 on the cells it decides, and the cascade reaches 0.980/1.000 by sending
declined cases to the prober. Across three cache-disabled repeats on the 66
paired variants, the whole-file generic LLM averages F1 0.994 vs 0.914 for the
guard-aware judge (exact McNemar p=0.0078); a frozen 36-case held-out benchmark
over three new applications confirms the same pattern (whole-file and cascade
F1 1.000). A real-world CVE extension shows static rules miss all five fetched
sink shapes while an LLM locator and a plain-regex generator both recover the
sink in 4/4 files that have both revisions. We therefore position the
contribution as the benchmark, the execution oracle and the audit rather than a
claim that orchestration improves lab accuracy.

## Research questions

- **RQ1 (candidate generation).** Is the detector tied to Semgrep? On the lab,
  inventory recall is 1.0; on the CVE-2026 sources, base Semgrep is 0/5.
  Arm D (LLM locator + import-following judge) and arm E (plain regex + judge)
  both reach 4/4 sink hits and 4/4 vulnerable judgements. Contribution: the
  dependency is a replaceable backend, not the contribution.
- **RQ2 (guard-aware judgement).** Does the judge distinguish a guard that
  constrains the fetched value from one that does not? Evidence: paired guards
  in the lab (`py-013` vs `py-014`), the high-arm precision 0.980, patch-diff
  4/4 vulnerable and 3/4 fixed safe, and the mcp-atlassian residual where the
  judge keeps B14 open and the local rebinding proof confirms it. The
  whole-file generic baseline is perfect on the paired 24 sample, so the claim
  is benchmark validity and reference-detector measurement, not orchestration
  superiority on the lab.
- **RQ3 (benchmark validity and stability).** Do the labels mean anything? Evidence: 7,806
  probe rows, 60 passing controls with 0 failures, hermetic sandbox,
  0 exact duplicates, 0 same-behaviour duplicates, 0/4 dead-statement perturbation
  flips, 43 annotation leaks stripped before the prompt; E4 three cache-disabled
  repeats on 66 paired variants give per-repeat F1 0.991-1.000 (whole-file) and
  0.911-0.920 (guard-aware), verdict flips 3/66 and 4/66, and exact McNemar
  p=0.0078 (modal). The stored 4-case audit is superseded but retained as a
  perturbation check.
- **RQ4 (held-out, real-world behavior, cost).** Juice Shop dynamic proof
  (official 6-star `ssrfChallenge` solved); frozen D2 36-case held-out
  benchmark (24 vulnerable/12 safe, three new apps) with zero label mismatches:
  whole-file F1 1.000, guard-aware 0.933 (4 abstentions; selective F1 1.000 at
  coverage 0.889), cascade 1.000; D3 historical CVE pairs 4/4 vulnerable and
  3/4 fixed safe; CVE-2026 static 0/5 with positive controls; mcp-atlassian and
  SAP reduced dynamic proofs; the WAF extension 4/4 as expected. Costs are
  reported in calls, tokens and seconds per run without unsourced dollars.

## Contributions

1. **Guard-aware framing and benchmark.** 72 variants, 3 languages, 34 attack
   families, 17 guards, paired vulnerable/safe controls, and a prober that
   establishes the label by execution rather than author assertion.
2. **Pipeline ablation.** Sink inventory, taint, LLM judge, and cascade scored
   separately; the judge is a guard reviewer over candidates, not a free
   scanner. Thinking-budget ablation `off` vs `high`, with token and wall-time
   accounting.
3. **Empirical stability and integrity audits that bound the claim.** Corpus
   duplication/annotation audit, E4 three cache-disabled repeats on the 66
   paired variants with exact McNemar and bootstrap CIs, and the 4-case
   perturbation check; all are reported next to the main table, not buried.
4. **Field and held-out extension.** Juice Shop, CVE-2026 (static, dynamic,
   patch-diff, arm D/E fallback), a frozen 36-case held-out D2 benchmark over
   three new applications, D3 historical revision pairs, and an unscored
   WAF/request-filter extension.
5. **Reproducibility.** Pinned runtimes, hermetic container, marker-derived
   line ranges, an anonymous replication package whose offline check
   regenerates tables/figures from saved CSV predictions, and file manifests
   with SHA-256.

## Section plan

1. **Introduction.** Open with `py-013` vs `py-014` (same guard, one line
   difference, opposite verdict) and a real-world CVE where Semgrep misses the
   sink. State the gap, contributions, headline numbers.
2. **Background and threat model.** SSRF source-to-sink; the 17 guards
   (`G0`–`G14`, `G17`, `G19`); 34 attack families; fake internal, OOB and DNS-rebinding
   services; explicit out-of-scope: no real cloud metadata.
3. **Benchmark.** Lab construction (Flask, Node stdlib, PHP), marker-derived
   label spans, entry points, control set, probe protocol and six verdicts,
   isolation controls, run integrity. Include the leakage audit and the
   duplication table.
4. **Detector.** Sink inventory -> taint -> guard-aware judge (slice, strip
   comments, ask-back, guard fields) -> cascade with prober -> fallback:
   LLM locator and import-following context (arm D) and regex generator
   (arm E). Include the dependency analysis from `docs/REVIEW-RQ1.md`.
5. **Evaluation.** RQ1-RQ4; main table; per-language table; guard group table;
   bypass x rule matrix; static vs LLM vs cascade; thinking-budget ablation;
   E4 repeatability/statistical significance; error analysis (FP/FN); cost
   table; perturbation table.
6. **Field validation.** Juice Shop; CVE-2026 static/dynamic; patch-diff and
   the B14 rebinding proof; arm D/E; WAF extension; the limits of each tier.
7. **Threats to validity.** Synthetic lab, one model, E4 repeatability and
   three-app cluster caveat, regex/extension sample size, D3 four pairs, no full
   Firecrawl/Next build, Semgrep version pin, label-as-claim.
8. **Related work.** Five brief references plus the A*/A benchmark literature
   in `docs/paper-research.md`; position as guard-aware + execution oracle +
   benchmark, not a new parser.
9. **Conclusion and artifacts.** What is measured, what is not; replay
   commands; package layout.

## Evidence map

| claim | evidence |
|---|---|
| 72 variants, 54 vulnerable / 18 safe, 34 attack families | `README.md`; `corpus/ground-truth.yaml`; `docs/FINAL-REPORT.md` |
| static inventory 54/12/0/6, taint 47/9/7/9 | `results/report.md`; `README.md` current numbers |
| LLM off 0.897/0.963/0.929; high 0.980/0.926/0.952; cascade 0.980/1.000/0.990 | `docs/FINAL-REPORT.md`; `results/llm-judgements.json` |
| 39 calls, 529,676 reasoning tokens, 1,796s | `docs/FINAL-REPORT.md` cost table |
| 60 control passes, 12 N/A, 0 failures; 7,806 probe rows | `results/probe/result.json`; `docs/FINAL-REPORT.md` |
| Juice Shop official 6-star challenge solved | `corpus/realworld/juice-shop/` |
| CVE base 0/5; extension 8/8; patch-diff 4/4 vs 3/4; B14 proof | `corpus/realworld/cve2026/results.md` and JSON files |
| arm D 0/4 -> 4/4 -> 4/4; arm E 9 candidates -> 4/4 -> 4/4 | `docs/REVIEW-RQ1.md`; `agent-fallback-results.json`; `arm-e-results.json` |
| upstream Semgrep rules P .867/R .481; whole-file LLM 1.000 on paired 24 and 66 covered (F1 .952 guard-aware); slice+guard .960/.952 | `corpus/baselines/README.md`, `analysis/` and JSON files |
| ask-back 46 -> 50 TP; context fixed-CVE 0/4 -> 3/4 safe; comments kept 12/0/0/12 | `corpus/baselines/` |
| 0 exact duplicates, 0 same-behaviour, 5 scaffolding, 43 annotations | `docs/BENCHMARK-AUDIT.md`; `results/leakage.json` |
| E4 3-repeat F1 .994±.005 whole-file vs .914±.005 guard-aware; flips 3/66 vs 4/66; McNemar p .0078; CI [-.143,-.030] | `analysis/repeatability/`; `analysis/transcripts/2026-12-17-e4-repeatability.log` |
| D2 held-out 36 cases: whole-file 24/0/0/12 F1 1.000; guard-aware .933 (4 abstain); cascade 1.000; 0 label mismatches | `analysis/heldout/d2_report.md`; `corpus/heldout/d2/` |
| D3 4 CVE revision pairs: vulnerable 4/4, fixed safe 3/4, discrimination 3/4 | `analysis/heldout/d3_report.md` |
| E5 cross-model full D2: Qwen whole-file F1 .979 vs guard-aware .902; DeepSeek D2 means .993/.941; agreement 35/36 and 29/36; three-class kappa .939/.604 | `analysis/e5_d2_cross_model/summary.json`; `agreement.json`; `tables/e5_cross_model.tex` |
| E6/E7: measured cost rows, cache-off D2/D1 blocks, leakage/robustness report | `analysis/e6_e7_report.md`; `analysis/costs.csv`; `figures/fig3_cost_effectiveness.pdf` |
| E8 anonymous package offline check passes; tables/figures regenerate from CSVs | `analysis/build_replication_package.py`; `analysis/transcripts/2026-12-17-e8-package.log` |
| perturbation audit 0/4 flip, 96,246 robustness tokens | `docs/BENCHMARK-AUDIT.md`; `corpus/robustness/results.json` |
| WAF extension 4/4 | `corpus/extensions/waf/README.md`; `results.json` |
| 230 tests; 25/25 checklist | `docs/T09-CHECKLIST.md`; `./docker/run.sh test` |

## What is still missing before submission

1. **CVE dynamic builds.** Firecrawl and Next.js are not fully built; WSO2/Plex
   are blocked. Keep the reduced-harness caveat. D3 has only four historical
   pairs, below the 10-20 target.
2. **WAF second wave.** CNAME and mixed A/AAAA need DNS service changes; the
   first wave is implemented and 4/4.
3. **Arm E end-to-end on the lab.** Candidate recall is 0.963 (52/54) with 12
   FP variants, but the judge was not run on those candidates; the whole-file
   baseline is the end-to-end lab baseline.
4. **CodeQL.** Dropped by project decision (PHP unsupported; the brief says
   Semgrep/CodeQL). The external-rule slot is filled by upstream Semgrep rules;
   record the absence as a limitation.
5. **Dollar cost.** Only tokens and seconds are verified; do not print USD
   without a dated price source.
6. **Independent human reproduction (E8).** The package builds and passes a
   clean-room offline verification script; a second person still needs to run
   it in a clean environment and report discrepancies before submission.
7. **E5 cross-model scope.** The second model-family check is completed on all
   36 D2 cases with both arms (one clean cache-disabled reasoning-disabled run
   per arm, 0/72 residual errors): Qwen whole-file F1 0.979 vs guard-aware
   0.902, three-class agreement 35/36 and 29/36 (kappa 0.939/0.604). Report
   that scope next to the E4 three-repeat results and do not mix denominators;
   the old D1 24-case run is historical only.

## Writing order

1. Finalize the main results table and abstract with the audited numbers.
2. Draft the benchmark section (ground truth, prober, controls, audit).
3. Draft the detector section (slicing, judge prompt, cascade, fallback).
4. Write evaluation around RQ1-RQ4 with tables from `docs/FINAL-REPORT.md`.
5. Add field validation + threats to validity + related work.
6. Re-run `./docker/run.sh report`, `docker/package_results.sh`, and the test
   suite before freezing the artifact.
