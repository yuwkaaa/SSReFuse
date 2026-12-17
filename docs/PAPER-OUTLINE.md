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
declined cases to the prober. We also report two audit results that bound the
claim: no duplicate variants but one repeat flip of the judge, and a real-world
CVE extension where static rules miss all five fetched sink shapes while an LLM
locator and a plain-regex generator both recover the sink in 4/4 files that
have both revisions. A whole-file single-shot baseline reaches 1.000 on the
inventory-covered lab subset, so we position the contribution as the benchmark,
the execution oracle and the audit rather than a claim that orchestration
improves lab accuracy; the measured orchestration effects are the ask-back
round and the import-context pass.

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
- **RQ3 (benchmark validity).** Do the labels mean anything? Evidence: 7,806
  probe rows, 60 passing controls with 0 failures, hermetic sandbox,
  0 exact duplicates, 0 same-behaviour duplicates, 1/4 repeat flip,
  0/4 dead-statement perturbation flips, 43 annotation leaks stripped before
  the prompt.
- **RQ4 (real-world behavior).** Juice Shop dynamic proof (official 6-star
  `ssrfChallenge` solved); CVE-2026 static 0/5 with positive controls;
  mcp-atlassian and SAP reduced dynamic proofs; the WAF extension 4/4 as
  expected.

## Contributions

1. **Guard-aware framing and benchmark.** 72 variants, 3 languages, 34 attack
   families, 17 guards, paired vulnerable/safe controls, and a prober that
   establishes the label by execution rather than author assertion.
2. **Pipeline ablation.** Sink inventory, taint, LLM judge, and cascade scored
   separately; the judge is a guard reviewer over candidates, not a free
   scanner. Thinking-budget ablation `off` vs `high`, with token and wall-time
   accounting.
3. **Two audit results that bound the claim.** Corpus duplication/annotation
   audit and repeatability/perturbation audit; both are reported next to the
   main table, not buried.
4. **Field extension.** Juice Shop, CVE-2026 (static, dynamic, patch-diff,
   arm D/E fallback), and an unscored WAF/request-filter extension.
5. **Reproducibility.** Pinned runtimes, hermetic container, marker-derived
   line ranges, one-command packaging with manifest and SHA-256.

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
   error analysis (FP/FN); cost table; repeatability/perturbation table.
6. **Field validation.** Juice Shop; CVE-2026 static/dynamic; patch-diff and
   the B14 rebinding proof; arm D/E; WAF extension; the limits of each tier.
7. **Threats to validity.** Synthetic lab, one model, four-case repeatability,
   regex/extension sample size, no full Firecrawl/Next build, Semgrep version
   pin, label-as-claim.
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
| 1/4 repeat flip, 0/4 perturbation flip, 96,246 robustness tokens | `docs/BENCHMARK-AUDIT.md`; `corpus/robustness/results.json` |
| WAF extension 4/4 | `corpus/extensions/waf/README.md`; `results.json` |
| 230 tests; 25/25 checklist | `docs/T09-CHECKLIST.md`; `./docker/run.sh test` |

## What is still missing before submission

1. **Full judge reliability study.** The current audit is 4 cases, 2 repeats,
   1 perturbation kind. A 72 x 3 repeat and a multi-perturbation suite would
   turn the 1/4 flip into a rate with a confidence interval.
2. **Second model / second transport.** One model, two thinking budgets; no
   model-independent claim. Human triage and a published-tool run are also
   absent; state them as limitations.
3. **CVE dynamic builds.** Firecrawl and Next.js are not fully built; WSO2/Plex
   are blocked. Keep the reduced-harness caveat.
4. **WAF second wave.** CNAME and mixed A/AAAA need DNS service changes; the
   first wave is implemented and 4/4.
5. **Arm E end-to-end on the lab.** Candidate recall is 0.963 (52/54) with 12
   FP variants, but the judge was not run on those candidates; the whole-file
   baseline is the end-to-end lab baseline.
6. **CodeQL.** Dropped by project decision (PHP unsupported; the brief says
   Semgrep/CodeQL). The external-rule slot is filled by upstream Semgrep rules;
   record the absence as a limitation.
7. **Dollar cost.** Only tokens and seconds are verified; do not print USD
   without a dated price source.

## Writing order

1. Finalize the main results table and abstract with the audited numbers.
2. Draft the benchmark section (ground truth, prober, controls, audit).
3. Draft the detector section (slicing, judge prompt, cascade, fallback).
4. Write evaluation around RQ1-RQ4 with tables from `docs/FINAL-REPORT.md`.
5. Add field validation + threats to validity + related work.
6. Re-run `./docker/run.sh report`, `docker/package_results.sh`, and the test
   suite before freezing the artifact.
