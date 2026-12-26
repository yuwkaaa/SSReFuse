# SecDev 2027 plan compliance map

Mapping from the advisor's plan (originally written for EASE 2027, now retargeted
to ACM SecDev 2027) to repository artifacts and current status. Numbers are taken
from generated reports, scripts, and transcripts under `analysis/`.

| item | status | artifact / evidence |
|---|---|---|
| E1 benchmark integrity | done | `analysis/results/e1_report.md`, `analysis/data/{cases,labels,provenance,partitions}.csv`, `analysis/transcripts/2026-12-17-e1-e2.log`; 72 declared / 74 markers / 0 problems / 0 label mismatches; corrected shared-helper attribution covers `py-004` and `js-004`; 66 paired inventory variants and 62/66 paired (62/72 end-to-end) guard-aware definite stored variants |
| E2 fair baselines | done; refreshed | `analysis/results/e2_report.md`, `analysis/expected/tables/e2_metrics.md`, `tables/e2_metrics.tex`; fresh cache-disabled rows and three-repeat means replace stored stale rows, with CodeQL/Psalm subset rows, definite-TN/abstention split, F1_ai/MCC_ai/BA/Spec_ai, and coverage; oracle-assisted cascade excluded from independent tables |
| E3 independent held-out | done (D2, D4) / exploratory (D3) | D2: frozen 36-case benchmark over 3 new apps (`corpus/heldout/d2/`, `MANIFEST.sha256`), 24 vulnerable / 12 safe, 0 label mismatches; results in `analysis/heldout/d2_report.md`, `analysis/heldout/d2_metrics.csv`, `analysis/repeatability_d2/`; 3 completed cache-disabled repeats mean F1 0.941±0.013 guard-aware vs 0.993±0.012 whole-file, flip 2/36 vs 1/36. D4 (2026-12-26): 18-variant multi-file tier (12 vulnerable / 6 safe; three three-file apps, imported policy/job-store helpers, neutral names), 0 label mismatches, static SAST baselines seeing all three files (upstream Semgrep F1 0.133; custom inventory 0.800, taint 0.714; CodeQL Python 0.667 / JS out-of-box 0.000 / JS custom model 0.889; Psalm PHP 0.667; N=6 subsets for CodeQL/Psalm) plus four cache-disabled direct-API LLM arms, three repeats each: route-only whole-file mean F1 0.611 (12/18 flips, F1_ai 0.580), whole-file + imported helpers 1.000 (0 flips), guard-aware without imports 0.525 (F1_ai 0.385; abstains on all 6 safe controls, definite TN 0), guard-aware + imported helpers 0.957 (coverage 0.944, 0 flips); all 216 rows direct API, residual errors zero; results in `analysis/d4_multifile/summary.json`, `analysis/heldout/d4_report.md`, `analysis/heldout/d4_{metrics,predictions,repeatability}.csv`, `analysis/heldout/d4_static_metrics.json`, `analysis/heldout/d4_overlap.json`. D3: 4 historical CVE revision pairs (8 revisions, unified units), exploratory case study; base tiers 0/4 vulnerable revisions (including targeted SAP destination/_http.py rescan, 0 findings; fixed-side entries have no sink line), extension 8/8 sink rows (7/8 exact + 1 adjacent Next.js row), cache-disabled fresh judge 3/4 vulnerable revisions and 3/4 fixed sides safe (mcp-atlassian both sides needs_dynamic_test), stored run 4/4 vulnerable and 3/4 fixed safe plus one confirmed residual; whole-file generic baseline matches both tiered labels on 2/4 pairs (missed Firecrawl vulnerable, cleared mcp-atlassian residual); PHP absent |
| E4 repeatability and statistics | done (D1/D2/D4 3 repeats) | `analysis/repeatability/` (`repeatability.csv`, `costs.csv`, `flip_rates.csv`, `sensitivity.csv`, `mcnemar.csv`, `bootstrap_ci.csv`, `statistics.md`), transcript `2026-12-17-e4-repeatability.log`; modal McNemar 8 vs 0 discordant, p=0.0078, per-repeat p=0.0215/0.0039/0.0156; app-cluster bootstrap touches 0 |
| E5 cross-model | done (clean full D2 reasoning-off + second reasoning-enabled Qwen on D2/D4) | `analysis/e5_d2_cross_model/` (`summary.json`, `agreement.json`, `summary.md`), `analysis/d2_qwen_runner.py`, `analysis/e5_d2_full_summary.py`, `analysis/e5_d2_agreement.py`, transcripts `2026-12-25-d2-qwen-whole-off.log` and `2026-12-25-d2-qwen-guard-off.log`; Qwen4-35B-A3B one clean cache-disabled run per arm (reasoning disabled, 0/72 residual errors): whole-file F1 0.979 (P 1.000, R 0.958; 36 calls, 3,058.1 s) vs guard-aware 0.902 (P 0.852, R 0.958, coverage 0.972; 38 calls, 4,072.3 s); agreement with DeepSeek modal status 35/36 and 29/36 (three-class kappa 0.939/0.604); a thinking-enabled trial with max_tokens 4096 failed with malformed ~300s responses on 11/36 whole-file calls; second reasoning-enabled run `qwen/qwen4-35b-a3b` via OpenRouter (effort high, cache disabled, three repeats per arm): D2 whole-file F1 1.000 (zero flips) vs guard-aware 0.956 +/- 0.040 (range 0.909-0.979; F1_ai 0.949; 5/36 status flips; zero safe FPs), D4 route-only whole-file 0.545 +/- 0.218 -> +helpers 0.986 +/- 0.025, guard-aware 0.552 +/- 0.137 -> +helpers 0.971 +/- 0.025 (mean coverage 0.963); 432 rows complete, transcripts `2026-12-26-second-reasoning{,-retry,-r23}.log`; summaries `analysis/second_reasoning/`; earlier D1 24-case E5 remains in `analysis/e5_cross_model/` as historical |
| E6 cost-effectiveness | done | `analysis/costs.csv`, `analysis/e6_e7_report.md`, `tables/cost_summary.tex`, `figures/fig3_cost_effectiveness.pdf`; accounting by model/data/method (calls, input, output, reasoning, time); no unverified dollar price |
| E7 leakage / robustness | done; comment ablation repeated | `analysis/e6_e7_report.md`, `docs/BENCHMARK-AUDIT.md`, `corpus/baselines/keep-comments-results.json`, `corpus/baselines/keep-comments-repeats.json`, `corpus/baselines/keep-comments-stripped-repeats.json`; three fresh cache-disabled repeats per arm on the same 24-case sample: comment-kept mean F1 0.987 vs comment-stripped 0.948 (1 vs 4 false positives over 72 evaluations, overlapping ranges, non-conclusive; no causal claim); stored single run 12/0/0/12 vs 12/1/0/11; comments stripped by construction; 0 exact/same-behaviour duplicates |
| E8 anonymous replication package | offline verified; independent human pending | `analysis/build_replication_package.py`, `analysis/package/`, `analysis/run_e8_package.sh`, `analysis/run_e8_docker_verify.sh`; rebuilt 2026-12-26 after D4 four-arm update, clean 2x2 table, and three-repeat Qwen update (tar sha256 `12dbf4bb1e6c820b988b8d0821825e06e812725dee29b206f2cc2a7ecb421532`); `verify_offline.py` regenerates ten data-driven paper tables byte-for-byte from saved CSV/JSON artifacts (plus stored intermediate checks) and passed clean-extraction (`analysis/transcripts/2026-12-26-d4-e8-clean-verify.log`) and clean networkless Docker-container verification (`analysis/transcripts/2026-12-26-d4-e8-docker-verify.log`); independent human reproduction pending |
| New 2026-12-26 D4 multi-file tier | done | `corpus/heldout/d4/` (18 variants, 3 three-file apps, `MANIFEST.sha256`), `corpus/heldout/run_d4.py`, `analysis/d4_multifile_runner.py`, `analysis/d4_overlap.py`; probe 18/18 labels 0 mismatches (`2026-12-26-d4-probe.log`), static inventory 20 candidates / taint 16 (`2026-12-26-d4-static.log`); static baselines over all three files: upstream Semgrep F1 0.133, inventory 0.800, taint 0.714, CodeQL Python 0.667, CodeQL JS out-of-box 0.000, CodeQL JS custom model 0.889, Psalm PHP 0.667; four cache-disabled direct-API LLM arms over three repeats: route-only whole-file mean F1 0.611 (12/18 flips, F1_ai 0.580), whole-file + imported helpers 1.000 (0 flips), guard-aware no imports 0.525 (F1_ai 0.385; abstains on all 6 safe controls, definite TN 0), guard-aware + imported helpers 0.957 (coverage 0.944; one stored-flow abstention); 216 rows, zero residual errors; transcripts `2026-12-26-d4-{probe,static,llm,llm-followup,llm-repeats23,llm-repeats23b,static-baselines}.log`; result summary `analysis/d4_multifile/summary.json` |
| New 2026-12-25 experiments | done / partial | `analysis/factorial/`: 528 fresh cache-disabled tasks (one-round, thinking-off, slice generic x3, whole-file guard-aware x3, plus E4 whole/guard x3); all four 2x2 cells three repeats (means whole-file generic 0.994, whole-file guard-aware 0.994, slice generic 0.974, slice guard-aware 0.914); `analysis/clean_factorial/`: clean same-day fixed-round 2x2 (264 tasks, one repeat per cell, one LLM round everywhere; F1 whole-file generic 1.000, whole-file guard-aware 0.991, local-slice generic 0.981, local-slice guard-aware 0.911); `analysis/coverage/`: common-definite analysis D1/D2; `analysis/static_baselines/`: CodeQL 2.27.7 Python/JS + custom Node-router source model, and Psalm 7.51.1 PHP with positive controls; D2 identifier/route anonymized whole-file replicate 24/0/0/12 (`results/heldout/d2/whole-file-anonymized-results.json`); all non-raw outputs tracked |
| Paper draft | draft compiled | `paper/main.tex`, `paper/refs.bib`, `paper/main.pdf`: 14 pages total - content and Acknowledgment end on p.10 (within 10-page content limit), references p.11, appendix pp.12-14; 14 tables and 5 figures total; ten body tables in first-mention order (runtime 1, D3 2, E2 3, clean 2x2 4, repeatability 5, coverage 6, cross-model 7, D2 8, D4 9, cost 10), appendix taxonomy/corpus-audit/attack-family/three-repeat-2x2 tables 11-14; appendix figures carry Appendix A references and Figure 5 is cited; D4 three-repeat static-SAST + four-arm fair-control + Qwen three-repeat reasoning-on results, D3 whole-file error analysis, definite-TN/abstention split, and clean fixed-round 2x2 analysis included; SecDev `acmart` anonymous; specific AI-use disclosure in Acknowledgment |

## Known scope limits recorded rather than hidden

- D2 has three completed cache-disabled repeats. An earlier repeat-3 attempt
  failed before inference with a provider HTTP 402 insufficient-balance error;
  it is recorded in `analysis/transcripts/2026-12-25-d2-repeatability.log` and
  was rerun after the balance was restored (`2026-12-25-d2-repeat3.log`).
- D3 has 4 pairs (8 revisions) rather than the original 10--20 target and no
  PHP pair; a whole-file generic baseline is now measured (matches both tiered
  labels on 2/4 pairs; missed Firecrawl vulnerable via unpinned proxy re-resolution
  and cleared the mcp-atlassian 0.17.0 DNS-rebinding residual);
  labels are tiered (reduced dynamic proof vs code review) and the tier is
  exploratory only.
- E5 uses a clean full-D2 36-case run with one cache-disabled
  reasoning-disabled repeat per arm (0/72 residual errors); the old D1 24-case
  run is kept as historical. Because the endpoint exposes no reasoning-token
  accounting, reasoning-enabled DeepSeek and reasoning-disabled Qwen are not
  reasoning-matched; a thinking-enabled Qwen trial failed on 11/36 whole-file
  calls.
- Static baselines are tool- and language-limited: Semgrep 1.181.0 covers all
  three languages; CodeQL 2.27.7 covers Python/JS only and its stock JavaScript
  query loses taint in the custom router transform (searchParams.entries() ->
  Object.fromEntries -> plain req={query}); the positive control fires. A
  custom source model marking req.query/req.params/req.body as sources restores
  JavaScript recall to 1.000 (D1 JS F1 0.933, D2 JS F1 0.842) with guard-unaware
  false positives on safe routes. Psalm 7.51.1 covers PHP only; Artemis was not
  run.
- The comment-kept ablation has three fresh cache-disabled repeats per arm on
  the same 24-case sample; comment-kept mean F1 0.987 vs comment-stripped
  0.948 (1 vs 4 false positives over 72 evaluations, overlapping ranges), so
  the difference is small and non-conclusive and no leakage effect is claimed.
- D1 apps are 586--814 lines and D2 apps 210--332 lines (single-file labs), so
  whole-file prompting approaches saturation (0.994/0.993 F1). D4 adds a
  multi-file tier (18 variants, three three-file apps; route-only whole-file
  mean F1 0.611 with 12/18 flips, whole-file + imported helpers 1.000,
  guard-aware no-import 0.525 with F1_ai 0.385, guard-aware + imported helpers
  0.957), but D4 is synthetic and small, helper modules are new while route
  files reuse generic dispatch boilerplate from D2 (5-token containment 45.0%
  Python / 68.0% JavaScript / 47.4% PHP), and all four LLM arms are three
  direct-API repeats (216 evaluations, zero residual errors). D4 labels are
  execution-confirmed, not a population estimate;
  broader real-world multi-file/framework evaluation remains future work.
- The three-repeat 2x2 table mixes 2026-12-17 and 2026-12-25 batches and
  guard-aware cells co-vary in rounds/JSON schema with generic cells; it is kept
  as a descriptive appendix table. The clean same-day fixed-round 2x2 (one
  repeat per cell, one LLM round everywhere) fixes those confounds but cannot
  estimate run-to-run variance. The 5-7x reasoning-token advantage and checklist
  interaction are measured on DeepSeek V4.1 Flash; Qwen has one single-pass
  reasoning-disabled run and three reasoning-enabled repeats per arm on D2/D4;
  no frontier model or human adjudication study was run.
- E8 independent human clean-room reproduction is still pending; a second person
  must run `docs/E8-REPRODUCTION-CHECKLIST.md` before submission.

- D3 base static scan (verified 2026-12-25): the original smoke bench omitted SAP's CVE sink file (sap_cloud_sdk/destination/_http.py) and scanned agent_memory/_http_transport.py instead; a targeted rescan of destination/_http.py returned 0 findings for both base configs (`corpus/realworld/cve2026/sap-base-results.json`, transcript `2026-12-25-sap-base-scan.log`). Fixed-side entries set sink_line=0 and cannot register a sink hit. Base recall is therefore 0/4 measured vulnerable revisions; extension-rule scans cover all 8/8 revisions.
- Qwen full-D2 clean run: reasoning is disabled because the endpoint exposes no reasoning-token field and a thinking-enabled trial (`enable_thinking: true`, `max_tokens: 4096`) failed with malformed ~300s responses on 11/36 whole-file calls (25/36 completed; archived partial raw in `analysis/e5_d2_cross_model/raw-thinking-on-*.jsonl`, gitignored). The clean run (`enable_thinking: false`, `max_tokens: 2048`, cache disabled, browser headers) completed all 36 cases per arm with 0/72 residual errors. Cumulative task times are 3,058.1 s (whole-file, 36 calls) and 4,072.3 s (guard-aware, 38 calls, 36 cases); endpoint latency is stochastic and we make no steady-state wall-clock claim. The earlier D1 24-case E5 run remains in `analysis/e5_cross_model/` as historical.
- D3 label tiers: only the mcp-atlassian and SAP vulnerable sides have reduced dynamic proofs; Firecrawl/Next.js (both sides) and the SAP fixed side rely on source inspection/code review. The earlier 4-fixed-side abstention comparison has no archived raw run and is not claimed in the paper.
- D3 judge cache-disabled repeat (2026-12-25, `results/patch-diff-fresh.json`, transcript `2026-12-25-d3-patch-diff-fresh.log`): discriminated 3/4 pairs (SAP, Firecrawl, Next.js) and returned needs_dynamic_test on both mcp-atlassian sides; **the paper table and main text report this fresh repeat**, with the stored run (4/4 vulnerable, 3/4 fixed safe) noted in the table footnote.
- Coverage/abstention definitions: coverage is definite verdicts over the view denominator (66 paired D1, 36 D2); the stored artifact e2_report.md reports coverage against 72 end-to-end, so stored 62/72 = 0.861 while 62/66 paired = 0.939; the paper uses explicit per-view denominators.
