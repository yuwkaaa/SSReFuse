# SecDev 2027 plan compliance map

Mapping from the advisor's plan (originally written for EASE 2027, now retargeted
to ACM SecDev 2027) to repository artifacts and current status. Numbers are taken
from generated reports, scripts, and transcripts under `analysis/`.

| item | status | artifact / evidence |
|---|---|---|
| E1 benchmark integrity | done | `analysis/results/e1_report.md`, `analysis/data/{cases,labels,provenance,partitions}.csv`, `analysis/transcripts/2026-12-17-e1-e2.log`; 72 declared / 74 markers / 0 problems / 0 label mismatches; corrected shared-helper attribution covers `py-004` and `js-004`; 66 paired inventory variants and 62/66 paired (62/72 end-to-end) guard-aware definite stored variants |
| E2 fair baselines | done; refreshed | `analysis/results/e2_report.md`, `analysis/expected/tables/e2_metrics.md`, `tables/e2_metrics.tex`; fresh cache-disabled single-run rows replace stored stale rows, with CodeQL/Psalm subset rows, MCC/BA/specificity/abstention and coverage; oracle-assisted cascade excluded from independent tables |
| E3 independent held-out | done (D2) / exploratory (D3) | D2: frozen 36-case benchmark over 3 new apps (`corpus/heldout/d2/`, `MANIFEST.sha256`), 24 vulnerable / 12 safe, 0 label mismatches; results in `analysis/heldout/d2_report.md`, `analysis/heldout/d2_metrics.csv`, `analysis/repeatability_d2/`; 3 completed cache-disabled repeats mean F1 0.941±0.013 guard-aware vs 0.993±0.012 whole-file, flip 2/36 vs 1/36. D3: 4 historical CVE revision pairs (8 revisions, unified units), exploratory case study; base tiers 0/4 vulnerable revisions (including targeted SAP destination/_http.py rescan, 0 findings; fixed-side entries have no sink line), extension 8/8 sink rows, judge 4/4 vulnerable and 3/4 fixed safe plus one confirmed residual; whole-file generic baseline matches both tiered labels on 2/4 pairs (missed Firecrawl vulnerable, cleared mcp-atlassian residual); PHP absent |
| E4 repeatability and statistics | done (D1 3 repeats) | `analysis/repeatability/` (`repeatability.csv`, `costs.csv`, `flip_rates.csv`, `sensitivity.csv`, `mcnemar.csv`, `bootstrap_ci.csv`, `statistics.md`), transcript `2026-12-17-e4-repeatability.log`; modal McNemar 8 vs 0 discordant, p=0.0078, per-repeat p=0.0215/0.0039/0.0156; app-cluster bootstrap touches 0 |
| E5 cross-model | done (paired 24-case sample, 1 fresh repeat) | `analysis/e5_cross_model/`, `analysis/e5_compare.py`; Qwen4-35B-A3B whole-file F1 0.909 vs guard-aware 0.828; McNemar p=0.453; Qwen whole-file sums to 2,458.1 s vs 1,161.5 s cumulative task time (2.12x; 7 whole-file calls carried over from an earlier partial run and 7 failed attempts excluded, so not steady-state wall-clock; resumed-run-only totals 1,112.7 s vs 1,161.5 s); transcript `2026-12-18-e5-cross-model.log` |
| E6 cost-effectiveness | done | `analysis/costs.csv`, `analysis/e6_e7_report.md`, `tables/cost_summary.tex`, `figures/fig3_cost_effectiveness.pdf`; accounting by model/data/method (calls, input, output, reasoning, time); no unverified dollar price |
| E7 leakage / robustness | done; comment ablation repeated | `analysis/e6_e7_report.md`, `docs/BENCHMARK-AUDIT.md`, `corpus/baselines/keep-comments-results.json`, `corpus/baselines/keep-comments-repeats.json`, `corpus/baselines/keep-comments-stripped-repeats.json`; three fresh cache-disabled repeats per arm on the same 24-case sample: comment-kept mean F1 0.987 vs comment-stripped 0.948 (2 vs 4 false positives over 72 evaluations, overlapping ranges, non-conclusive; no causal claim); stored single run 12/0/0/12 vs 12/1/0/11; comments stripped by construction; 0 exact/same-behaviour duplicates |
| E8 anonymous replication package | offline verified; independent human pending | `analysis/build_replication_package.py`, `analysis/package/`, `analysis/run_e8_package.sh`, `analysis/run_e8_docker_verify.sh`; rebuilt 2026-12-25 with factorial/D2-repeatability/coverage/static-baseline artifacts and passed clean-extraction `verify_offline.py` (`analysis/transcripts/2026-12-25-e8-package-rebuild.log`); clean networkless Docker-container verification also passed (`analysis/transcripts/2026-12-25-e8-docker-verify.log`); independent human reproduction pending |
| New 2026-12-25 experiments | done / partial | `analysis/factorial/`: 528 fresh cache-disabled tasks (one-round, thinking-off, slice generic x3, whole-file guard-aware x3, plus E4 whole/guard x3); all four 2x2 cells three repeats (means whole-file generic 0.994, whole-file guard-aware 0.994, slice generic 0.974, slice guard-aware 0.914); `analysis/coverage/`: common-definite analysis D1/D2; `analysis/static_baselines/`: CodeQL 2.27.7 Python/JS + custom Node-router source model, and Psalm 7.51.1 PHP with positive controls; D2 identifier/route anonymized whole-file replicate 24/0/0/12 (`results/heldout/d2/whole-file-anonymized-results.json`); all non-raw outputs tracked |
| Paper draft | draft compiled | `paper/main.tex`, `paper/refs.bib`, `paper/main.pdf`: 14 pages total — content and Acknowledgment end on p.10 (within 10-page content limit), references continue to p.11, appendix pp.12–14; 11 tables and 5 figures total; SecDev `acmart` anonymous; specific AI-use disclosure in Acknowledgment |

## Known scope limits recorded rather than hidden

- D2 has three completed cache-disabled repeats. An earlier repeat-3 attempt
  failed before inference with a provider HTTP 402 insufficient-balance error;
  it is recorded in `analysis/transcripts/2026-12-25-d2-repeatability.log` and
  was rerun after the balance was restored (`2026-12-25-d2-repeat3.log`).
- D3 has 4 pairs (8 revisions) rather than the original 10--20 target and no
  PHP pair; a whole-file generic baseline is now measured (matches both tiered
  labels on 2/4 pairs; missed Firecrawl vulnerable, cleared mcp-atlassian
  residual);
  labels are tiered (reduced dynamic proof vs code review) and the tier is
  exploratory only.
- E5 uses the paired 24-case sample and one fresh cache-disabled repeat per
  method; it is a directional cross-model check, not a second full study.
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
  0.948 (2 vs 4 false positives over 72 evaluations, overlapping ranges), so
  the difference is small and non-conclusive and no leakage effect is claimed.
- D1 apps are 586--814 lines and D2 apps 210--332 lines (single-file labs), so
  whole-file prompting approaches saturation (0.994/0.993 F1); multi-file/
  framework extension of the benchmark is future work.
- E8 independent human clean-room reproduction is still pending; a second person
  must run `docs/E8-REPRODUCTION-CHECKLIST.md` before submission.

- D3 base static scan (verified 2026-12-25): the original smoke bench omitted SAP's CVE sink file (sap_cloud_sdk/destination/_http.py) and scanned agent_memory/_http_transport.py instead; a targeted rescan of destination/_http.py returned 0 findings for both base configs (`corpus/realworld/cve2026/sap-base-results.json`, transcript `2026-12-25-sap-base-scan.log`). Fixed-side entries set sink_line=0 and cannot register a sink hit. Base recall is therefore 0/4 measured vulnerable revisions; extension-rule scans cover all 8/8 revisions.
- Qwen cost provenance: the 24-case Qwen whole-file total includes 7 calls completed in an earlier partial attempt and excludes 7 failed attempts (HTTP 429/JSON errors); the remaining 17 new whole-file calls sum to 1,112.7 s versus 1,161.5 s for 26 guard-aware calls. We label the 2.12x total as cumulative task time with provenance caveats, not a steady-state wall-clock claim.
- D3 label tiers: only the mcp-atlassian and SAP vulnerable sides have reduced dynamic proofs; Firecrawl/Next.js (both sides) and the SAP fixed side rely on source inspection/code review. The earlier 4-fixed-side abstention comparison has no archived raw run and is not claimed in the paper.
- D3 judge cache-disabled repeat (2026-12-25, `results/patch-diff-fresh.json`, transcript `2026-12-25-d3-patch-diff-fresh.log`): discriminated 3/4 pairs (SAP, Firecrawl, Next.js) and returned needs_dynamic_test on both mcp-atlassian sides; the table and main text report the stored run, with this repeat noted as run sensitivity.
- Coverage/abstention definitions: coverage is definite verdicts over the view denominator (66 paired D1, 36 D2); the stored artifact e2_report.md reports coverage against 72 end-to-end, so stored 62/72 = 0.861 while 62/66 paired = 0.939; the paper uses explicit per-view denominators.
