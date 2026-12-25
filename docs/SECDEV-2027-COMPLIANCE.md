# SecDev 2027 plan compliance map

Mapping from the advisor's plan (originally written for EASE 2027, now retargeted
to ACM SecDev 2027) to repository artifacts and current status. Numbers are taken
from generated reports, scripts, and transcripts under `analysis/`.

| item | status | artifact / evidence |
|---|---|---|
| E1 benchmark integrity | done | `analysis/results/e1_report.md`, `analysis/data/{cases,labels,provenance,partitions}.csv`, `analysis/transcripts/2026-12-17-e1-e2.log`; 72 declared / 74 markers / 0 problems / 0 label mismatches; corrected shared-helper attribution covers `py-004` and `js-004`; 66 paired inventory variants and 62 guard-aware definite stored variants |
| E2 fair baselines | done; refreshed | `analysis/results/e2_report.md`, `analysis/expected/tables/e2_metrics.md`, `tables/e2_metrics.tex`; fresh cache-disabled single-run rows replace stored stale rows, with CodeQL/Psalm subset rows, MCC/BA/specificity/abstention and coverage; oracle-assisted cascade excluded from independent tables |
| E3 independent held-out | done (D2) / exploratory (D3) | D2: frozen 36-case benchmark over 3 new apps (`corpus/heldout/d2/`, `MANIFEST.sha256`), 24 vulnerable / 12 safe, 0 label mismatches; results in `analysis/heldout/d2_report.md`, `analysis/heldout/d2_metrics.csv`, `analysis/repeatability_d2/`; 2 completed cache-disabled repeats (third blocked pre-inference by provider HTTP 402) mean F1 0.945±0.016 guard-aware vs 1.000 whole-file, flip 1/36 vs 0/36. D3: 4 historical CVE revision pairs (8 revisions, unified units), exploratory case study; base rules 0/8 sink hits, extension 8/8, judge 4/4 vulnerable and 3/4 fixed safe; PHP absent |
| E4 repeatability and statistics | done (D1 3 repeats) | `analysis/repeatability/` (`repeatability.csv`, `costs.csv`, `flip_rates.csv`, `sensitivity.csv`, `mcnemar.csv`, `bootstrap_ci.csv`, `statistics.md`), transcript `2026-12-17-e4-repeatability.log`; modal McNemar 8 vs 0 discordant, p=0.0078, per-repeat p=0.0215/0.0039/0.0156; app-cluster bootstrap touches 0 |
| E5 cross-model | done (paired 24-case sample, 1 fresh repeat) | `analysis/e5_cross_model/`, `analysis/e5_compare.py`; Qwen4-35B-A3B whole-file F1 0.909 vs guard-aware 0.828; mcNemar p=0.453; Qwen whole-file 2.12x slower wall-clock than guard-aware (2,458.1 s vs 1,161.5 s); transcript `2026-12-18-e5-cross-model.log` |
| E6 cost-effectiveness | done | `analysis/costs.csv`, `analysis/e6_e7_report.md`, `tables/cost_summary.tex`, `figures/fig3_cost_effectiveness.pdf`; accounting by model/data/method (calls, input, output, reasoning, time); no unverified dollar price |
| E7 leakage / robustness | done; comment ablation narrowed | `analysis/e6_e7_report.md`, `docs/BENCHMARK-AUDIT.md`, `corpus/baselines/keep-comments-results.json`; comment-kept 24-case single-run result reported only as preliminary; comments stripped by construction; 0 exact/same-behaviour duplicates |
| E8 anonymous replication package | offline verified; independent human pending | `analysis/build_replication_package.py`, `analysis/package/`, `analysis/run_e8_package.sh`, `analysis/run_e8_docker_verify.sh`; clean extraction and clean networkless Docker run passed earlier; package must be rebuilt after adding the 2026-12-25 experiments |
| New 2026-12-25 experiments | done / partial | `analysis/factorial/`: 260 fresh cache-disabled tasks (one-round 0.920, thinking-off 0.909, slice generic 0.951, whole-file guard-aware 1.000, plus E4 whole/guard repeats); `analysis/coverage/`: common-definite analysis D1/D2; `analysis/static_baselines/`: CodeQL 2.27.7 Python/JS and Psalm 7.51.1 PHP with positive controls; all raw outputs tracked |
| Paper draft | draft compiled | `paper/main.tex`, `paper/refs.bib`, `paper/main.pdf`: 10 pages content, 1 page references, 2 pages appendix; SecDev acmart anonymous; 10 tables incl. appendix, 4 main figures; AI-use disclosure in Acknowledgment |

## Known scope limits recorded rather than hidden

- D2 has two completed cache-disabled repeats; the third attempt failed before
  inference with a provider HTTP 402 insufficient-balance error and is recorded
  as excluded in the text/log. It is not fabricated or imputed.
- D3 has 4 pairs (8 revisions) rather than the original 10--20 target, no PHP
  pair, and no whole-file generic baseline; labels are tiered (reduced dynamic
  proof vs code review) and the tier is exploratory only.
- E5 uses the paired 24-case sample and one fresh cache-disabled repeat per
  method; it is a directional cross-model check, not a second full study.
- Static baselines are tool- and language-limited: Semgrep 1.181.0 covers all
  three languages; CodeQL 2.27.7 covers Python/JS only and misses the custom
  router JavaScript variants because its framework source model does not
  recognize them (positive control fires); Psalm 7.51.1 covers PHP only;
  Artemis was not run.
- The comment-kept ablation remains a single-run preliminary observation on 24
  cases; no repeated cache-disabled evaluation was completed.
- D1/D2 are single-file 600--800 line lab applications, so whole-file prompting
  approaches saturation (0.994/1.000 F1); multi-file/framework extension of
  the benchmark is future work.
- E8 independent human clean-room reproduction is still pending; a second person
  must run `docs/E8-REPRODUCTION-CHECKLIST.md` before submission.
