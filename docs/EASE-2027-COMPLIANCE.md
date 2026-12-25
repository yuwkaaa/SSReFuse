# EASE 2027 plan compliance map

Mapping from the advisor's EASE 2027 plan to repository artifacts and current
status. Numbers are taken from the generated reports and transcripts under
`analysis/`.

| item | status | artifact / evidence |
|---|---|---|
| E1 benchmark integrity | done | `analysis/results/e1_report.md`, `analysis/data/{cases,labels,provenance,partitions}.csv`, `analysis/transcripts/2026-12-17-e1-e2.log`; 72 declared / 74 markers / 0 problems / 0 label mismatches; corrected shared-helper attribution covers `py-004` and `js-004`; 66 paired inventory variants and 62 guard-aware definite variants |
| E2 fair baselines | done | `analysis/results/e2_report.md`, `analysis/expected/tables/e2_metrics.md`, `analysis/results/{predictions,exclusions,metrics}.csv`; eight methods under end-to-end 72, paired inventory 66, selective definite views with P/R/F1/MCC/BA/specificity/coverage/abstention |
| E3 independent held-out | partial / documented | D2: frozen 36-case benchmark over 3 new apps (`corpus/heldout/d2/`, `MANIFEST.sha256`), 24 vulnerable / 12 safe, 0 label mismatches, results in `analysis/heldout/d2_report.md`, `d2_metrics.csv`, transcript `analysis/transcripts/2026-12-17-d2-probe.log` and D2 LLM log. D3: 4 historical CVE revision pairs (3/4 discrimination), below the 10-20 target; reported as preliminary in `analysis/heldout/d3_report.md` because only four pairs have both local revisions |
| E4 repeatability and statistics | done (minimum 3 repeats) | 3 cache-disabled repeats of whole-file and guard-aware LLM methods on 66 paired variants; `analysis/repeatability/` (`repeatability.csv`, `costs.csv`, `flip_rates.csv`, `sensitivity.csv`, `mcnemar.csv`, `bootstrap_ci.csv`, `statistics.md`), `analysis/transcripts/2026-12-17-e4-repeatability.log`; exact McNemar, paired bootstrap CIs, app-cluster caveat, flip rates, abstention sensitivity |
| E5 cross-model | done (paired 24-case sample, 1 fresh repeat) | `analysis/e5_cross_model.py` with second model family (`qwen4-35b-a3b-agx`, provider OpenAI-compatible endpoint, `enable_thinking: false`, browser headers from `ua.py`, cache disabled), `analysis/finalize_e5.py`, `analysis/e5_compare.py`; results and agreement in `analysis/e5_cross_model/cross_model_report.md`, `analysis/e5_cross_model/cross_model_summary.csv`, `analysis/e5_cross_model/cross_model_agreement.csv`, `tables/e5_cross_model.tex`, transcript `analysis/transcripts/2026-12-18-e5-cross-model.log`; Qwen F1 whole-file 0.909 vs guard-aware 0.828, same ordering as DeepSeek on that sample; exact McNemar p=0.453 (n.s. on 24 cases) |
| E6 cost-effectiveness | done | `analysis/costs.csv` (E2/E3/E4/E5 measured rows), `analysis/e6_e7_report.md`, `figures/fig3_cost_effectiveness.pdf`; same-dataset cache-off blocks for D2 and D1 E4; no dollar price without dated source |
| E7 leakage / robustness | done | `analysis/e6_e7_report.md`, `docs/BENCHMARK-AUDIT.md`, `corpus/baselines/keep-comments-results.json`, `corpus/robustness/results.json`; 0 exact / 0 same-behaviour duplicates, 43 annotation leaks stripped, comments-kept ablation 12/0/0/12 vs 12/1/0/11, dead-assignment 0/4 flips, E4 flip rates |
| E8 anonymous replication package | package verified offline (clean extraction + networkless container); independent human pending | `analysis/build_replication_package.py`, `analysis/package/`, `analysis/offline_metrics.py`, `analysis/run_e8_package.sh`, transcript `analysis/transcripts/2026-12-17-e8-package.log`; clean-container run `analysis/run_e8_docker_verify.sh`, transcript `analysis/transcripts/2026-12-18-e8-docker-clean.log`; package layout matches the plan, `verify_offline.py` regenerates tables/figures from CSV and passes anonymity scan; a second person still needs to run the clean-room check before submission (`docs/E8-REPRODUCTION-CHECKLIST.md`) |
| Paper draft | draft compiled | `paper/main.tex`, `paper/refs.bib`, `paper/main.pdf` (EASE 2027 anonymous `acmart`, 10 pages content + 1 page references, 5 figures, 7 tables including E5, RQ1-RQ4, error analysis, threats, data availability); final pre-submission check still needs author-side EasyChair upload/metadata review |

## Known scope limits recorded rather than hidden

- D3 has 4 pairs, not the 10-20 target; two other CVE targets are unusable
  locally (WSO2 source not fetched/no `javac`; Plex closed source). No pair was
  invented.
- E5 uses the paired 24-case sample and one fresh cache-disabled repeat per
  method because the free provider endpoint is slow (about 50-100 s per whole-file
  call) and parallel requests hit backend GPU queue timeouts. The E5 result is
  a cross-model directional check (whole-file 0.909 vs guard-aware 0.828 on
  Qwen; same ordering as DeepSeek on that sample; McNemar p=0.453 is not
  significant at N=24); E4 remains the three-repeat 66-variant stability study.
- E8 independent verification is currently a clean-extraction offline run by
  the package script; a separate person still has to perform the independent
  clean-room reproduction required by the plan.
