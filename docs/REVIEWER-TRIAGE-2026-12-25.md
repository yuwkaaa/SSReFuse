# Blind-review triage (SecDev 2027 submission, 2026-12-25)

Summary of the three reviewer reports (originally written for the EASE 2027
submission, now retargeted to SecDev 2027) and the status of each point in the
repository. The reports were weak reject / weak reject / reject with an
estimated acceptance probability of roughly 15-25%. Items marked **paper** were
addressed in commit `62dd66b`; items marked **experiment** were addressed in
the follow-up work of 2026-12-25 recorded below.

## Already addressed in the paper (commit `62dd66b`)

| point | reviewer | status |
|---|---|---|
| Fig. 1 caption said raw prompts were excluded while prompt templates are shipped | R1 | fixed: caption says raw response logs and API keys are excluded and all prompt templates are in `source/`; prompt templates named in Section 4.2 |
| payload arithmetic in Section 3.3 (35/139 vs 34/137 + 1 OOB + 1 control) | R1 | fixed: six axes sum to 36 families / 141 values = 34 attack families / 137 payloads + 1 OOB instrument + 1 benign control, matching `ssrefuse/harness/payloads.py` |
| D2 table lacked MCC / BA / specificity / abstention | R1 | fixed in `tables/e3_d2.tex`; d2-py-012 abstention explained |
| undefined internal shorthand (E1-E8, Arm D/E, H0-H9, "below 10-20 pair goal") | R1 | fixed: work-package labels removed; H0-H9 and G0-G19 fully tabulated in the appendix |
| misleading "3-app cluster bootstrap" wording | R1 | fixed: paper states variant-level CI conditioned on three apps and that app-cluster CI touches zero |
| `reached_not_disclosed` not explained | R2 | fixed in Section 3.3: metadata service withheld the secret; no bypass credit |
| comment-leakage ablation overclaim | R3 | fixed: explicitly a single-run preliminary observation, no effect-size/causal claim |
| cost conclusion contradicted non-reasoning Qwen | R3 | fixed: reasoning-token advantage distinguished from Qwen 2.12x wall-clock slowdown |

## Follow-up experiments and remaining limits (2026-12-25)

| # | point | reviewer(s) | outcome |
|---|---|---|---|
| X1 | E2 stale cached rows; one-round/thinking-off never cache-off | R1, R3 | **done**: fresh cache-disabled one-round F1 0.920, thinking-off 0.909, guard-aware r1 0.911, whole-file r1 0.991 in `analysis/factorial/`; `tables/e2_metrics.tex` updated |
| X2 | missing 2x2 whole-file + guard-aware schema / confounded factors | R3 | **done with caveat**: fresh 4-cell table in appendix (`tables/factorial.tex`); context effect consistent, but schema/JSON schema/rounds still co-vary, paper frames as hypothesis not isolated cause |
| X3 | only Semgrep static baseline; need CodeQL + PHP tool | R2, R3 | **done**: CodeQL 2.27.7 CWE-918 (Python+JS) and Psalm 7.51.1 taint (PHP) in `analysis/static_baselines/` with positive controls; CodeQL JS misses custom router (modeling limitation) |
| X4 | one model/family; E5 24-case single run no thinking; no frontier model | R3 | **partial / limited**: Qwen 24-case single repeat remains; no frontier model; stated in Threats; D2 repeatability extended to two repeats (third blocked by provider 402) |
| X5 | single-file 600-800 line labs saturate F1; no multi-file/framework benchmark | R2, R3 | **not closed**: stated explicitly as external-validity limit; CodeQL JS model finding illustrates framework dependence; no new multi-file benchmark built |
| X6 | D3 only 4 CVE pairs, mixed denominators, fixed labels static | R2, R3 | **done as exploratory reframing**: unified to 4 pairs / 8 revisions (base 0/8, extension 8/8, 4/4 vulnerable, 3/4 fixed safe), label basis tiered and D3 explicitly exploratory; no PHP pair, no whole-file baseline on D3 (stated) |
| X7 | no compact G/H taxonomy table | R2 | **done**: `tables/taxonomy.tex` in appendix |
| X8 | Juice Shop/WAF not run through detectors | R2 | **clarified**: explicitly oracle sanity checks only, not detector benchmarks |
| X9 | advisor: D2 repeatability 3 repeats | advisor | **partial, disclosed**: repeat 2 completed (F1 0.957); repeat 3 failed before inference with DeepSeek HTTP 402 insufficient balance and is excluded in paper/log |
| X10 | advisor: comment leakage repeated or narrowed | advisor | **narrowed**: single-run preliminary observation, as permitted |
| X11 | advisor: coverage/abstention/common definite analysis | advisor | **done**: `analysis/coverage/` and `tables/coverage_common.tex`; D1 common-definite accuracies 0.982-1.000 vs D2 1.000, gaps driven by abstention |
| X12 | advisor: statistical interpretation (modal McNemar vs mean, app-cluster CI) | advisor | **done**: clarified in Section 4.3/5.3 and abstract |
| X13 | advisor: cost aggregation by model/input/output/reasoning/time | advisor | **done**: `tables/cost_summary.tex`, updated Section 5.4, Qwen 2.12x slower |
| X14 | advisor: three contributions, OWASP Benchmark, circular cascade exclusion, safe-label definition, D3 units, causal language, abstract/venue/AI disclosure | advisor | **done** in paper revision |
