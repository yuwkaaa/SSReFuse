# SecDev 2027 experiment roadmap (after blind review, 2026-12-25) — status updated same day

Execution status (2026-12-25):
- Factorial runner completed 528 fresh cache-disabled task evaluations, 0
  errors, including repeats 2-3 for the two initially single-run cells
  (`analysis/factorial/`, transcripts `2026-12-25-factorial.log` and
  `2026-12-25-factorial-repeats23.log`).
- D2 repeats 3 completed after provider balance restored (repeat 3 transcript
  `2026-12-25-d2-repeat3.log`); summary in `analysis/repeatability_d2/`.
- CodeQL 2.27.7 and Psalm 7.51.1 baselines completed with positive controls
  (`analysis/static_baselines/`, `analysis/static_tools/`).
- Coverage/common-definite analysis completed (`analysis/coverage/`).
- Comment-kept ablation repeated three times per arm after balance restored
  (`analysis/transcripts/2026-12-25-keep-comments-repeats.log` and
  `...-keep-comments-stripped-repeats.log`); mean F1 0.987 vs 0.948 (1 vs 4 FPs
  and 5 vs 1 safe abstentions over 72 evaluations, overlapping ranges); small,
  non-conclusive signal; no causal claim.
- D2 repeatability requested 3 repeats; all 3 completed.
- D3 whole-file generic baseline completed (matches both tiered labels on 2/4
  pairs; missed Firecrawl vulnerable, cleared mcp-atlassian residual); D3
  expansion and
  multi-file benchmark were not attempted; stated as limits.
- Paper, tables, figures and appendix updated; compiled at
  `paper/main.pdf` (14 pages total: content and Acknowledgment end p.10,
  references p.10-11, appendix pp.12-14; 11 tables, 5 figures).
- Three independent reviewer passes (statistics/repeatability/cost, benchmark/
  static/ground-truth artifacts, venue/anonymity/claims) completed and all
  MUST-FIX items applied in commit `2746198`; see
  `docs/REVIEWER-TRIAGE-2026-12-25.md` (historical round-1 record; later
  full-D2 Qwen, CodeQL source-model, anonymized D2 and package fixes follow).
- E8 replication package rebuilt after final edits and passed both
  clean-extraction and clean networkless Docker-container `verify_offline.py`
  (tar sha256
  `2d4a6a2ddeda64119a345f079e6920ae716645bb58d891ba5bce0fd1b1289753`,
  `analysis/transcripts/2026-12-25-e8-docker-verify.log`); independent human
  clean-room reproduction still pending.
- Remaining external steps: E8 independent check by a teammate and SecDev 2027
  HotCRP upload (deadline 29 Jan 2027 AoE).
- Top-3 ROI follow-ups (2026-12-25): (1) D2 identifier/route anonymized
  whole-file replicate scores 24/0/0/12 (F1 1.000), identical to original
  (`analysis/transcripts/2026-12-25-d2-anonymized.log`); (2) factorial cells
  `slice_generic_high` and `whole_file_guard_high` now have three repeats each
  (0.974 and 0.994 mean F1), completing the 2x2 across three repeats
  (`analysis/transcripts/2026-12-25-factorial-repeats23.log`, `tables/factorial.tex`);
  (3) CodeQL custom Node-router source model yields JS recall 1.000, D1 JS F1
  0.933, D2 JS F1 0.842 with guard-unaware false positives
  (`analysis/static_baselines/codeql/custom/`,
  `analysis/transcripts/2026-12-25-codeql-custom-source-model.log`); (4) clean
  full-D2 Qwen run completed for both arms (36/36 each, 0/72 residual errors;
  whole-file F1 0.979, P 1.000/R 0.958; guard-aware F1 0.902, P 0.852/R 0.958,
  coverage 0.972; agreement with DeepSeek modal 35/36 and 29/36; reasoning
  disabled because endpoint exposes no reasoning-token field and a
  thinking-enabled trial timed out on 11/36 whole-file calls;
  `analysis/e5_d2_cross_model/`, transcripts `2026-12-25-d2-qwen-whole-off.log`
  and `2026-12-25-d2-qwen-guard-off.log`); (5) D3 judge cache-disabled repeat
  discriminated 3/4 pairs (both mcp-atlassian sides abstained) in
  `results/patch-diff-fresh.json`; notes added to appendix table and docs.

This file originally tracked the experimental follow-ups left after the paper-only fixes
in commit `62dd66b`. Each item names the reviewer concern, the concrete run,
and the completion criterion. Do not edit lab ground truth or fabricate
numbers; if a tool or endpoint is unavailable, record the exact failure.

## Priority order

1. **Fresh cache-disabled LLM arms on D1 66 paired variants**
   - `one_round_guard_high` (slice + guard-aware schema, 1 round)
   - `guard_aware_off` (slice + guard-aware, thinking disabled)
   - `whole_file_guard_high` (whole file + guard-aware schema, 1 call)
   - `slice_generic_high` (slice + generic schema, 1 call)
   - runner: `analysis/factorial_runner.py`; raw: `analysis/factorial/raw.jsonl`
   - completion: all 264 tasks successful, cache-disabled, same 66 variants,
     scoring table + transcript saved; replace stale RQ2 LLM rows or clearly
     mark the stored runs as historical.

2. **CodeQL static baseline (Python + JavaScript) on D1 and D2**
   - download CodeQL bundle; create Python/JavaScript databases for D1 and D2
     apps; run SSRF/request-forgery queries (or a documented custom query if
     the standard pack lacks one for the language).
   - completion: per-variant predictions on D1 (72/66) and D2 (36), positive
     controls, scanner version/query pack hashes, transcript saved.

3. **Dedicated PHP taint baseline on D1 and D2**
   - try Psalm taint analysis (or Progpilot/Artemis if Psalm cannot model
     SSRF sinks); portable PHP runtime + composer; run on the 16 D1 PHP
     variants and 12 D2 PHP cases.
   - completion: per-variant predictions, version and command recorded, failure
     mode documented if the tool cannot install or run.

4. **2x2 factorial ablation summary on D1 66**
   - whole-file generic (E4 3 repeats), slice generic (new), slice guard-aware
     (E4 3 repeats), whole-file guard-aware schema (new).
   - completion: table + paired bootstrap/McNemar where meaningful, reported
     without claiming the factors are fully isolateable.

5. **D3 whole-file generic baseline + possible expansion**
   - run the whole-file generic baseline on the 4 existing CVE pairs (8
     revisions) with the same prompt/model.
   - expand D3 only with pairs whose vulnerable and fixed revisions both exist
     locally and whose labels can be grounded; PHP pair preferred.

6. **Cross-model extension**
   - provider endpoint supports `qwen4-35b-a3b-agx` and `qwen3.6-27b`; the endpoint
     is slow (~50-100 s/call) and rejects high concurrency.
   - optionally run Qwen on D2 (36) or full D1 if the time budget allows,
     sequential/1-2 workers; record any 429/timeout honestly.
   - check whether DeepSeek's larger `deepseek-v4-pro` model is affordable for
     a 24/36-case probe; do not run without explicit budget if cost is unclear.

7. **Paper intake of new results**
   - update `tables/`, `analysis/`, `paper/main.tex`, compliance docs, E8
     replication package and offline verification.
