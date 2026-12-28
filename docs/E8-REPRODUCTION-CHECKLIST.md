# E8 independent clean-room reproduction checklist

This step is for a second team member (not the author of the package) to run
before submission. Offline verification needs only Python 3 standard library;
no network and no API key are required.

1. Receive `results/ssrefuse-replication-package.tar.gz` and its `.sha256`
   checksum; verify the checksum and extract into a fresh empty directory.
2. From the extracted `replication-package/` directory run:

   ```sh
   python analysis/verify_offline.py --root .
   ```

   Do not run `generate_tables.py --root .`, `generate_fresh_tables.py --root .`
   or `generate_figures.py --root .` before verifying; they overwrite reference
   files under `expected/` and make the comparison circular.

3. Confirm the checker prints:
   - `stored table match` for `e2_metrics.md`, `e2_metrics.tex`,
     `e4_statistics.md`, `e4_statistics.tex`, `e3_d2.tex`;
   - `dataflow recompute:` line reporting per-location prediction,
     variant-status, and slice-audit rows recomputed against
     `dataflow_slice_summary.json`; and a `qwen-on D1 recompute:` line for the
     396-row Qwen-on D1 summary;
   - `fresh table match` for `expected/tables/paper/e2_metrics.tex`,
     `e3_d2.tex`, `e4_statistics.tex`, `e5_cross_model.tex`, `d4_multifile.tex`,
     `d5_independent.tex`, `factorial.tex`, `factorial_clean.tex`,
     `coverage_common.tex`, `cost_summary.tex`, `runtime_divergence.tex`,
     `matched_batch.tex`, `paired_tests.tex` (all thirteen regenerated from
     saved CSV/JSON);
   - `figure match` for `f1_methods.svg`, `f1_repeatability.svg`;
   - `OFFLINE VERIFICATION PASSED: required files, counts, regenerated tables,
     anonymity scan`.
4. Independently spot-check the paper's headline numbers against
   `expected/tables/paper/` and the saved result CSVs:
   - 72 cases (54 vulnerable / 18 safe), 66 paired inventory;
   - E4 D1 means: whole-file F1 0.994 ± 0.005, guard-aware 0.914 ± 0.005;
   - D2 three completed repeats: whole-file F1 1.000/1.000/0.979 (mean 0.993 ±
     0.012), guard-aware mean 0.941 ± 0.013 (0.933, 0.957, 0.933; flip 2/36);
   - E5 Qwen full D2 (36 cases, both arms, one clean cache-disabled run,
  reasoning disabled, 0/72 residual errors): whole-file F1 0.979 vs
  guard-aware 0.902; agreement 35/36 and 29/36 (three-class kappa 0.939/0.604);
   - CodeQL 2.27.7 (Python/JS) and Psalm 7.51.1 (PHP) prediction counts in
     `results/static_baseline_summary.csv`;
   - coverage/common-definite table in
     `results/coverage_common_definite.csv` (D1 common-definite accuracy
     0.982–1.000; D2 1.000).
   - D4 multi-file tier in `results/d4_metrics.csv` / `d4_predictions.csv`
     (18 variants: 12 vulnerable / 6 safe; 12 rows: 8 static baselines +
     4 LLM arm means; route-only whole-file mean F1 0.611 with 12/18 flips and
     F1_ai 0.580, whole-file + imported helpers 1.000, guard-aware no-import
     0.525 with F1_ai 0.385 and definite TN 0, guard-aware with imported
     helpers 0.957; `d4_summary.json` successful rows 216 = 4 arms x 18 x 3,
     residual errors empty).
   - matched dataflow batch in `results/dataflow_slice_summary.json` and
     `results/dataflow_slice_{predictions,variant_status,stats}.csv`: 1,830
     evaluation rows from 1,883 API calls (three cache-disabled repeats per
     arm; zero residual errors), 118 slice-audit locations (sink 118/118),
     D1/D2/D4 dataflow+guard mean F1 0.982/0.973/0.972; D4 dataflow+generic shows Abst. V/S 0/0.3 for the safe parse error; modal-variant paired
     tests D1 local guard vs dataflow guard 0/8 p=0.008 and whole-file vs
     dataflow guard 2/0 p=0.5; `verify_offline.py` recomputes these aggregates
     from per-location rows.
   - D3 case-study table in `expected/tables/paper/d3_case_study.tex` (eight
     CVE-2026 pairs, 16 revisions; total row 0/8 at declared wrapper/target lines (base inventory lower-level candidates noted),
     14 exact + 2 offset by 1-4 lines, 6/8 vulnerable revisions flagged, 3/8
     fixed sides safe, 2 n.d. + 3 residual fixed sides, 3/8 pairs discriminated);
   - D3 fresh verdicts in `results/d3_fresh_verdicts.csv` (16 rows) and
     extension metadata in `results/d3_extension_matches.csv`; `verify_offline.py`
     recomputes 6/8 vulnerable flagged, 3/8 fixed safe, 2 n.d. + 3 residual
     fixed sides judged vulnerable, 3/8 discriminated (Firecrawl, Next.js,
     Typecho), and 16/16 extension rows
     (14 exact, 2 offset); `results/d3_slicer_containment.json`
     (recomputed by `verify_offline.py`: 2/19 context blocks contained,
     Firecrawl only, vulnerable 1/1 + fixed 1/5); `results/express_control_semgrep.json`
     (recomputed: six Express routes, 0/6 flagged, 0/3 vulnerable);
     `results/template_level_stats.json` (repository source:
     `analysis/template_level_stats.json`) reports the template-clustered view
     of matched-batch tests; `environment/requirements-lock.txt` pins
     `tree-sitter-typescript==0.23.2` for the TypeScript/TSX dataflow path;
   - D5 post-hoc single-file replication tier in `results/d5_metrics.csv`,
     `results/d5_static_metrics.json`, `results/d5_overlap.json`, and the two
     de-identified three-repeat prediction CSVs (24 variants: 15 vulnerable /
     9 safe; static Semgrep F1 0.621, CodeQL Python 0.727, CodeQL JS out-of-box
     0.000 / custom 0.833, Psalm 0.727; DeepSeek whole-file 1.000 vs
     guard-aware 0.881; Qwen whole-file 0.989 vs guard-aware 0.978);
     `verify_offline.py` recomputes per-repeat F1/F1_ai from the prediction rows
     and compares them with `results/d5_deepseek_summary.json` and
     `results/d5_qwen_summary.json`;
   - Qwen-on D1 three-repeat check in `results/qwen_d1_summary.json` and
     `results/qwen_d1_{predictions,variant_status}.csv`: 396 evaluation rows,
     zero errors; whole-file mean F1 0.958 +/- 0.006 vs guard-aware 0.942 +/-
     0.010 (F1_ai 0.921; coverage 0.884; 7 semantic + 1 parse flip);
     `verify_offline.py` recomputes F1/F1_ai and cost fields from the per-location
     rows.
5. Record any discrepancy (file, command, observed vs expected), fix the package
   or expected table, rebuild, and repeat this checklist from step 1.

6. **Sensitivity supplement (separate companion).** Receive
   `results/sensitivity-supplement.zip` and its `.sha256`; verify the checksum
   and extract it into a fresh directory (it creates `sensitivity/`). Run from
   that directory:

   ```sh
   python3 -I sensitivity/verify_sensitivity.py --package /path/to/replication-package --output recomputed
   python3 -I sensitivity/verify_sensitivity.py --counts-only --output reduced
   ```

   The full run must print `rows: counts=900 folds=318 summary=50`, four
   `MATCH` lines (`counts.csv`, `folds.csv`, `summary.csv`,
   `sensitivity_omissions.tex`), and `SENSITIVITY PASSED FROM PACKAGE`. The
   counts-only run must print `COUNTS-ONLY CHECK PASSED`; it checks the
   arithmetic from aggregate counts only, not sample selection or grouping
   from individual observations. `recomputed/sensitivity_omissions.tex` must
   match `tables/sensitivity_omissions.tex` byte-for-byte and contain nine
   selected summary rows (D1/D2 template, D2 F1_ai, D2-M, D4-W/D4-G, D1/D2
   application, D5-Q repeat). These two packages are deliberately separate;
   do not copy supplement files into `replication-package/`.

Author-side status: the base package and sensitivity supplement were rebuilt
on 2026-12-28 after the post-hoc omission analyses and paper shortening
(base tar sha256 `8235eaabf0d20f5314882a32842a17dcae1255dc0248e7cf2dee4300186bd4ae`;
supplement zip sha256 `df778b375982400e2cc61f895aec08862285370a20f9ff79d1cb897bf2a9bfef`).
The base passed clean-extraction offline verification
(`analysis/transcripts/2026-12-28-clean-verify.log`); the supplement passed
clean-extraction package-mode and counts-only verification
(`analysis/transcripts/2026-12-28-sensitivity-verify.log`). Both packages
also passed offline Linux/WSL clean-extraction checks with GNU sha256sum and
`cmp` of the recomputed Table 18 (`analysis/transcripts/2026-12-28-linux-wsl-clean-verify.log`); the package `.sha256` and `CHECKSUMS.sha256` files use LF line endings for Linux. Handover folder with sheet plus `inbox/` is prepared at `results/e8-handover/`. Networkless Docker
verification passed for an earlier build; see prior log
`analysis/transcripts/2026-12-26-d4-e8-docker-verify.log`. A clean handover
sheet is `docs/Phieu_E8_nguoi_tai_lap.md`. The independent person's
signature/date and discrepancy log remain to be filled before submission.
