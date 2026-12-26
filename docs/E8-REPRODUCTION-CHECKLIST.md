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
   - `fresh table match` for `expected/tables/paper/e2_metrics.tex`,
     `e3_d2.tex`, `e4_statistics.tex`, `e5_cross_model.tex`, `d4_multifile.tex`,
     `factorial.tex`, `factorial_clean.tex`, `coverage_common.tex`,
     `cost_summary.tex`, `runtime_divergence.tex` (all ten regenerated from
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
5. Record any discrepancy (file, command, observed vs expected), fix the package
   or expected table, rebuild, and repeat this checklist from step 1.

Author-side status: the package was rebuilt on 2026-12-26 after the D4
four-arm update, clean 2x2 table, three-repeat Qwen update, flip-split table
support, and reviewer-8 paper fixes (tar sha256
`f9fa757cb3d3377d4d480e272f14ec9be1e7387fcc9c6323bc31761a737d3a4a`) and passed
clean-extraction offline verification
(`analysis/transcripts/2026-12-26-d4-e8-clean-verify.log`). Networkless Docker
verification passed for the prior build sha `12dbf4bb...`; the Docker daemon
was unavailable at the final rebuild (see
`analysis/transcripts/2026-12-26-d4-e8-docker-verify.log`). The independent
person's signature/date and discrepancy log remain to be filled before
submission.
