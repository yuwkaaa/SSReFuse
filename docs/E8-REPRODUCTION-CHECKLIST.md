# E8 independent clean-room reproduction checklist

This step is for a second team member (not the author of the package) to run
before submission. Offline verification needs only Python 3 standard library;
no network and no API key are required.

1. Receive `results/ssrefuse-replication-package.tar.gz` and its `.sha256`
   checksum; verify the checksum and extract into a fresh empty directory.
2. From the extracted `replication-package/` directory run:

   ```sh
   python analysis/generate_tables.py --root .
   python analysis/generate_figures.py --root .
   python analysis/verify_offline.py --root .
   ```

3. Confirm the checker prints:
   - `table match` for `e2_metrics.md`, `e2_metrics.tex`,
     `e4_statistics.md`, `e4_statistics.tex`, `e3_d2.tex`;
   - `figure match` for `f1_methods.svg`, `f1_repeatability.svg`;
   - `OFFLINE VERIFICATION PASSED: required files, counts, regenerated tables,
     anonymity scan`.
4. Independently spot-check the paper's headline numbers against
   `expected/tables/paper/` and the saved result CSVs:
   - 72 cases (54 vulnerable / 18 safe), 66 paired inventory;
   - E4 D1 means: whole-file F1 0.994 ± 0.005, guard-aware 0.914 ± 0.005;
   - D2 three completed repeats: whole-file F1 1.000/1.000/0.979 (mean 0.993 ±
     0.012), guard-aware mean 0.941 ± 0.013 (0.933, 0.957, 0.933; flip 2/36);
   - E5 Qwen whole-file 0.909 vs guard-aware 0.828 on the 24-case sample;
   - CodeQL 2.27.7 (Python/JS) and Psalm 7.51.1 (PHP) prediction counts in
     `results/static_baseline_summary.csv`;
   - coverage/common-definite table in
     `results/coverage_common_definite.csv` (D1 common-definite accuracy
     0.982–1.000; D2 1.000).
5. Record any discrepancy (file, command, observed vs expected), fix the package
   or expected table, rebuild, and repeat this checklist from step 1.

Author-side status: the package has passed the clean-extraction offline check
in `analysis/transcripts/2026-12-25-e8-package-rebuild.log` (tar sha256
`9a1be806f91ed36f4d6aa7241de516016ce6093351422df953625b645ac6c7c1`) and earlier
clean networkless-container check. The package was rebuilt after adding the
2026-12-25 factorial, D2 repeatability, coverage, and static-baseline artifacts;
both clean-extraction and clean networkless Docker-container verification
passed for the current tar (`2026-12-25-e8-docker-verify.log`). The independent
person's signature/date and discrepancy log remain to be
filled before submission.
