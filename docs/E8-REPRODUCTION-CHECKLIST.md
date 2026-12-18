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
   `expected/tables/e2_metrics.tex`, `expected/tables/e3_d2.tex`,
   `expected/tables/e4_statistics.tex`, `expected/tables/e5_cross_model.tex`,
   `expected/tables/e3_d2_report.md` and `results/costs.csv`:
   72 cases (54 vulnerable / 18 safe), 66 paired inventory, E4 mean F1 0.994
   whole-file vs 0.914 guard-aware, D2 whole-file/cascade F1 1.000, E5 Qwen
   whole-file 0.909 vs guard-aware 0.828 on the 24-case sample.
5. Record any discrepancy (file, command, observed vs expected), fix the package
   or expected table, rebuild, and repeat this checklist from step 1.

Author-side status: the package has passed the clean-extraction offline check
in the build transcript `analysis/transcripts/2026-12-17-e8-package.log` and
the clean networkless-container check `analysis/run_e8_docker_verify.sh`
(`analysis/transcripts/2026-12-18-e8-docker-clean.log`); the independent
person's signature/date and discrepancy log remain to be filled before
submission.
