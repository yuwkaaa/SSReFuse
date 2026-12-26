# Reviewer round 4 notes and next-session plan (2026-12-26)

Source: zero-context independent review of `e072113` (3 SecDev 2027 reviewers).
Verdicts: R1 Weak Accept (High confidence), R2 Weak Reject (High),
R3 Weak Accept (Medium). PC chair estimate: Borderline Accept, ~50-55% accept;
planned fixes target ~75-85%.

## What reviewers praised

- CodeQL split into Python vs JS out-of-box vs JS custom source model.
- Reframing around measurement discipline.
- D4 multi-file tier.
- Honest `py-014` HTTP-only/CI warning.
- Statistics: template-level McNemar p=0.125, common-definite 100%/100%.

## P0 — Paper layout, presentation, analysis (no API needed)

Current draft (`paper/main.pdf`, 15 pages total): content + Acknowledgment end
p.10; refs pp.10-11; Appendix A pp.12-15. Body has only Tables 1-2 and two
figures; 10/12 tables and 3 figures are in Appendix A. R1 and R3 said
reviewers should not have to read a 4-page appendix for primary evidence.

1. **Bring core result tables back into the 10-page body** while staying within
   the 10-page content + Acknowledgment limit. Priority tables:
   - repeatability (`tables/e4_statistics.tex`), cross-model
     (`tables/e5_cross_model.tex`), D4 (`tables/d4_multifile.tex`),
     runtime divergence (`tables/runtime_divergence.tex`), 2x2 factorial
     (`tables/factorial.tex`), coverage (`tables/coverage_common.tex`), cost
     (`tables/cost_summary.tex`).
   - Condense/merge tables where possible, trim prose, or move non-core
     material (e.g. taxonomy/audit/D3 detail) to appendix instead. Keep all
     required numbers in the body.
2. **Fix table numbering/order/float placement.** R1 found:
   - `Table 8` (`table*[t]`) floats above `Tables 6-7` (`table[H]`) on p.14.
   - First table mentioned in body is Table 8 (p.3), then Table 7 (p.4), Table 9
     (p.6), and only on p.7 Table 1.
   - Guarantee first-mention order Table 1 -> Table N and consistent
     `table`/`table*` placement; avoid `table*[t]` jumping over earlier tables.
3. **Orphan Figure 5 (`fig:cost`, p.13):** currently never cited in text. Cite
   it in the cost paragraph (and bring it back to main body if space allows) or
   remove it.
4. **Grammar fix p.9 around line 1030 / `paper/main.tex:947-948`:**
   current sentence is `On\nD4 shows the boundary:` (leftover `On`).
   Change to `D4 shows the boundary:` (or `On D4, ...`).
5. **Static scan time discrepancy:** Sec.~5.4 says 4.64 s and 5.60 s, while
   Table 12 / Figure 5 say 4.6-7.4 s. Clarify which values are D2 vs D1 (7.4 s
   is D1) or show both explicitly per dataset; make text, table, and figure
   agree.
6. **`not_applicable` accounting discrepancy:** Sec.~3.3 says inapplicable pairs
   are skipped before execution (7,806 executed rows), but Figure 3(b) still
   includes 429 `not_applicable` rows in 7,806. Reconcile the denominator
   definition in text and figure caption (either exclude `not_applicable` or
   state 7,806 includes them and how many were actually executed).
7. **Deepen 2x2 factorial analysis (high-value finding):** Table 10 shows
   - whole-file + generic: F1 0.994, 89.8k reasoning tokens
   - whole-file + guard-aware: F1 0.994, 222.9k tokens (2.5x cost, no F1 gain)
   - local slice + generic: F1 0.974, 150.8k tokens
   - local slice + guard-aware: F1 0.914, 461.1k tokens
   On the 0.080 whole-file->slice guard-aware drop, only 0.020 comes from
   context loss under the generic schema; 0.060 (75%) comes from adding the
   guard-aware checklist to a context-poor slice, which raises abstention ~4x
   and reasoning tokens ~3x. Rewrite Results/Abstract/Discussion to make this
   schema x context interaction the main reading, not a passing remark.
8. **Abstract CodeQL fairness:** `CodeQL Python 0.850 vs JavaScript out-of-box
   0.000` should immediately parenthesize custom router/source model result
   (`0.933` F1 with the query-defined source model) so CodeQL is not framed
   unfairly.
9. **Table 9 (D3) totals:** do not mix the stored run's `+1 residual` into the
   fresh-run summary row; report fresh 3/4 discrimination cleanly and label the
   stored run separately as historical.

## P0 — Experimental/artifact gaps (needs API balance tomorrow)

1. **D4 fair whole-file control (18 calls):** run `whole_file` with imported
   helper modules attached (new arm `whole_file_with_context` in
   `analysis/d4_multifile_runner.py`). R2/R3 noted current D4 compares
   route-only whole-file (0.696) with guard-aware + imported helpers (0.957),
   which only shows helper visibility helps, not a fair context-controlled
   comparison. For the 21-call budget, implement whole-file generic prompt with
   the same imported helper context blocks appended (same model, temperature 0,
   high effort, comments stripped, cache disabled, browser headers), so
   route-only whole-file vs whole-file+helpers isolates context within the
   whole-file arm; existing guard-aware no-imports vs imported-helpers already
   controls context within the slice arm.
2. **Re-run the 3 OpenCode D4 rows through direct DeepSeek API (3 calls):**
   current `guard_with_context` rows completed via OpenCode because direct API
   returned HTTP 402 after the first 15 rows:
   - `d4-py-004` (`corpus/heldout/d4/py_worker/app.py:78`)
   - `d4-py-005` (`corpus/heldout/d4/py_worker/app.py:89`)
   - `d4-py-006` (`corpus/heldout/d4/py_worker/app.py:101`)
   Top up the DeepSeek key in `.env` first. Archive/replace the three OpenCode
   rows in ignored `results/heldout/d4/llm-raw.jsonl` so all 18
   `guard_with_context` rows are direct API, temp 0, token-accounted. Update
   summary/report/metadata/predictions/metrics and remove the mixed-transport
   caveat from paper/table/docs.
   - Keep raw files under `results/` (gitignored); never commit `.env` or raw
     responses.
   - Total new calls: 18 + 3 = 21 (one clean run per arm).

## P0 — Offline verifier (R1's biggest objection)

Currently `analysis/package/verify_offline.py` regenerates only the stored
E2/E4/D2 source tables (`predictions.csv`, `repeatability.csv`,
`d2_metrics.csv`), and treats fresh-run headline tables as static copies under
`expected/tables/paper/`. R1 noted this contradicts the paper's
measurement-discipline framing.

Extend the package generator/verifier (`analysis/package/generate_tables.py`,
`verify_offline.py`, `analysis/build_replication_package.py`) to regenerate
the fresh headline tables directly from saved CSVs/JSON and compare
byte-for-byte, e.g.:
- factorial 2x2 from `results/factorial_summary.csv` / `factorial_costs.csv`;
- D2 repeatability from `results/d2_repeatability_summary.csv`;
- cross-model from `results/e5_d2_summary.json`, `e5_d2_agreement.json`;
- coverage from `results/coverage_common_definite.csv`;
- D4 table/metrics from `results/d4_metrics.csv`, `d4_predictions.csv`,
  `d4_summary.json` (after tomorrow's rerun);
- cost table from stored cost CSVs; static baseline summary from
  `results/static_baseline_summary.csv`.
Update package README/experimental protocol/threats docs and the compliance
claim accordingly; keep seed/script determinism and byte-level verification.

## Tomorrow's execution order

1. Check `.env` DeepSeek balance; user tops up if depleted.
2. Add `whole_file_with_context` arm to `analysis/d4_multifile_runner.py`
   (18 calls); archive/remove 3 OpenCode rows and rerun direct DeepSeek (3
   calls), cache disabled, browser headers from `ua.py` via `UA_PY_PATH`.
3. Regenerate D4 summary/report/metrics/predictions; update `tables/d4_multifile.tex`
   and all paper D4 prose; remove mixed-transport caveat once clean.
4. Paper layout pass: body core tables + numbering/order + Figure 5 citation +
   grammar + static-time/not_applicable fixes + deeper 2x2 interaction analysis
   + CodeQL abstract parenthetical + D3 table split; recompile <=10 pages
   content + Acknowledgment.
5. Extend offline verifier to regenerate fresh headline tables; rebuild
   replication package (new tar sha), run clean-extraction and networkless
   Docker verification, update docs/compliance/checklist.
6. Run full tests; commit and push (short commit, no Co-authored-by).

Current baseline for comparison (before tomorrow's changes):
- HEAD `e072113`; paper 15 pages total (content+Ack p.10, refs pp.10-11,
  appendix pp.12-15).
- Package sha256 `f713e529c967ebcc5ac54858bee835768f93f51526998e3b053c4f92f0a2a5c7`.
- D4: whole-file 0.696, guard-aware no imports 0.588, guard-aware + imported
  helpers 0.957 (15 direct + 3 OpenCode rows); labels 18/18 zero mismatches.

## Status after 2026-12-26 follow-up execution

- Completed the 21-call D4 follow-up: added whole-file + imported helpers
  (F1 1.000, 18 calls) and reran the three former OpenCode rows directly
  (all 72 evaluations now direct DeepSeek API, cache disabled, temperature 0,
  high effort, zero residual errors).
- Paper now 13 pages total: content + Acknowledgment end p.10, references p.10,
  appendix pp.11-13; nine core tables in body in first-mention order
  (runtime 1, E2 2, repeatability 3, factorial 4, coverage 5, cross-model 6,
  D2 7, D4 8, cost 9), appendix tables 10-12; Figure 5 cited; grammar,
  static-time, not_applicable, CodeQL abstract parenthetical, D3 total row, and
  2x2 interaction analysis fixed.
- Offline verifier now regenerates all nine data-driven paper tables
  (E2/E3-D2/E4/E5/D4/factorial/coverage/cost/runtime) byte-for-byte from saved
  CSV/JSON artifacts; package build fails on drift. Final package sha256
  `ba91f4299a083a802e07b9c30766d6ea10f59e8bd34ff17d7787b9dfcdc0f44f`;
  clean-extraction and networkless Docker verification both pass.

## Status after 2026-12-26 reviewer-follow-up 2

- Ran static baselines on D4 with all three files visible per app: pinned
  upstream semgrep/semgrep-rules (F1 0.133), CodeQL 2.27.7 Python (0.667),
  CodeQL JS out-of-box (0.000), CodeQL JS custom-router source model (0.889),
  Psalm 7.51.1 PHP (0.667), plus custom inventory (0.800) and taint (0.714).
- Ran D4 repeats 2-3 for all four LLM arms (144 more direct-API calls):
  216 successful rows, zero residual errors. Three-repeat means:
  route-only whole-file F1 0.611 (12/18 flips, F1_ai 0.580); whole-file +
  helpers 1.000 (0 flips); guard-aware no imports 0.525 (F1_ai 0.385,
  abstains on all 6 safe controls, definite TN 0); guard-aware + helpers
  0.957 (coverage 0.944, 0 flips).
- Tables 2/3/8 now show definite TN separately from Abst. V/S and add F1_ai;
  D4 Table 9 adds MCC/BA/Spec and all SAST rows; Table 10 adds D4 costs;
  Tables 3 and 8 show three-repeat means; Table 4 uses abstention-as-incorrect
  MCC.
- Paper layout: D3 table moved into body as Table 2; practitioner guidance
  expanded with HTTPS/SNI/IPv6 pinning and CI/CD staging; Figure 1 updated for
  D4; appendix figures carry Appendix A references; Table 1 py-007/017 row
  explains the net 13 vs 14; 2x2/single-reasoning-model limitations made
  explicit in Threats and compliance. Paper now 14 pages total: content +
  Acknowledgment end p.10, references pp.10-11, appendix pp.12-14; 12 tables
  (10 body + 2 appendix), 5 figures; no overfull boxes.
- Replication package rebuilt after verifier extension (fresh-table
  regeneration + row counts): tar sha256
  `7fb49d32c07d605c116b18c8310d8d90c5685d35aa8ddd6ea9f2d4cbb692e1bb`;
  clean-extraction and networkless Docker verification passed.
