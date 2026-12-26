# E1/E2 analysis — benchmark integrity and fair baselines

This directory implements the first two P0 items of the SecDev 2027 plan:

- **E1 (integrity)** — one variant-level table that reproduces all published
  counts; shared-helper attribution through `Corpus.attribute_all`; labels
  checked against the prober; explicit statuses `vulnerable`, `safe`,
  `abstain`, `no_candidate`, `prober_resolved`, `parse_error`.
- **E2 (fair baselines)** — always-positive, upstream Semgrep, custom
  inventory, custom taint, whole-file generic LLM, one-round LLM, guard-aware
  LLM and the full cascade, scored under three views with P/R/F1, MCC,
  balanced accuracy, specificity, coverage and abstention rate.

## Run

```sh
PYTHON_BIN=/tmp/ssrefuse-venv/bin/python bash analysis/run_e1_e2.sh
```

The command is offline and needs no API key. It reads the committed corpus and
the local `results/` run artifacts, writes the CSV/report files below, and
saves its stdout in `analysis/transcripts/2026-12-17-e1-e2.log`.

## Outputs

| path | content |
|---|---|
| `analysis/data/cases.csv` | 72 variants with app, language, file, span, guards, flow, sink and entry fields |
| `analysis/data/labels.csv` | declared label, probe-confirmed label, mismatch flag, `why_safe`, notes |
| `analysis/data/provenance.csv` | marker span, shared helper spans, entry metadata and label match |
| `analysis/data/partitions.csv` | view membership (`end_to_end`, `paired_inventory`, `guard_aware_definite`) per variant |
| `analysis/results/predictions.csv` | long-form variant x method status and decision |
| `analysis/results/exclusions.csv` | every `no_candidate` / `abstain` / `prober_resolved` / `parse_error` cell |
| `analysis/results/metrics.csv` | all metrics for the three views |
| `analysis/results/e1_report.md` | E1 audit report |
| `analysis/results/e2_report.md` | E2 tables and notes |
| `analysis/expected/tables/e2_metrics.md` | the E2 tables in the expected-tables layout |
| `analysis/costs.csv` | measured cost table for E2/E3/E4/E5 methods from saved artifacts (`build_costs.py`) |
| `analysis/heldout/` | E3 D2 predictions/metrics/costs/report and D3 historical-pair report |
| `analysis/repeatability/` | E4 raw and summarized repeatability, costs, flip rates, McNemar, bootstrap CI and report |
| `analysis/e5_d2_cross_model/` | E5 clean full-D2 Qwen run (36 cases, both arms, reasoning disabled), summary, agreement and metadata |
| `analysis/e5_cross_model/` | Historical E5 D1 24-case cross-model run |
| `analysis/e6_e7_report.md` | E6 cost and E7 leakage/robustness summary |
| `analysis/factorial/` | 2026-12-25 cache-disabled 2x2 arms (three repeats per cell: whole-file generic/guard-aware, slice generic/guard-aware; plus one-round and thinking-off), summary and costs |
| `analysis/repeatability_d2/` | D2 three completed cache-disabled repeats summary/flip/McNemar/costs |
| `analysis/coverage/` | coverage, abstention, and common-definite analysis for D1/D2 |
| `analysis/static_baselines/` | CodeQL 2.27.7 (Python/JS) and Psalm 7.51.1 (PHP) predictions, raw output, controls, and summary |
| `analysis/dataflow_slice/` | Parser-backed backward dataflow slicing evaluation (tree-sitter Python/JS/PHP; `ssrefuse/dataflow_slicing.py`, `analysis/dataflow_slice_runner.py`, `analysis/dataflow_slice_summary.py`): matched five-arm run on 120 paired inventory locations (D1/D2/D4), slice-size audit, summary CSV/JSON/report |
| `analysis/transcripts/` | saved run transcripts |

## E3 / E4 / E8

- E3 D2 benchmark and scoring: `corpus/heldout/run_heldout.py`,
  `corpus/heldout/score_d2.py`; committed summaries in `analysis/heldout/`.
- E4 repeatability: `analysis/repeatability_runner.py`,
  `analysis/repeatability_summary.py`, `analysis/statistical_analysis.py`;
  all calls use the response cache disabled.
- E5 cross-model: `analysis/d2_qwen_runner.py` (second model family on the
  full 36-case D2 benchmark, both arms, cache disabled, reasoning disabled,
  browser headers from `ua.py`), `analysis/e5_d2_full_summary.py`,
  `analysis/e5_d2_agreement.py`, `analysis/e5_d2_table.py`; saved outputs
  under `analysis/e5_d2_cross_model/`. The earlier D1 24-case runner
  (`analysis/e5_cross_model.py`, `analysis/e5_compare.py`) and its outputs are
  historical.
- E6/E7 reporting: `analysis/costs.csv`, `analysis/e6_e7_report.md`.
- Dataflow-slicing baseline/arm: `ssrefuse/dataflow_slicing.py` (tree-sitter
  backward slice with dominating early-exit guards and static-import helper
  expansion), `analysis/dataflow_slice_runner.py` and
  `analysis/dataflow_slice_summary.py`; outputs under
  `analysis/dataflow_slice/` (raw excluded from the package). Its unit fixtures
  are `tests/test_dataflow_slicing.py`.
- E8 offline check and anonymous package builder:
  `analysis/offline_metrics.py`, `analysis/package/` and
  `analysis/build_replication_package.py`. `analysis/offline_metrics.py`
  recomputes E2 tables from saved CSV predictions without model calls.

## Shared-helper correction (E1)

The old whole-file baseline called single-owner `Corpus.attribute`, so a
candidate inside a shared helper was assigned to one variant only. On this
corpus that dropped `py-004` and `js-004`; their helper locations are
`app.py:102` (`py-003`, `py-004`) and `app.js:255` (`js-003`, `js-004`).
The baseline now uses `Corpus.attribute_all` and covers 66 inventory-proposed
variants (54 vulnerable, 12 safe). The earlier 64-row comparison was therefore
an artifact; corrected denominators are 72 (end-to-end), 66 (paired inventory
coverage) and 62 (guard-aware definite answers, not 61).

The CSVs and reports here are generated by `analysis/e1_integrity.py` and
`analysis/compute_metrics.py`; do not edit them by hand.
