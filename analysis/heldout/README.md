# E3 held-out evaluation

This directory contains the committed summaries for the E3 independent
held-out evaluation:

- **D2** — 36-case frozen controlled benchmark over three new apps:
  `corpus/heldout/d2/` (24 vulnerable, 12 safe; guard taxonomy `H0`-`H9`).
  Probe/static/upstream/LLM runner: `corpus/heldout/run_heldout.py`; scoring:
  `corpus/heldout/score_d2.py`.
- **D4** - 18-variant multi-file external-validity tier over three three-file
  apps: `corpus/heldout/d4/` (12 vulnerable, 6 safe; imported policy/job-store
  helpers; guard templates `M0`-`M5`). Runner: `corpus/heldout/run_d4.py`;
  LLM arms: `analysis/d4_multifile_runner.py`; overlap: `d4_overlap.json`.
- **D3** — eight historical public CVE revision pairs (four added 2026-12-27;
  PHP included) with fresh patch-differential judgements: `d3_report.md`
  (exploratory, below the 10-20 pair target); de-identified verdicts in
  `corpus/realworld/cve2026/d3-fresh-verdicts.csv` and extension matches in
  `d3-extension-matches.csv`.

Outputs committed here:

| file | content |
|---|---|
| `d2_predictions.csv` | variant x method status and decision for 36 D2 cases |
| `d2_metrics.csv` | P/R/F1/MCC/BA/specificity/coverage/abstention for three views |
| `d2_costs.csv` | costs from the saved run artifacts |
| `d2_report.md` | generated E3 D2 report and tables |
| `d3_report.md` | historical pair tier with per-label confidence |
| `d4_predictions.csv` | modal verdict across three repeats x 4 LLM arms for 18 D4 cases |
| `d4_metrics.csv` | 12 rows (8 static baselines + 4 LLM arm means): definite counts, abstention split, F1/F1_ai/MCC_ai/BA/Spec_ai |
| `d4_repeatability.csv` | per-repeat D4 LLM metrics (4 arms x 3 repeats) |
| `d4_static_metrics.json` | CodeQL/Python+JS, Psalm, upstream Semgrep, inventory/taint summary |
| `d4_report.md` | D4 multi-file report, three-repeat means, static rows, costs, repeatability |
| `d4_overlap.json` | D4-to-D1/D2 5-token shingle containment |
| `d2_variant_status.csv` | per-repeat D2 statuses for LLM arms (used by table generator) |

Transcripts of the runs are under `analysis/transcripts/`. The D2 benchmark
itself was frozen (SHA-256 in `corpus/heldout/d2/MANIFEST.sha256`) and its
labels verified against the dynamic prober before detector scoring.
