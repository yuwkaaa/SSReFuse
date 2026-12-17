# E3 held-out evaluation

This directory contains the committed summaries for the E3 independent
held-out evaluation:

- **D2** — 36-case frozen controlled benchmark over three new apps:
  `corpus/heldout/d2/` (24 vulnerable, 12 safe; guard taxonomy `H0`-`H9`).
  Probe/static/upstream/LLM runner: `corpus/heldout/run_heldout.py`; scoring:
  `corpus/heldout/score_d2.py`.
- **D3** — four historical public CVE revision pairs with stored
  patch-differential judgements: `d3_report.md` (preliminary, below the 10-20
  pair target).

Outputs committed here:

| file | content |
|---|---|
| `d2_predictions.csv` | variant x method status and decision for 36 D2 cases |
| `d2_metrics.csv` | P/R/F1/MCC/BA/specificity/coverage/abstention for three views |
| `d2_costs.csv` | costs from the saved run artifacts |
| `d2_report.md` | generated E3 D2 report and tables |
| `d3_report.md` | historical pair tier with per-label confidence |

Transcripts of the runs are under `analysis/transcripts/`. The D2 benchmark
itself was frozen (SHA-256 in `corpus/heldout/d2/MANIFEST.sha256`) and its
labels verified against the dynamic prober before detector scoring.
