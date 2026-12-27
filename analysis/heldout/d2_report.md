# E3 held-out D2 evaluation

Note: this is the stored single-run evaluation (whole-file F1 1.000,
guard-aware F1 0.933). The paper reports the three completed cache-disabled
repeats: whole-file mean F1 0.993 +/- 0.012, guard-aware 0.941 +/- 0.013
(flips 1/36 vs 2/36).

Frozen 36-case benchmark over three new applications (24 vulnerable, 12 safe).

- label mismatches against dynamic probe: 0
- paired inventory set N = 36 (24 vulnerable / 12 safe)

## Methods and status

| method | covered | definite | abstentions | statuses |
|---|---:|---:|---:|---|
| Always-positive | 36 | 36 | 0 | vulnerable=36 |
| Semgrep upstream | 36 | 36 | 0 | safe=19, vulnerable=17 |
| Custom static inventory | 36 | 36 | 0 | vulnerable=36 |
| Custom taint analysis | 36 | 36 | 0 | safe=6, vulnerable=30 |
| Whole-file generic LLM | 36 | 36 | 0 | safe=12, vulnerable=24 |
| LLM guard-aware | 36 | 32 | 4 | abstain=4, safe=11, vulnerable=21 |
| Full cascade | 36 | 32 | 4 | prober_resolved=4, safe=11, vulnerable=21 |

## end_to_end_36

| method | N | TP | FP | FN | TN | P | R | F1 | MCC | BA | Spec | coverage | abstain |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Always-positive | 36 | 24 | 12 | 0 | 0 | 0.667 | 1.000 | 0.800 | 0.000 | 0.500 | 0.000 | 1.000 | 0.000 |
| Semgrep upstream | 36 | 12 | 5 | 12 | 7 | 0.706 | 0.500 | 0.585 | 0.079 | 0.542 | 0.583 | 1.000 | 0.000 |
| Custom static inventory | 36 | 24 | 12 | 0 | 0 | 0.667 | 1.000 | 0.800 | 0.000 | 0.500 | 0.000 | 1.000 | 0.000 |
| Custom taint analysis | 36 | 21 | 9 | 3 | 3 | 0.700 | 0.875 | 0.778 | 0.158 | 0.562 | 0.250 | 1.000 | 0.000 |
| Whole-file generic LLM | 36 | 24 | 0 | 0 | 12 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.000 |
| LLM guard-aware | 36 | 21 | 0 | 3 | 12 | 1.000 | 0.875 | 0.933 | 0.837 | 0.938 | 1.000 | 1.000 | 0.111 |
| Full cascade | 36 | 24 | 0 | 0 | 12 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.111 |

## paired_inventory

| method | N | TP | FP | FN | TN | P | R | F1 | MCC | BA | Spec | coverage | abstain |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Always-positive | 36 | 24 | 12 | 0 | 0 | 0.667 | 1.000 | 0.800 | 0.000 | 0.500 | 0.000 | 1.000 | 0.000 |
| Semgrep upstream | 36 | 12 | 5 | 12 | 7 | 0.706 | 0.500 | 0.585 | 0.079 | 0.542 | 0.583 | 1.000 | 0.000 |
| Custom static inventory | 36 | 24 | 12 | 0 | 0 | 0.667 | 1.000 | 0.800 | 0.000 | 0.500 | 0.000 | 1.000 | 0.000 |
| Custom taint analysis | 36 | 21 | 9 | 3 | 3 | 0.700 | 0.875 | 0.778 | 0.158 | 0.562 | 0.250 | 1.000 | 0.000 |
| Whole-file generic LLM | 36 | 24 | 0 | 0 | 12 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.000 |
| LLM guard-aware | 36 | 21 | 0 | 3 | 12 | 1.000 | 0.875 | 0.933 | 0.837 | 0.938 | 1.000 | 1.000 | 0.111 |
| Full cascade | 36 | 24 | 0 | 0 | 12 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.111 |

## selective_definite

| method | N | TP | FP | FN | TN | P | R | F1 | MCC | BA | Spec | coverage | abstain |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Always-positive | 36 | 24 | 12 | 0 | 0 | 0.667 | 1.000 | 0.800 | 0.000 | 0.500 | 0.000 | 1.000 | 0.000 |
| Semgrep upstream | 36 | 12 | 5 | 12 | 7 | 0.706 | 0.500 | 0.585 | 0.079 | 0.542 | 0.583 | 1.000 | 0.000 |
| Custom static inventory | 36 | 24 | 12 | 0 | 0 | 0.667 | 1.000 | 0.800 | 0.000 | 0.500 | 0.000 | 1.000 | 0.000 |
| Custom taint analysis | 36 | 21 | 9 | 3 | 3 | 0.700 | 0.875 | 0.778 | 0.158 | 0.562 | 0.250 | 1.000 | 0.000 |
| Whole-file generic LLM | 36 | 24 | 0 | 0 | 12 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.000 |
| LLM guard-aware | 32 | 21 | 0 | 0 | 11 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.889 | 0.111 |
| Full cascade | 32 | 21 | 0 | 0 | 11 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.889 | 0.111 |

## Costs

| method | calls | reasoning tokens | seconds | note |
|---|---:|---:|---:|---|
| inventory | 0 |  | 4.64 | semgrep scan time |
| taint-nosan | 0 |  | 5.6 | semgrep scan time |
| semgrep_upstream | 0 |  |  | findings=32 |
| llm_whole_file_generic_high | 36 | 23309 | 157.5 | cache enabled=False |
| llm_guard_aware_high | 39 | 229395 | 1050.5 | locations=36 |
| dynamic_probe | 0 |  | 66.9 | ground-truth verification |

Raw predictions: `analysis/heldout/d2_predictions.csv`; metrics:
`analysis/heldout/d2_metrics.csv`; costs: `analysis/heldout/d2_costs.csv`.
