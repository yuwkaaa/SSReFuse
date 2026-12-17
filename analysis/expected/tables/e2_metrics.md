# E2 — Fair baseline comparison

generated (UTC): 2026-12-17T14:40:42Z

Three views are reported for every method:

- **end_to_end_72** — all 72 variants; an abstention or no_candidate is
  counted as not raising an alert, matching the repository report's
  convention.
- **paired_inventory_66** — the 66 variants the inventory proposes
  (54 vulnerable, 12 safe), the common sample on which every
  candidate-based method has a candidate.
- **selective_definite** — for each method, the variants where that method
  gave a definite answer (`vulnerable` or `safe`; for the cascade this is
  the judge-decided set, excluding prober-resolved cells). The N and
  coverage are shown so selective numbers cannot be read without their
  denominator.

Metrics: P/R/F1, specificity, balanced accuracy, MCC; `coverage` is N/72;
`abstention_rate` is (abstain + prober_resolved) divided by covered variants.

## end_to_end_72

| method | N | TP | FP | FN | TN | P | R | F1 | MCC | BA | Spec | coverage | abstain |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Always-positive | 72 | 54 | 18 | 0 | 0 | 0.750 | 1.000 | 0.857 | 0.000 | 0.500 | 0.000 | 1.000 | 0.000 |
| Semgrep upstream | 72 | 26 | 4 | 28 | 14 | 0.867 | 0.481 | 0.619 | 0.228 | 0.630 | 0.778 | 1.000 | 0.000 |
| Custom static inventory | 72 | 54 | 12 | 0 | 6 | 0.818 | 1.000 | 0.900 | 0.522 | 0.667 | 0.333 | 1.000 | 0.000 |
| Custom taint analysis | 72 | 47 | 9 | 7 | 9 | 0.839 | 0.870 | 0.855 | 0.386 | 0.685 | 0.500 | 1.000 | 0.000 |
| Whole-file generic LLM | 72 | 54 | 0 | 0 | 18 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.000 |
| LLM one-round | 72 | 46 | 1 | 8 | 17 | 0.979 | 0.852 | 0.911 | 0.724 | 0.898 | 0.944 | 1.000 | 0.121 |
| LLM guard-aware | 72 | 50 | 1 | 4 | 17 | 0.980 | 0.926 | 0.952 | 0.829 | 0.935 | 0.944 | 1.000 | 0.061 |
| Full cascade | 72 | 54 | 1 | 0 | 17 | 0.982 | 1.000 | 0.991 | 0.963 | 0.972 | 0.944 | 1.000 | 0.061 |

## paired_inventory_66

| method | N | TP | FP | FN | TN | P | R | F1 | MCC | BA | Spec | coverage | abstain |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Always-positive | 66 | 54 | 12 | 0 | 0 | 0.818 | 1.000 | 0.900 | 0.000 | 0.500 | 0.000 | 0.917 | 0.000 |
| Semgrep upstream | 66 | 26 | 4 | 28 | 8 | 0.867 | 0.481 | 0.619 | 0.115 | 0.574 | 0.667 | 0.917 | 0.000 |
| Custom static inventory | 66 | 54 | 12 | 0 | 0 | 0.818 | 1.000 | 0.900 | 0.000 | 0.500 | 0.000 | 0.917 | 0.000 |
| Custom taint analysis | 66 | 47 | 9 | 7 | 3 | 0.839 | 0.870 | 0.855 | 0.129 | 0.560 | 0.250 | 0.917 | 0.000 |
| Whole-file generic LLM | 66 | 54 | 0 | 0 | 12 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.917 | 0.000 |
| LLM one-round | 66 | 46 | 1 | 8 | 11 | 0.979 | 0.852 | 0.911 | 0.655 | 0.884 | 0.917 | 0.917 | 0.121 |
| LLM guard-aware | 66 | 50 | 1 | 4 | 11 | 0.980 | 0.926 | 0.952 | 0.775 | 0.921 | 0.917 | 0.917 | 0.061 |
| Full cascade | 66 | 54 | 1 | 0 | 11 | 0.982 | 1.000 | 0.991 | 0.949 | 0.958 | 0.917 | 0.917 | 0.061 |

## selective_definite

| method | N | TP | FP | FN | TN | P | R | F1 | MCC | BA | Spec | coverage | abstain |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Always-positive | 72 | 54 | 18 | 0 | 0 | 0.750 | 1.000 | 0.857 | 0.000 | 0.500 | 0.000 | 1.000 | 0.000 |
| Semgrep upstream | 72 | 26 | 4 | 28 | 14 | 0.867 | 0.481 | 0.619 | 0.228 | 0.630 | 0.778 | 1.000 | 0.000 |
| Custom static inventory | 72 | 54 | 12 | 0 | 6 | 0.818 | 1.000 | 0.900 | 0.522 | 0.667 | 0.333 | 1.000 | 0.000 |
| Custom taint analysis | 72 | 47 | 9 | 7 | 9 | 0.839 | 0.870 | 0.855 | 0.386 | 0.685 | 0.500 | 1.000 | 0.000 |
| Whole-file generic LLM | 66 | 54 | 0 | 0 | 12 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.917 | 0.000 |
| LLM one-round | 58 | 46 | 1 | 0 | 11 | 0.979 | 1.000 | 0.989 | 0.947 | 0.958 | 0.917 | 0.806 | 0.121 |
| LLM guard-aware | 62 | 50 | 1 | 0 | 11 | 0.980 | 1.000 | 0.990 | 0.948 | 0.958 | 0.917 | 0.861 | 0.061 |
| Full cascade | 62 | 50 | 1 | 0 | 11 | 0.980 | 1.000 | 0.990 | 0.948 | 0.958 | 0.917 | 0.861 | 0.061 |

## Checks against the teacher plan

- The plan's 64-row comparison was the attribution artifact: the old
  whole-file baseline used single-owner attribution and dropped
  `py-004` and `js-004`. With `attribute_all` the common inventory-covered
  set is 66, and guard-aware's definite common set is 62 (not 61).
- Always-positive on 72: TP=54, FP=18, F1=0.857; class imbalance is reported explicitly.
- On the paired 66 set, whole-file generic LLM is 54/0/0/12 (F1 1.000), while guard-aware high is 50/1/4/11 (F1 0.952).
- Guard-aware selective is N=62, F1=0.990, coverage=0.861; the full cascade selective is N=62, F1=0.990.

Raw data: `analysis/results/predictions.csv`; metrics:
`analysis/results/metrics.csv`.
