# D2 repeatability (frozen 36-case held-out set)

Protocol: temperature 0, high reasoning effort, cache disabled, comments stripped.

## Per-repeat metrics

| method | repeat | TP | FP | FN | TN | P | R | F1 | MCC | Cov | Abst |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| guard_aware_high | 1 | 21 | 0 | 3 | 12 | 1.000 | 0.875 | 0.933 | 0.837 | 0.889 | 0.111 |
| guard_aware_high | 2 | 22 | 0 | 2 | 12 | 1.000 | 0.917 | 0.957 | 0.886 | 0.917 | 0.083 |
| guard_aware_high | 3 | 21 | 0 | 3 | 12 | 1.000 | 0.875 | 0.933 | 0.837 | 0.917 | 0.083 |
| whole_file_generic_high | 1 | 24 | 0 | 0 | 12 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.000 |
| whole_file_generic_high | 2 | 24 | 0 | 0 | 12 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.000 |
| whole_file_generic_high | 3 | 23 | 0 | 1 | 12 | 1.000 | 0.958 | 0.979 | 0.941 | 0.972 | 0.028 |

## Mean across repeats

| method | repeats | F1 mean ± SD | accuracy | coverage | abstention |
|---|---:|---:|---:|---:|---:|
| guard_aware_high | 3 | 0.941 ± 0.013 | 0.926 | 0.907 | 0.093 |
| whole_file_generic_high | 3 | 0.993 ± 0.012 | 0.991 | 0.991 | 0.009 |

## Flip rates across repeats

| method | scope | group | variants | verdict flips | rate | positive flips | rate |
|---|---|---|---:|---:|---:|---:|---:|
| guard_aware_high | all | all | 36 | 2 | 0.056 | 1 | 0.028 |
| guard_aware_high | language | python | 12 | 2 | 0.167 | 1 | 0.083 |
| guard_aware_high | language | javascript | 12 | 0 | 0.000 | 0 | 0.000 |
| guard_aware_high | language | php | 12 | 0 | 0.000 | 0 | 0.000 |
| guard_aware_high | label | safe | 12 | 1 | 0.083 | 0 | 0.000 |
| guard_aware_high | label | vulnerable | 24 | 1 | 0.042 | 1 | 0.042 |
| whole_file_generic_high | all | all | 36 | 1 | 0.028 | 1 | 0.028 |
| whole_file_generic_high | language | python | 12 | 1 | 0.083 | 1 | 0.083 |
| whole_file_generic_high | language | javascript | 12 | 0 | 0.000 | 0 | 0.000 |
| whole_file_generic_high | language | php | 12 | 0 | 0.000 | 0 | 0.000 |
| whole_file_generic_high | label | safe | 12 | 0 | 0.000 | 0 | 0.000 |
| whole_file_generic_high | label | vulnerable | 24 | 1 | 0.042 | 1 | 0.042 |

## Exact McNemar (paired correctness)

| scope | A only correct | B only correct | both correct | neither | exact p |
|---|---:|---:|---:|---:|---:|
| modal | 3 | 0 | 33 | 0 | 0.250000 |
| repeat_1 | 3 | 0 | 33 | 0 | 0.250000 |
| repeat_2 | 2 | 0 | 34 | 0 | 0.500000 |
| repeat_3 | 3 | 1 | 32 | 0 | 0.625000 |

## Costs

| method | repeat | tasks | calls | reasoning | in | out | seconds |
|---|---:|---:|---:|---:|---:|---:|---:|
| whole_file_generic_high | 1 | 36 | 36 | 23309 | 113952 | 30177 | 157.5 |
| guard_aware_high | 1 | 36 | 39 | 229395 | 111568 | 250950 | 1050.5 |
| whole_file_generic_high | 2 | 36 | 36 | 41258 | 113952 | 48325 | 413.15 |
| whole_file_generic_high | 3 | 36 | 36 | 29426 | 113952 | 36436 | 180.19 |
| guard_aware_high | 2 | 36 | 38 | 219395 | 108817 | 241002 | 1827.45 |
| guard_aware_high | 3 | 36 | 39 | 203224 | 111556 | 224511 | 897.01 |
