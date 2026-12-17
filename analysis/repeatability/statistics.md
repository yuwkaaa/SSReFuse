# E4 repeatability and statistical analysis

- paired inventory variants: N=66
- methods: guard_aware_high, whole_file_generic_high
- repeats: 1, 2, 3
- cache: disabled for every call
- bootstrap resamples: 10000 (seed 20261217)

## Per-repeat metrics on the paired set

| method | repeat | TP | FP | FN | TN | P | R | F1 | MCC | coverage | abstain/err. |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| guard_aware_high | 1 | 46 | 1 | 8 | 11 | 0.979 | 0.852 | 0.911 | 0.655 | 66/66 | 0.121 |
| guard_aware_high | 2 | 46 | 1 | 8 | 11 | 0.979 | 0.852 | 0.911 | 0.655 | 66/66 | 0.136 |
| guard_aware_high | 3 | 46 | 0 | 8 | 12 | 1.000 | 0.852 | 0.920 | 0.715 | 66/66 | 0.136 |
| whole_file_generic_high | 1 | 54 | 1 | 0 | 11 | 0.982 | 1.000 | 0.991 | 0.949 | 66/66 | 0.000 |
| whole_file_generic_high | 2 | 54 | 0 | 0 | 12 | 1.000 | 1.000 | 1.000 | 1.000 | 66/66 | 0.000 |
| whole_file_generic_high | 3 | 53 | 0 | 1 | 12 | 1.000 | 0.981 | 0.991 | 0.952 | 66/66 | 0.030 |

## Flip rates across repeats

| method | scope | group | variants | verdict flips | rate | positive flips | rate |
|---|---|---|---:|---:|---:|---:|---:|
| guard_aware_high | all | all | 66 | 4 | 0.061 | 4 | 0.061 |
| guard_aware_high | language | javascript | 25 | 1 | 0.040 | 1 | 0.040 |
| guard_aware_high | language | php | 16 | 2 | 0.125 | 2 | 0.125 |
| guard_aware_high | language | python | 25 | 1 | 0.040 | 1 | 0.040 |
| guard_aware_high | label | safe | 12 | 2 | 0.167 | 2 | 0.167 |
| guard_aware_high | label | vulnerable | 54 | 2 | 0.037 | 2 | 0.037 |
| whole_file_generic_high | all | all | 66 | 3 | 0.045 | 2 | 0.030 |
| whole_file_generic_high | language | javascript | 25 | 1 | 0.040 | 1 | 0.040 |
| whole_file_generic_high | language | php | 16 | 1 | 0.062 | 0 | 0.000 |
| whole_file_generic_high | language | python | 25 | 1 | 0.040 | 1 | 0.040 |
| whole_file_generic_high | label | safe | 12 | 2 | 0.167 | 1 | 0.083 |
| whole_file_generic_high | label | vulnerable | 54 | 1 | 0.018 | 1 | 0.018 |

## Sensitivity to abstention

| method | repeat | policy | N | P | R | F1 | coverage |
|---|---:|---|---:|---:|---:|---:|---:|
| guard_aware_high | 1 | selective_definite | 58 | 0.979 | 1.000 | 0.989 | 0.879 |
| guard_aware_high | 1 | abstain_as_negative | 66 | 0.979 | 0.852 | 0.911 | 1.000 |
| guard_aware_high | 2 | selective_definite | 57 | 0.979 | 1.000 | 0.989 | 0.864 |
| guard_aware_high | 2 | abstain_as_negative | 66 | 0.979 | 0.852 | 0.911 | 1.000 |
| guard_aware_high | 3 | selective_definite | 57 | 1.000 | 1.000 | 1.000 | 0.864 |
| guard_aware_high | 3 | abstain_as_negative | 66 | 1.000 | 0.852 | 0.920 | 1.000 |
| whole_file_generic_high | 1 | selective_definite | 66 | 0.982 | 1.000 | 0.991 | 1.000 |
| whole_file_generic_high | 1 | abstain_as_negative | 66 | 0.982 | 1.000 | 0.991 | 1.000 |
| whole_file_generic_high | 2 | selective_definite | 66 | 1.000 | 1.000 | 1.000 | 1.000 |
| whole_file_generic_high | 2 | abstain_as_negative | 66 | 1.000 | 1.000 | 1.000 | 1.000 |
| whole_file_generic_high | 3 | selective_definite | 64 | 1.000 | 1.000 | 1.000 | 0.970 |
| whole_file_generic_high | 3 | abstain_as_negative | 66 | 1.000 | 0.981 | 0.991 | 1.000 |

## Exact McNemar (paired correctness)

| method A | method B | scope | A only correct | B only correct | both correct | odds ratio | exact p |
|---|---|---|---:|---:|---:|---:|---:|
| whole_file_generic_high | guard_aware_high | modal | 8 | 0 | 58 | inf | 0.007812 |
| whole_file_generic_high | guard_aware_high | repeat_1 | 9 | 1 | 56 | 9.0 | 0.021484 |
| whole_file_generic_high | guard_aware_high | repeat_2 | 9 | 0 | 57 | inf | 0.003906 |
| whole_file_generic_high | guard_aware_high | repeat_3 | 7 | 0 | 58 | inf | 0.015625 |

## Bootstrap 95% CI for F1 difference (method B minus method A)

| A | B | scheme | point | CI low | CI high | note |
|---|---|---|---:|---:|---:|---|
| whole_file_generic_high | guard_aware_high | variant_bootstrap_modal | -0.080 | -0.143 | -0.030 | b is minus a |
| whole_file_generic_high | guard_aware_high | app_cluster_bootstrap_modal | -0.080 | -0.105 | 0.000 | b is minus a; resamples 3 apps |
| whole_file_generic_high | guard_aware_high | variant_bootstrap_r1 | -0.080 | -0.146 | -0.022 | b is minus a |
| whole_file_generic_high | guard_aware_high | variant_bootstrap_r2 | -0.089 | -0.155 | -0.037 | b is minus a |
| whole_file_generic_high | guard_aware_high | variant_bootstrap_r3 | -0.071 | -0.130 | -0.027 | b is minus a |

The app-cluster bootstrap resamples only the three applications in D1;
it is reported for transparency and its interval should be read with that
small number of clusters in mind. Repeated runs do not add independent
applications.
