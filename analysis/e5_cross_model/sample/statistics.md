# E4 repeatability and statistical analysis

- paired inventory variants: N=24
- methods: guard_aware_high, whole_file_generic_high
- repeats: 1
- cache: disabled for every call
- bootstrap resamples: 10000 (seed 20261217)

## Per-repeat metrics on the paired set

| method | repeat | TP | FP | FN | TN | P | R | F1 | MCC | coverage | abstain/err. |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| guard_aware_high | 1 | 12 | 5 | 0 | 7 | 0.706 | 1.000 | 0.828 | 0.642 | 24/24 | 0.000 |
| whole_file_generic_high | 1 | 10 | 0 | 2 | 12 | 1.000 | 0.833 | 0.909 | 0.845 | 24/24 | 0.000 |

## Flip rates across repeats

| method | scope | group | variants | verdict flips | rate | positive flips | rate |
|---|---|---|---:|---:|---:|---:|---:|

## Sensitivity to abstention

| method | repeat | policy | N | P | R | F1 | coverage |
|---|---:|---|---:|---:|---:|---:|---:|
| guard_aware_high | 1 | selective_definite | 24 | 0.706 | 1.000 | 0.828 | 1.000 |
| guard_aware_high | 1 | abstain_as_negative | 24 | 0.706 | 1.000 | 0.828 | 1.000 |
| whole_file_generic_high | 1 | selective_definite | 24 | 1.000 | 0.833 | 0.909 | 1.000 |
| whole_file_generic_high | 1 | abstain_as_negative | 24 | 1.000 | 0.833 | 0.909 | 1.000 |

## Exact McNemar (paired correctness)

| method A | method B | scope | A only correct | B only correct | both correct | odds ratio | exact p |
|---|---|---|---:|---:|---:|---:|---:|
| whole_file_generic_high | guard_aware_high | modal | 5 | 2 | 17 | 2.5 | 0.453125 |
| whole_file_generic_high | guard_aware_high | repeat_1 | 5 | 2 | 17 | 2.5 | 0.453125 |

## Bootstrap 95% CI for F1 difference (method B minus method A)

| A | B | scheme | point | CI low | CI high | note |
|---|---|---|---:|---:|---:|---|
| whole_file_generic_high | guard_aware_high | variant_bootstrap_modal | -0.082 | -0.298 | 0.120 | b is minus a |
| whole_file_generic_high | guard_aware_high | app_cluster_bootstrap_modal | -0.082 | -0.200 | 0.032 | b is minus a; resamples 3 apps |
| whole_file_generic_high | guard_aware_high | variant_bootstrap_r1 | -0.082 | -0.298 | 0.120 | b is minus a |

The app-cluster bootstrap resamples only the three applications in D1;
it is reported for transparency and its interval should be read with that
small number of clusters in mind. Repeated runs do not add independent
applications.
