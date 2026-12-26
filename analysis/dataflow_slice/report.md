# Real backward-dataflow slicing arm

raw rows=592 successful=592 error_attempts=0

## Slice sizes (paired inventory locations)

| tier | locations | local-window lines | local total (+helpers) | dataflow primary | dataflow total (+contexts) | contexts used | sink included | source marker |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| D1 | 64 | 35.3 | 35.3 | 14.1 | 14.1 | 0 | 64/64 | 61/64 |
| D2 | 36 | 26.8 | 26.8 | 12.8 | 12.8 | 0 | 36/36 | 33/36 |
| D4 | 18 | 27.4 | 96.4 | 11.2 | 17.8 | 18 | 18/18 | 18/18 |

## Results by tier (one matched fresh repeat per arm)

### D1

| method | reps | TP/FP/FN/TN | F1 | F1_ai | MCC_ai | coverage | abstain | calls | tokens(in/out) |
|---|---:|---|---:|---:|---:|---:|---:|---:|---|
| whole file, generic | 1 | 54.0/2.0/0.0/10.0 | 0.982 | 0.982 | 0.896 | 1.000 | 0.000 | 66 | 406131/118619 |
| local slice, generic | 1 | 51.0/2.0/3.0/10.0 | 0.953 | 0.953 | 0.754 | 1.000 | 0.000 | 64 | 48896/257329 |
| local slice, guard-aware | 1 | 46.0/3.0/0.0/8.0 | 0.893 | 0.885 | 0.467 | 0.864 | 0.136 | 70 | 203598/514946 |
| dataflow slice, generic | 1 | 52.0/1.0/2.0/11.0 | 0.972 | 0.972 | 0.853 | 1.000 | 0.000 | 64 | 35103/238788 |
| dataflow slice, guard-aware | 1 | 53.0/2.0/1.0/10.0 | 0.973 | 0.973 | 0.843 | 1.000 | 0.000 | 67 | 177837/540470 |

### D2

| method | reps | TP/FP/FN/TN | F1 | F1_ai | MCC_ai | coverage | abstain | calls | tokens(in/out) |
|---|---:|---|---:|---:|---:|---:|---:|---:|---|
| whole file, generic | 1 | 24.0/0.0/0.0/12.0 | 1.000 | 1.000 | 1.000 | 1.000 | 0.000 | 36 | 113228/345021 |
| local slice, generic | 1 | 24.0/1.0/0.0/11.0 | 0.980 | 0.980 | 0.938 | 1.000 | 0.000 | 36 | 24513/64104 |
| local slice, guard-aware | 1 | 22.0/1.0/0.0/10.0 | 0.936 | 0.917 | 0.750 | 0.917 | 0.083 | 39 | 110802/294683 |
| dataflow slice, generic | 1 | 22.0/2.0/2.0/10.0 | 0.917 | 0.917 | 0.750 | 1.000 | 0.000 | 36 | 18212/54851 |
| dataflow slice, guard-aware | 1 | 24.0/1.0/0.0/10.0 | 0.980 | 0.960 | 0.877 | 0.972 | 0.028 | 38 | 99365/272184 |

### D4

| method | reps | TP/FP/FN/TN | F1 | F1_ai | MCC_ai | coverage | abstain | calls | tokens(in/out) |
|---|---:|---|---:|---:|---:|---:|---:|---:|---|
| whole file, generic | 1 | 5.0/3.0/0.0/1.0 | 0.500 | 0.455 | -0.395 | 0.500 | 0.500 | 18 | 35163/54336 |
| local slice, generic | 1 | 12.0/0.0/0.0/6.0 | 1.000 | 1.000 | 1.000 | 1.000 | 0.000 | 18 | 23986/28591 |
| local slice, guard-aware | 1 | 11.0/0.0/0.0/6.0 | 0.957 | 0.957 | 0.886 | 0.944 | 0.056 | 21 | 74411/150731 |
| dataflow slice, generic | 1 | 12.0/0.0/0.0/6.0 | 1.000 | 1.000 | 1.000 | 1.000 | 0.000 | 18 | 12580/22642 |
| dataflow slice, guard-aware | 1 | 12.0/0.0/0.0/5.0 | 1.000 | 0.960 | 0.877 | 0.944 | 0.056 | 20 | 56468/141383 |
