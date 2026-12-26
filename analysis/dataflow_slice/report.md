# Real backward-dataflow slicing arm

raw rows=1830 successful=1830 error_attempts=0

## Slice sizes (paired inventory locations)

| tier | locations | local-window lines | local total (+helpers) | dataflow primary | dataflow total (+contexts) | contexts used | sink included | source marker |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| D1 | 64 | 35.3 | 35.3 | 14.0 | 14.0 | 0 | 64/64 | 61/64 |
| D2 | 36 | 26.8 | 26.8 | 12.6 | 12.6 | 0 | 36/36 | 33/36 |
| D4 | 18 | 27.4 | 96.4 | 11.2 | 17.8 | 18 | 18/18 | 18/18 |

## Results by tier (matched fresh OpenRouter batch; mean over available repeats)

### D1

| method | reps | TP/FP/FN/TN | F1 | F1_ai | MCC_ai | coverage | abstain | calls | tokens(in/out) |
|---|---:|---|---:|---:|---:|---:|---:|---:|---|
| whole file, generic | 3 | 54.0/1.0/0.0/11.0 | 0.991 | 0.991 | 0.948 | 1.000 | 0.000 | 66 | 406078/121602 |
| local slice, generic | 3 | 52.3/1.3/1.7/10.7 | 0.972 | 0.972 | 0.850 | 1.000 | 0.000 | 64 | 48767/297518 |
| local slice, guard-aware | 3 | 46.0/1.3/0.3/9.7 | 0.908 | 0.899 | 0.572 | 0.869 | 0.131 | 70 | 204191/579335 |
| dataflow slice, generic | 3 | 50.7/1.0/3.3/11.0 | 0.959 | 0.959 | 0.800 | 1.000 | 0.000 | 64 | 35035/165785 |
| dataflow slice, guard-aware | 3 | 53.7/1.7/0.0/10.0 | 0.982 | 0.979 | 0.879 | 0.990 | 0.010 | 67 | 177872/717638 |

### D2

| method | reps | TP/FP/FN/TN | F1 | F1_ai | MCC_ai | coverage | abstain | calls | tokens(in/out) |
|---|---:|---|---:|---:|---:|---:|---:|---:|---|
| whole file, generic | 3 | 24.0/0.0/0.0/12.0 | 1.000 | 1.000 | 1.000 | 1.000 | 0.000 | 36 | 113293/187553 |
| local slice, generic | 3 | 23.7/0.3/0.3/11.7 | 0.986 | 0.986 | 0.960 | 1.000 | 0.000 | 36 | 24521/111000 |
| local slice, guard-aware | 3 | 21.3/1.0/0.7/10.7 | 0.921 | 0.914 | 0.760 | 0.935 | 0.065 | 39 | 110995/293282 |
| dataflow slice, generic | 3 | 23.0/0.7/1.0/11.3 | 0.965 | 0.965 | 0.898 | 1.000 | 0.000 | 36 | 18108/149835 |
| dataflow slice, guard-aware | 3 | 24.0/1.3/0.0/10.3 | 0.973 | 0.967 | 0.897 | 0.991 | 0.009 | 38 | 100479/325484 |

### D4

| method | reps | TP/FP/FN/TN | F1 | F1_ai | MCC_ai | coverage | abstain | calls | tokens(in/out) |
|---|---:|---|---:|---:|---:|---:|---:|---:|---|
| whole file, generic | 3 | 6.7/3.0/0.0/0.7 | 0.611 | 0.551 | -0.336 | 0.574 | 0.426 | 18 | 35207/61455 |
| whole file + helpers, generic | 3 | 12.0/0.0/0.0/6.0 | 1.000 | 1.000 | 1.000 | 1.000 | 0.000 | 18 | 47738/90406 |
| local slice, generic | 3 | 12.0/0.3/0.0/5.7 | 0.987 | 0.987 | 0.959 | 1.000 | 0.000 | 18 | 23920/32372 |
| local slice, guard-aware | 3 | 10.7/0.3/0.0/5.7 | 0.927 | 0.927 | 0.806 | 0.926 | 0.074 | 21 | 73096/160472 |
| dataflow slice, generic | 3 | 12.0/0.0/0.0/5.7 | 1.000 | 0.987 | 0.959 | 0.982 | 0.000 | 18 | 12563/27312 |
| dataflow slice, guard-aware | 3 | 11.7/0.3/0.0/5.7 | 0.972 | 0.972 | 0.917 | 0.982 | 0.018 | 19 | 53931/177625 |
