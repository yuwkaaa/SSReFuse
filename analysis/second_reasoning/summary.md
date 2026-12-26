# Second reasoning-enabled model check (Qwen4-35B-A3B)

provider=openrouter model=qwen/qwen4-35b-a3b effort=high temperature=0 cache=disabled repeats=1

## D2

| method | TP/FP/FN/TN | def. TP/FP/FN/TN | Abst V/S | P | R | F1 | F1_ai | MCC_ai | coverage | calls | tokens in/out/reasoning | sec |
|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|
| whole_file_generic_high | 24/0/0/12 | 24/0/0/12 | 0/0 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 36 | 142,559/52,254/39,994 | 308.5 |
| guard_aware_high | 20/0/4/12 | 20/0/0/11 | 4/1 | 1.000 | 0.833 | 0.909 | 0.889 | 0.717 | 0.861 | 38 | 118,207/231,087/201,347 | 1368.2 |

## D4

| method | TP/FP/FN/TN | def. TP/FP/FN/TN | Abst V/S | P | R | F1 | F1_ai | MCC_ai | coverage | calls | tokens in/out/reasoning | sec |
|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|
| whole_file_generic | 3/2/9/4 | 3/2/0/3 | 9/1 | 0.600 | 0.250 | 0.353 | 0.333 | -0.250 | 0.444 | 18 | 43,350/37,865/29,648 | 212.3 |
| whole_file_with_context | 12/0/0/6 | 12/0/0/6 | 0/0 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 18 | 58,582/40,725/33,687 | 228.9 |
| guard_no_context | 3/0/9/6 | 3/0/0/0 | 9/6 | 1.000 | 0.250 | 0.400 | 0.286 | -0.707 | 0.167 | 33 | 102,850/112,474/87,670 | 649.8 |
| guard_with_context | 11/0/1/6 | 11/0/0/6 | 1/0 | 1.000 | 0.917 | 0.957 | 0.957 | 0.886 | 0.944 | 18 | 70,767/128,079/113,578 | 512.0 |

