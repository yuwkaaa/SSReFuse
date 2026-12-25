# Static baseline summary (CodeQL + Psalm)

| tool | dataset | subset | N | TP | FP | FN | TN | P | R | F1 | MCC | BA | Spec |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| CodeQL 2.27.7 (CWE-918) | D1 | python+javascript | 56 | 17 | 2 | 25 | 12 | 0.895 | 0.405 | 0.557 | 0.240 | 0.631 | 0.857 |
| CodeQL 2.27.7 (CWE-918) | D1 | python | 28 | 17 | 2 | 4 | 5 | 0.895 | 0.810 | 0.850 | 0.486 | 0.762 | 0.714 |
| CodeQL 2.27.7 (CWE-918) | D1 | javascript | 28 | 0 | 0 | 21 | 7 | n/a | 0.000 | 0.000 | 0.000 | 0.500 | 1.000 |
| Psalm 7.51.1 (taint) | D1 | php | 16 | 12 | 2 | 0 | 2 | 0.857 | 1.000 | 0.923 | 0.655 | 0.750 | 0.500 |
| CodeQL 2.27.7 (CWE-918) | D2 | python+javascript | 24 | 7 | 3 | 9 | 5 | 0.700 | 0.438 | 0.538 | 0.060 | 0.531 | 0.625 |
| CodeQL 2.27.7 (CWE-918) | D2 | python | 12 | 7 | 3 | 1 | 1 | 0.700 | 0.875 | 0.778 | 0.158 | 0.562 | 0.250 |
| CodeQL 2.27.7 (CWE-918) | D2 | javascript | 12 | 0 | 0 | 8 | 4 | n/a | 0.000 | 0.000 | 0.000 | 0.500 | 1.000 |
| Psalm 7.51.1 (taint) | D2 | php | 12 | 7 | 3 | 1 | 1 | 0.700 | 0.875 | 0.778 | 0.158 | 0.562 | 0.250 |

Controls: CodeQL `control.py` -> `py/full-ssrf` at line 10;
`control.js` -> `js/request-forgery` at line 5;
Psalm `control.php` -> `TaintedSSRF` at line 3.

Language coverage limits: CodeQL has no PHP query or extractor in this bundle;
Psalm targets PHP only, so neither tool covers all 72/36 variants.

Paired-subset note: the D1 CodeQL row above covers all 56 Python+JavaScript
variants. On the 66-variant paired inventory subset (N=50) CodeQL is
17/2/25/6 (P 0.895, R 0.405, F1 0.557, MCC 0.117, BA 0.577, specificity
0.750); Python alone on the paired subset (N=25) is 17/2/4/2 (F1 0.850).
The paper's Table 2 uses the paired N=50 row for consistency with the other
baselines.
