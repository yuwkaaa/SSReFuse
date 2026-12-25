# E5 cross-model comparison on the paired D1 set

- paired inventory variants: N=24
- DeepSeek repeats: 1, 2, 3; Qwen repeats: 1
- Qwen run: single fresh cache-disabled repeat per method (cross-model check).

## Per-model metrics

| model | method | repeats | F1 mean | F1 sd | P mean | R mean | per-repeat F1 |
|---|---|---:|---:|---:|---:|---:|---|
| DeepSeek | guard_aware_high | 3 | 0.973 | 0.023 | 0.949 | 1.000 | r1:0.960, r2:0.960, r3:1.000 |
| DeepSeek | whole_file_generic_high | 3 | 0.987 | 0.023 | 0.974 | 1.000 | r1:0.960, r2:1.000, r3:1.000 |
| Qwen | guard_aware_high | 1 | 0.828 | 0.000 | 0.706 | 1.000 | r1:0.828 |
| Qwen | whole_file_generic_high | 1 | 0.909 | 0.000 | 1.000 | 0.833 | r1:0.909 |

## Cross-model agreement: Qwen vs DeepSeek modal prediction

| method | N | exact status agreement | positive agreement | Cohen's kappa |
|---|---:|---:|---:|---:|
| guard_aware_high | 24 | 18 (0.750) | 19 (0.792) | 0.583 |
| whole_file_generic_high | 24 | 22 (0.917) | 22 (0.917) | 0.833 |

## Cost comparison (saved repeats; scopes differ as noted)

DeepSeek rows are E4's three-repeat totals on the 66 paired variants;
Qwen rows are the final E5 sample run totals on the 24-case paired sample.

| model | method | calls | tokens in | tokens out | reasoning tokens | seconds sum |
|---|---|---:|---:|---:|---:|---:|
| DeepSeek (E4 66x3) | guard_aware_high | 217 | 638410 | 1506495 | 1383203 | 6751.0 |
| DeepSeek (E4 66x3) | whole_file_generic_high | 198 | 1220472 | 313344 | 269360 | 1438.6 |
| Qwen (E5 sample 24x1) | guard_aware_high | 26 | 85199 | 14276 | 0 | 1161.5 |
| Qwen (E5 sample 24x1) | whole_file_generic_high | 24 | 192279 | 4776 | 0 | 2458.1 |

Qwen was called with `enable_thinking: false` through an OpenAI-compatible
endpoint and used browser headers; its `reasoning_tokens` is zero because the
endpoint returns no reasoning field, not because thinking was measured as zero.

Provenance note (2026-12-25): the 24 Qwen whole-file seconds include 7 calls
completed in an earlier partial run (sum 1,345.4 s) and exclude 7 failed
attempts (HTTP 429/JSON errors). The 43 calls executed in the resumed run sum to
1,112.7 s for 17 whole-file calls versus 1,161.5 s for 26 guard-aware calls.
The 2,458.1 s total (and 2.12x total ratio) is cumulative task time, not
steady-state wall-clock; the paper reports it with this caveat and does not
claim a general whole-file slowdown on Qwen.
