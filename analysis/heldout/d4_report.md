# D4 multi-file held-out external-validity tier

18 variants (12 vulnerable / 6 safe) across three three-file applications:
`py_worker`, `node_router`, `php_dispatcher`. Each app has a route file with
neutral helper calls and outbound sinks, plus imported policy and job-store
helper modules containing the guards and storage logic.

- dynamic-probe label mismatches: 0 (12 vulnerable, 6 safe)
- inventory coverage: 18/18 variants (20 raw inventory candidates: 18 map to
  variants; 2 are unrelated file reads in PHP helpers/dispatch)
- identifiers are neutralized; helper modules are new, while route files share
  generic dispatch boilerplate with D2 (5-token containment vs D2: 45.0% Python,
  68.0% JavaScript, 47.4% PHP; helper modules vs D2: 27.7% / 13.8% / 11.7%;
  `analysis/d4_overlap.py`)

## Results (one cache-disabled run per LLM arm, temperature 0)

| method | N | TP | FP | FN | TN | P | R | F1 | coverage | abstention |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Always-positive | 18 | 12 | 6 | 0 | 0 | 0.667 | 1.000 | 0.800 | 1.000 | 0.000 |
| Custom static inventory | 18 | 12 | 6 | 0 | 0 | 0.667 | 1.000 | 0.800 | 1.000 | 0.000 |
| Custom taint analysis | 18 | 10 | 6 | 2 | 0 | 0.625 | 0.833 | 0.714 | 1.000 | 0.000 |
| Whole-file generic LLM (route file only) | 18 | 8 | 3 | 4 | 3 | 0.727 | 0.667 | 0.696 | 0.889 | 0.111 |
| LLM guard-aware (no imports) | 18 | 5 | 0 | 7 | 6 | 1.000 | 0.417 | 0.588 | 0.278 | 0.722 |
| LLM guard-aware (imported helpers attached) | 18 | 11 | 0 | 1 | 6 | 1.000 | 0.917 | 0.957 | 0.944 | 0.056 |

Notes:

- The two guard-aware rows use the same model, prompt schema, max rounds, and
  cache-disabled setting; only imported sibling helper modules are attached in
  the second row. Selective-definite for no-context is F1 1.000 on N=5 (all
  vulnerable); for with-context it is F1 1.000 on N=17.
- The single with-context abstention is `d4-js-004` (stored flow): the helper
  modules are visible, but the enqueue route writer is outside the slice.
- LLM calls/accounted tokens (direct DeepSeek rows only; three with-context
  rows used OpenCode subscription transport without token accounting):
  whole-file 18 calls, 35,478 in / 56,966 out / 52,964 reasoning tokens,
  245.8 s; no-context 34 calls, 97,700 in / 143,980 out / 125,533 reasoning
  tokens, 568.0 s; with-context 19 calls total, direct-API rows account for
  57,408 in / 90,955 out / 81,140 reasoning tokens (3 of 18 rows
  usage-unreported), 535.2 s including subscription rows.
- Direct DeepSeek API returned HTTP 402 on the last three with-context rows;
  those three (`d4-py-004`, `d4-py-005`, `d4-py-006`) were completed with
  `opencode-go/deepseek-v4.1-flash` through the local OpenCode service. All
  other LLM rows are direct DeepSeek V4.1 Flash calls. Residual errors: zero.
- The 15 direct-API with-context rows alone give TP=10, FP=0, FN=1, TN=4
  (F1 0.952).

Raw predictions: `analysis/heldout/d4_predictions.csv`; metrics:
`analysis/heldout/d4_metrics.csv`; run summary:
`analysis/d4_multifile/summary.json`; transcripts:
`analysis/transcripts/2026-12-26-d4-{probe,static,llm}.log` and
`2026-12-26-d4-llm-opencode-fill.log`.
