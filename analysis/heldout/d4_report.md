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

## Results (one cache-disabled direct-API run per LLM arm, temperature 0)

| method | N | TP | FP | FN | TN | P | R | F1 | coverage | abstention |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Always-positive | 18 | 12 | 6 | 0 | 0 | 0.667 | 1.000 | 0.800 | 1.000 | 0.000 |
| Custom static inventory | 18 | 12 | 6 | 0 | 0 | 0.667 | 1.000 | 0.800 | 1.000 | 0.000 |
| Custom taint analysis | 18 | 10 | 6 | 2 | 0 | 0.625 | 0.833 | 0.714 | 1.000 | 0.000 |
| Whole-file generic LLM (route file only) | 18 | 8 | 3 | 4 | 3 | 0.727 | 0.667 | 0.696 | 0.889 | 0.111 |
| Whole-file generic LLM (+ imported helpers) | 18 | 12 | 0 | 0 | 6 | 1.000 | 1.000 | 1.000 | 1.000 | 0.000 |
| LLM guard-aware (no imports) | 18 | 5 | 0 | 7 | 6 | 1.000 | 0.417 | 0.588 | 0.278 | 0.722 |
| LLM guard-aware (+ imported helpers) | 18 | 11 | 0 | 1 | 6 | 1.000 | 0.917 | 0.957 | 0.944 | 0.056 |

Notes:

- `whole_file_with_context` appends the imported sibling helper modules to the
  same whole-file generic prompt; `whole_file_generic` is the route-only
  baseline, and `guard_with_context` attaches the same helper modules to the
  guard-aware judge. This gives context-controlled pairs for both schemas.
- The single guard-with-context abstention is `d4-js-004` (stored flow): the
  helper modules are visible, but the enqueue route writer is outside the slice.
  Whole-file + helpers resolves it as vulnerable.
- All 72 row evaluations (4 arms x 18 variants) are direct DeepSeek API calls
  with cache disabled, temperature 0 and high reasoning effort; residual errors
  are zero.
- Calls / accounted tokens / summed task seconds:
  whole-file route-only 18 calls, 35,478 in / 56,966 out / 52,964 reasoning
  tokens, 245.8 s; whole-file + helpers 18 calls, 48,018 in / 32,865 out /
  29,290 reasoning tokens, 166.1 s; guard-aware no-imports 34 calls, 97,700 in /
  143,980 out / 125,533 reasoning tokens, 568.0 s; guard-aware + helpers 20
  calls, 70,737 in / 136,618 out / 124,320 reasoning tokens, 544.9 s.

Raw predictions: `analysis/heldout/d4_predictions.csv`; metrics:
`analysis/heldout/d4_metrics.csv`; run summary:
`analysis/d4_multifile/summary.json`; transcripts:
`analysis/transcripts/2026-12-26-d4-probe.log`,
`2026-12-26-d4-static.log`, `2026-12-26-d4-llm.log`, and
`2026-12-26-d4-llm-followup.log` (the initial mixed-transport attempt is
archived only in ignored results; the canonical run is all direct API).
