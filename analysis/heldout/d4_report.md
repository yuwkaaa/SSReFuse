# D4 multi-file held-out external-validity tier

18 variants (12 vulnerable / 6 safe) across three three-file applications:
`py_worker`, `node_router`, `php_dispatcher`. Each app has a route file with
neutral helper calls and outbound sinks, plus imported policy and job-store
helper modules containing the guards and storage logic.

- dynamic-probe label mismatches: 0 (12 vulnerable, 6 safe)
- inventory coverage: 18/18 variants (20 raw inventory candidates: 18 map to
  variants; 2 are unrelated file reads in PHP helpers/dispatch)
- identifiers are neutralized; helper modules are new, while route files share
  generic dispatch boilerplate with D2 (5-token containment vs. D2: 45.0% Python,
  68.0% JavaScript, 47.4% PHP; helper modules vs. D2: 27.7% / 13.8% / 11.7%;
  `analysis/d4_overlap.py`)
- LLM arms: four cache-disabled direct-API arms, 3 repeats each (216 row
  evaluations total), temperature 0, high reasoning effort; zero residual
  errors. Counts and metrics are three-repeat means; static baselines are
  deterministic and see all three files per app (CodeQL/Psalm DBs at the app
  root).

## Results (3-repeat LLM means; definite TN separated from abstention)

| method | N | TP/FP/FN/TN(neg) | def. TN | Abst V/S | P | R | F1 | F1_ai | MCC_ai | BA/Spec_ai |
|---|---:|---|---:|---|---:|---:|---:|---:|---:|---:|
| Always-positive | 18 | 12/6/0/0 | 0 | 0/0 | 0.667 | 1.000 | 0.800 | 0.800 | 0.000 | 0.500/0.000 |
| Semgrep upstream | 18 | 1/2/11/4 | 4 | 0/0 | 0.333 | 0.083 | 0.133 | 0.133 | -0.316 | 0.375/0.667 |
| Custom static inventory | 18 | 12/6/0/0 | 0 | 0/0 | 0.667 | 1.000 | 0.800 | 0.800 | 0.000 | 0.500/0.000 |
| Custom taint analysis | 18 | 10/6/2/0 | 0 | 0/0 | 0.625 | 0.833 | 0.714 | 0.714 | -0.250 | 0.417/0.000 |
| CodeQL (Python) | 6 | 3/2/1/0 | 0 | 0/0 | 0.600 | 0.750 | 0.667 | 0.667 | -0.316 | 0.375/0.000 |
| CodeQL (JS, out-of-box) | 6 | 0/0/4/2 | 2 | 0/0 | n/a | 0.000 | 0.000 | 0.000 | 0.000 | 0.500/1.000 |
| CodeQL (JS, custom model) | 6 | 4/1/0/1 | 1 | 0/0 | 0.800 | 1.000 | 0.889 | 0.889 | 0.632 | 0.750/0.500 |
| Psalm 7.51.1 (PHP) | 6 | 3/2/1/0 | 0 | 0/0 | 0.600 | 0.750 | 0.667 | 0.667 | -0.316 | 0.375/0.000 |
| Whole-file generic LLM (route file only) | 18 | 6.667/3.0/5.333/3.0 | 1.667 | 4.333/1.333 | 0.684 | 0.556 | 0.611 | 0.580 | -0.161 | 0.417/0.278 |
| Whole-file generic LLM (+ imported helpers) | 18 | 12.0/0.0/0.0/6.0 | 6.0 | 0.0/0.0 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000/1.000 |
| LLM guard-aware (no imports) | 18 | 4.333/0.0/7.667/6.0 | 0.0 | 7.667/6.0 | 1.000 | 0.361 | 0.525 | 0.385 | -0.612 | 0.180/0.000 |
| LLM guard-aware (+ imported helpers) | 18 | 11.0/0.0/1.0/6.0 | 6.0 | 1.0/0.0 | 1.000 | 0.917 | 0.957 | 0.957 | 0.886 | 0.958/1.000 |

Conventions: `TP/FP/FN/TN(neg)` is end-to-end abstention-as-negative
(safe abstentions count as TN there); `def. TN` counts only definite safe
verdicts; `Abst V/S` splits abstentions by true label; `F1_ai`, `MCC_ai`,
and `BA/Spec_ai` treat every abstention as an error (vulnerable as FN, safe
as FP).

## LLM arm costs (three repeats)

| arm | calls | input | output | reasoning | task sec |
|---|---:|---:|---:|---:|---:|
| Whole-file generic LLM (route file only) | 54 | 106,434 | 210,105 | 197,907 | 951.7 |
| Whole-file generic LLM (+ imported helpers) | 54 | 144,054 | 88,341 | 76,732 | 426.1 |
| LLM guard-aware (no imports) | 100 | 287,412 | 378,385 | 322,603 | 1,563.9 |
| LLM guard-aware (+ imported helpers) | 58 | 205,451 | 405,260 | 370,160 | 1,631.9 |

## Repeatability

| arm | F1 mean ± SD | F1_ai mean | range F1 | flips | coverage |
|---|---:|---:|---|---:|---:|
| Whole-file generic LLM (route file only) | 0.611 ± 0.100 | 0.580 | 0.500--0.696 | 12/18 | 0.685 |
| Whole-file generic LLM (+ imported helpers) | 1.000 ± 0.000 | 1.000 | 1.000--1.000 | 0/18 | 1.000 |
| LLM guard-aware (no imports) | 0.525 ± 0.109 | 0.385 | 0.400--0.588 | 4/18 | 0.241 |
| LLM guard-aware (+ imported helpers) | 0.957 ± 0.000 | 0.957 | 0.957--0.957 | 0/18 | 0.944 |

Notes:
- `whole_file_with_context` appends the imported sibling helper modules to
  the same whole-file generic prompt; `guard_with_context` attaches the same
  helper modules to the guard-aware judge. Context pairs hold model, prompt
  schema and rounds fixed.
- Static tools receive all three files per app: CodeQL 2.27.7 (Python/JS,
  with out-of-box and custom-router source model for JS), Psalm 7.51.1 (PHP
  taint over index.php + helpers), pinned upstream semgrep/semgrep-rules
  (commit bcee624), plus custom inventory/taint Semgrep rules.
- D4 LLM arms are three repeats per arm in direct DeepSeek API calls
  (cache disabled, temperature 0, high effort); no OpenCode transport rows.

Modal per-variant predictions: `analysis/heldout/d4_predictions.csv` (tie broken toward safe; aggregate metrics are computed from per-repeat records in `d4_repeat_status.csv` and `d4_repeatability.csv`); metrics:
`analysis/heldout/d4_metrics.csv`; per-repeat metrics:
`analysis/heldout/d4_repeatability.csv`; static summaries:
`analysis/heldout/d4_static_metrics.json`; run summary:
`analysis/d4_multifile/summary.json`; transcripts:
`analysis/transcripts/2026-12-26-d4-*.log`.
