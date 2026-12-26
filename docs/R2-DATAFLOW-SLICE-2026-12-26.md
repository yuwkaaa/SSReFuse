# R2 response: parser-backed backward dataflow slicing (2026-12-26)

Reviewer R2 (AppSec Program Analysis & Discovery) identified two structural
barriers: the guard-aware arm was a local-window heuristic with module-level
ask-back rather than a real program slice, and the evaluation did not include a
specialized external SSRF analyzer. This round addresses the first barrier with
an implemented, parser-backed inter-procedural backward dataflow slicer
evaluated across D1, D2, and D4. The external-tool gap remains a documented
limitation (Artemis/SSRFuzz require environments outside this setup; SSRFSeek
has no located runnable artifact).

## Implementation

- `ssrefuse/dataflow_slicing.py` (new): tree-sitter parsers for Python,
  JavaScript, and PHP; statement-level def-use elements; control-dependence
  headers; backward closure from the sink; preceding early-exit guards
  (including guards in enclosing functions that dominate nested callbacks);
  module constants/imports; same-file and static-import (`import`/`require`/
  `require_once`) helper expansion; shared-state writers and caller sites for
  stored-flow routes (module containers and file-backed D4 PHP storage).
  Comments/docstrings are blanked with the existing per-language strippers.
  The slicer reports unresolved calls/notes rather than silently dropping them.
- `ssrefuse/detectors/llm_judge.py`: `slice_mode="dataflow"` routes the same
  guard-aware prompt/schema/rounds through the new slicer and renders helper
  slices as related code blocks.
- `analysis/dataflow_slice_runner.py`: matched five-arm runner
  (`whole_file_generic`, `local_slice_generic`, `local_slice_guard`,
  `dataflow_slice_generic`, `dataflow_slice_guard`) over 118 unique paired
  inventory locations (120 variants: D1 66, D2 36, D4 18).
- `analysis/dataflow_slice_summary.py`: aggregates per-tier metrics, slice
  sizes, source/sink audit, and writes `analysis/dataflow_slice/summary.json`,
  `summary.csv`, `slice_stats.csv`, `report.md`.
- `tests/test_dataflow_slicing.py`: known-answer fixtures for Python guards,
  cross-file helper slicing, JavaScript nested callbacks, PHP curl option flow,
  and dataflow-mode prompt rendering. Full suite: 235 passed, 1 skipped.
- Dependencies pinned: `tree-sitter==0.27.0`, `tree-sitter-python==0.25.0`,
  `tree-sitter-javascript==0.25.0`, `tree-sitter-php==0.26.0` in
  `requirements-lock.txt` and `pyproject.toml`.

## Slice audit (`analysis/dataflow_slice/slice_stats.csv`)

| tier | locations | local-window lines | local + helpers | dataflow primary | dataflow total (+contexts) | sink included | source marker |
|---|---:|---:|---:|---:|---:|---:|---:|
| D1 | 64 | 35.3 | 35.3 | 14.1 | 14.1 | 64/64 | 61/64 |
| D2 | 36 | 26.8 | 26.8 | 12.8 | 12.8 | 36/36 | 33/36 |
| D4 | 18 | 27.4 | 96.4 | 11.2 | 17.8 | 18/18 | 18/18 |

All 118 locations include the sink line. Six locations are fixed-target safe
controls with no request input by design; all 112 remaining locations include a
request-source marker. D4 uses auto-discovered helper slices (18/18 locations;
17.8 lines total vs 96.4 lines of full helper context).

## Matched run

- One fresh cache-disabled batch, temperature 0, reasoning effort high,
  comments stripped, browser headers from `ua.py`.
- Provider/model: OpenRouter `deepseek/deepseek-v4.1-flash-1214` (DeepSeek V4.1
  Flash). A first direct-DeepSeek attempt hit HTTP 402 after partial progress;
  its rows are archived under ignored `results/` and are not included. All
  reported rows are from the single clean OpenRouter run (592 calls, 0 errors,
  592 successful records; `analysis/dataflow_slice/raw.jsonl` is gitignored).
- Transcripts:
  `analysis/transcripts/2026-12-26-dataflow-slice-openrouter-r1.log` (first 152
  records) and `2026-12-26-dataflow-slice-openrouter-r1b.log` (remaining 440).
  The partial direct run log is
  `2026-12-26-dataflow-slice-r1.log`.

| tier / method | definite TP/FP/FN/TN | abst. V/S | F1 | F1_ai | coverage |
|---|---|---:|---:|---:|---:|
| D1 whole file generic | 54/2/0/10 | 0/0 | 0.982 | 0.982 | 1.000 |
| D1 local slice generic | 51/2/3/10 | 0/0 | 0.953 | 0.953 | 1.000 |
| D1 local slice guard | 46/3/0/8 | 8/1 | 0.893 | 0.885 | 0.864 |
| D1 dataflow slice generic | 52/1/2/11 | 0/0 | 0.972 | 0.972 | 1.000 |
| **D1 dataflow slice guard** | **53/2/1/10** | **0/0** | **0.973** | **0.973** | **1.000** |
| D2 whole file generic | 24/0/0/12 | 0/0 | 1.000 | 1.000 | 1.000 |
| D2 local slice generic | 24/1/0/11 | 0/0 | 0.980 | 0.980 | 1.000 |
| D2 local slice guard | 22/1/0/10 | 2/1 | 0.936 | 0.917 | 0.917 |
| D2 dataflow slice generic | 22/2/2/10 | 0/0 | 0.917 | 0.917 | 1.000 |
| **D2 dataflow slice guard** | **24/1/0/10** | **0/1** | **0.980** | **0.960** | **0.972** |
| D4 whole file generic (route only) | 5/3/0/1 | 7/2 | 0.500 | 0.455 | 0.500 |
| D4 local slice generic (+ full helpers) | 12/0/0/6 | 0/0 | 1.000 | 1.000 | 1.000 |
| D4 local slice guard (+ full helpers) | 11/0/0/6 | 1/0 | 0.957 | 0.957 | 0.944 |
| D4 dataflow slice generic (auto helpers) | 12/0/0/6 | 0/0 | 1.000 | 1.000 | 1.000 |
| **D4 dataflow slice guard (auto helpers)** | **12/0/0/5** | **0/1** | **1.000** | **0.960** | **0.944** |

Key points:

- D1: dataflow+guard raises F1 from 0.893 (local slice) to 0.973 (0.080) and
  coverage from 0.864 to 1.000 while remaining close to matched whole-file
  0.982; slice lines shrink from 35.3 to 14.1.
- D2: dataflow+guard raises F1 from 0.936 to 0.980 and coverage from 0.917 to
  0.972 with 13.0 slice lines vs 26.9; matched whole-file is 1.000.
- D4: with helpers auto-sliced to 17.8 lines instead of 96.4, dataflow+guard
  reaches F1 1.000 (one safe abstention; F1_ai 0.960), matching/above local
  guard+full helpers 0.957, and dataflow+generic also 1.000.
- The generic-schema dataflow arm (D1 0.972, D2 0.917) shows schema still
  matters at D2; the gain is not attributable to slicing alone.

## Remaining limits

- The slicer is a syntactic backward slice with statement-level def-use,
  control guards, and static helper expansion; it has no points-to/alias
  analysis, dynamic dispatch resolution, or path-sensitive solver and is not a
  full PDG.
- Single fresh matched batch (one repeat); existing direct-API three-repeat
  tables remain the repeatability evidence, and the OpenRouter batch is noted
  as such in the paper. No external SSRF-specific analyzer (Artemis/SSRFuzz/
  SSRFSeek) was run.
- D4 remains three small synthetic apps; D3 remains four pairs without PHP, and
  the pinning pair is HTTP-only.
