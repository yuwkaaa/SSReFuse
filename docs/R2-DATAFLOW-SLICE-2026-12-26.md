# R2 response: parser-backed backward dataflow slicing (2026-12-26/27)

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
  The slicer reports unresolved call sites in notes/stats rather than silently
  dropping them. Review fixes: assignment LHS targets no longer count as self
  uses; module-definition resolution excludes unrelated `__main__` bootstrap
  while retaining PHP request-global bootstrap for stored flows; `for`/`with`/
  `except`/`catch`/`foreach` headers bind their targets; early-exit guards use
  AST node types rather than substring matching.
- `ssrefuse/detectors/llm_judge.py`: `slice_mode="dataflow"` routes the same
  guard-aware prompt/schema/rounds through the new slicer and renders helper
  slices as related code blocks.
- `analysis/dataflow_slice_runner.py`: matched runner
  (`whole_file_generic`, `whole_file_with_context` on D4, `local_slice_generic`,
  `local_slice_guard`, `dataflow_slice_generic`, `dataflow_slice_guard`) over
  118 unique paired inventory locations (120 variants: D1 66 at 64 locations,
  D2 36, D4 18).
- `analysis/dataflow_slice_summary.py`: aggregates per-tier metrics, repeat
  means/SD, slice sizes, source/sink audit, exact paired McNemar tests (variant
  and location level), and writes `summary.json`, `summary.csv`,
  `predictions.csv`, `variant_status.csv`, `slice_stats.csv`, `report.md`.
- `tests/test_dataflow_slicing.py`: 13 known-answer/negative fixtures (Python
  guards and with/loop headers, cross-file helper slicing, JavaScript nested
  callbacks and for-of/catch headers, PHP curl option flow and foreach headers,
  PHP stored-flow request-global bootstrap, assignment LHS, string-literal
  "return", unresolved-call reporting, dataflow prompt rendering). Full suite:
  243 passed, 1 skipped.
- Dependencies pinned: `tree-sitter==0.27.0`, `tree-sitter-python==0.25.0`,
  `tree-sitter-javascript==0.25.0`, `tree-sitter-php==0.26.0` in
  `requirements-lock.txt` and `pyproject.toml`.

## Slice audit (`analysis/dataflow_slice/slice_stats.csv`)

| tier | locations | local-window lines | local + helpers | dataflow primary | dataflow total (+contexts) | sink included | source marker |
|---|---:|---:|---:|---:|---:|---:|---:|
| D1 | 64 | 35.3 | 35.3 | 14.0 | 14.0 | 64/64 | 61/64 |
| D2 | 36 | 26.8 | 26.8 | 12.6 | 12.6 | 36/36 | 33/36 |
| D4 | 18 | 27.4 | 96.4 | 11.2 | 17.8 | 18/18 | 18/18 |

All 118 locations include the sink line. Six locations are fixed-target safe
controls with no request input by design; all 112 remaining locations include a
request-source marker. D4 uses auto-discovered helper slices (18/18 locations;
17.8 lines total vs 96.4 lines of full helper context).

## Matched run

- One matched fresh cache-disabled OpenRouter DeepSeek V4.1 Flash batch
  (`deepseek/deepseek-v4.1-flash-1214`), temperature 0, reasoning effort high,
  comments stripped, browser headers from `ua.py`.
- Repeat 1 covers all arms; `dataflow_slice_guard` has a second cache-disabled
  repeat. The canonical `analysis/dataflow_slice/raw.jsonl` (gitignored) has
  728 successful records / 752 API calls and zero residual errors (610 records
  / 627 calls from repeat 1 plus 118 records / 125 calls from repeat 2).
- Transcripts: `analysis/transcripts/2026-12-26-dataflow-slice-fixed-r1.log`,
  `2026-12-26-dataflow-slice-fixed-r1-retry.log`,
  `2026-12-26-dataflow-slice-fixed-r2b.log`,
  `2026-12-26-dataflow-slice-fixed-r2c.log`,
  `2026-12-26-dataflow-slice-fixed-r2d.log`; summary transcript
  `2026-12-27-dataflow-slice-fixed-r2-summary.log`. Transient OpenRouter
  in-flight-budget HTTP 402 attempts were archived under ignored `results/` and
  rerun cleanly; no error rows remain in the canonical raw. A first
  direct-DeepSeek attempt also hit HTTP 402 after partial progress and is
  archived under ignored `results/`; it is not included.

| tier / method | reps | definite TP/FP/FN/TN | abst. V/S | F1 | F1_ai | coverage |
|---|---:|---|---|---:|---:|---:|
| D1 whole file generic | 1 | 54/2/0/10 | 0/0 | 0.982 | 0.982 | 1.000 |
| D1 local slice generic | 1 | 51/2/3/10 | 0/0 | 0.953 | 0.953 | 1.000 |
| D1 local slice guard | 1 | 46/3/0/8 | 8/1 | 0.893 | 0.885 | 0.864 |
| D1 dataflow slice generic | 1 | 51/1/3/11 | 0/0 | 0.962 | 0.962 | 1.000 |
| D1 **dataflow slice guard** | 2 | 54/1.5/0/10 | 0/0.5 | 0.986 | 0.982 | 0.992 |
| D2 whole file generic | 1 | 24/0/0/12 | 0/0 | 1.000 | 1.000 | 1.000 |
| D2 local slice generic | 1 | 24/1/0/11 | 0/0 | 0.980 | 0.980 | 1.000 |
| D2 local slice guard | 1 | 22/1/0/10 | 2/1 | 0.936 | 0.917 | 0.917 |
| D2 dataflow slice generic | 1 | 24/0/0/12 | 0/0 | 1.000 | 1.000 | 1.000 |
| D2 **dataflow slice guard** | 2 | 24/1.5/0/10 | 0/0.5 | 0.970 | 0.960 | 0.986 |
| D4 whole file generic (route only) | 1 | 5/3/0/1 | 7/2 | 0.500 | 0.455 | 0.500 |
| D4 whole file + helpers generic | 1 | 12/0/0/6 | 0/0 | 1.000 | 1.000 | 1.000 |
| D4 local slice generic | 1 | 12/0/0/6 | 0/0 | 1.000 | 1.000 | 1.000 |
| D4 local slice guard (+ full helpers) | 1 | 11/0/0/6 | 1/0 | 0.957 | 0.957 | 0.944 |
| D4 dataflow slice generic (auto helpers) | 1 | 12/0/0/6 | 0/0 | 1.000 | 1.000 | 1.000 |
| D4 **dataflow slice guard (auto helpers)** | 2 | 11.5/0.5/0/5.5 | 0.5/0 | 0.958 | 0.958 | 0.972 |

Per-repeat dataflow+guard: D1 0.991/0.982; D2 0.960/0.980; D4 0.917/1.000.

Exact two-sided McNemar (repeat 1, definite correctness; abstentions incorrect;
variant/location): D1 local guard vs dataflow guard 0/10 correct-only,
p=0.002 (0/8 locations, p=0.008); D1 whole file vs dataflow guard 1/1,
p=1.000; D2 local guard vs dataflow guard 1/3, p=0.625; D4 local guard vs
dataflow guard 2/1, p=1.000; D4 whole-file+helpers vs dataflow guard 2/0,
p=0.500.

## Key points

- D1: dataflow+guard raises mean F1 from 0.893 (local guard) to 0.986
  (F1_ai 0.982) with coverage 0.864 -> 0.992 and slices shrinking from 35.3 to
  14.0 lines; it matches matched whole-file (0.982; F1_ai 0.982), with
  repeat-1 exact discordance 1 vs 1 (p=1.0).
- D2: dataflow+generic and matched whole-file both reach 1.000; dataflow+guard
  averages 0.970 (F1_ai 0.960; range 0.960--0.980) vs local guard 0.936
  (1 vs 3 discordant, p=0.625).
- D4: auto-sliced generic reaches 1.000 at 17.8 lines; dataflow+guard averages
  0.958 (range 0.917--1.000), tying local guard+full helpers (0.957) but below
  matched whole-file+helpers (1.000). Compressed context interacts with the
  guard-aware checklist; slicing is not a universal gain.


## Error analysis note (2026-12-27)

Dataflow+guard's extra safe-control FPs (D1 `php-008` in repeat 1,
`php-014`/`py-014` in repeat 2; D2 `d2-php-011`/`d2-py-012`) are not
truncated-guard slices: the checked slices retain host/port allowlists,
explicit CIDR loops, or resolve-and-pin lines. These are checklist overcaution
on rebinding/hostname-allowlist risk; generic slices avoid this overcaution
(1/0 FPs) but miss three D1 vulnerabilities.

## Remaining limits

- The slicer is a syntactic backward slice with statement-level def-use,
  control guards, and static helper expansion; it has no points-to/alias
  analysis, dynamic dispatch resolution, or path-sensitive solver and is not a
  full PDG.
- Repeat 1 covers all arms; dataflow+guard has two repeats (mean reported);
  paired exact tests use repeat 1. No external SSRF-specific analyzer
  (Artemis/SSRFuzz/SSRFSeek) was run.
- D4 remains three small synthetic apps; D3 remains four pairs without PHP, and
  the pinning pair is HTTP-only.
