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
  means/SD, slice sizes, source/sink audit, exact paired McNemar tests (modal
  variant across repeats and repeat-1 location level), and writes
  `summary.json`, `summary.csv`, `predictions.csv`, `variant_status.csv`,
  `slice_stats.csv`, `report.md`.
- `analysis/qwen_d1_runner.py` / `analysis/qwen_d1_summary.py`: Qwen-on D1
  three-repeat check (66 whole-file + 66 unique-location guard-aware tasks per
  repeat, 396 rows total) for the second model family.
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
- Three cache-disabled repeats per arm. The canonical
  `analysis/dataflow_slice/raw.jsonl` (gitignored) has 1,830 successful records
  from 1,883 API calls and zero residual errors (each repeat covers the 610
  evaluation rows; guard-aware ask-back adds extra API calls). D1 slice arms run
  on 64 unique locations for 66 attributed variants, so 1,830 executed rows
  equal the 1,854 N x repeats total minus 24 duplicate-variant evaluations.
- Transcripts: `analysis/transcripts/2026-12-26-dataflow-slice-fixed-r1*.log`,
  `2026-12-26-dataflow-slice-fixed-r2*.log`,
  `2026-12-27-dataflow-slice-r2-remaining.log`,
  `2026-12-27-dataflow-slice-r2b.log`,
  `2026-12-27-dataflow-slice-r2c.log`,
  `2026-12-27-dataflow-slice-r2d.log`,
  `2026-12-27-dataflow-slice-r3b.log`,
  `2026-12-27-dataflow-slice-r3d.log`; summary transcript
  `2026-12-27-dataflow-slice-r3-summary.log`. One repeat-3 JSON parse error was
  retried and removed from the canonical raw (zero residual errors). Transient
  OpenRouter in-flight-budget HTTP 402 attempts and a first direct-DeepSeek
  partial attempt were archived under ignored `results/` and rerun
  cleanly/excluded.

| tier / method | reps | definite TP/FP/FN/TN | abst. V/S | F1 | F1_ai | coverage |
|---|---:|---|---|---:|---:|---:|
| D1 whole file generic | 3 | 54/1/0/11 | 0/0 | 0.991 | 0.991 | 1.000 |
| D1 local slice generic | 3 | 52.3/1.3/1.7/10.7 | 0/0 | 0.972 | 0.972 | 1.000 |
| D1 local slice guard | 3 | 46/1.3/0.3/9.7 | 7.7/1 | 0.908 | 0.899 | 0.869 |
| D1 dataflow slice generic | 3 | 50.7/1/3.3/11 | 0/0 | 0.959 | 0.959 | 1.000 |
| D1 **dataflow slice guard** | 3 | 53.7/1.7/0/10 | 0.3/0.3 | 0.982 | 0.979 | 0.990 |
| D2 whole file generic | 3 | 24/0/0/12 | 0/0 | 1.000 | 1.000 | 1.000 |
| D2 local slice generic | 3 | 23.7/0.3/0.3/11.7 | 0/0 | 0.986 | 0.986 | 1.000 |
| D2 local slice guard | 3 | 21.3/1/0.7/10.7 | 2/0.3 | 0.921 | 0.914 | 0.935 |
| D2 dataflow slice generic | 3 | 23/0.7/1/11.3 | 0/0 | 0.965 | 0.965 | 1.000 |
| D2 **dataflow slice guard** | 3 | 24/1.3/0/10.3 | 0/0.3 | 0.973 | 0.967 | 0.991 |
| D4 whole file generic (route only) | 3 | 6.7/3/0/0.7 | 5.3/2.3 | 0.611 | 0.551 | 0.574 |
| D4 whole file + helpers generic | 3 | 12/0/0/6 | 0/0 | 1.000 | 1.000 | 1.000 |
| D4 local slice generic (+ full helpers) | 3 | 12/0.3/0/5.7 | 0/0 | 0.987 | 0.987 | 1.000 |
| D4 local slice guard (+ full helpers) | 3 | 10.7/0.3/0/5.7 | 1.3/0 | 0.927 | 0.927 | 0.926 |
| D4 dataflow slice generic (auto helpers) | 3 | 12/0/0/5.7 | 0/0 | 1.000 | 0.987 | 0.982 |
| D4 **dataflow slice guard (auto helpers)** | 3 | 11.7/0.3/0/5.7 | 0.3/0 | 0.972 | 0.972 | 0.982 |

Per-repeat dataflow+guard F1: D1 0.991/0.982/0.972; D2 0.960/0.980/0.980; D4
0.917/1.000/1.000. D4 dataflow+generic F1_ai is 0.987 because repeat 2 has one
safe parse error (`d4-py-005`); it is counted as a non-definite verdict in
Abst. V/S (0/0.3) and in F1_ai, while its end-to-end F1 is 1.000 in all
repeats.

Exact two-sided McNemar (definite correctness; abstentions incorrect; modal
variant / repeat-1 location): D1 local guard vs dataflow guard 0/8 correct-only,
p=0.008 (0/8 locations, p=0.008); D1 whole file vs dataflow guard 2/0, p=0.500
(1/1 locations, p=1.000); D2 local guard vs dataflow guard 1/3, p=0.625;
D4 local guard vs dataflow guard 0/2, p=0.500 (locations 2/1, p=1.000); D4
whole-file+helpers vs dataflow guard 0/0, p=1.000 (locations 2/0, p=0.500).

## Qwen-on D1 check (three repeats per arm)

`qwen/qwen4-35b-a3b` via OpenRouter, effort high, cache disabled, browser
headers, three repeats per arm on 66 whole-file and 66 guard-aware locations
(396 rows, zero residual errors; 412 API calls). Whole-file mean F1 0.958
(SD 0.006, range 0.951-0.962; F1_ai 0.958; coverage 1.000; mean definite
49.7/0/4.3/12; one semantic flip). Guard-aware mean F1 0.942 (SD 0.010, range
0.932-0.951; F1_ai 0.921; coverage 0.884; mean definite 48.7/0.7/0/9.0 plus
5.3V/2.3S abstentions; 7 semantic and 1 parse flip). The ordering is preserved
with a narrower gap than DeepSeek (0.016 vs. 0.080 F1). Costs: whole-file
1,613,184 input / 420,587 output tokens (349,602 reasoning; 1,835.4 s);
guard-aware 692,460 / 2,521,838 (2,343,965 reasoning; 11,617.7 s), 6.7x more
reasoning tokens. Outputs: `analysis/qwen_d1/{summary.json,report.md,d1_predictions.csv,d1_variant_status.csv}`;
transcripts `analysis/transcripts/2026-12-27-qwen-d1-r123*.log` and
`2026-12-27-qwen-d1-summary.log`.

## Key points

- D1: dataflow+guard raises mean F1 from 0.908 (local guard) to 0.982
  (F1_ai 0.979) with coverage 0.869 -> 0.990 and slices shrinking from 35.3 to
  14.0 lines. It remains slightly below matched whole-file (0.991; modal
  discordance 2 vs 0, p=0.5) and above dataflow+generic (0.959, which is also
  below local-window generic 0.972 on D1).
- D2: whole-file and local-window generic score 1.000 and 0.986;
  dataflow+generic 0.965; dataflow+guard averages 0.973 (F1_ai 0.967;
  range 0.960-0.980) vs local guard 0.921 (1 vs 3 discordant, p=0.625).
- D4: auto-sliced generic reaches 1.000 (F1_ai 0.987, one safe parse error) at
  17.8 lines; dataflow+guard averages 0.972 (range 0.917-1.000), above matched
  local guard+full helpers (0.927) and direct-API guard-aware+helpers (0.957),
  but below matched whole-file+helpers (1.000). Compressed context interacts
  with the guard-aware checklist; slicing is not a universal gain.
- Qwen-on D1 repeats preserve whole-file > guard-aware (0.958 vs. 0.942), as do
  DeepSeek direct-API and matched-batch runs.

## Error analysis note (2026-12-27)

Dataflow+guard's extra safe-control FPs across repeats (D1 `php-008` in repeats
1 and 3, `php-014`/`py-014` in repeat 2, `py-012` in repeat 3; D2 `d2-php-011`
and `d2-py-012` in repeat 1, `d2-py-011` in repeats 2-3; D4 `d4-py-005` in
repeat 1) are not truncated-guard slices: the checked slices retain host/port
allowlists, explicit CIDR loops, or resolve-and-pin lines. These are checklist
overcaution on rebinding/hostname-allowlist risk. Generic slices avoid most of
this overcaution (1.0 FP per repeat on D1) but miss 3.3 vulnerable D1 variants
per repeat.

## Remaining limits

- The slicer is a syntactic backward slice with statement-level def-use,
  control guards, and static helper expansion; it has no points-to/alias
  analysis, dynamic dispatch resolution, or path-sensitive solver and is not a
  full PDG.
- The matched batch has three cache-disabled repeats per arm; paired exact
  tests use modal variant verdicts across repeats and repeat-1 locations. The
  Qwen-on D1 check adds a second model family on D1 only. No external
  SSRF-specific analyzer (Artemis/SSRFuzz/SSRFSeek) was run.
- D4 remains three small synthetic apps; D3 remains four pairs without PHP, and
  the pinning pair is HTTP-only.
