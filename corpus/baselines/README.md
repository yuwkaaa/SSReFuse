# Baseline and ablation results

Scripts and raw results for the external baselines and the orchestration
ablations. Everything here is measured on the existing 72-variant lab or the
CVE-2026 tier; none of it changes the scored corpus.

> Historical note: tables below include the earlier stored/mixed-cache runs.
> Current fresh cache-disabled results are in `tables/e2_metrics.tex`,
> `tables/e4_statistics.tex`, `tables/factorial.tex` and
> `analysis/repeatability/`, `analysis/repeatability_d2/`, `analysis/factorial/`.

## Scripts

| script | what it runs | result file |
|---|---|---|
| `semgrep_official.py` | upstream `semgrep/semgrep-rules` SSRF rules (Python, JS/TS, PHP), commit `bcee624` | `semgrep-official-results.json` |
| `whole_file.py` | whole file + flagged line, single-shot generic prompt, no slice/ask-back/prober | `whole-file-results.json` (24 sample), `whole-file-all-results.json` (66 inventory-covered) |
| `keep_comments.py` | same sliced guard-aware judge with comments/docstrings kept | `keep-comments-results.json` |
| `keep_comments_repeat.py` | three fresh cache-disabled repeats of the comment-kept arm | `keep-comments-repeats.json` |
| `rounds_ablation.py` | same judge with `max_rounds=1` (first-round prompts cache-served) | `rounds-1-results.json` |
| `context_ablation.py` | fixed-CVE lines without guard/import context (cache-served) | `context-ablation-results.json` |
| `arm_e_lab.py` | plain-regex candidate generator over the 72 variant spans, no model | `arm-e-lab-results.json` |

Commands (host Python environment with Semgrep, key in `.env` for LLM scripts):

```sh
python corpus/baselines/semgrep_official.py
python corpus/baselines/whole_file.py --dry
python corpus/baselines/whole_file.py --all --no-cache
python corpus/baselines/keep_comments.py
python corpus/baselines/rounds_ablation.py
python corpus/baselines/context_ablation.py
python corpus/baselines/arm_e_lab.py
```

## Results

| baseline / ablation | scope | TP | FP | FN | TN | P | R | F1 |
|---|---|---|---|---|---|---|---|---|
| upstream Semgrep SSRF rules | full 72; 45 findings, 30 flagged variants | 26 | 4 | 28 | 14 | 0.867 | 0.481 | 0.619 |
| whole-file generic LLM, high | 66 inventory-covered variants | 54 | 0 | 0 | 12 | 1.000 | 1.000 | 1.000 |
| slice + guard-aware LLM, high | same 66 variants | 50 | 1 | 4 | 11 | 0.980 | 0.926 | 0.952 |
| whole-file generic LLM, high | paired 24 sample | 12 | 0 | 0 | 12 | 1.000 | 1.000 | 1.000 |
| slice + guard-aware LLM, high | same 24 sample | 12 | 1 | 0 | 11 | 0.923 | 1.000 | 0.960 |
| slice + guard-aware, comments kept | same 24 sample | 12 | 0 | 0 | 12 | 1.000 | 1.000 | 1.000 |
| slice + guard-aware, comments kept (3 fresh repeats) | same 24 sample | 12/12/12 | 0/1/0 | 0/0/0 | 12/11/12 | mean F1 0.987 | | |
| slice + guard-aware, comments stripped (3 fresh repeats, same batch) | same 24 sample | 12/12/12 | 1/2/1 | 0/0/0 | 11/10/11 | mean F1 0.948 | | |
| one-round judge (no ask-back), high | 72 variants, 66 inventory candidates | 46 | 1 | 8 | 17 | 0.979 | 0.852 | 0.911 |
| two-round judge, high | 72 variants (main table) | 50 | 1 | 4 | 17 | 0.980 | 0.926 | 0.952 |
| plain-regex generator (arm E) | 72 variants, regex in span | 52 | 12 | 2 | 6 | 0.812 | 0.963 | 0.881 |

Context ablation: all four fixed CVE revisions return `needs_dynamic_test`
without the attached guard/import code; with context 3/4 are called safe and
mcp-atlassian is `vulnerable` (the B14 residual).

Sample note: the stored `keep-comments-results.json` used the earlier
deterministic 24-case sample (`js-017`/`py-017`); `keep-comments-repeats.json`
uses the current deterministic sample (`js-016`/`py-016`); the matched
comment-stripped repeats (`keep-comments-stripped-repeats.json`) use the same
current sample and batch. The paper's fresh comment-kept vs comment-stripped
comparison uses these same-sample, same-batch arms.

## Cost of the runs

| run | live calls | reasoning tokens | seconds |
|---|---|---|---|
| whole-file sample 24 | 24 | 40,575 | 198.7 |
| whole-file full 66 (64-call live run) | 64 | 106,597 | 513.8 |
| keep-comments 24 | 24 | 152,292 | 856.3 |
| keep-comments repeats 3x24 | 72 | 434,401 | 1,905.7 |
| keep-comments stripped repeats 3x24 | 72 | 489,656 | 2,560.3 |
| rounds-1 ablation | 0 (66 cache hits) | 511,544 cached | 0 |
| context ablation | 2 | 37,734 | — |

## Reading the result honestly

- The upstream rule pack is a real external baseline: its controls fire, and it
  reaches 0.481 recall. The custom rules are better tuned to the lab (0.818 /
  1.000), not the state of the art.
- The whole-file single-shot generic prompt matches or beats the sliced
  guard-aware judge on the lab subsets: 54/0/0/12 vs 50/1/4/11 on the 66
  inventory-covered variants, and 12/0/0/12 vs 12/1/0/11 on the paired 24
  sample. The earlier 64-row table dropped `py-004`/`js-004` through
  single-owner shared-helper attribution; the corrected E1/E2 analysis is in
  `analysis/`. It is also much cheaper in reasoning tokens. The paper must not
  claim that AST slicing or the guard-aware schema raises lab accuracy.
- What the orchestration does show: ask-back recovers 4 TP over one round at the
  same FP (46 to 50); context flips fixed-CVE judgement from 0/4 safe to 3/4;
  and the comments-kept arm becomes perfect on the sample while costing 3.8x
  more reasoning tokens, which is a leakage signal (the lab comments name the
  guard).
- Arm E's plain regexes are not CVE-specific: 0.963 recall on the lab, missing
  only `py-018` and `js-018`, with 12 FP variants.
- CodeQL was dropped from the plan by project decision: the brief says
  "Semgrep/CodeQL", PHP is not a CodeQL-supported language, and the external
  baseline slot is filled by the upstream Semgrep rules and the whole-file LLM.
  State this as a limitation, not as a clean comparison.
