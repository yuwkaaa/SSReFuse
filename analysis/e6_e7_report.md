# E6 cost-effectiveness and E7 leakage/robustness summary

This note closes the P1 reporting items using measurements already saved in
the repository. No number below is extrapolated or converted to a dollar price:
the repository has no dated, verified provider price, so `n/a` is not treated
as zero.

## E6: measured cost and effectiveness

The full machine-readable table is `analysis/costs.csv` (16 rows); E4's
per-repeat costs are in `analysis/repeatability/costs.csv` and
`analysis/repeatability_d2/costs.csv`; E3's are in
`analysis/heldout/d2_costs.csv`; and Figure 3 is
`figures/fig3_cost_effectiveness.pdf` (data in `figures/data/`).

### Same-dataset, cache-off runs

On D2 (36 cases, 24 vulnerable / 12 safe), all LLM costs below are fresh
cache-disabled runs from the same benchmark:

| method | calls | reasoning tokens | tokens in | tokens out | seconds | end-to-end F1 |
|---|---:|---:|---:|---:|---:|---:|
| always-positive | 0 | 0 | 0 | 0 | 0 | 0.800 |
| upstream Semgrep rules | 0 (rules) | 0 | 0 | 0 | not timed | 0.585 |
| custom inventory (Semgrep) | 0 | 0 | 0 | 0 | 4.64 | 0.800 |
| custom taint (Semgrep) | 0 | 0 | 0 | 0 | 5.60 | 0.778 |
| whole-file generic LLM | 36 | 23,309 | not in cost block | not in cost block | 157.5 | 1.000 |
| guard-aware LLM | 39 | 229,395 | 111,568 | 250,950 | 1,050.5 | 0.933 |
| full cascade (uses guard-aware judge) | same judge + probe | 229,395 | 111,568 | 250,950 | 1,050.5 + probe | 1.000 |
| dynamic probe (ground truth) | 0 | 0 | 0 | 0 | 66.9 | — |

On D1's corrected 66-variant paired set, the E4 repeats are also cache-off and
same-dataset (three independent repeats per method):

| method | repeats | calls | tokens in | tokens out | reasoning tokens | task seconds sum | mean F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| whole-file generic LLM | 3 | 198 | 1,220,472 | 313,344 | 269,360 | 1,438.6 | 0.994 |
| guard-aware LLM | 3 | 217 | 638,410 | 1,506,495 | 1,383,203 | 6,751.0 | 0.914 |

On D2, the three cache-disabled repeats total: whole-file 108 calls, 341,856
input, 114,938 output, 93,993 reasoning tokens, 750.8 s (mean F1 0.993);
guard-aware 116 calls, 331,941 input, 716,463 output, 652,014 reasoning tokens,
3,775.0 s (mean F1 0.941).

The 3-repeat E4 run used four workers and finished in 2,111.2 s wall-clock;
the per-run task-time sum is cumulative worker time, not wall-clock. The
stored E2 runs have mixed cache states (e.g. the high arm's 39 live calls and
cache-served answers, and the 24-case whole-file run's 24 live calls /
40,575 reasoning tokens / 198.7 s), so they are reported as stored-run costs
rather than pooled into a same-cache comparison. E3's D2 static scans took
4.64 s (inventory) and 5.60 s (taint); D1 static scans took 7.37 s and 7.04 s.

### Interpretation

Within each fresh same-dataset block, the whole-file generic baseline is both
cheaper and at least as effective as the guard-aware pipeline: on D2 repeat 1
it uses 36 calls / 23,309 reasoning tokens versus 39 calls / 229,395, while
reaching F1 1.000 vs 0.933 (three-repeat means 0.993 vs 0.941); on D1's three
repeats it has mean F1 0.994 vs 0.914 while
spending about one fifth of the reasoning tokens and one fifth of the
cumulative task time. The cascade buys recall/completeness on D2 through the
prober at no extra model-token cost beyond the judge, but its cost on cells the
judge declines should be counted together with the dynamic probe time (66.9 s
for the full D2 probe). Dollar costs remain unreported until a dated price
source is available.

## E7: leakage and robustness audit

Sources: `docs/BENCHMARK-AUDIT.md`, `corpus/baselines/README.md`,
`corpus/baselines/keep-comments-results.json`,
`corpus/robustness/results.json`, and `analysis/repeatability/`.

| audit / sensitivity check | result |
|---|---|
| exact duplicate groups in D1 | 0 |
| same-behaviour duplicate groups | 0 |
| near-duplicate structural pairs at 0.80 | 5 (scaffolding / same-guard-client pairs; 1 cross-label pair, different guards/labels, same sink and flow) |
| comments/docstrings naming a guard or label | 43 |
| prompt preprocessing | comments and docstrings stripped; a test derives the leakage check from lab prose |
| comments kept ablation (24-case sample, 3 fresh cache-disabled repeats per arm) | comment-kept 12/0/0/12, 12/1/0/11, 12/0/0/12 (mean F1 0.987; 147,502/141,969/144,930 reasoning tokens) versus same-batch comment-stripped 12/1/0/11, 12/2/0/10, 12/1/0/11 (mean F1 0.948; 153,674/169,353/166,629 tokens); 1 vs 4 false positives over 72 evaluations, ranges overlap, non-conclusive |
| dead-assignment perturbation (4 cases) | 0/4 verdict flips; 96,246 reasoning tokens for the 4-case audit |
| E4 fresh repeats (D1 paired 66, cache off) | whole-file verdict flips 3/66 (4.5%), guard-aware 4/66 (6.1%); flip rates by language and label in `analysis/repeatability/flip_rates.csv` |
| E3 D2 held-out set | new applications, new guard taxonomy H0-H9; files hashed before detectors; 0/36 label mismatches with the dynamic prober |

The comment-kept and same-batch comment-stripped arms differ by 1 vs 4 false
positives over 72 evaluations, with overlapping ranges; the difference is
small and non-conclusive, but stripping comments remains the methodologically
correct setting because the lab prose names guard behaviour. The perturbation check covers one
semantics-preserving edit on four cases; it does not cover every possible
source transformation. D2's independence is at the source-project and
guard-taxonomy level, not a claim of production distribution.
