# E1 — Benchmark integrity report

- generated (UTC): 2026-12-17T14:40:41Z
- corpus: 72 variants; vulnerable=54; safe=18
- validation: ok (72 declared, 74 markers)

## Validation output

```
corpus: 72 variants declared, 74 source markers found
  no mismatches
```

## Shared-helper attribution

`Corpus.attribute_all` maps a finding inside a shared helper to every
variant that declares that helper. The earlier whole-file baseline used
single-owner `Corpus.attribute`, which dropped variants whose only
candidate was a shared helper line.

- inventory candidates map to 66 unique variants with `attribute_all` vs 64 with single-owner `attribute`
- variants recovered by multi-owner attribution: js-004, py-004
- shared-helper candidate locations mapping to more than one variant: 2
  - `app.py:102` -> py-003, py-004
  - `app.js:255` -> js-003, js-004

## Label check against the prober

- labels checked: 72
- mismatches: 0

## Status counts and coverage (72 variants)

| method | vuln | safe | abstain | no_candidate | prober_resolved | parse_error | covered | definite | candidate_cov | decisive_cov | abstention_rate |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Always-positive | 72 | 0 | 0 | 0 | 0 | 0 | 72 | 72 | 1.000 | 1.000 | 0.000 |
| Semgrep upstream | 30 | 42 | 0 | 0 | 0 | 0 | 72 | 72 | 1.000 | 1.000 | 0.000 |
| Custom static inventory | 66 | 6 | 0 | 0 | 0 | 0 | 72 | 72 | 1.000 | 1.000 | 0.000 |
| Custom taint analysis | 56 | 16 | 0 | 0 | 0 | 0 | 72 | 72 | 1.000 | 1.000 | 0.000 |
| Whole-file generic LLM | 54 | 12 | 0 | 6 | 0 | 0 | 66 | 66 | 0.917 | 0.917 | 0.000 |
| LLM one-round | 47 | 11 | 8 | 6 | 0 | 0 | 66 | 58 | 0.917 | 0.806 | 0.121 |
| LLM guard-aware | 51 | 11 | 4 | 6 | 0 | 0 | 66 | 62 | 0.917 | 0.861 | 0.061 |
| Full cascade | 51 | 11 | 0 | 6 | 4 | 0 | 66 | 62 | 0.917 | 0.861 | 0.061 |

## Denominator notes

- inventory-proposed variants: 66 (54 vulnerable / 12 safe)
- common covered set for the candidate-based LLM methods: 66
- common definite set for guard-aware LLM: 62
- the earlier 64-row comparison was an artifact of dropping the two
  shared-helper variants (`py-004`, `js-004`) and six inventory-uncovered
  safe variants from the denominator; E2 recomputes on 72 / 66 / 62.

## Artifacts written

- `analysis/data/cases.csv`
- `analysis/data/labels.csv`
- `analysis/data/provenance.csv`
- `analysis/results/predictions.csv`
- `analysis/results/exclusions.csv`
- `analysis/results/e1_report.md`
