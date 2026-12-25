# Benchmark audit: duplication, leakage, and judge stability

> Archival working notes from an earlier revision; current results and scope limits are in paper/main.pdf and docs/SECDEV-2027-COMPLIANCE.md.


This note records the three audits a reader should not have to trust: whether
the 72 variants are independent, whether the source comments leak the labels,
and whether a judge answer survives a repeat or a semantics-preserving edit.
The generated tables live in `docs/FINAL-REPORT.md`; the raw audit files are
`results/leakage.json` and `corpus/robustness/results.json`.

The design follows two published warnings. PrimeVul showed that duplication and
label noise can take a reported F1 from 68 to 3; SecLLMHolmes showed 26% and 17%
answer flips when functions or library calls are renamed. A benchmark that
reports one number from one run has not answered either.

## Corpus duplication and annotation leakage

Command: `./docker/run.sh leakage` (no network, same container as the bench).

Method: each variant's marked span is stripped of comments and docstrings, then
tokenised. Two fingerprints are compared: an exact token sequence, and a
5-shingle over a structure stream that keeps control flow and operators and
replaces identifiers, numbers and strings with placeholders. The structure
stream catches renamed copies; the exact stream catches literal copies. Only
same-language pairs are compared.

| metric | value |
|---|---|
| variants | 72 |
| exact duplicate groups | 0 |
| near-duplicate pairs at 0.80 | 5 |
| same-behaviour duplicates (same guard, flow, sink and label) | 0 |
| distinct structural variants | 67 |
| distinct behavioural variants | 72 |
| cross-label near pairs | 1 |
| comments/docstrings naming the label, guard or family | 43 |

The five near pairs are scaffolding reuse, not accidents:

- `py-007 ~ py-017`: same `G2_denylist_host` guard, `requests.get` vs `httpx.get`.
  The client difference is the point of B27; this is a deliberate pair.
- `php-001 ~ php-011`, `php-009 ~ php-013`, `py-008 ~ py-010`: different guards
  share the app's helpers and call shape.
- `js-013 ~ js-016`: safe `G6` route vs vulnerable `G9` route on the same
  Express-shaped scaffold. This is the only cross-label pair; the guards and
  labels differ while the sink and flow are shared, so it is not duplicated
  evidence.

The 43 annotation leaks are comments such as "the allowlist is correct about
the first request" or "no validation at all". The LLM slicer strips comments and
docstrings before the prompt, and `tests/test_slicing.py` pins that behaviour,
so these do not inflate the LLM arm. They would inflate a detector that reads
raw source, and the report says so. There is no train/test split to report: the
lab is synthetic, and the CVE-2026 tier is a separate post-cutoff set.

## Judge repeatability and perturbation

Command: `python corpus/robustness/run.py` (host, key in `.env`, cache disabled).

Four cases across the three languages and both labels: `py-013` (vulnerable,
G7), `py-014` (safe, G8), `js-013` (safe, G6), `php-013` (vulnerable, G11). Each
case gets two fresh calls on the original source and one call on a copy with a
dead assignment inserted immediately before the sink. The assignment is
language-appropriate (`_ssrefuse_noop = 0`, `const ...`, `$... = 0`) and keeps
the indentation, so the program is unchanged. A changed verdict cannot be
blamed on the edit breaking the code.

| case | label | stored | repeat 1 | repeat 2 | perturbed |
|---|---|---|---|---|---|
| py-013 | vulnerable | vulnerable | vulnerable | vulnerable | vulnerable |
| py-014 | safe | safe | safe | **needs_dynamic_test** | safe |
| js-013 | safe | safe | safe | safe | safe |
| php-013 | vulnerable | vulnerable | vulnerable | vulnerable | vulnerable |

- **Repeat flips: 1/4.** `py-014` returned `safe` (confidence 0.90) on one call
  and `needs_dynamic_test` (confidence 0.62) on the next, at temperature 0 with
  the cache disabled. Both runs still said the guard constrains the fetched
  value (`same_value: true`); only the verdict moved. This four-case audit is
  superseded as a stability estimate by the E4 study: three fresh cache-disabled
  repeats of whole-file and guard-aware LLM methods on the 66 paired variants
  (`analysis/repeatability/`), with per-repeat F1, verdict flip rates, exact
  McNemar tests, paired bootstrap CIs and abstention sensitivity. The
  perturbation check remains the 4-case dead-statement result below.
- **Perturbation flips: 0/4.** The dead statement did not change any verdict.
- **Stored matches: 3/4.** The stored high-arm answer for `py-014` is one of the
  two repeat outcomes, which is exactly why a stored answer is not a
  distribution.

This four-case overlap is retained as a perturbation check; the three-repeat
E4 study in `analysis/repeatability/statistics.md` supplies per-repeat F1,
verdict flip rates (whole-file 3/66, guard-aware 4/66), exact McNemar p-values
and paired bootstrap CIs on the 66 paired variants. The tables remain the
measured runs, and the stored cached high-arm numbers must not be presented as
if the model were deterministic. The remaining perturbation limitation is one
semantics-preserving edit kind rather than a claim of invariance.

## Cost accounting

The existing cost table already reports tokens and wall time per arm:

| arm | calls | tokens in | tokens out | reasoning tokens | seconds |
|---|---|---|---|---|---|
| high | 39 | 118,785 | 348,168 | 529,676 | 1,796 |
| off (cache-warm) | 0 | - | - | - | - |

No dollar figure is printed because the repository has no verified price for
the provider at this version, and `n/a` is not zero. The audit adds the
robustness cost above. The research note in `docs/paper-research.md` found that
only KNighter and CyberGym report dollars; SSReFuse should add a price table
only when the price is sourced and dated, not guessed.

## Threats to validity

- **Synthetic lab.** The 72 variants are written against a guard taxonomy, not
  sampled from production. The audit measures independence inside that design,
  not prevalence in the wild.
- **One model, one transport.** DeepSeek V4.1 Flash over chat-completions. No
  second model and no confidence interval; the repeat flip is evidence that one
  run is not enough, not an estimate of the flip rate.
- **Small robustness sample.** Four cases, two repeats, one perturbation kind.
  Stable does not mean invariant; the dead-statement edit is the weakest edit
  that still changes the prompt.
- **Labels are claims.** The prober settles them for the lab, but the LLM audit
  compares to a stored judgement, not to an independent human label.
- **Field tier is separate.** Juice Shop and the CVE-2026 set are evidence of
  real-world behavior, not members of the scored table, and are not included in
  the duplication counts.

## What changes in the write-up

1. Report the audit numbers next to the scored table, not in an appendix only.
2. Call the high-arm numbers one run, and cite the measured repeat flip.
3. Keep the perturbation result as a lower bound and say which edit it used.
4. Treat `docs/waf-ssrf-variants.md` as a separate unscored extension; do not
   add its routes to the 72-variant table without re-baselining.
