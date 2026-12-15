# Reviewer 1: baselines and the "heavily orchestrated" question

This is a mock review of the evaluation as it stands, followed by the concrete
baseline plan. It is separate from the course checklist: T09 is complete, but a
top-venue reviewer would still reject the current evaluation on baselines.

## Verdict as Reviewer 1

**Major revision (weak reject for a top-tier security/SE venue).** The
benchmark, execution oracle, guard-aware framing and audits are real
contributions. The evaluation does not yet support the detector claim, because
it compares the method only against its own tiers.

## What is already a baseline

| baseline / ablation | where | what it measures |
|---|---|---|
| Semgrep sink inventory | `rules/semgrep/*-inventory.yaml` | rule sees a sink; P 0.818 / R 1.000 on the 72 lab |
| Semgrep taint, no sanitizers | `*-taint-nosan.yaml` | input reaches sink; P 0.839 / R 0.870 |
| Semgrep taint, naive sanitizers | `*-taint-naive.yaml` | same numbers; the obvious sanitizers change nothing |
| LLM judge over inventory, `off` / `high` | `results/judge/*.json` | guard judgement at two thinking budgets |
| cascade `off` / `high`, judge-decided | report | judge plus prober for declined cells |
| thinking-budget ablation | report cost table | `off` vs `high` |
| arm D / arm E on four CVE files | `corpus/realworld/cve2026/` | candidate generator replacement |

These are **ablations of our own pipeline**, not external baselines. The table
calls one arm `llm_only`, which is misleading: the candidate set still comes
from Semgrep (`ssrefuse/cli.py:291-304`). On the CVE tier base Semgrep is 0/5,
so the label overstates independence.

## What a reviewer will say is missing

1. **No external tool baseline.** CodeQL is named in the brief
   ("Semgrep/CodeQL"), and IRIS/Artemis use CodeQL or an independent taint
   engine; our paper does not run CodeQL or any published SSRF tool on the
   corpus. Semgrep registry rules (`p/ssrf` or the official security rules)
   would also be a fair external rule baseline, distinct from our hand-written
   rules. PHP is not a CodeQL-supported language, so CodeQL can only cover the
   28 Python + 28 JavaScript variants; that partial coverage must be stated,
   not hidden.
2. **No published or commercial SAST baseline.** SSRFuzz and Artemis are PHP
   systems; SSRFSeek uses an LLM plus a code property graph on six PHP apps; a
   commercial scanner or a SAST such as Joern/SonarQube would test whether the
   lab is only easy for our rules. If an artifact is unavailable, the paper
   must say so and still report the strongest runnable baseline.
3. **No "orchestration-heavy" baseline.** There is no external heavily
   orchestrated system in the repository. Our pipeline is the heavily
   orchestrated one: comment stripping, AST slice, module constants, guard-aware
   schema, ask-back up to two rounds, import context, prober cascade, LLM
   locator fallback. The closest external orchestrated systems in the
   literature are IRIS (LLM specification inference + CodeQL + triage),
   Artemis (static taint + LLM), SSRFSeek (CoT + CPG + LLM) and KNighter
   (LLM-synthesized checkers). None is wired to this corpus. A reviewer will
   ask for either a run of one of them or a controlled whole-file / agentic
   baseline built from the same model.
4. **No component ablation for the orchestration.** Only the thinking budget is
   ablated. There is no measured arm for:
   - whole file vs slice;
   - comments kept vs stripped (the CLI has `--keep-comments`; the slicing test
     proves stripping works, but no LLM score was measured with comments kept);
   - one round vs two rounds (only 6 of 66 high-arm judgements used two rounds;
     the effect of the ask-back loop on the other 60 is unmeasured);
   - guard-aware prompt schema vs a generic "is this SSRF?" prompt;
   - context attached vs no context (patch-diff used guard context; its effect
     is not isolated);
   - cascade vs judge-only (reported, but the cost of the prober is not in the
     cost table).
5. **The cascade uses the oracle.** The prober both defines the labels and
   settles `needs_dynamic_test` cells. The judge-decided split is the right
   response and is already printed, but the headline 0.980/1.000 cascade is
   close to the oracle. Report the abstention rate, the prober cost per cell,
   and a cascade row where dynamic confirmation is simulated by a cheaper
   non-oracle check or is charged separately.
6. **Candidate-generation generality is only four files.** Arm D/E are strong
   evidence that the judge transfers, but both were run on four CVE files, and
   the arm E regexes were written after the sink shapes were known. The
   72-variant lab has not been run with a non-Semgrep generator.
7. **Statistical strength.** One model, one main run, 1/4 repeat flip, two
   repeats per case, one perturbation kind. No confidence intervals, no second
   model, no human triage sample.
8. **External validity.** The lab is synthetic (72 variants). SSRFuzz reports 27
   real apps and 28 vulnerabilities; Artemis 250 apps and 106 SSRF; Gleipner is
   synthetic but has a systematic challenge matrix. We have Juice Shop and four
   CVE files; that is a field tier, not a scale comparison.

## Is our method "heavily orchestrated"? Yes

It is a fixed, multi-stage pipeline with several hand-tuned components. That is
not a flaw by itself, but the paper currently cannot attribute the
`inventory 0.818 -> judge 0.980` gain to guard-aware prompting, slicing,
ask-back, thinking budget or the prober. A reviewer will read the pipeline as
"many custom parts; the benefit of each is unproven". The rebuttal is not
"our system is orchestrated"; it is an ablation table that shows what each part
adds and what it costs.

## Baseline plan (priority order)

**P0 — run before submitting the paper**

1. **CodeQL baseline.** Install a pinned CodeQL CLI, use the standard
   Python/JavaScript security query pack and its request-forgery query, run on
   the 28 Python + 28 JavaScript variants. Report PHP as unsupported by CodeQL,
   not as a miss. Keep the generated SARIF and the query pack version.
2. **Semgrep registry baseline.** Run the official Semgrep registry SSRF rules
   (no project rules) on all 72 variants with the same positive controls.
   This separates "Semgrep is weak" from "our custom rules are the baseline".
3. **Whole-file single-shot LLM baseline.** Same model, same temperature,
   same comments stripped, but no slice, no ask-back, no guard schema, no
   prober. This is the orchestration-free baseline. Score it on the 72
   variants; it is the arm that answers "is the gain from the model or from the
   pipeline?"
4. **Orchestration ablations.** Cheap first: `--keep-comments` on the 72 (or a
   stratified 24) and `--rounds 1` on the judged candidates; a generic prompt
   arm on the same candidates; a slice-depth 0 / whole-file arm where the
   prompt fits. Release the prompt-text diff between guard-aware and generic.
5. **Cost and abstention table.** Add prober calls/time per variant, judge
   tokens per variant, and the percentage of `needs_dynamic_test` cells. State
   that the prober is both oracle and dynamic resolver; do not report dollars
   without a dated price source.

**P1 — strong revision**

6. Run arm D and arm E on the 72-variant lab (non-Semgrep candidate generation)
   and report whether the judge transfers to the lab.
7. Human adjudication on a stratified sample (for example 20 variants, 10
   vulnerable / 10 safe) as an upper-bound baseline, with agreement rate.
8. Repeat the 72-variant run at least three times or on a larger sample; report
   the flip rate and a confidence interval. Add a second model if budget allows.
9. Try one published SSRF artifact (Artemis or SSRFSeek) on its supported
   language; if it cannot be built, record the blocker and the artifact URL.

**P2 — presentation**

10. Rename `llm_only` to `judge_over_inventory` in the paper table.
11. Add a baseline matrix table: tool, language coverage, oracle, precision,
    recall, cost, artifact availability.
12. Put the baseline gap in Threats to Validity, not in a footnote.

## Status after the P0 round (2026-12-15)

CodeQL was dropped by project decision: the brief says "Semgrep/CodeQL" and
PHP is not a CodeQL-supported language. The dependency gap is handled with
upstream Semgrep rules and a whole-file LLM baseline, and the absence of CodeQL
is recorded as a limitation.

Measured results (full detail in `corpus/baselines/README.md`):

| baseline / ablation | result |
|---|---|
| upstream Semgrep SSRF rules | P 0.867 / R 0.481 / F1 0.619, 45 findings, controls fire |
| whole-file generic single-shot LLM | 52/0/0/12 on 64 inventory-covered variants; 12/0/0/12 on paired 24 sample |
| slice + guard-aware high, same subsets | 49/1/3/11 (64) and 12/1/0/11 (24) |
| comments kept | 12/0/0/12 on 24 sample, 152,292 reasoning tokens, 856s |
| one-round vs two-round judge | 46/1/8/17 vs 50/1/4/17 on 72 variants |
| context attached vs none (fixed CVEs) | 3/4 safe + mcp vulnerable vs 0/4 safe (all `needs_dynamic_test`) |
| plain-regex generator on lab | P 0.812 / R 0.963 / F1 0.881, misses `py-018`, `js-018` |
| prober cost and abstention | 7,806 outcomes, 105.5s; high arm abstains on 3/66 cells |

What this changes in the review verdict:

- The external-baseline gap is materially smaller: there is an off-the-shelf
  rule baseline, a whole-file model baseline, round/comments/context ablations,
  and a non-Semgrep candidate generator on the lab.
- The reviewer's strongest remaining objection is now **the opposite of a weak
  baseline**: the whole-file single-shot baseline matches or beats the
  orchestrated pipeline on the lab. The paper must reposition itself as a
  benchmark + execution oracle + audit, with the judge as a reference detector,
  rather than claim orchestration superiority. The positive orchestration
  results are local: ask-back recovers 4 TP, import context flips fixed-CVE
  decisions, and comments-kept shows the leakage risk.
- Remaining gaps that cannot be closed with local resources: human triage,
  a second model, a full 72 x 3 repeatability study, a published-tool run, and
  full dynamic builds of Firecrawl/Next.js. They stay in Threats to Validity.

## Short author response to the baseline objection

> We ran the external baselines and the orchestration ablations. Upstream
> Semgrep SSRF rules reach 0.867 precision / 0.481 recall; the whole-file
> single-shot generic LLM reaches 1.000 on the paired 24 sample and 52/0/0/12
> on the 64 inventory-covered variants, matching or beating the sliced
> guard-aware arm (12/1/0/11 and 49/1/3/11). We therefore do not claim
> orchestration superiority on the lab. We reposition the contribution as the
> benchmark, execution oracle and audit, with the judge as a reference
> detector. The measured orchestration effects are local: ask-back recovers 4 TP
> over one round at the same FP, import context flips fixed-CVE judgement from
> 0/4 safe to 3/4, and keeping comments makes the sample perfect only by
> exposing annotation leakage. CodeQL is omitted because PHP is unsupported and
> the brief says Semgrep/CodeQL; the absence, second model and human study stay
> in Threats to Validity.
