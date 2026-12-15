# Reviewer 1, RQ1: does the framework run without Semgrep?

This note is written as the author response to the hardest version of the
question, not as a defence of the current wiring.

## The question

> RQ1: if Semgrep is removed, does the framework still run? And if the pipeline
> depends on Semgrep, is the contribution not just a wrapper around a
> third-party tool?

## Short answer

Two different systems are being confused, and the paper must separate them:

1. **The measurement framework** — the hermetic lab, the prober, the labels,
   the bypass matrix, the guard evaluation — does not invoke Semgrep and runs
   without it. `ssrefuse probe` produces the dynamic ground truth; `report`
   renders the measured matrix even when no static run exists.
2. **The detection pipeline as currently wired** — the LLM arm is a judge over
   candidates produced by Semgrep. It does **not** run end-to-end without
   Semgrep: `ssrefuse judge` refuses when `results/static-runs.json` is absent
   (`ssrefuse/cli.py:291-304`), and the Semgrep binary is a hard requirement
   (`ssrefuse/detectors/semgrep_runner.py:76-83`). The strategy named
   `llm_only` means "no rule vote at decision time", not "no Semgrep in the
   pipeline"; its description says it is "over the inventory candidates"
   (`ssrefuse/detectors/fuse.py:9,103-104`).

So the honest answer is: **the benchmark runs without Semgrep; the current
end-to-end detector does not.** Semgrep is a third-party dependency, and the
paper should say so rather than let the `llm_only` label imply otherwise.

## Evidence

| claim | evidence |
|---|---|
| the prober does not use Semgrep | `ssrefuse/harness/probe.py` imports no detector; `cmd_probe` only loads the corpus and starts labs |
| the report can render without static results | `ssrefuse/cli.py:468-500` has an explicit "static detectors not run" branch |
| the judge cannot start without a static run | `ssrefuse/cli.py:291-304` returns early if `results/static-runs.json` is missing |
| Semgrep is a hard binary dependency for the static tiers | `ssrefuse/detectors/semgrep_runner.py:76-83` raises with an install instruction when it is absent |
| `llm_only` is not Semgrep-free | `ssrefuse/detectors/fuse.py:103-104`: the judge is scored over the inventory candidate set |
| on the lab, Semgrep inventory recall is 1.0 | `README.md` current numbers: 54/54 vulnerable variants flagged by inventory |
| on the real-world CVE set, base Semgrep recall is 0/5 | `corpus/realworld/cve2026/results.md`: five fetched sink shapes missed; the LLM was never given those locations |
| when given the CVE sink line, the judge can reason about it | `corpus/realworld/cve2026/patch-diff-results.json`: 4/4 vulnerable revisions flagged and 3/4 fixed revisions called safe |

The last two rows are the important pair. The judge is not the bottleneck on
the real-world set; **candidate generation is**. With base Semgrep, the LLM
never sees `_session.get`, `fetch_token`, `page.goto` or the Next.js proxy hop.
A separate sink-extension rule file finds all eight sink rows, but that is a
new rule set, not the LLM discovering them. On the 72-variant lab the
inventory's recall is perfect, so the LLM's recall is not capped there — which
is exactly why the lab alone cannot answer RQ1.

## Is a Semgrep dependency a novelty problem?

Not automatically. Top-venue systems build on a parser/backend and contribute
the layer above it:

- IRIS compiles LLM-inferred taint specifications into **CodeQL** queries and
  contributes the specification inference and triage, not a new CodeQL.
- Artemis builds on static taint analysis and adds path sensitivity and
  LLM-assisted pruning.
- KNighter uses an LLM to synthesize checkers, then runs them as a static
  analyzer.

A reviewer is right to reject "we use Semgrep" as a contribution. The
contribution that survives is:

1. the guard-aware judgement: does the validated value equal the fetched value,
   and does the guard survive redirects, a second resolution, address spelling,
   authority confusion and decoding?
2. the execution oracle that settles the cases the judge declines;
3. the benchmark that separates candidate generation, judgement and dynamic
   confirmation, and measures each.

Semgrep is one instantiation of step 0. The paper must not claim otherwise.

## The experiment that answers RQ1

The current artifact cannot answer "does it run without Semgrep" because there
is no CLI path for a non-Semgrep candidate set. The direct experiment is a
candidate-generator ablation:

| arm | candidate source | question it answers |
|---|---|---|
| A | none (prober only) | what the execution oracle measures on its own |
| B | Semgrep inventory/taint | what the rules measure on their own |
| C | Semgrep candidates + judge | the current end-to-end result |
| D | oracle sink locations (hand list) | upper bound on the judge with perfect recall |
| E | a non-Semgrep generator (regex/AST or another engine) | whether the judge transfers when the backend changes |

Metrics: candidate recall (does the generator surface the sink?), end-to-end
recall, precision/FDR, judge cost, and the delta C−D and E−C. On the lab, D
should be close to C for vulnerable recall because B is already 54/54. On the
CVE-2026 set, D should be far above C because B is 0/5. That contrast is the
answer: the framework is not Semgrep-free, but the judge is not the reason the
real-world recall is zero.

A cheap first step is possible without a new detector: build the oracle list
from the five CVE sink lines already identified in `results.md` and run the
judge at those lines. `patch_diff-results.json` already does this for four
pairs; an oracle arm would report it as a candidate-recall experiment rather
than a patch-differential one.

## What changes in the write-up

- Rename or footnote `llm_only` as **`llm_over_inventory`**: no rule vote at
  decision time, but the candidate set is still Semgrep's.
- Add a "Dependencies" row to the threats table: Semgrep 1.181.0, pinned; the
  prober and labels do not depend on it; the LLM arm does.
- Report the lab/CVE asymmetry explicitly. Do not generalize the lab's 1.0
  inventory recall to real code.
- Present Semgrep as a replaceable candidate generator behind an interface,
  and list the candidate-generator ablation as future work until it is run.
- If the paper claims "LLM-assisted SSRF detection", define the assistance as
  judgement over candidates, not candidate discovery.

## Short author response

> The benchmark and the execution oracle run without Semgrep. The current
> end-to-end detector does not: the LLM judges Semgrep candidates, and we now
> label that arm accordingly. The dependency is deliberate and pinned, not
> hidden. Our contribution is the guard-aware judgement and the execution
> oracle, not the parser; the paper reports the candidate-generator bottleneck
> directly, including the 0/5 base recall on the CVE-2026 extension and the 8/8
> sink recall of the separate extension rules. A candidate-generator ablation
> (oracle and non-Semgrep) is the experiment that would settle the remaining
> generality question, and we have not run it yet.
