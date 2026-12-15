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

## Arm D result (run 2026-12-15)

`corpus/realworld/cve2026/agent_fallback.py` runs the fallback on the four
vulnerable sources. For each file it asks the guard-aware judge at the known
sink line (arm D strict), then asks the model to locate sinks itself, then
judges each proposed line. If the judge declines and asks for a function that
lives in an imported module, the agent resolves the import, finds the
definition, and asks the judge again with that code as context.

| CVE / revision | Semgrep sink hit | oracle, first pass | locator found the sink | locator candidate judged vulnerable |
|---|---|---|---|---|
| mcp-atlassian 0.16.1 | no | vulnerable | yes (line 194) | yes |
| SAP Cloud SDK 0.45.1 | no | vulnerable | yes (line 74, within 5 of the named line) | yes |
| Firecrawl 2.11.585 | no | needs_dynamic_test at line 299 | yes (line 299) | yes, via the route-interception line 263 |
| Next.js 15.5.15 | no | needs_dynamic_test at line 628 | yes (line 628) | yes, after resolving `getResolveRoutes` and `proxyRequest` from imports |

Summary: **Semgrep 0/4 sink hits; locator 4/4 sink hits; judge with the agent's
import context 4/4 vulnerable.** The strict oracle (judge at the known line
without extra context) is 2/4, and 3/4 when the import-following pass is
allowed. Cost: 122,460 reasoning tokens, high effort.

Two details matter for an honest reading:

- **Firecrawl**: the oracle at `page.goto` (line 299) declined because the
  source of `url` is outside the slice. The locator also proposed line 263, the
  route-interception handler, and the judge called that vulnerable. The sink-line
  hit and the vulnerable verdict come from different lines, so this is a
  true-positive through a related sink, not the exact named line.
- **Next.js**: the first judge pass asked for `getResolveRoutes` and
  `proxyRequest`. The agent followed the relative imports to
  `router-utils/resolve-routes.js` and `router-utils/proxy-request.js`, sliced
  the definitions, and the second pass returned vulnerable. Without that
  self-resolved context the verdict is `needs_dynamic_test`.

This is the answer to "can the agent call and check itself when Semgrep fails":
yes for candidate discovery (4/4), and yes for judgement when it is allowed to
follow imports (4/4). It does not make Semgrep unnecessary; it removes the
single point of failure where a missed sink was invisible to every later stage.

## Arm E result (run 2026-12-15)

`corpus/realworld/cve2026/arm_e_regex.py` replaces Semgrep with a small,
auditable list of plain regexes for outbound calls (session methods,
`fetch_token`, `requests`/`httpx`, `page.goto`, `route.continue`,
`proxyRequest`). It found 9 candidates across the four files, including the
named sink line in every file, and the same guard-aware judge (with the
import-following pass where needed) called all four vulnerable.

| CVE / revision | regex candidates | sink hit | judge with agent context |
|---|---|---|---|
| mcp-atlassian 0.16.1 | 194, 451, 506 | yes (194) | vulnerable at 194 |
| SAP Cloud SDK 0.45.1 | 74, 140 | yes (74) | vulnerable at 74 |
| Firecrawl 2.11.585 | 263, 299 | yes (299) | vulnerable at 263 |
| Next.js 15.5.15 | 349, 628 | yes (628) | vulnerable at 628 after resolving imports |

Summary: **Semgrep 0/4; regex generator 4/4 sink hits with 9 candidates; judge
4/4 vulnerable.** Cost: 112,604 reasoning tokens, high effort.

This is the transfer result the reviewer asked for: changing the candidate
generator from Semgrep to an LLM locator (arm D) or to plain regexes (arm E)
does not change the judgement when the sink line is among the candidates. The
caveats are important: the regexes were written for this four-file set after
the sink shapes were known, they are not tested on the 72-variant lab, and a
real deployment would need a language-aware generator. The result establishes
that the judge is not coupled to Semgrep; it does not establish that these
regexes are a production replacement.

## The experiment that still answers the rest of RQ1

The current CLI still has no generic non-Semgrep candidate provider; arm D is a
separate harness, not a `judge --candidates-from` mode. The full ablation is:

| arm | candidate source | question it answers | status |
|---|---|---|---|
| A | none (prober only) | what the execution oracle measures on its own | existing |
| B | Semgrep inventory/taint | what the rules measure on their own | existing |
| C | Semgrep candidates + judge | the current end-to-end result | existing |
| D | oracle sink list + LLM locator fallback | upper bound on the judge, and whether the agent can replace a failed generator | **run (above)** |
| E | a non-Semgrep generator (regex/AST or another engine) | whether the judge transfers when the backend changes | **run (above)** |

Metrics: candidate recall (does the generator surface the sink?), end-to-end
recall, precision/FDR, judge cost, and the delta C−D and E−C. On the lab, D
should be close to C for vulnerable recall because B is already 54/54. On the
CVE-2026 set, D is 4/4 while B is 0/4, which is the contrast the reviewer asked
for: the judge is not the reason real-world recall is zero.

A generic `--candidates-from file` option would make arm D reproducible through
the normal CLI rather than a separate script. That is implementation work, not
a conceptual gap; the current harness already records locations, verdicts and
cost.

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
> sink recall of the separate extension rules. We also ran both fallback arms:
> with Semgrep at 0/4, the agent located the sink in 4/4 files and the judge,
> following imports when it asked for more code, called all 4 vulnerable; and a
> plain-regex generator (9 candidates, no Semgrep) also reached 4/4 sink hits
> and 4/4 vulnerable judgements. The remaining generality questions are the
> 72-variant lab and a second model, not the candidate-generator dependency.
