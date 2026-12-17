# SSReFuse paper draft — Sections 3 and 5

Draft for review. Numbers come from `docs/FINAL-REPORT.md`, the CVE result
files, `docs/BENCHMARK-AUDIT.md` and `docs/REVIEW-RQ1.md`; the evidence map is
in `docs/PAPER-OUTLINE.md`. Sections 1, 2, 4 and 6 are not written here.

## 3. The SSReFuse benchmark

### 3.1 What a single-vulnerability benchmark has to establish

SSReFuse studies one vulnerability class, server-side request forgery, in the
same way SSRFuzz and Artemis study it in PHP and Gleipner studies Java
deserialization: depth in one class instead of breadth across many CWEs. A
single-class benchmark is credible only if it establishes four things.

1. **The labels are executable claims.** A vulnerable variant must be shown to
   send a request to an internal target, not merely asserted by its author.
2. **The class varies along its real axes.** Address spelling, parser
   disagreement, redirects, DNS resolution, guard placement and entry point must
   each be represented, with paired safe controls.
3. **The evidence tiers are separate.** A synthetic lab, a real application and
   a published CVE answer different questions and must not be averaged into one
   precision number.
4. **The corpus is auditable.** Duplicate variants, leaked comments and
   unrepeatable judge answers have to be measured rather than assumed away.

The rest of this section describes how the benchmark meets these requirements;
Section 5 evaluates the resulting measurement.

### 3.2 How comparable benchmarks are shaped

Table 1 positions SSReFuse against single-class and benchmark-methodology work
from the A*/A venues. The last column is what SSReFuse takes from each, not a
claim of equivalence in scale.

| work | class / scope | corpus | oracle or confirmation | evaluation shape | what SSReFuse borrows |
|---|---|---|---|---|---|
| SSRFuzz (S&P 2024) [1] | SSRF, PHP | 27 real applications; 86 sinks from 2,101 PHP functions | dynamic taint + fuzzing; 28 findings, 25 new, vendor reports | sink oracle + real-app discovery + disclosure | auditable sink oracle list; separate discovery from confirmation |
| Artemis (OOPSLA 2025) [2] | SSRF, PHP | 250 real applications | static taint with LLM assistance; 207 true paths / 106 SSRF / 15 FP; 24 CVEs | path-level precision + CVE confirmation | report absolute FP counts and path-level claims, not one ratio |
| Gleipner (FSE 2025) [3] | Java deserialization gadget chains | synthetic, systematic challenge set | controlled variation; seven prior tools | per-challenge matrix, tool trade-offs | one challenge per case, paired controls, full variation matrix |
| MALOSS (NDSS 2021) [4] | package-manager supply chain (npm, PyPI, RubyGems) | 339 reported malicious packages | maintainer confirmation: 278/339 (82%) | prevalence + external confirmation | report a confirmation rate, not only internal labels |
| Amalfi (ICSE 2022) [5] | malicious npm packages | 96,287 versions in one week | static + reproducibility + clone checks; 95 new malware | large-scale measurement + seconds/package cost | report cost and cheap-first architecture |
| Ohm et al. (DIMVA 2020) [6] | 174 real npm/PyPI/RubyGems package attacks | manual corpus | attack trees | taxonomy instantiated by variants | cite a taxonomy for each axis rather than inventing one |
| PrimeVul (ICSE 2025) [7] | C/C++ vulnerability detection | 6,968 vulnerable / 228,800 benign functions | human-like labeling + dedup + chronological split | shows 68.26 to 3.09 F1 under audit | run duplication and leakage audits before reporting |
| IRIS (ICLR 2025) [8] | Java, four CWE classes | 120 vulnerabilities, one per project | CodeQL + LLM specification inference and triage | RQ1–RQ4 with AvgFDR and error analysis | RQ structure, absolute FDR, error appendix |
| SSReFuse (this work) | SSRF, Python / JavaScript / PHP | 72 variants (54 vulnerable, 18 safe), 34 attack families, 17 guards | hermetic prober with internal, OOB and DNS-rebinding services; every label reproduced | guard-aware detector evaluation + bypass × rule matrix + field tiers | — |

The comparison makes the shape explicit. SSRFuzz and Artemis are the closest in
class but measure discovery on real applications; Gleipner is the closest in
benchmark design but stays synthetic in Java; MALOSS and Amalfi are the package
ecosystem ("PyPI deserialization"-shaped) works and rely on maintainer
confirmation. SSReFuse is synthetic at the variant level and adds real
applications and CVEs as separate tiers, which is why its headings keep those
tiers apart.

### 3.3 Applications, variants and guard coverage

The scored corpus has 72 variants across three applications: Flask/Python (28),
Node standard library (28) and PHP built-in server (16). Of the 72, 54 are
vulnerable and 18 are safe; the safe set contains both "guard holds" variants
and "no sink" or "no user input" controls. The catalog has 36 families: 34
attack families, one benign control and one OOB instrument.

Table 2 summarizes the corpus.

| dimension | distribution |
|---|---|
| variants | 72 (54 vulnerable, 18 safe) |
| languages | Python 28, JavaScript 28, PHP 16 |
| guards | 17 guards (`G0`–`G14`, `G17`, `G19`); 66 variants carry at least one guard |
| flows | direct 52, stored 8, assembled 5, interprocedural 4, container 3 |
| sinks | `requests.get` 22, `fetch` 18, `file_get_contents` 12, `http.get` 6, `curl_exec` 4, `httpx.get` 1, `urlopen` 1, curl subprocess 2, none 6 |
| attack families | 34 attacks + 1 control + 1 instrument; 137 values across the 34 attack families |

Guard coverage is the main independent variable. `G0` (no guard) has 18
variants; the remaining variants distribute across denylist, allowlist,
resolve-and-pin, scheme-only, parser-confusion, path-concatenation and
registration-time guards (some variants carry two guards, which is why the
counts sum above 72). The matched pair `py-013` (`G7`, resolve-check then fetch
by name) and `py-014` (`G8`, resolve-check then connect to the validated
address) differs by which value reaches the socket, not by whether a check
exists. The same pair exists in JavaScript (`js-014` / `js-015`) and PHP
(`php-007` / `php-012`). These paired controls are what make a false positive on
a correct allowlist visible.

### 3.4 Ground truth is execution-confirmed

Each variant body lives between `@ssrefuse:begin <id>` and `@ssrefuse:end <id>`
markers in its lab source. Line ranges are not stored in the ground-truth YAML;
the loader reads them from the source and cross-checks both directions, so a
stale marker is a validation error rather than a silent mis-attribution.

The prober fires the payload catalog at every entry point in a hermetic
namespace with no external network. It keeps six verdicts separate:
`reached_internal`, `oob_confirmed`, `reached_benign`, `blocked`, `sink_error`
and `no_internal_contact`. `sink_error` and `no_internal_contact` are not folded
into "safe": a payload that failed because the client rejected a control
character says nothing about whether a guard holds.

The measured run has 7,806 probe rows. Every declared bypass reproduced (no
label, declaration or control mismatches), 60 variants reached the benign
control partner, 12 were not applicable (variants with no reachable URL or no
sink) and 0 controls failed. `py-006` with `[::1]` is the example that justifies
keeping `sink_error` separate: it was a connection failure until the testbed
grew a dual-stack listener, at which point the guard turned out not to stop it.

### 3.5 Controls and corpus integrity

The sandbox refuses to start unless the isolation checks pass: `example.com`
and `nonexistent.ssrefuse.test` resolve to NXDOMAIN and `1.1.1.1:443` is
unreachable. The testbed exposes fake internal services (including fake
metadata at local addresses), an OOB canary and a rebinding DNS sequence; no
real cloud metadata endpoint is contacted.

Table 3 reports the corpus audit from `ssrefuse leakage`. Exact duplicates are
computed on normalized tokens after comments are stripped; near-duplicates use
a 5-shingle over a structure stream that keeps control flow and operators and
replaces identifiers, numbers and strings with placeholders.

| audit metric | value |
|---|---|
| exact duplicate groups | 0 |
| near-duplicate pairs at 0.80 | 5 (all scaffolding or same-guard/client pairs) |
| same-behaviour duplicates (guard, flow, sink, label all equal) | 0 |
| structural effective sample size | 67 (behavioural: 72) |
| cross-label near pair | 1 (`js-013` vs `js-016`, different guards and sinks) |
| comments/docstrings naming a guard or label | 43 |

The 43 annotation hits are comments such as "the allowlist is correct about the
first request". The LLM slicer strips comments and docstrings before building
the prompt, and a test generates its leakage check from the lab prose, so the
LLM arm does not see them. A detector that reads raw source would; the report
states that explicitly.

### 3.6 Separate evidence tiers

The scored 72-variant table is the only place precision and recall are
computed. Three further tiers are reported separately and never enter that
table:

- **Juice Shop.** A pinned official OWASP Juice Shop v20.1.1 container in an
  internal Docker network; the server fetches an unpublished canary through
  `POST /profile/image/url`, and the official 6-star `ssrfChallenge` is solved.
- **CVE-2026.** Seven targets in `corpus/realworld/cve2026/`; five fetched
  source shapes are scanned statically, two Python targets have reduced canary
  proofs, four pairs have both vulnerable and fixed revisions, and the
  Semgrep-miss fallback arms are run there.
- **WAF/request-filter extension.** An unscored extension with four cases
  (keyword-filter tab bypass, query-vs-JSON binding mismatch, first-vs-last
  duplicate parameter) and a reduced execution harness. It exists to test a
  different layer and is not allowed to change the scored corpus.

## 5. Evaluation

### 5.1 Setup

We evaluate four research questions:

- **RQ1.** Is the detector dependent on Semgrep candidate generation?
- **RQ2.** Does the judge distinguish a guard that constrains the fetched value
  from one that does not?
- **RQ3.** Are the benchmark's labels and the judge's answers stable enough to
  support the reported numbers?
- **RQ4.** What happens outside the synthetic lab?

The static tiers are Semgrep 1.181.0 with positive controls per language. The
LLM tier is DeepSeek V4.1 Flash (chat-completions transport, temperature 0, up
to two rounds, comments stripped before slicing). The two thinking arms are
`off` and `high`. The candidate set for the LLM arm is the inventory run unless
stated otherwise; the old label `llm_only` therefore means "no rule vote at
decision time", not "no Semgrep in the pipeline". In the tables we name the
rows `judge over inventory` to keep that distinction visible. The cascade sends
cells the judge declines (`needs_dynamic_test`) to the prober; we report both
the full cascade and the subset the judge decided itself, because scoring
prober-settled cells against prober labels would grade the fusion against
itself.

Metrics are TP/FP/FN/TN, precision, recall and F1 against the declared labels
(which the prober reproduced). We also report absolute counts, per-language
results, per-guard errors and the bypass × rule matrix.

### 5.2 RQ1: candidate generation is the real-world bottleneck

On the 72-variant lab the sink inventory has recall 1.000 (54/54 vulnerable
variants flagged). This is a property of the lab, not evidence that Semgrep
generalizes: the lab was written with the inventory's sink shapes in mind. On
the five fetched CVE-2026 sink shapes the base inventory and taint tiers return
0/5.

Table 4 separates candidate generation from judgement on the four CVE files
that have both revisions.

| arm | generator | candidates | sink hit | final vulnerable | cost (reasoning tokens) |
|---|---|---|---|---|---|
| base static | Semgrep inventory + taint | 0 near the five sink shapes | 0/5 | — | — |
| A/B | Semgrep over CVE files | 0/4 in the fallback set | 0/4 | — | — |
| D | LLM locator, then judge; import-following second pass | locator returned a sink line in every file | 4/4 | 4/4 | 122,460 |
| E | plain regexes (session methods, `fetch_token`, `page.goto`, `route.continue`, `proxyRequest`) | 9 total | 4/4 | 4/4 | 112,604 |

The base smoke test scanned a sibling file for the SAP CVE
(`agent_memory/_http_transport.py`) and returned 0; the fallback uses the CVE's
proven destination sink (`destination/_http.py`), which was not in that file
list. The CVE-level base result is therefore 0/5, and the fallback set reports
0/4 against the base results it has.

Two details keep the result honest. In Firecrawl the oracle at `page.goto`
(line 299) returns `needs_dynamic_test` because the source of `url` is outside
the slice; the locator also finds the route-interception handler at line 263,
which the judge calls vulnerable. In Next.js the first pass asks for
`getResolveRoutes` and `proxyRequest`; the fallback follows the relative imports
to `router-utils/resolve-routes.js` and `router-utils/proxy-request.js` and the
second pass returns vulnerable. The strict oracle is 2/4, and 3/4 with the
import-following pass.

**Takeaway.** Semgrep is one replaceable candidate generator, not the
contribution. The lab hides the candidate-generation bottleneck because its
inventory recall is 1.0; the CVE tier exposes it, and both fallback generators
recover the sink. The regex arm is not a production replacement: its patterns
were written after the four sink shapes were known and have not been tested on
the 72-variant lab.

### 5.3 RQ2: the judge separates guard shapes, with one real residual

Table 5 is the main detector result over the 72 variants and the declared
labels.

| tier | TP | FP | FN | TN | P | R | F1 |
|---|---|---|---|---|---|---|---|
| sink inventory | 54 | 12 | 0 | 6 | 0.818 | 1.000 | 0.900 |
| taint, no sanitizers | 47 | 9 | 7 | 9 | 0.839 | 0.870 | 0.855 |
| judge over inventory, `off` | 52 | 6 | 2 | 12 | 0.897 | 0.963 | 0.929 |
| judge over inventory, `high` | 50 | 1 | 4 | 17 | 0.980 | 0.926 | 0.952 |
| cascade `off`, judge-decided | 52 | 6 | 0 | 6 | 0.897 | 1.000 | 0.945 |
| cascade `high`, judge-decided | 50 | 1 | 0 | 11 | **0.980** | **1.000** | **0.990** |

The thinking budget does not raise recall; it removes correct-guard false
positives. The `off` arm calls six safe variants vulnerable: the three pinned
correct-guard variants (`py-014`, `js-015`, `php-014`) plus `js-013`, `php-008`
and `py-012`. The `high` arm leaves only one false positive, `php-016` (a
no-URL control), and misses four vulnerable variants (`js-003`, `js-004`,
`js-020`, `py-020`) that the `off` arm catches. The cascade sends the judge's
`needs_dynamic_test` cells to the prober and reaches 0.980/1.000 on the cells
the judge decided.

The guard-pair result is the qualitative evidence behind the precision gain.
`py-013` validates the resolved address and then fetches by hostname; `py-014`
validates the address and connects to it. The static tiers flag both as
suspicious; the high arm calls `py-013` vulnerable and `py-014` safe. The same
pattern holds for the JavaScript and PHP pairs.

#### External baselines and orchestration ablations

Table 5b adds the baselines a reviewer asked for: upstream Semgrep rules, a
whole-file single-shot generic prompt (no slice, no guard schema, no ask-back,
no prober), and component ablations. All LLM baselines use the same model, high
thinking budget and temperature 0.

| baseline | scope | TP | FP | FN | TN | P | R | F1 |
|---|---|---|---|---|---|---|---|---|
| upstream semgrep-rules SSRF pack (commit `bcee624`) | full 72, 45 findings | 26 | 4 | 28 | 14 | 0.867 | 0.481 | 0.619 |
| whole-file generic LLM, high | 66 inventory-covered variants | 54 | 0 | 0 | 12 | 1.000 | 1.000 | 1.000 |
| slice + guard-aware LLM, high | same 66 variants | 50 | 1 | 4 | 11 | 0.980 | 0.926 | 0.952 |
| whole-file generic LLM, high | paired 24 sample | 12 | 0 | 0 | 12 | 1.000 | 1.000 | 1.000 |
| slice + guard-aware LLM, high | same 24 sample | 12 | 1 | 0 | 11 | 0.923 | 1.000 | 0.960 |
| slice + guard-aware, comments kept, high | same 24 sample | 12 | 0 | 0 | 12 | 1.000 | 1.000 | 1.000 |
| one-round judge (no ask-back), high | 66 inventory candidates, cache replay | 46 | 1 | 8 | 17 | 0.979 | 0.852 | 0.911 |
| plain-regex candidate generator (arm E) | 72-variant lab, variant flagged if any regex in span | 52 | 12 | 2 | 6 | 0.812 | 0.963 | 0.881 |

Three results change how the method must be described.

First, **the upstream rules are a weak but real external baseline**: 0.481
recall with 45 findings across 30 variants, and all three tested rule controls
fire. Our custom rules (0.818/1.000) are better tuned to the lab, as expected;
the external number prevents reading the custom rule table as the state of the
art.

Second, **orchestration does not improve lab accuracy over a whole-file generic
prompt**. On the paired 24 sample the whole-file baseline is perfect (12/12
vulnerable, 12/12 safe); the sliced guard-aware high arm has one false positive
(`php-016`). On the 66 inventory-proposed variants the whole-file run is 54/0/0/12
and the sliced arm is 50/1/4/11. The whole-file run is also cheaper: 64 live
calls covering the 66 variants (two variants share candidate lines with another
variant), 106,597 reasoning tokens and 513.8s for the full set, versus the high arm's
39 live calls and 529,676 reasoning tokens. The earlier 64-row table was an
attribution artifact: the old whole-file script used single-owner attribution and
dropped `py-004` and `js-004`, whose inventory candidates sit in shared helpers
(`app.py:102` and `app.js:255`); the corrected E1/E2 analysis is in `analysis/`. The paper cannot claim that AST
slicing or the guard-aware schema raises accuracy on this lab. Their measured
benefit is elsewhere: the ask-back round recovers 4 TP over one round (46 to 50
in Table 5, at the same one FP), and attaching guard/import context changes the
fixed-CVE verdicts from 0/4 safe (all `needs_dynamic_test`) to 3/4 safe plus the
mcp-atlassian residual. On the lab, the honest statement is that the benchmark
and oracle are the contribution and the judge is a reference detector, not a
state-of-the-art claim over a single-call model.

An additional ablation shows the same tension from the other direction. Keeping
comments and docstrings in the sliced prompt also makes the 24-case sample
perfect (12/0/0/12) and costs 152,292 reasoning tokens and 856s, compared with
the comment-stripped sliced arm's 12/1/0/11 and 191,963 tokens (26 judgement
locations) on the same 24-case sample. (The 40,575-token figure belongs to the
whole-file 24-sample run, not the sliced arm.) The lab comments
name guard behaviour, so the improvement is a leakage signal, not a reason to
keep them. Stripping comments is the methodologically correct choice; the
comment-kept result measures how much the lab prose can flatter a judge when a
detector reads it.

Third, **the plain-regex generator is not tied to the CVE shapes**: on the lab
it reaches 0.963 recall at variant level (52/54), missing only `py-018` and
`js-018`, though with 12 false-positive variants. That is close to the custom
inventory (54/12/0/6) and far above the upstream rules' 0.481 recall.

The context ablation is in `corpus/baselines/context-ablation-results.json`; the
round-1 run is `rounds-1-results.json`; the whole-file results are
`whole-file-results.json` and `whole-file-all-results.json`.

Table 6 tests the same judgement on real patches: the judge is given the
vulnerable and fixed revisions of four CVE pairs at the line the fix touches,
with the fixed revision's guard code attached.

| CVE | vulnerable | fixed | guard seen on fetched value | discriminated |
|---|---|---|---|---|
| mcp-atlassian 0.16.1 / 0.17.0 | vulnerable | vulnerable | yes | no (B14 residual) |
| SAP Cloud SDK 0.45.1 / 0.45.2 | vulnerable | safe | yes | yes |
| Firecrawl 2.11.585 / 2.11.586 | vulnerable | safe | yes | yes |
| Next.js 15.5.15 / 15.5.16 | vulnerable | safe | yes | yes |

The mcp-atlassian miss is informative, not hidden. The judge recognises that
`validate_url_for_ssrf` constrains the exact header string and accepts it
against address spelling, authority confusion and percent decoding, but
`_check_dns_resolution` resolves once at validation and the fetch resolves
again. A real local DNS-rebinding proof confirms the residual: the first answer
is public (`93.184.216.34`), validation passes, and the second answer
(`127.0.0.1`) reaches the canary and writes the file; a control that always
resolves to loopback is rejected. The judge therefore refuses to call the fixed
revision safe, which is the behaviour a guard-aware reviewer should have.

### 5.4 RQ3: labels are reproducible, but one run is not a distribution

The prober reproduces every label (Section 3.4). The corpus audit finds no
exact or same-behaviour duplicates (Table 3), so near-duplicate scaffolding is
not inflating the score.

Judge stability is weaker. A four-case repeat with the cache disabled
(`py-013`, `py-014`, `js-013`, `php-013`) flips one verdict: `py-014` returns
`safe` (confidence 0.90) once and `needs_dynamic_test` (0.62) on the next call
at temperature 0. A dead assignment inserted before the sink flips 0/4. The
repeat/perturbation audit costs 96,246 reasoning tokens.

This changes how Table 5 must be read. The high-arm numbers are one cached run;
a single safe cell moving from `safe` to `needs_dynamic_test` changes the
judge-decided denominator. We report the run as measured and state the lower
bound on stability rather than presenting the judge as deterministic. A full
72-variant, three-repeat, multi-perturbation study is future work.

### 5.5 RQ4: outside the synthetic lab

**Juice Shop.** The pinned official application fetches an unpublished internal
canary through `POST /profile/image/url`, and the run solves the official
6-star `ssrfChallenge`. This is a dynamic proof on a real application, not a
member of the scored table.

**CVE-2026.** The static tiers miss all five fetched sink shapes; the positive
controls fire, so these are rule misses rather than broken rules. The sink
extension (`realworld-inventory.yaml`) finds all eight rows (both revisions of
each pair), which is a recall check, not a vulnerability verdict. The reduced
dynamic proofs show the mcp-atlassian attachment fetch and the SAP tenant
substitution reaching a loopback canary. The patch-differential result is
Table 6, and the mcp-atlassian residual is confirmed by the local rebinding
proof.

**WAF extension.** Four cases in a separate unscored harness: the Node
keyword-filter tab bypass reaches internal; the same payload against Flask is a
client `sink_error` (the runtime control); the query-vs-JSON binding mismatch
and first-vs-last duplicate parameter both reach internal. Every benign control
reaches the public canary and the literal rejected request is blocked; 4/4 as
expected. This tier tests a different layer and is not mixed into Table 5.

### 5.6 Cost

Table 7 reports the measured cost. We do not print a dollar figure: the
repository has no dated, verified provider price, and `n/a` is not zero.

| run | calls | tokens in | tokens out | reasoning tokens | seconds |
|---|---|---|---|---|---|
| LLM `high` (72 variants, 39 live calls) | 39 | 118,785 | 348,168 | 529,676 | 1,796 |
| LLM `off` (cache-warm final run) | 0 | — | — | — | — |
| repeatability/perturbation audit | 12 | — | — | 96,246 | — |
| arm D (locator + judge + context) | — | — | — | 122,460 | — |
| arm E (regex + judge + context) | — | — | — | 112,604 | — |

The cache-warm `off` row is not a free arm: its cost is in the run that filled
the cache. The high-arm cost includes 39 live calls and 33 cache-served
answers; the audit and fallback rows include cached answers from earlier runs.

### 5.7 Threats to validity

- **Synthetic lab.** The 72 variants are written against a guard taxonomy. They
  test guard semantics, not prevalence in production; the field tiers are the
  external check and are deliberately smaller.
- **One model, one transport.** DeepSeek V4.1 Flash with two thinking budgets;
  no second model and no confidence interval. The 1/4 repeat flip is evidence
  that one run is not enough, not an estimate of the population flip rate.
- **Candidate generation.** The lab's inventory recall is 1.0; the CVE tier
  shows base recall 0/5. Fallback arms D/E recover 4/4, but the regex patterns
  were written after the sink shapes were known. The 72-variant lab has not
  been run with a non-Semgrep generator.
- **Reduced CVE and extension harnesses.** mcp-atlassian and SAP dynamic proofs
  call the sink-level package code, not the full product wrapper; Firecrawl and
  Next.js are not fully built; WSO2 and Plex are blocked; the WAF extension is
  a reduced harness with four cases.
- **Labels and versions.** The prober settles the lab labels, but the LLM
  comparison against stored answers is not an independent human study. Semgrep
  is pinned at 1.181.0; a rule or engine upgrade is a new measurement.

## References cited in this draft

[1] E. Wang et al., "Where URLs Become Weapons: Automated Discovery of SSRF
Vulnerabilities in Web Applications," IEEE S&P 2024.
doi:10.1109/SP54263.2024.00198.

[2] Y. Ji et al., "Artemis: Toward Accurate Detection of Server-Side Request
Forgeries through LLM-Assisted Inter-Procedural Path-Sensitive Taint Analysis,"
PACM PL (OOPSLA) 2025. doi:10.1145/3720488.

[3] B. Kreyssig and A. Bartel, "Gleipner: A Benchmark for Gadget Chain Detection
in Java Deserialization Vulnerabilities," PACMSE (FSE) 2025.
doi:10.1145/3715711.

[4] R. Duan et al., "Towards Measuring Supply Chain Attacks on Package Managers
for Interpreted Languages," NDSS 2021. doi:10.14722/ndss.2021.23055.

[5] A. Sejfia and M. Schäfer, "Practical Automated Detection of Malicious npm
Packages," ICSE 2022. doi:10.1145/3510003.3510104.

[6] M. Ohm et al., "Backstabber's Knife Collection: A Review of Open Source
Software Supply Chain Attacks," DIMVA 2020.
doi:10.1007/978-3-030-52683-2_2.

[7] Y. Ding et al., "Vulnerability Detection with Code Language Models: How Far
Are We?," ICSE 2025. doi:10.1109/ICSE55347.2025.00038.

[8] Z. Li, S. Dutta and M. Naik, "IRIS: LLM-Assisted Static Analysis for
Detecting Security Vulnerabilities," ICLR 2025. arXiv:2405.17238.
