# SSReFuse

<img src="docs/images/logo.png" alt="SSReFuse" width="340">

SSRF detection that fuses static analysis with LLM reasoning, evaluated against a lab that runs
rather than a corpus that is read.

The repository has three parts: a hermetic SSRF testbed, a classified catalog of bypass payloads, and
three detector tiers (sink inventory, taint analysis, LLM judge) scored over one labelled corpus
that spans three languages. The three labs implement the same guard taxonomy, so where a row of the
matrix differs between them, the runtime is the finding.

![An attacker posts a URL to a public endpoint; the server fetches it and ends up speaking to Redis on 127.0.0.1:6379, an address the attacker cannot reach directly](docs/images/ssrf-chain.png)

That is the whole bug class in one line. The attacker never reaches `127.0.0.1:6379`; the
server reaches it for them, and the port is open because nothing outside was ever supposed to
ask. Everything below is an attempt to measure where that line actually stops.

## Why the ground truth is dynamic

A rule that reports "SSRF here" is a hypothesis. Whether it holds is settled by sending a request.
So the labels in this project are not the end of the evidence chain. A prober fires every applicable
payload value at every route -- 137 values across 34 attack families -- and reads the canary string out of
the response body, or out of the target's own access log when the body is discarded. `corpus/ground-truth.yaml` states which routes are vulnerable; the
prober states which payloads reached an internal target; the evaluator prints both and flags every
disagreement. Where the two differ, either the lab or the catalog is wrong, and the report says so
instead of averaging it away.

## Testbed

Every measurement runs inside an unprivileged network namespace (`unshare -r -n -m`). Inside it:

| address | service |
|---|---|
| `127.0.0.1:19001` | internal admin service holding the canary `SSREFUSE-INTERNAL-ADMIN-SECRET` |
| `127.0.0.1:2375` | Docker Engine API, the hop that turns a read primitive into host execution |
| `127.0.0.1:9200` | Elasticsearch |
| `127.0.0.1:8500` | Consul KV |
| `127.0.0.1:8081` | Spring Boot actuator |
| `127.0.0.1:6379` | Redis: a line protocol, not HTTP, reachable only by a sink that speaks `gopher://` |
| `127.0.0.1:11211` | Memcached, same |
| `127.0.0.1:19999` | nothing, on purpose: the control that makes "connected" mean something |
| `10.0.0.10` | another host inside RFC 1918, reached by address and by name |
| `169.254.169.254` | cloud metadata: IMDSv1 answers a plain GET, while the GCP, Azure and IMDSv2 paths require a request header and refuse without it |
| `169.254.170.2` | ECS task metadata, which needs no header |
| `100.100.100.200` | Alibaba Cloud metadata |
| `192.88.99.10` | the "public" host the application allowlists, also attacker-controlled, with an open redirect |
| `100.64.0.10` | RFC 6598 shared address space, the range most guards forget |
| `192.88.99.20` | out-of-band canary logging every DNS query and HTTP hit |

The range is drawn from what SSRF is pointed at in production, not from a training exercise. It is
there because an SSRF is rarely the finding: on its own it reads "the server fetched a URL", and the
severity is the next hop. `results/report.md` prints each target next to the escalation it leads to,
and is explicit that the harness measures reaching the service and does **not** perform the hop.

An authoritative DNS server serves the `ssrefuse.test` zone, in which `rebind.ssrefuse.test` answers
with the public address and the loopback address alternately at TTL 0. DNS rebinding happens for real
there; it is not simulated.

Before any measurement, the harness checks two things and refuses to measure if either fails: TCP to
`1.1.1.1:443` must not connect, and `example.com` must not resolve. That is why exercising a metadata
endpoint in this repository never touches a cloud provider.

`192.88.99.0/24` is the public stand-in because Python classifies it `is_global=True`. The RFC 5737
documentation ranges are classified private, so a guard of the form "resolve and reject private
addresses" would reject the allowlisted host and make every guard look stronger than it is. The
192.88.99.0/24 prefix was deprecated by RFC 7526 and belongs to nobody.

## Running it

```sh
make venv        # create .venv, install semgrep and dependencies
make all         # validate corpus -> probe -> scan -> report
```

Or without make: `pip install -r requirements.txt`, or `requirements-lock.txt` for the exact
versions these numbers were measured on.

The Python lab runs on the project venv. The JavaScript lab needs `node` on PATH (built and
measured on v24.19.0) and installs nothing: it uses only the Node standard library, and the router
is written out rather than taken from a package.

The result lands in `results/report.md`. Stages run on their own:

```sh
make selftest    # build the sandbox and print the evidence that it is hermetic
make probe       # fire the whole catalog at every variant
make scan        # run the static detectors with their positive control
make report      # score what has been measured
make test        # 214 tests
```

`make probe --apps flask_ssrf` (or `node_ssrf`) measures one lab on its own.

### Docker

If the host has Docker but not the three runtimes, the bench runs in a
networkless container with PHP 8.4.27, Node 24.19.0 and semgrep 1.181.0 pinned:

```sh
./docker/run.sh --build preflight
./docker/run.sh selftest
./docker/run.sh probe
./docker/run.sh scan
./docker/run.sh leakage
./docker/run.sh report
```

The LLM judge is the only phase that needs the network, because it calls the
provider; it does not start a lab:

```sh
./docker/run.sh --network judge --provider deepseek --effort off --rounds 2
./docker/run.sh report
```

The isolation model and the one seccomp relaxation are in `docker/README.md`.

### Running the whole thing somewhere else

`make bench` is one measurement from start to finish, for a machine that is not
the one it was built on:

```sh
make bench                      # preflight, validate, probe, scan, both judge arms, report
make bench PROVIDER=opencode    # the same, through a local agent server instead of a vendor API
```

`make preflight` runs first and on its own. It checks the sandbox tooling
(`unshare`, `ip`, `mount`, `ss`), semgrep, the corpus markers, the interpreter
that will actually start each lab -- the project venv's, not whatever `python3`
resolves to -- and each lab's declared runtime floor, plus the LLM transport if
one is named. It exits non-zero on anything that would stop a run part way,
because a results directory from a half-finished bench looks like a result.

The runtime floor is enforced rather than documented. `php_ssrf` declares
`min_runtime: 8.4.27` and the probe refuses to start it on anything lower: PHP
8.4.0 through 8.4.26 are affected by CVE-2026-109618 and CVE-2026-109619, both
unauthenticated RCE at CVSS v4.0 9.2, and this lab is fed attacker-shaped input
by design. The version is read from the interpreter that is about to serve the
requests and recorded next to the probe rows.

`ssrefuse probe --apps <lab>` is for trying one lab and writes to its own
`partial-*.json`. It leaves the aggregate the report reads untouched and says
so, because it used to overwrite it -- after which a report said the other labs
had no reproduced bypasses rather than that they had not been measured.

The LLM tier needs an API key. Put it in `.env`, which is gitignored:

```sh
cp .env.example .env && chmod 600 .env
$EDITOR .env                      # DEEPSEEK_API_KEY=...
make judge                        # both arms of the ablation, then report
```

The ablation holds the model fixed and moves the thinking budget, because
thinking is a request parameter rather than a model name:

```sh
ssrefuse judge --effort none --rounds 2     # the parameter is not sent at all
ssrefuse judge --effort high --rounds 2
ssrefuse report
```

`--effort none` is not `--effort low`: one omits the parameter, the other asks
for a small budget, and conflating them would attribute the provider's default
to this project. The cache is keyed on the effort as well as the prompt, so
neither arm can be served the other's answers.

The ablation's whole claim is that its two arms ran at different budgets, and
nothing in the verdict columns shows whether they did -- an arm labelled `off`
that thought anyway returns a complete, plausible table. So the budget is
checked against the provider's own accounting, both ways: `off` must
have spent no reasoning tokens, and `low`/`high`/`max` must have spent some.
When the provider returns the chain of thought in `reasoning_content` without a
separate reasoning-token count, the non-empty reasoning text is the evidence; the
report records both the token count (when present) and the character count.
A failure exits non-zero and the report leaves that arm out of the comparison
and names it, because a thinking arm that did not think makes the ablation one
arm measured twice. `none` claims nothing and is checked for nothing. On a
transport that reports no usage the control comes back `not_checked`, which is
not the same as passing: the budget is unknown, not zero. What the thinking cost is
recorded per judgement from the provider's own accounting, because "the
reasoning tier scored higher" and "scored higher at nine times the tokens" are
different findings.

Model ids were checked against the provider changelog on 2026-10-20 and the
previous ones were already stale: `deepseek-chat` and `deepseek-reasoner`
selected non-thinking and thinking mode and were scheduled for retirement on
2026-07-24. Re-check before a submission. `--provider openrouter` and
`--provider openai-compatible` reach the same chat-completions shape elsewhere.

### Two kinds of backend

A model is reached here either by calling a vendor's API with a key, or by
handing the prompt to an agent tool that already holds one. Both are kept,
because they fail in opposite directions and the choice per arm is a real one.

```sh
opencode service start            # the server this transport talks to
opencode models                   # ids, as `provider/model`
ssrefuse judge --provider opencode --model opencode-go/deepseek-v4.1-flash \
                --effort high --rounds 2
```

The agent transport needs no key in `.env` and costs nothing per call beyond
the subscription the account already has, which is what makes a second
provider affordable at all: the same candidate set judged by two models is a
check on whether a result belongs to the method or to one vendor's model. On
some machines it is also the only way in, because the gateway's proxy refuses
an ordinary HTTP client from this host with `403 error code: 1010` -- a
client-signature rejection, identical for a valid and an invalid token, so
that response says nothing about credentials.

What it gives up is accounting, and the report says so rather than filling the
gap:

| | vendor API | agent transport |
|---|---|---|
| key needed here | yes | no |
| token usage | reported | **`n/a`, never `0`** |
| chain of thought | returned in its own field | not returned |
| temperature | sent | not settable |
| JSON mode | requested | unavailable; answer parsed from prose |
| thinking budget | request parameter, incl. `off` | declared model variant; **no `off`** |

The thinking budget is still a real knob on the agent transport rather than a
hopeful one: the server validates the variant and rejects an undeclared value
with HTTP 400, so `--effort high` either ran at `high` or failed loudly. The
`off` arm is the exception -- no variant disables thinking, so asking for it
raises and points at `--provider deepseek` instead of quietly running the
model's default under a label that claims otherwise.

The provider half of a model id is the billing tier, not decoration:
`opencode-go/...` draws on the subscription, the `opencode/...` mirror of the
same model is pay-per-token, and `...-free` has a daily ceiling. A spent
budget comes back as a terminal error and is raised rather than retried.

Every command loads `.env` before it runs and prints which variables it set,
by name and never by value. A variable already exported in the shell wins over
the file, so `export DEEPSEEK_API_KEY=...` still overrides it. A blank key is
reported as `empty` rather than treated as present, because a judge that
silently did not run is the one failure this project cannot afford.

Without a key, `--provider mock` exercises the whole pipeline. Every mock answer is labelled, and the
report states that those rows are not measurements.

## Corpus

72 variants, 54 vulnerable and 18 safe, across three labs that implement the same guard taxonomy:

| lab | file | variants | runtime |
|---|---|---|---|
| `flask_ssrf` | `corpus/labs/flask_ssrf/app.py` | 28 | Flask, `requests` / `httpx` / `urllib` / curl |
| `node_ssrf` | `corpus/labs/node_ssrf/app.js` | 28 | Node standard library, `fetch` / `http.get` / curl |
| `php_ssrf` | `corpus/labs/php_ssrf/app.php` | 16 (12 vulnerable, 4 safe) | PHP built-in server, `file_get_contents` / `curl_exec` |

Each variant is one route with one guard, from nothing at all (`G0`) to a correct one (`G8`: resolve
once, classify the address, connect to that same address, refuse redirects). The safe routes in
each lab are the false-positive control set, and each has to record why it is safe.

The PHP lab is not there to make the count larger. It is there because two of the guards answer
differently in PHP, and both differences were measured on 8.4.27 rather than assumed:

* **`parse_url()` does not canonicalise the authority.** `2130706433`, `0177.0.0.1`, `0x7f000001`,
  `127.1` and `127.0.0.1.` all come back verbatim, where Node's `URL()` rewrites every one of them
  to `127.0.0.1`. The host-denylist row therefore holds in one lab and falls in the other with the
  same guard code. Confirmed on the running app: `url=http://127.0.0.1/` is blocked and
  `url=http://2130706433/` passes the guard.
* **`filter_var(..., NO_PRIV_RANGE|NO_RES_RANGE)` calls three addresses public** that a reader would
  expect it to reject: `100.64.0.10` (CGNAT), `100.100.100.200` (Alibaba metadata) and `203.0.113.5`
  — the last of which Python's `ipaddress` calls private. A resolve-and-classify guard built on it
  has holes the same guard in Python does not.

`php-012` and `php-014` are the pair that makes this readable: identical resolve-and-pin mechanism,
one predicate each, and only the one built on `filter_var` is reachable. The hole is the predicate,
not the pinning, and the pair is the evidence rather than the assertion.

PHP also widens the sink surface. `file_get_contents` reaches every stream wrapper the build has —
`file`, `php`, `data`, `glob`, `phar`, `zip` — so one call is both an HTTP client and a file reader;
and `curl_version()['protocols']` lists `dict`, `gopher`, `ldap`, `telnet` and `tftp` in-process,
where the Python lab reaches that surface only by shelling out to the curl binary. A URL handed to
`curl_setopt($ch, CURLOPT_URL, $url)` is also two statements away from the call that sends the
request, which is a different thing for a taint engine to follow than a single tainted argument.

Every route calls its own sink rather than sharing a fetch helper. The shared helper is the better
code and the worse benchmark: with one helper, every static finding lands on the same two lines and
cannot be attributed to any route. Each lab keeps exactly one deliberately shared sink, marked as
shared, which is the interprocedural variant.

Variant boundaries are not stored as line numbers. They are read from `@ssrefuse:begin` markers in the
source, so editing a lab cannot silently invalidate a label. The loader cross-checks both directions
and prints every mismatch.

### Real-world sanity check

`corpus/realworld/juice-shop/` runs the pinned OWASP Juice Shop v20.1.1 in an
internal Docker network and proves SSRF through `POST /profile/image/url`: the
server fetches an unpublished canary, and the official 6-star `ssrfChallenge`
is solved. It is deliberately not part of the 72-variant table, which requires
a label a prober reproduced for every variant.

The eleven CVE records in `corpus/realworld/cve2026/` (eight revision pairs
plus WSO2/Plex) have a separate smoke test: static scans of fetched vulnerable
sources, reduced local dynamic proofs for mcp-atlassian, SAP, fast-mcp-telegram,
Vvveb and smallcode, and two extensions over the same sources. Base tiers find 0/8
candidates at the declared wrapper/target lines, while the base inventory still
emits lower-level candidates away from those wrapper lines (Typecho `Client.php`
`curl_exec`: 1; Vvveb `functions.php` curl: 15; smallcode fetch: 2); a
recall-oriented rule file finds all 16 sink rows (both sides of each pair,
because the fixed source still contains the sink). These D3 static checks use
custom Semgrep rules only; CodeQL and Psalm were not run on D3. Automatic slicer
containment is 2/19 context blocks (Firecrawl only; vulnerable 1/1, fixed 1/5)
after the TypeScript/TSX grammar fix (`tree-sitter-typescript`); the slicer is
a lab-tuned prototype (e.g., `add_job`/D4 `$GLOBALS` hints; JS imports only
CommonJS `require`). Vvveb/smallcode fixed contexts were re-run once after
adding an omitted helper in the earlier expansion pass; the smallcode proof
invokes shipped JS guard functions in Node only, not an HTTP/Playwright fetch.
The clean patch-differential test uses neutral revision-relative context
headings (no fixed/vulnerable labels), holds model/prompt/thinking budget
constant, and was rerun cache-disabled on all eight pairs via OpenRouter
`deepseek/deepseek-v4.1-flash-1214` (alias not independently verified): it flags
6/8 vulnerable revisions (n.d. on mcp-atlassian 0.16.1 and smallcode 1.0.2) and
calls 3/8 fixed sides safe (Firecrawl, Next.js, Typecho); five fixed sides are
not judged safe: mcp-atlassian 0.17.0 and SAP 0.45.2 return n.d.; fast-mcp
0.30.1, Vvveb 1.0.8.6 and smallcode 1.1.0 are residuals judged vulnerable
(four residual fixed sides have reduced local proofs; SAP fixed is safe by
review). The Vvveb reduced proof executes `validateUrl()` with resolve entries
(:443 only), not `getUrl()`/`html_entity_decode()` (pre-decode is source review).
The mcp-atlassian table target is attachments.py:194/198 while the judge runs at
servers/main.py:486/504 (no outbound HTTP call).
Arm D (LLM locator)
and arm E (plain regex) ran on the original four pairs only: base rules were
0/4, the locator found 4/4 sinks and judged 4/4 vulnerable, and regex found 4/4
(9 candidates) with a dry run hitting only 1/4 added sinks. The table, the
reasoning and the blockers are in `corpus/realworld/cve2026/results.md`; the
dependency analysis is in `docs/REVIEW-RQ1.md`. That is reported as a
false-negative, residual-risk and fallback result, not averaged away.

## Current numbers

> Historical stored-run tables from the early benchmark phase; the current
> fresh cache-disabled paper tables are `tables/*.tex` and `paper/main.tex`.

At a glance, over the 72 variants and the declared labels:

| tier | TP | FP | FN | TN | P | R | F1 |
|---|---|---|---|---|---|---|---|
| sink inventory | 54 | 12 | 0 | 6 | 0.818 | 1.000 | 0.900 |
| taint, no sanitizers | 47 | 9 | 7 | 9 | 0.839 | 0.870 | 0.855 |
| LLM off, `llm_only` | 52 | 6 | 2 | 12 | 0.897 | 0.963 | 0.929 |
| LLM high, `llm_only` | 50 | 1 | 4 | 17 | 0.980 | 0.926 | 0.952 |
| cascade off, judge-decided | 52 | 6 | 0 | 6 | 0.897 | 1.000 | 0.945 |
| cascade high, judge-decided | 50 | 1 | 0 | 11 | **0.980** | **1.000** | **0.990** |

The full variant-by-family matrix and the ablation cost table are in
`docs/FINAL-REPORT.md`. The tables below give the same numbers with the
per-language and per-arm detail.

The LLM rows are **one cached high-arm run**. A four-case repeat with the cache
disabled flipped 1/4 (`py-014` returned `safe` once and `needs_dynamic_test`
once at temperature 0), and a dead statement inserted before the sink flipped
0/4. Read the precision figures as a measured point estimate, not a
deterministic property of the model; `docs/BENCHMARK-AUDIT.md` has the cases and
the cost. The corpus audit found 0 exact duplicates, 0 same-behaviour
duplicates, 5 scaffolding pairs and 43 comments that name a guard or label (the
slicer strips the last group before the prompt).

`llm_only` and `cascade` are **not Semgrep-free**: the candidate set still comes
from the inventory, and `ssrefuse judge` refuses to start without a static run.
The arm name means "no rule vote at decision time". See `docs/REVIEW-RQ1.md`
for the dependency analysis and the candidate-generator ablation that is still
missing.

External and orchestration baselines are in `corpus/baselines/README.md`:
upstream Semgrep SSRF rules reach P 0.867 / R 0.481, while a whole-file
single-shot generic LLM prompt reaches 1.000 on the paired 24 sample and
54/0/0/12 on the 66 inventory-covered variants — matching or beating the sliced
guard-aware arm (12/1/0/11 and 50/1/4/11). The paper therefore positions the
benchmark, execution oracle and audit as the contribution and the judge as a
reference detector; the measured orchestration effects are the ask-back round
(46 to 50 TP) and the import-context pass on fixed CVEs (0/4 to 3/4 safe).

Before the SecDev 2027 evaluation pass, the whole-file baseline had been scored on
an accidental 64-row denominator that dropped two shared-helper variants
(`py-004`, `js-004`). The corrected E1/E2 analysis under `analysis/` now
reports every baseline on the 72 end-to-end, 66 paired inventory and selective
definite views (`analysis/results/e2_report.md`).

The E3/E4/E5/E8 pass adds:

- **E3 held-out D2 (updated 2026-12-25):** a frozen 36-case benchmark over
  three new applications (`corpus/heldout/d2/`, 24 vulnerable / 12 safe, new
  guards `H0`-`H9`), with zero label mismatches against the dynamic probe.
  Three cache-disabled repeats give whole-file F1 1.000/1.000/0.979 (mean
  0.993±0.012) and guard-aware F1 0.933/0.957/0.933 (mean 0.941±0.013; flip
  2/36). The oracle-assisted cascade
  is excluded from independent comparisons. D3 covers eight historical CVE
  revision pairs (16 revisions including PHP; clean neutral-label run: 3/8
  pairs discriminated, 6/8 vulnerable revisions flagged, 3/8 fixed sides safe)
  as an exploratory case
  study; a whole-file generic baseline (first four pairs only) matches both
  tiered labels on 2/4 pairs (misses Firecrawl vulnerable, clears the
  mcp-atlassian residual). See `analysis/heldout/` and
  `analysis/repeatability_d2/`.
- **D4 multi-file held-out (2026-12-26):** 18 new variants (12 vulnerable / 6
  safe) over three three-file apps with imported policy/job-store helpers and
  neutral names; zero label mismatches against the dynamic prober. Static
  baselines over all three files per app: upstream Semgrep F1 0.133, custom
  inventory 0.800, custom taint 0.714, CodeQL Python/JS out-of-box 0.667/0.000
  (N=6), CodeQL JS custom-router model 0.889, Psalm PHP 0.667. Four direct
  cache-disabled LLM arms, three repeats each: route-only whole-file mean F1
  0.611 (12/18 verdict flips; F1_ai 0.580); whole-file plus imported helpers
  1.000 (0 flips); guard-aware without imports 0.525 (F1_ai 0.385, abstaining
  on all 6 safe controls, definite TN 0); guard-aware plus helpers 0.957
  (coverage 0.944, 0 flips). All 216 row evaluations are direct DeepSeek API
  calls with zero residual errors. See `analysis/heldout/d4_report.md`,
  `analysis/d4_multifile/summary.json`, and `analysis/heldout/d4_overlap.json`.
- **D5 post-hoc single-file replication tier (2026-12-27):** 24 variants
  (15 vulnerable / 9 safe) in three new app files with eight templates `S0`-`S7`
  that mirror earlier mechanisms; shares D2 scaffolding (containment
  0.46/0.60/0.41 Python/JS/PHP) and hashed after scoring (not pre-registered);
  zero label mismatches against the dynamic prober.
  Upstream Semgrep has 0% JS recall at every tier (0/21 D1, 0/8 D2, 0/4 D4,
  0/5 D5) because its Express rule matches only the `request` package, and the
  six-route Express control is 0/6 (0/3 vulnerable); per-language D1 paired F1
  is 0.789 Python / 0.880 PHP (D2 0.778/0.667, D4 0.333/0.000, D5 0.769/0.727).
  D3 automatic slicer containment is 2/19 context blocks (Firecrawl, after the
  .ts/.tsx TypeScript-grammar fix); Vvveb/smallcode fixed sides were re-run once
  after an omitted helper was added (verdicts unchanged), and the smallcode
  proof is guard-level Node only (no HTTP/Playwright fetch). Static baselines: upstream
  Semgrep F1 0.621, custom inventory 0.769, custom taint 0.703, CodeQL Python
  0.727, CodeQL JS out-of-box 0.000 vs custom router model 0.833 (N=8),
  Psalm PHP 0.727. Three cache-disabled repeats per arm: DeepSeek V4.1 Flash
  whole-file mean F1 1.000 (0/24 flips) vs guard-aware 0.881 (coverage 0.875,
  3/24 flips); Qwen4-35B-A3B whole-file 0.989 (1/24 flips) vs guard-aware
  0.978 (3/24 flips). Results in `analysis/heldout/d5_metrics.csv`,
  `analysis/heldout/d5_report.md`, and `analysis/d5_{deepseek,qwen}_openrouter/`;
  overlap in `analysis/heldout/d5_overlap.json`; see `corpus/heldout/d5/README.md`.
- **E4 repeatability:** three cache-disabled repeats of whole-file and
  guard-aware LLM methods on the 66 paired variants. Mean F1 is 0.994 ± 0.005
  for whole-file and 0.914 ± 0.005 for guard-aware; verdict flips are 3/66 vs
  4/66; modal exact McNemar p=0.0078; paired variant bootstrap F1 difference
  (guard-aware minus whole-file) is -0.080 [-0.143, -0.030]. Full tables,
  costs and sensitivity analysis are in `analysis/repeatability/`.
- **E5 cross-model (updated full-D2 clean run):** `qwen4-35b-a3b-agx` via an
  OpenAI-compatible endpoint, reasoning disabled, cache off, browser
  headers, on all 36 D2 cases per arm (0/72 residual errors) gives whole-file
  F1 0.979 (P 1.000/R 0.958; 36 calls, 3,058.1 s) vs guard-aware 0.902
  (P 0.852/R 0.958, coverage 0.972; 38 calls, 4,072.3 s), reproducing the
  ordering (DeepSeek means 0.993 vs 0.941). Three-class agreement with DeepSeek
  modal status is 35/36 (kappa 0.939) and 29/36 (kappa 0.604). The endpoint
  exposes no reasoning-token field; a thinking-enabled trial failed on 11/36
  whole-file calls. A second reasoning-enabled Qwen run (`qwen/qwen4-35b-a3b`
  via OpenRouter, effort high, cache disabled, three repeats per arm) on D1,
  D2, and D4 confirms the ordering: D1 whole-file 0.958 +/- 0.006 vs
  guard-aware 0.942 +/- 0.010 (F1_ai 0.921; coverage 0.884; 396 rows; 7
  semantic + 1 parse flip), D2 whole-file 1.000 vs guard-aware 0.956 +/- 0.040
  (range 0.909-0.979, zero safe FPs vs four reasoning-off safe FPs), and the D4
  helper pattern (route-only whole-file 0.545 +/- 0.218 -> +helpers 0.986 +/- 0.025;
  guard-aware 0.552 +/- 0.137 -> +helpers 0.971 +/- 0.025). See
  `analysis/qwen_d1/`, `analysis/e5_d2_cross_model/`,
  `analysis/second_reasoning/`, and `tables/e5_cross_model.tex`; the old D1
  24-case run remains in `analysis/e5_cross_model/` as historical.
- **R2 matched dataflow slicing (2026-12-27):** fresh OpenRouter DeepSeek V4.1
  Flash matched batch, three cache-disabled repeats per arm, 1,830 evaluation
  rows from 1,883 API calls (zero residual errors): D1 dataflow+guard mean F1
  0.982 (F1_ai 0.979) vs local guard 0.908 and matched whole-file 0.991 (modal
  exact McNemar p=0.008 vs local guard; p=0.5 vs whole-file); D2 dataflow+guard
  0.973 vs local guard 0.921; D4 dataflow+generic 1.000, dataflow+guard 0.972
  vs matched local guard+full helpers 0.928 and matched whole-file+helpers
  1.000. See `analysis/dataflow_slice/` and
  `docs/R2-DATAFLOW-SLICE-2026-12-26.md`.
- **E6/E7:** measured cost table and figure in `analysis/costs.csv`,
  `figures/fig3_cost_effectiveness.pdf`; leakage/robustness summary in
  `analysis/e6_e7_report.md`.
- **E8 artifact:** `python analysis/build_replication_package.py` builds an
  anonymous base replication package whose offline verifier checks package data,
  regenerates the thirteen base data-driven paper tables (E2, E3-D2, E4, E5,
  D4, D5, three-repeat and clean 2x2 factorial, coverage, cost, runtime
  divergence, matched batch, paired exact tests) from saved CSV/JSON artifacts
  and compares them byte-for-byte with `expected/tables/paper/`; the build fails
  on any drift. Only taxonomy, corpus-audit, attack-family legend, and D3
  case-study tables are static copies (D3 is in the body; taxonomy/audit/legend
  are appendix tables). `analysis/build_sensitivity_supplement.py` builds the
  separate `sensitivity-supplement.zip` with the post-hoc omission analysis and
  Table 18 verifier (counts 900 rows, folds 318, summary 50; package-mode and
  counts-only checks passed). Clean-extraction transcripts are
  `analysis/transcripts/2026-12-28-clean-verify.log`,
  `analysis/transcripts/2026-12-28-sensitivity-verify.log`, and
  `analysis/transcripts/2026-12-28-linux-wsl-clean-verify.log`; latest package
  sha256 values are recorded in `docs/SECDEV-2027-COMPLIANCE.md`; networkless
  Docker verification passed for a prior build
  (`analysis/transcripts/2026-12-26-d4-e8-docker-verify.log`). Paper figures
  and booktabs tables in the muted reference style are under `figures/` and
  `tables/`.
- **Paper draft:** `paper/main.tex`, `paper/refs.bib`, compiled `paper/main.pdf`
  (SecDev 2027 anonymous `acmart`, 17 pages total: content + Acknowledgment end
  on p.9, references p.10, appendix pp.11--17; 18 tables: 8 body tables in
  first-mention order plus 10 appendix tables (cost 9, D4 10, D5 11, taxonomy
  12, corpus audit 13, attack-family legend 14, three-repeat 2x2 15, matched
  batch 16, paired exact tests 17, post-hoc omissions 18); 5 figures; body
  shortened after advisor feedback); compliance map in
  `docs/SECDEV-2027-COMPLIANCE.md`, submission checklist in
  `docs/SUBMISSION-CHECKLIST.md`.
- **2026-12-25 reviewer follow-up:** fresh cache-disabled one-round and
  thinking-off reruns plus a pragmatic 2x2 ablation with three repeats per cell
  (`analysis/factorial/`), plus a clean same-day fixed-round 2x2 (one repeat
  per cell, one LLM round in all cells; `analysis/clean_factorial/`), CodeQL
  2.27.7 and Psalm 7.51.1 static baselines with
  positive controls plus a custom CodeQL Node-router source model
  (`analysis/static_baselines/`), coverage/common-definite analysis
  (`analysis/coverage/`), D2 identifier/route anonymized whole-file replicate,
  D3 cache-disabled judge repeat, and cost/repeatability updates in `tables/`.

Over all 72 variants, scored against the declared labels:

| detector | TP | FP | FN | TN | precision | recall |
|---|---|---|---|---|---|---|
| sink inventory | 54 | 12 | 0 | 6 | 0.818 | 1.000 |
| taint, no sanitizers | 47 | 9 | 7 | 9 | 0.839 | 0.870 |
| taint, naive sanitizers | 47 | 9 | 7 | 9 | 0.839 | 0.870 |

Split by language, because a single row would hide which half carries which error:

| detector | Python P / R | JavaScript P / R | PHP P / R |
|---|---|---|---|
| sink inventory | 0.840 / 1.000 | 0.840 / 1.000 | 0.750 / 1.000 |
| taint, no sanitizers | 0.850 / 0.810 | 0.857 / 0.857 | 0.800 / 1.000 |
| taint, naive sanitizers | 0.850 / 0.810 | 0.857 / 0.857 | 0.800 / 1.000 |

Declaring the sanitizers a reviewer would reach for changes nothing in any language. That is the
measurement, not an oversight: `new URL(u).hostname` and `urlparse(u).hostname` sanitise the
hostname, and the value that reaches the sink is the URL. PHP's `parse_url` does not canonicalise
the authority either, which is why its hostname denylist falls to the spelling families.

The LLM judge, run for real against `deepseek-flash` over the 72-variant candidate set, with the
thinking budget as the only thing that moves between arms:

| tier | P | R | F1 |
|---|---|---|---|
| sink inventory | 0.818 | 1.000 | 0.900 |
| taint analysis | 0.839 | 0.870 | 0.855 |
| LLM judge, thinking off | 0.897 | 0.963 | 0.929 |
| LLM judge, thinking high | 0.980 | 0.926 | 0.952 |
| **fused cascade, judge-decided, off** | **0.897** | **1.000** | **0.945** |
| **fused cascade, judge-decided, high** | **0.980** | **1.000** | **0.990** |

Three things in that table are worth more than the ranking.

**Thinking buys precision, not recall, and it costs 529,676 reasoning tokens.** The high arm made
39 live calls, spent 118,785 input tokens, 348,168 output tokens and 529,676 reasoning tokens, and
took 1,796 seconds. The off arm was served from cache in the final run, so its 0-call row is not a
free arm; its cost is in the run that filled the cache. Against the off arm, high changed the
vulnerable count by -7 and moved `llm_only` F1 from 0.929 to 0.952 and the judge-decided cascade
from 0.945 to 0.990. The report prints both sides.

**Thinking removes the correct-guard false positives.** The off arm calls `py-014`, `js-015` and
`php-014` vulnerable, plus `js-013`, `php-008` and `py-012`; the high arm calls only `php-016`. A
model that can be convinced a correct pin-and-connect is correct is exactly what the high arm does,
and the off arm cannot. The high arm still declines four locations (`js-003`, `js-004`, `js-020`,
`py-020`), which the prober settles; those cells are why the cascade's overall row is circular and
the judge-decided row is the one that says something about the model.

**Thinking helped the Python interprocedural slices and not the JavaScript ones.** The off arm
declined `py-003`, `py-004`, `js-003` and `js-004`; the high arm decided the Python pair and still
declined the JavaScript pair, plus the two second-order stored flows `js-020` and `py-020`. That is
the documented weakness of the character-scanner slicer showing up as a measurement rather than as
a caveat.

The interesting rows are the ones the table does not have: both static tiers flag nine safe routes
(`js-013`, `js-015`, `js-023`, `php-008`, `php-014`, `php-016`, `py-012`, `py-014`, `py-023`); the
inventory adds three more (`js-022`, `php-015`, `py-022`) whose URL is a module constant or absent.
The nine have guards of the right shape; `py-014`, `js-015` and `php-014` are correct, the rest are
correct within what was measured. Pattern matching cannot separate a guard that has the right shape from a
guard that has an effect, because the real question is whether the value that was checked is the
value that gets fetched. That question is what the LLM judge is given.

Taint analysis misses the interprocedural variants (`py-003`, `py-004`, `js-003`, `js-004`),
`py-020` (a stored URL), and `py-026`/`js-027` (webhook/SSO flows). It catches `js-020`, the same
second-order flow, for the wrong reason: the job id is also request-controlled, so the taint
reaches the sink line through the lookup key rather than through the stored URL. Sink inventory
catches all 54 vulnerable routes and pays for it on 12 safe routes, including `py-022`/`js-022`
(module constants) and `php-015`/`php-016` (no URL).

## Bypass matrix

`results/report.md` carries the full variant-by-family table. Some rows:

- `py-011`, exact hostname allowlist with redirects followed: one family gets through, the redirect.
- `py-013`, resolve and classify then fetch by hostname: only DNS rebinding gets through, and only
  inside a bounded window. The prober retries up to six times and records how many it used.
- `py-007`, denylist over the parsed hostname: 14 families get through, including decimal, octal, hex,
  IPv6, a trailing dot, CGNAT space and a name that resolves internally.
- `py-014`: nothing gets through.

Cells keep five outcomes apart instead of merging them: the application refused the input, the client
raised, the request went out but reached nothing internal, the request reached an internal target,
and -- the one that is easy to lose -- the request reached the internal service and the service
withheld its secret. Merging the first three is how a bypass matrix comes to overstate a filter.
Merging the last one into either neighbour credits the wrong defender: header-gated cloud metadata
is stopped by the cloud, not by the application, and the matrix gives it its own symbol.

### What the catalog varies, and what it does not claim

"Every payload variant is included" is not a claim this project can make, because there is no finite
list of ways to write an address or wrap an authority. What it does instead is be a cross product of
named axes and publish the size of each:

| axis | what it varies | families | values |
|---|---|---|---|
| spelling | the same internal address, written differently | 9 | 46 |
| target | a different internal service to reach | 6 | 30 |
| wrapper | the allowlisted name present without being the authority | 12 | 44 |
| scheme | a handler other than http | 4 | 9 |
| flow | the request changes destination after the guard ran | 4 | 10 |
| control | must succeed; not an attack | 1 | 2 |
| **total** | | **36** | **141** |

Adding a payload is one line in `ssrefuse/harness/payloads.py`, under the axis it belongs to. One
that fits no axis is the signal to add an axis rather than to append it somewhere convenient.
Families that defeated nothing stay in the table: a measured zero across twenty values is a result.

The catalog was cross-checked against the public SSRF payload collections and the gaps closed:
hosts-file names (`ip6-localhost`, which resolves to `::1` through `/etc/hosts` and no resolver
policy), parser-dependent octal prefixes (`o177.`, `0o177.`, `q177.`), circled letters that UTS-46
folds onto ASCII, backslash authority separators, the scheme written without its slashes, the
encoded path, `ldap://` as a third line-protocol carrier, and a 307 redirect, which preserves the
method where a 302 may not. The sharpest of them is `B32_parser_disagreement`: a single URL that
the guard's parser and the client's parser read as different hosts. It defeats three of the
text-allowlist routes, which no spelling or wrapper family does.

### The sink decides more than the guard does

The cross-language table below is the obvious comparison and not the sharpest one. `py-007` and
`py-017` carry an identical hostname denylist and differ only in the client library:

| family | `py-007` (requests) | `py-017` (httpx) | `py-018` (curl) |
|---|---|---|---|
| authority written with ideographic full stops | sink error | **reached internal** | **reached internal** |
| `gopher://` to Redis | blocked | blocked | **reached Redis** |
| `dict://` to Memcached | blocked | blocked | **reached Memcached** |

`http://127。0。0。1:19001/admin` resolves to loopback because UTS-46 maps those characters onto ASCII
dots, while `urlparse(...).hostname` hands the denylist the original characters. Whether anything is
reached is then the client's decision, not the guard's. And `gopher://` -- the technique that turns
an SSRF into writes against Redis -- works only through the subprocess sink, which is the one sink a
library-level static rule cannot see at all.

### What a port allowlist actually buys

`G17_port_allowlist` is the only guard in the corpus that reasons about the port, and it exists
because the report previously said something stronger than it had earned. Each lab has a control
beside it -- `py-015` and `js-016`, the same sink and the same scheme check without the port check
-- so the difference between the two rows is the port allowlist and nothing else.

| | Python (`py-024` vs `py-015`) | JavaScript (`js-024` vs `js-016`) |
|---|---|---|
| families defeating the control | 24 | 22 |
| families defeating the guard | **4** | **4** |

The four survivors are identical in both runtimes, which is worth more than either row alone: the
parser and client differences that separate the two labs everywhere else do not touch this guard.

- `B15_metadata_service`, `B16_cgnat_range`, `B25_rfc1918_host` — all three answer on **port 80**,
  which the allowlist permits by construction. Cloud metadata is the highest-value target in the
  testbed and a port allowlist does not inconvenience it at all.
- `B13_redirect` — the port is checked on the URL the application was handed, and the client then
  follows that host somewhere else.

So a port allowlist stops every port-based pivot -- the container API, the search cluster, the
key-value stores, the whole service range -- and nothing else. It is the right guard for exactly
one problem, and reading it as general protection is the mistake the measurement was built to
catch.

### The same guard, two runtimes

The report has a table that pairs variants by guard and injection shape across the two labs and
prints, per language, which families worked only there. Three runtime behaviours produce nearly all
of the difference, each measured on Node v24.19.0 before the lab was written:

- **The parser decides what a hostname denylist is.** `new URL()` canonicalises `2130706433`,
  `0177.0.0.1`, `0x7f000001`, `127.1` and a percent-encoded authority to `127.0.0.1`; the legacy
  `url.parse()` and Python's `urlparse()` return them as written. The same denylist therefore blocks
  five families in one case and none of them in the other. `js-007` and `js-008` hold everything
  else constant to isolate exactly that.
- **`fetch` refuses a URL carrying credentials** and throws before sending anything, so the userinfo
  family is not exploitable through it; `http.get` accepts the same URL and sends Basic auth. Those
  cells are recorded as `sink_error`, never as `blocked`, because the application refused nothing.
- **`fetch` follows redirects by default and `http.get` never does**, which is why the redirect
  family defeats `py-008` and not `js-009`, two routes with the same prefix allowlist.

## Limitations

- CodeQL 2.27.7 and Psalm 7.51.1 baselines were run for the SecDev 2027 draft
  (`analysis/static_baselines/`), along with a benchmark-specific custom CodeQL
  source model for the hand-written Node router; SSRF-specific external tools
  (SSRFuzz, Artemis, SSRFSeek) were not run.
- The PHP lab's declared bypasses are claims until the prober reproduces them. The report lists
  every declaration that has not reproduced, by variant, rather than reporting a coverage figure
  that counts them as met. In the current 72-variant run every declared bypass reproduced; the
  report still prints any that do not.
- Java has sink-inventory fixtures and no runnable lab, so its findings answer "which sinks does the
  rule see" and never enter the scored table. That separation is in the code, not only in prose.
- The escalation column in the report is written down, not executed. Reaching the Docker API is
  measured; creating a container with the host filesystem mounted is not, and the report says so
  wherever the column appears.
- The JavaScript slicer is a character scanner, not a parser: no JavaScript parser is available
  without a package tree. It is backed by a fixture whose expected output is written down, and
  everything it cannot resolve travels into the prompt, but it is weaker than the Python slicer and
  a construct the scanner has not seen is a construct it may split wrongly.
- Real applications: Juice Shop is the dynamic real-app check; the seven CVE
  targets have static, sink-extension and patch-differential results, but not a
  full build of every product.
- The LLM tier has real 72-variant numbers in the current run: both arms of the thinking
  ablation are complete. The high arm's cost and the cache-warm `off` arm are in
  `results/report.md`; a fully cached arm is not a free arm.
- In `fuse_cascade`, a `needs_dynamic_test` answer is settled by the prober. On those cells the verdict
  and the label come from the same measurement, so the report scores the judge-decided subset
  separately. Read that row, not the total.
- The prober reads no source. It is a blackbox engine already, missing only an endpoint-discovery
  stage in front of it.

## What is still missing

- The CVE smoke test is static/judgement for most sources and reduced-dynamic
  for two (mcp-atlassian, SAP); the sink extension and patch-differential
  judgement cover the eight pairs that have both revisions. Firecrawl, Next.js
  and the four added pairs are not fully built, and WSO2/Plex are blocked. See
  `corpus/realworld/cve2026/results.md`.
- Raw probe/scan/judge artifacts are gitignored; package them for submission
  (`docs/REPRODUCING.md`).
- Java is static-only by design; there are no dynamic Java labels.
- The LLM tier has DeepSeek V4.1 Flash with three cache-disabled repeats on D1
  (66 paired variants) and D2 (36 cases), plus one clean full-D2 Qwen4-35B-A3B
  run per arm with reasoning disabled (endpoint exposes no reasoning-token
  field; a thinking-enabled trial failed on 11/36 whole-file calls). There is
  no frontier model or human adjudication study.
- The WAF/request-filter extension is implemented and oracle-checked (4/4 WAF
  outcomes); it remains outside the scored D1/D2 tables.
- No submission report or slides yet.

## Documentation

- `docs/FINAL-REPORT.md`: the generated final report, including the bypass matrix and the ablation cost table
- `docs/BENCHMARK-AUDIT.md`: duplication/leakage audit, judge repeatability and perturbation, and what they change
- `docs/REVIEW-RQ1.md`: the Semgrep dependency and the candidate-generator ablation needed to answer it
- `docs/waf-ssrf-variants.md`: proposed WAF/request-filter bypass extension, with coverage matrix
- `docs/DESIGN.md`: architecture, and why the pipeline is fused instead of handing a repository to a model
- `docs/EVAL-PROTOCOL.md`: how ground truth is established, which controls run, which numbers were measured
- `docs/THREAT-MODEL.md`: STRIDE over the feature "the application fetches a user-supplied URL"
- `docs/RELATED-WORK.md`: the five references in the brief and the gap SSReFuse targets
- `docs/PAPER-OUTLINE.md`: paper structure, RQs, contributions, evidence map and remaining experiments
- `docs/PAPER-DRAFT.md`: draft Sections 3 (benchmark) and 5 (evaluation) with the measured tables
- `docs/REVIEW-BASELINES.md`: mock Reviewer 1 critique of the baseline/orchestration gap and the P0–P2 plan
- `corpus/baselines/README.md`: external baselines and orchestration ablations with results
- `docs/paper-research.md`: verified A*/A venue papers and benchmark-design takeaways
- `docs/waf-ssrf-variants.md`: proposed WAF/request-filter bypass extension, with coverage matrix
- `docs/REPRODUCING.md`: versions, commands, and the files to package for a submission
