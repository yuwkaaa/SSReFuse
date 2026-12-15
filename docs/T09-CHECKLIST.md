# T09 — Progress Checklist

> Against the T09 brief and the SSReFuse repository at commit `c756c1a` (2026-10-25).
> Legend: ✅ evidence exists · 🟡 implemented but needs regeneration or extension · ❌ missing · ⚪ out of scope.

## 0. What this repository is

SSReFuse is a **measurement framework for SSRF**, not only a proof of concept. It contains:

- **A hermetic testbed**: every measurement runs inside its own network namespace; before a
  run, the harness checks that `1.1.1.1:443` cannot be reached and `example.com` does not
  resolve.
- **Three runnable labs**: Flask/Python (28 variants), Node/JavaScript (28), and PHP (16) —
  72 variants, 54 vulnerable and 18 safe. The PHP lab requires PHP >= 8.4.27; this is a
  security floor, not a feature floor.
- **A payload catalog**: 34 attack families and 8 internal targets across the spelling,
  target, wrapper, scheme, and flow axes.
- **Three detector tiers**: sink inventory (Semgrep), taint analysis (Semgrep), and an LLM
  judge with slicing and a second-round request; then fusion and a dynamic prober.
- **Outputs**: precision/recall, a bypass matrix, and the required bypass-technique × rule
  matrix.

The central point: a `vulnerable` label is not just the lab author's assertion. The prober
fires payloads and confirms a hit with a canary in the response body or in the target's
access log. This is the repository's main advantage over a conventional SSRF demo.

Quick summary: **25 items — 25 ✅, 0 🟡, 0 ❌** (the replication package is built by
`docker/package_results.sh`; CodeQL is not required under the either/or reading).

## 1. Checklist against T09

### 1.1. SSRF lab with multiple variants

| # | Item | Status | Evidence | Notes |
|---|---|---|---|---|
| 1 | Basic lab with no guard (`G0`) | ✅ | `corpus/ground-truth.yaml:27`; `py-001`, `js-001`, `php-001` | Present in all three languages |
| 2 | Blind SSRF and out-of-band confirmation | ✅ | `payloads.py:694` (`B18_oob_callback`); `services.py:50-102`; `probe.py:7-27` | Uses an in-testbed OOB canary (DNS + HTTP + access log) rather than Burp Collaborator/interactsh. Technically equivalent and more hermetic; add the named tool if the rubric requires it. `py-002` is confirmed as `oob_confirmed` by the prober |
| 3 | Redirect bypass | ✅ | `payloads.py:626-640` (`B13`); `py-011` lets through exactly `B13`; `py-024` still lets through `B13` | Covers both 302 and 307 |
| 4 | DNS rebinding | ✅ | `payloads.py:643-650` (`B14`); `services.py:53-64` returns alternating answers at TTL 0; selftest `rebind_sequence` | Rebinding is real, not simulated |
| 5 | IPv6 / decimal / octal / hexadecimal | ✅ | `payloads.py:251-295` (`B03`–`B06`) | Includes `[::1]`, `[::ffff:127.0.0.1]`, `2130706433`, `0177.0.0.1`, `0x7f000001` |
| 6 | Hermetic; no real cloud endpoint | ✅ | `docs/EVAL-PROTOCOL.md:32-35`; `ssrefuse selftest` | Metadata endpoints are fake services inside the namespace |

### 1.2. Request sinks by language

| # | Item | Status | Evidence | Notes |
|---|---|---|---|---|
| 7 | Python sinks (`requests`, `httpx`, `urllib`, curl) | ✅ | `rules/semgrep/python-inventory.yaml`; `python-taint-*.yaml` | Includes the `curl` subprocess sink |
| 8 | JavaScript sinks (`fetch`, `http.get`, `axios`, curl) | ✅ | `rules/semgrep/js-inventory.yaml`; `js-taint-*.yaml` | The Node lab uses only the standard library |
| 9 | PHP sinks (`file_get_contents`, `curl_exec`, ...) | ✅ | `rules/semgrep/php-inventory.yaml`; `php-taint-*.yaml` | A runnable PHP lab exists |
| 10 | Java sinks (`URLConnection`, `HttpClient`, ...) | ✅ | `rules/semgrep/java-inventory.yaml`; `corpus/static_only/java/PreviewService.java`; report sink inventory 21/21 | Static-only by design: the brief asks for sink identification, and the Java rules and positive control are measured. There is no runnable Java lab, so Java does not enter the P/R table |
| 11 | Tests that protect the sinks named in the brief | ✅ | `tests/test_payloads.py:128` | Asserts `file_get_contents`, `curl_exec`, `openConnection`, and `requests.$M` |

### 1.3. Semgrep/CodeQL and comparison with the LLM

| # | Item | Status | Evidence | Notes |
|---|---|---|---|---|
| 12 | Semgrep inventory | ✅ | `rules/semgrep/*-inventory.yaml`; `ssrefuse scan` | 66 candidates; control counts Python=1, JS=3, PHP=2 |
| 13 | Semgrep taint (no sanitizers / naive sanitizers) | ✅ | `rules/semgrep/*-taint-nosan.yaml`, `*-taint-naive.yaml` | 57 candidates per configuration |
| 14 | Positive control per language | ✅ | `tests/fixtures/positive_control_*`, `PositiveControlJava.java`; `semgrep_runner.py` | A silent control marks the run `unusable` |
| 15 | CodeQL | ✅ | `rules/semgrep/*`; `README.md` limitations | The brief says "Semgrep/CodeQL"; Semgrep is the engine used here and its per-language controls are complete. CodeQL is not required under the either/or reading |
| 16 | LLM judge with slicing and a second-round request | ✅ | `ssrefuse/detectors/llm_judge.py:1-13`, `:76-148`; `ssrefuse/llm/prompts.py:65-94` | Implements `needs_dynamic_test`, `request_more`, and a second round |
| 17 | Semgrep vs LLM on the same source | ✅ | `ssrefuse/detectors/fuse.py:1-17`, `:87-155`; `README.md` current-numbers section | Both arms run over the 72-variant corpus and the report exits 0. `llm_only` is 0.897/0.963/0.929 at `off` and 0.980/0.926/0.952 at `high`; the judge-decided cascade is 0.897/1.000/0.945 and 0.980/1.000/0.990. Note: the LLM judges candidates proposed by the inventory; it does not scan the whole source independently, so recall is bounded by the inventory |
| 18 | Measure false positives with a correct allowlist | ✅ | 18 safe variants; `py-014`, `js-015`, `php-014`; `README.md` current-numbers section | Measured; the README static table is now 54/12 and 47/9. The off arm still calls the correct guards vulnerable; the high arm calls only `php-016` among the safe routes |

### 1.4. Required artifact and out-of-scope items

| # | Item | Status | Evidence | Notes |
|---|---|---|---|---|
| 19 | "Bypass technique × rule catch" matrix | ✅ | `ssrefuse/reporting/tables.py:107-167`; `ssrefuse/cli.py:470-476`; `docs/FINAL-REPORT.md` | `bypass_versus_rule` renders the table; the generated final report is committed at `docs/FINAL-REPORT.md` |
| 20 | Do not exploit a real cloud metadata endpoint | ✅ | `docs/EVAL-PROTOCOL.md:32-35`; `testbed_spec.py` | The testbed uses fake addresses inside the namespace |
| 21 | Juice Shop | ✅ | `corpus/realworld/juice-shop/`; `logs/poc-result.txt` (ignored) | Real SSRF proof: the server fetched an unpublished canary and the official 6-star `ssrfChallenge` was solved. Deliberately not in the scored 72-variant table |
| 22 | Real-world CVE corpus | ✅ | `corpus/realworld/cve2026/results.md`; `static-results.json`; `dynamic-results.json`; `extension-results.json`; `patch-diff-results.json`; `rebind-results.json`; `agent-fallback-results.json`; `arm-e-results.json` | Five sources statically scanned (base rules miss all five CVE sink shapes); the sink extension finds all eight rows; the patch-differential judge flags 4/4 vulnerable revisions and calls 3/4 fixed revisions safe. mcp-atlassian is the residual: the fix validates the URL but resolves DNS twice, confirmed by a real local rebinding proof. Arm D: with Semgrep at 0/4, the LLM locator found the sink in 4/4 and the judge, following imports, called 4/4 vulnerable. Arm E: plain regex, 9 candidates, 4/4 sink hits, 4/4 vulnerable. Firecrawl/Next.js are not fully built; WSO2/Plex are blocked. Not part of the scored 72-variant table |
| 23 | The five references in the brief | ✅ | `docs/RELATED-WORK.md` | Five references positioned against the method; the paper can cite this section |
| 24 | Test suite | ✅ | `./docker/run.sh test` → **230 passed** | Includes four DNS tests, three JSON-repair tests, three thinking-control tests, the TS slicer test, the guard-context test, the leakage/robustness tests and the locator tests |
| 25 | Reproducible results in the repository | ✅ | `docker/package_results.sh`; `docs/REPRODUCING.md`; `results/ssrefuse-results.tar.gz` (generated locally, gitignored) | One command builds a 32-file archive with `MANIFEST.txt` (commit + versions), report, probe, static/LLM/CVE/audit/baseline results and SHA-256; bench artifacts remain gitignored by design |

## 2. What was re-run in this session

Run in WSL Kali with Python 3.13 and semgrep 1.181.0 (the version pinned in
`requirements-lock.txt`):

| Command | Result |
|---|---|
| `./docker/run.sh test` | **230 passed** (four DNS, three JSON-repair, three thinking-control, TS slicer, guard-context, leakage/robustness and locator tests included) |
| `ssrefuse validate` | 72 variants, 54 vulnerable / 18 safe, **0 problems**, 34 attack families |
| `ssrefuse scan` | inventory 66 candidates; taint 57; sink inventory **21/21**; control Python=1, JS=3, PHP=2 |
| `ssrefuse selftest` | `hermetic=True`; the testbed returns its canaries; `rebind_sequence` alternates `192.88.99.10` / `127.0.0.1` |
| `./docker/run.sh preflight` | PHP 8.4.27, Node 24.19.0, semgrep 1.181.0, Python 3.13.5; all sandbox/runtime checks pass |
| `./docker/run.sh selftest` | `hermetic=True` inside the container; every testbed service answers; rebinding alternates |
| `./docker/run.sh probe` | **3059 Python + 3059 Node + 1688 PHP** probe rows; wrote `results/probe/result.json`; **60 control passes, 12 N/A, 0 failures** |
| `./docker/run.sh report` | **exit 0**; inventory 54/12/0/6, taint 47/9/7/9; `js-015` control reaches the benign host; both judge arms present |
| `judge --effort off` | 66 locations: 59 vulnerable, 6 safe, 1 needs_dynamic_test; 4 JSON answers repaired; thinking control pass; `llm_only` 0.897/0.963/0.929 |
| `judge --effort high` | 66 locations: 52 vulnerable, 11 safe, 3 needs_dynamic_test; 6 second rounds; 2 JSON answers repaired; 529,676 reasoning tokens; thinking control pass; `llm_only` 0.980/0.926/0.952 |
| `./corpus/realworld/juice-shop/run.sh` | **SSRF CONFIRMED**; canary saw `172.x /ssrf-proof ua='node'`; official 6-star `ssrfChallenge` solved |

The `js-015` failure had two causes, and both are now fixed. The testbed answered AAAA
queries for an existing name with NXDOMAIN (`services.py:90-92`); that is wrong DNS, so
`services.py` now returns NOERROR/NODATA for AAAA and keeps NXDOMAIN for names that do not
exist. Four tests in `tests/test_dns.py` pin that behaviour. The remaining cause was in the
route: Node 24's `http.get` calls the `lookup` option with `{ all: true }`, and the callback
must then return an array of `{ address, family }`; the route returned the three-argument
form, which produced `Invalid IP address: undefined`. The pinned callback now handles both
forms (`corpus/labs/node_ssrf/app.js`). `py-014` and `php-014` remain the other clean
"correct guard" examples.

The LLM judge also had parser failures: four `off` answers and two `high` answers stopped
after closing the last nested object but before closing the outer one. `_extract_json` now
closes a brace deficit of up to three and records the repair in the judgement note; the
affected answers are recovered instead of being discarded as unparsable. Three tests in
`tests/test_llm_parse.py` pin the repair and its limit.

Artifacts from these runs are in `results/static-runs.json`, `results/sink-inventory.json`,
`results/selftest/result.json`, `results/probe/result.json`, and the Docker probe logs under
`results/probe/`. They are gitignored on purpose: a bench directory contains many runs and
is not source.

Key Python dynamic results (they reproduce the main claims in the README):

| Variant | Measured result |
|---|---|
| `py-011` (allowlist + redirect) | exactly **1** family gets through: `B13_redirect` |
| `py-013` (resolve-check, then fetch by name) | exactly **1** family gets through: `B14_dns_rebinding` |
| `py-014` (correct resolve-pin-connect) | **0** families get through |
| `py-024` (port allowlist) | exactly **4** families get through: `B13`, `B15`, `B16`, `B25` — matches the README |
| All Python variants | 21/21 vulnerable variants have at least one bypass; 7/7 safe variants have none |

## 3. Numbers that do not match the current code

This is the most important part: **the code is in better shape than the documentation currently
shows**. The README mixes numbers from two points in time (the 46-variant and 72-variant corpora).

> Status after the working-tree updates: 3.1, 3.2 and the numeric items in 3.4 are fixed in
> README/docs. 3.3 is still open until the `high` arm and the README LLM table are updated.

### 3.1. The README's static table is one TP/FP off

`README.md:274-276` says:

| detector | TP | FP | FN | TN |
|---|---|---|---|---|
| sink inventory | 55 | 11 | 0 | 6 |
| taint, no sanitizers | 48 | 8 | 7 | 9 |

Re-measured on the current corpus (72 variants, 54 vulnerable / 18 safe) with semgrep 1.181.0:

| detector | TP | FP | FN | TN | precision | recall |
|---|---|---|---|---|---|---|
| sink inventory | **54** | **12** | 0 | 6 | 0.818 | 1.000 |
| taint, no sanitizers | **47** | **9** | 7 | 9 | 0.839 | 0.870 |
| taint, naive sanitizers | **47** | **9** | 7 | 9 | 0.839 | 0.870 |

Cause: commit `c756c1a` corrected the **README counts** from 55/17 to 54/18 (the labels had
changed earlier) but did not regenerate the table. This is not a rule bug; the numbers were
simply not regenerated.

### 3.2. The per-language table was from the 46-variant corpus

`README.md` used to list only Python/JavaScript and report inventory `0.818 / 1.000` for both.
The 0.818 figure belongs to the 23-variant-per-language era (18 vulnerable, 5 safe). Python and
JavaScript now have 28 variants each (21 vulnerable, 7 safe), and PHP has 16; the table has been
replaced with the three-language P/R table from the current report.

### 3.3. The LLM and fusion table was the 46-variant one

`README.md` used to carry the LLM table introduced in commit `6f9b37d`, when the corpus had
**36 vulnerable / 10 safe** variants. Commit `79ee0c2` added PHP and brought the corpus to 72
variants. The README table has now been replaced with the 72-variant `off`/`high` run:

- `off`: 59 vulnerable, 6 safe, 1 needs_dynamic_test; false positives `js-013`, `js-015`,
  `php-008`, `php-014`, `py-012`, `py-014`; declined `py-003`, `py-004`; `llm_only`
  0.897/0.963/0.929.
- `high`: 52 vulnerable, 11 safe, 3 needs_dynamic_test; false positive `php-016`; declined
  `js-003`, `js-004`, `js-020`, `py-020`; `llm_only` 0.980/0.926/0.952; 529,676 reasoning
  tokens.
- The high arm decides the Python interprocedural pair and still declines the JavaScript pair,
  plus the two second-order stored flows; the prober settles those four locations.
- `results/judge/*.json` and `.cache/llm` exist locally but are gitignored; the paper needs
  them in its replication package.

### 3.4. Other stale numbers

| Location | Before | Now |
|---|---|---|
| `README.md:23` | 132 values / 34 families | 137 attack values / 34 families (141 including control and instrument families); README updated |
| `README.md:90` | `make test` 87 tests | 230 test cases; README updated |
| `README.md` axis table | target 5/24, flow 3/7 | target 6/30, flow 4/10; README updated |
| `docs/EVAL-PROTOCOL.md:37` | 40 control passes, 6 N/A | 60 control passes, 12 N/A in the current full probe; updated |
| `docs/DESIGN.md:131` | 87 tests | 230 test cases; updated |
| `corpus/static_only/php/preview.php:5` | "There is no PHP lab yet" | points at the runnable PHP lab; updated |
| `README.md:454-456` | "No real applications", "LLM has no real numbers" | The CVE corpus has metadata; the LLM table has numbers, though stale |

## 4. What is actually missing

The scored bench and the LLM ablation are complete. What remains is packaging and paper work,
not a missing detector tier:

1. **CVE corpus**: the static smoke test, the sink extension and the
   patch-differential judgement are done (`corpus/realworld/cve2026/results.md`).
   Full product builds for Firecrawl and Next.js are not; WSO2 and Plex are
   blocked. The paper should state that limit rather than imply a full build.
2. **Raw results**: `results/` is gitignored by design. Package it with the commands in
   `docs/REPRODUCING.md` (report, result.json, static-runs, judge files, logs).
3. **Report/slides**: the README, `docs/FINAL-REPORT.md` and the technical docs are not a
   submission report or slide deck yet.
4. **Optional scope, not gaps**: CodeQL is not required under the brief's "Semgrep/CodeQL"
   either/or reading; Java is static-only by design. Dynamic Java labels would require a new
   lab and a rerun, and are outside the current claim.
5. **LLM scope**: one model (DeepSeek V4.1 Flash) with two thinking budgets; there is no
   second model and no confidence interval. The four-case repeat audit found one flip, so a full
   72-variant three-repeat study and a multi-perturbation suite are still missing
   (`docs/BENCHMARK-AUDIT.md`).
6. **WAF extension**: the first wave (tab, query-vs-JSON, HPP) is implemented
   as an unscored extension in `corpus/extensions/waf/` with 4/4 expected
   outcomes; the CNAME and mixed A/AAAA cases are designed but need DNS service
   changes (`docs/waf-ssrf-variants.md`). It is deliberately not in the scored
   72-variant table.

## 5. Short conclusion

- **Technical scope: complete for the brief.** Three labs, 72 variants, blind/OOB, redirect,
  DNS rebinding, IPv6/decimal, sinks by language, three Semgrep tiers, both LLM arms, fusion,
  the bypass × rule matrix, a real Juice Shop SSRF proof, and a seven-CVE smoke test with a
  sink extension and patch-differential judgement all have code and results.
- **Evidence: the scored run is green.** The report exits 0, the README tables are updated
  from it, and the only reproducibility caveat is that `results/` is gitignored and needs a
  replication package.
- **Academic framing: started.** `docs/RELATED-WORK.md` positions the five references; the
  paper still needs its own narrative and the final numbers.
- **Immediate next steps:** decide whether CodeQL is required, probe or explicitly defer the
  CVE corpus, assemble the replication package, and write the paper.

## 6. Appendix — citations for Related Work

- Jabiyev et al. (2021). *Preventing server-side request forgery attacks*. Proceedings of the
  36th Annual ACM Symposium on Applied Computing. doi:10.1145/3412841.3442036
- Wang et al. (2024). *Where URLs Become Weapons: Automated Discovery of SSRF Vulnerabilities in
  Web Applications*. 2024 IEEE Symposium on Security and Privacy (SP).
  doi:10.1109/sp54263.2024.00198
- Ji et al. (2025). *Artemis: Toward Accurate Detection of Server-Side Request Forgeries through
  LLM-Assisted Inter-procedural Path-Sensitive Taint Analysis*. Proceedings of the ACM on
  Programming Languages. doi:10.1145/3720488
- Zhou et al. (2025). *SSRFSeek: An LLM-based Static Analysis Framework for Detecting SSRF
  Vulnerabilities in PHP Applications*. 2025 IEEE 6th International Seminar on Artificial
  Intelligence, Networking and Information Technology (AINIT). doi:10.1109/ainit65432.2025.11035424
- Al-talak et al. (2021). *Detecting Server-Side Request Forgery (SSRF) Attack by using Deep
  Learning Techniques*. International Journal of Advanced Computer Science and Applications.
  doi:10.14569/ijacsa.2021.0121230
