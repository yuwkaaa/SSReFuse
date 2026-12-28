# Reproducing the measurement

This note is for a reader who wants to check the numbers without trusting the
working tree. It records the versions, the commands and the files that are
deliberately not committed.

## What is pinned

| component | version | where |
|---|---|---|
| PHP | 8.4.27 | `docker/Dockerfile` (`php:8.4.27-cli@sha256:d63e8b80...`) |
| Node | 24.19.0 | `docker/Dockerfile` (`node:24.19.0-bookworm-slim@sha256:a9f5f7c9...`) |
| Python | 3.13.5 (Debian trixie) | `docker/Dockerfile` |
| semgrep | 1.181.0 | `requirements-lock.txt` |
| Python packages | exact pins | `requirements-lock.txt` |
| Juice Shop | v20.1.1 | `corpus/realworld/juice-shop/docker-compose.yml` (`sha256:cd58d79c...`) |
| Juice Shop PoC Python | 3.13-slim | same compose file (`sha256:168d3a5d...`) |

The Docker base images are pinned by digest. The Juice Shop image was checked
against its OCI labels, the official project README and the GitHub `v20.1.1`
release before use; see `corpus/realworld/juice-shop/README.md`.

## Run the scored corpus

```sh
./docker/run.sh --build preflight
./docker/run.sh validate
./docker/run.sh selftest
./docker/run.sh probe
./docker/run.sh scan
./docker/run.sh leakage
./docker/run.sh report
```

The probe is the dynamic ground truth: it fires the catalog at every route and
writes `results/probe/result.json`. The scan writes `results/static-runs.json`
and `results/sink-inventory.json`. The leakage audit writes
`results/leakage.json`: exact duplicates, near-duplicate pairs and annotation
leaks, classified so scaffolding reuse is not counted as a duplicate. The
report writes `results/report.md` and
exits non-zero if the corpus has an unresolved problem (an unproven label, a
safe route with a bypass, or a failed control).

## Run the LLM arms

The judge is the only phase that needs the network. It reads source and writes
judgements; it does not start a lab.

```sh
./docker/run.sh --network judge --provider deepseek --model deepseek-flash \
                --effort off --rounds 2
./docker/run.sh --network judge --provider deepseek --model deepseek-flash \
                --effort high --rounds 2
./docker/run.sh report
```

Put the key in `.env` as `DEEPSEEK_API_KEY=...`. `.env` is gitignored and is not
mounted into the container; `run.sh --network` passes it with Docker's
`--env-file`. The cache is keyed on provider, model, temperature, thinking
budget and prompt text, so a rerun does not resample the same arm.

## Analysis scripts (E1/E2)

The E1/E2 integrity audit and fair-baseline tables are offline and need no key:

```sh
PYTHON_BIN=/tmp/ssrefuse-venv/bin/python bash analysis/run_e1_e2.sh
```

It writes variant-level CSVs and reports under `analysis/` and saves a
transcript in `analysis/transcripts/`. See `analysis/README.md`.

## Held-out E3 (D2) and E4 repeatability

D2 validation and the hermetic probe (run from the repository root):

```sh
./docker/run.sh python corpus/heldout/run_heldout.py validate
./docker/run.sh python corpus/heldout/run_heldout.py probe
./docker/run.sh --network python corpus/heldout/run_heldout.py llm --only both
python corpus/heldout/score_d2.py
```

The LLM arms above use the key in `.env` with cache disabled; saved results
are in `results/heldout/d2/` and committed summaries are in
`analysis/heldout/`.

## D4 multi-file held-out tier (2026-12-26)

D4 has 18 variants (12 vulnerable, 6 safe) over three three-file applications
(route file plus imported policy/job-store helpers) with neutral identifiers.
Validate and run the hermetic probe/static tiers:

```sh
python corpus/heldout/run_d4.py validate
./docker/run.sh python corpus/heldout/run_d4.py probe
./docker/run.sh python corpus/heldout/run_d4.py static
```

Static baselines over all three files per app (CodeQL 2.27.7 Python/JS with
custom-router source model, Psalm 7.51.1 PHP taint, pinned upstream
semgrep/semgrep-rules, plus the custom inventory/taint rules):

```sh
# CodeQL databases and analyses (paths as recorded in the static transcript)
# Psalm and upstream Semgrep (WSL scripts used for the saved artifacts)
wsl.exe -d kali-linux -u root -- bash analysis/static_tools/psalm_d4_wsl.sh
wsl.exe -d kali-linux -u root -- bash analysis/static_tools/semgrep_d4_wsl.sh
python analysis/heldout/score_d4_static.py
```

The four LLM arms (route-only whole-file, whole-file plus imported helper
modules, guard-aware without imports, guard-aware with imported helper modules
attached) run on the host with browser headers and a cache-disabled client:

```sh
UA_PY_PATH=/path/to/ua.py python analysis/d4_multifile_runner.py \
  --repeats 1,2,3 --workers 3
python analysis/d4_multifile_runner.py --summarize-only
python analysis/d4_report.py
```

All 216 row evaluations (4 arms x 18 variants x 3 repeats) are direct DeepSeek
API calls with cache disabled, temperature 0 and high reasoning effort; zero
residual errors. Repeat 1 ran first; repeats 2-3 were resumed after the balance
was restored (both direct, no OpenCode rows). Provider/model fields for 51
repeat-1 rows were backfilled from the direct-API run logs; the exact
provenance is recorded in `analysis/d4_multifile/run_metadata.json`. The raw
runner file is resumable and ignored by git. Results are under
`results/heldout/d4/`; committed
summaries are `analysis/d4_multifile/summary.json`,
`analysis/heldout/d4_report.md`, `analysis/heldout/d4_metrics.csv` (12 rows:
8 static baselines + 4 LLM arm means), `analysis/heldout/d4_predictions.csv`,
`analysis/heldout/d4_repeatability.csv`,
`analysis/heldout/d4_static_metrics.json`, and
`analysis/heldout/d4_overlap.json`; transcripts are under
`analysis/transcripts/2026-12-26-d4-*.log`.

Second reasoning-enabled model check (Qwen4-35B-A3B via OpenRouter, effort high,
cache disabled, three repeats per arm; requires `UA_PY_PATH` and
`OPENROUTER_API_KEY` in `.env`, browser headers from `ua.py`):

```sh
UA_PY_PATH=/path/to/ua.py python analysis/second_reasoning_runner.py \
  --dataset both --provider openrouter --model qwen/qwen4-35b-a3b \
  --effort high --workers 4 --repeats 1,2,3
python analysis/second_reasoning_summary.py
```

The runner writes raw rows under ignored `results/second_reasoning/`; committed
summaries are `analysis/second_reasoning/{summary.json,summary.md,d2_predictions.csv,d4_predictions.csv,d2_repeat_status.csv,d4_repeat_status.csv}`
and transcripts are `analysis/transcripts/2026-12-26-second-reasoning*.log`.
Repeat 1 used `max_tokens: 32768` after eight guard rows hit the initial 8192
cap with reasoning-only responses; repeats 2-3 were appended later and one
missing D4 repeat-3 row was retried. All 432 rows (3 repeats x 72 per dataset)
are present with zero residual missing rows.

Qwen-on D1 three-repeat check (same model/provider/effort/cache settings; 66
whole-file + 66 guard-aware locations per repeat = 396 evaluation rows):

```sh
UA_PY_PATH=/path/to/ua.py python analysis/qwen_d1_runner.py \
  --provider openrouter --model qwen/qwen4-35b-a3b --effort high \
  --workers 1 --repeats 1,2,3
python analysis/qwen_d1_summary.py
```

Raw rows are under ignored `results/qwen_d1/raw.jsonl`; committed outputs are
`analysis/qwen_d1/{summary.json,report.md,d1_predictions.csv,d1_variant_status.csv}`
and transcripts are `analysis/transcripts/2026-12-27-qwen-d1-*.log`. The
canonical raw has 396 rows and zero errors; whole-file mean F1 0.958 +/- 0.006
(range 0.951-0.962) vs guard-aware 0.942 +/- 0.010 (range 0.932-0.951; F1_ai
0.921; coverage 0.884; 7 semantic + 1 parse flip).

## Matched dataflow-slice arms (2026-12-26/27)

The matched OpenRouter DeepSeek V4.1 Flash batch runs whole-file, local-window,
and tree-sitter backward-dataflow arms over D1/D2/D4 with cache disabled,
temperature 0, high effort and browser headers (`OPENROUTER_API_KEY` and
`UA_PY_PATH` in `.env`/environment; resumable raw rows in ignored
`analysis/dataflow_slice/raw.jsonl`):

```sh
for R in 1 2 3; do
  UA_PY_PATH=/path/to/ua.py python analysis/dataflow_slice_runner.py \
    --datasets d1,d2,d4 \
    --methods whole_file_generic,whole_file_with_context,local_slice_generic,\
local_slice_guard,dataflow_slice_generic,dataflow_slice_guard \
    --repeat $R --provider openrouter --model deepseek/deepseek-v4.1-flash-1214 \
    --workers 4 --append-meta
done
python analysis/dataflow_slice_summary.py
```

Use `--repeat N` to add cache-disabled repeats; errors are skipped on resume.
The canonical raw has 1,830 successful records / 1,883 API calls (three
cache-disabled repeats per arm; each repeat covers the 610 evaluation rows)
and zero residual error rows; D1 slice arms run on 64 unique locations for 66
attributed variants, so 1,830 executed rows equal the 1,854 N x repeats total
minus 24 duplicate-variant evaluations. One repeat-3 JSON parse error was
retried and removed; transient HTTP 402 attempts and a first direct-API
partial attempt were archived under ignored `results/` and rerun/excluded.
The summary script writes `summary.json`, `summary.csv`, `predictions.csv`,
`variant_status.csv`, `slice_stats.csv` and `report.md` under
`analysis/dataflow_slice/`. `slice_stats.csv` audits all 118 paired flag
locations (sink included 118/118; request-source marker 112/112 input-bearing);
paired exact tests use modal variant verdicts across repeats and repeat-1
locations. `analysis/qwen_d1_summary.py` writes the separate Qwen-on D1 check.
The thirteen base data-driven tables in `paper/` are regenerated by
`analysis/package/generate_fresh_tables.py --root .` and copied to `tables/`.
The post-hoc omission table (Table 18) is generated by `sensitivity/sensitivity.py`
and packaged with `analysis/build_sensitivity_supplement.py`.
D5 results and overlap are rebuilt with `python analysis/heldout/score_d5_static.py`,
`python analysis/d5_qwen_summary.py`, `python analysis/d5_deepseek_summary.py`,
`python analysis/d5_overlap.py`, and `python analysis/heldout/d5_metrics.py`.
Transcripts: `analysis/transcripts/2026-12-26-dataflow-slice-fixed-r1*.log`,
`...-r2*.log`, `2026-12-27-dataflow-slice-r2*.log`, `...-r3b.log`,
`...-r3d.log`, and `2026-12-27-dataflow-slice-r3-summary.log`.

Clean same-day fixed-round 2x2 ablation (one cache-disabled repeat per cell,
one LLM round in every cell; same provider/model/prompts; 264 tasks):

```sh
UA_PY_PATH=/path/to/ua.py python analysis/clean_factorial_runner.py \
  --provider deepseek --model deepseek-flash --workers 6
python analysis/clean_factorial_summary.py
```

Raw rows are written under ignored `analysis/clean_factorial/raw.jsonl`; the
committed summary is `analysis/clean_factorial/summary.csv` and transcript is
`analysis/transcripts/2026-12-26-clean-factorial.log`.

E4 repeatability (host Python environment with the key in `.env`;
cache disabled inside the script for every call):

```sh
PYTHON_BIN=/tmp/ssrefuse-venv/bin/python bash analysis/run_repeatability.sh
```

This writes raw per-call records and summary CSVs under
`analysis/repeatability/` and a transcript in `analysis/transcripts/`.

E5 cross-model (second model family, clean full-D2 36-case run per arm with
reasoning disabled, 0/72 residual errors; key in
`.env` as `PROVIDER_API_KEY`, browser headers derived at runtime from `ua.py` passed
through `UA_PY_PATH`; cache disabled):

```sh
UA_PY_PATH=/path/to/ua.py python analysis/d2_qwen_runner.py \
  --only both --workers 3 --enable-thinking off --max-tokens 2048
python analysis/e5_d2_full_summary.py
python analysis/e5_d2_agreement.py
```

The full-D2 Qwen runner is resumable from
`analysis/e5_d2_cross_model/raw.jsonl`; the summary and agreement scripts write
`summary.json`, `summary.md`, `agreement.json` and provide the numbers for
`tables/e5_cross_model.tex`. The older D1 24-case runner
(`analysis/e5_cross_model.py`) and outputs under `analysis/e5_cross_model/` are
historical.

## Anonymous replication package (E8)

`python analysis/build_replication_package.py` builds the structured anonymous
package under `results/replication-package/` (and tarball + `.sha256`) with the
`README.md`, `LICENSE`, `MANIFEST.json`, `CHECKSUMS.sha256`, `environment/`,
`data/`, `results/`, `analysis/`, `expected/`, `documentation/` and sanitized
`source/` layout. Its offline check regenerates the expected tables and figures
from saved CSV predictions without an API key. Copy `MANIFEST.txt` commit lines
are omitted in the structured package; `docker/package_results.sh --anonymous`
omits them in the flat results archive as well.

## Package the results

`results/` is gitignored on purpose: a bench directory contains many runs, and
a paper should not make a repository clone carry every log. For a submission,
package the run separately:

```sh
{ echo "commit $(git rev-parse HEAD)"; echo "generated $(date -u +%FT%TZ)";
  echo "python $(python3 --version 2>&1)"; echo "semgrep $(semgrep --version 2>&1)";
  echo "node $(node --version 2>&1)"; echo "php $(php --version 2>&1 | head -1)";
} > results/MANIFEST.txt
tar -czf results/ssrefuse-results.tar.gz \
    results/MANIFEST.txt results/report.md \
    results/probe/result.json results/probe/access.jsonl \
    results/static-runs.json results/sink-inventory.json \
    results/llm-judgements.json results/judge \
    results/leakage.json results/cve-static.json results/extension-results.json \
    results/patch-diff.json results/waf-extension.json \
    corpus/realworld/cve2026/static-results.json \
    corpus/realworld/cve2026/dynamic-results.json \
    corpus/realworld/cve2026/extension-results.json \
    corpus/realworld/cve2026/patch-diff-results.json \
    corpus/realworld/cve2026/rebind-results.json \
    corpus/realworld/cve2026/agent-fallback-results.json \
    corpus/robustness/results.json \
    corpus/extensions/waf/results.json
```

The same steps are in `./docker/package_results.sh`; it writes
`results/ssrefuse-results.tar.gz` and its `.sha256`.

Include the exact commit hash and the versions above with that archive. A
reader who reruns the commands should get the same labels; the LLM answers are
served from the cache when the cache is included, and are resampled when it is
not. The archive is written under `results/` on purpose: it is a submission
artifact, not a tracked file.

## CVE smoke test

The eleven CVE records (eight revision pairs plus WSO2/Plex) have their own
harness under `corpus/realworld/cve2026/`:

```sh
# fetch the pinned sources into corpus/realworld/_src (gitignored)
# then run the static smoke test in the bench image
docker run --rm --network none --user 1000:1000 --cap-drop ALL \
  --security-opt seccomp=unconfined --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=512m \
  -v "$PWD/corpus/realworld/_src:/src:ro" \
  -v "$PWD/ssrefuse:/work/ssrefuse:ro" \
  -v "$PWD/rules:/work/rules:ro" \
  -v "$PWD/tests:/work/tests:ro" \
  -v "$PWD/corpus/realworld/cve2026:/work/corpus/realworld/cve2026:ro" \
  -v "$PWD/results:/work/results:rw" \
  -w /work -e PYTHONPATH=/work ssrefuse-bench:local \
  python /work/corpus/realworld/cve2026/static_bench.py

python3.13 -m venv /tmp/cve-venv
/tmp/cve-venv/bin/pip install mcp-atlassian==0.16.1 sap-cloud-sdk==0.45.1
/tmp/cve-venv/bin/python corpus/realworld/cve2026/dynamic_bench.py
```

Further harnesses build on the same sources (the added four pairs are covered by
`extension_bench.py`, `static_bench.py` and the expansion judge script
`analysis/d3_patch_diff_expansion.py`; arm D/E were run on the first four pairs):

```sh
# recall-oriented sink inventory over the same files (no network)
docker run --rm --network none --user 1000:1000 --cap-drop ALL \
  --security-opt seccomp=unconfined --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=512m \
  -v "$PWD/corpus/realworld/_src:/src:ro" \
  -v "$PWD/ssrefuse:/work/ssrefuse:ro" \
  -v "$PWD/rules:/work/rules:ro" \
  -v "$PWD/tests:/work/tests:ro" \
  -v "$PWD/corpus/realworld/cve2026:/work/corpus/realworld/cve2026:ro" \
  -v "$PWD/results:/work/results:rw" \
  -w /work -e PYTHONPATH=/work ssrefuse-bench:local \
  python /work/corpus/realworld/cve2026/extension_bench.py

# patch-differential LLM judgement: vulnerable vs fixed line, same prompt
python corpus/realworld/cve2026/patch_diff.py

# real DNS-rebinding proof for the mcp-atlassian 0.17.0 fix (needs root and
# a fresh network + mount namespace; run from WSL Kali)
sudo unshare -nm /tmp/cve-venv/bin/python \
  corpus/realworld/cve2026/b14_rebind_proof.py --setup

# arm D: known sink line, LLM locator fallback, import-following judge
python corpus/realworld/cve2026/agent_fallback.py

# arm E: original four files with a plain-regex candidate generator (no Semgrep)
python corpus/realworld/cve2026/arm_e_regex.py

# cache-disabled fresh D3 judge repeats (old four direct; added four OpenRouter)
python analysis/d3_patch_diff_fresh.py
UA_PY_PATH=/path/to/ua.py python analysis/d3_patch_diff_expansion.py \
  --provider openrouter --model deepseek/deepseek-v4.1-flash-1214 --effort high
```

`patch_diff.py` uses the repository's own Python environment (with `ssrefuse`
importable and `DEEPSEEK_API_KEY` in `.env`), not the bench container, because
the judge tier is the only phase that needs the network. It writes
`results/patch-diff.json`.

The table and the blocked targets are in `corpus/realworld/cve2026/results.md`.
The base static zeros are rule misses, not a clean result: the base inventory
does not name the session-method, OAuth-token, client-object, fluent PHP send,
helper-call, Playwright-navigation or proxy-hop sink shapes. The extension finds
all 16 sink rows within five lines (14 exact, 2 offset by 1-4 lines), but
finds them in the fixed versions
too; only the patch-differential judgement asks whether the guard holds.

## Real-world check

```sh
./corpus/realworld/juice-shop/run.sh
```

This starts the pinned Juice Shop image and an unpublished canary on an
internal Docker network, then asks Juice Shop to fetch
`http://canary:8080/ssrf-proof` through `POST /profile/image/url`. The proof is
`logs/poc-result.txt`; the official 6-star `ssrfChallenge` is also solved. The
logs are gitignored.

## What can differ between machines

- The testbed is hermetic and checks that `1.1.1.1:443` and `example.com` are
  unreachable before measuring. If that check fails, the run refuses to start.
- DNS rebinding is bounded: the prober retries up to six times and records how
  many attempts it used.
- The PHP runtime floor is enforced: a PHP below 8.4.27 is refused because the
  lab is fed attacker-shaped input and older builds carry CVE-2026-109618/619.
- The JavaScript lab is measured on Node 24.19.0. Node 24's `http.get` calls a
  custom lookup with `{ all: true }`; the route handles both the array and the
  three-argument callback forms. This was a real control failure and is
  documented in `docs/EVAL-PROTOCOL.md`.
