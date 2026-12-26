# D4 — multi-file held-out benchmark (external-validity tier)

D4 is a separately authored 18-variant benchmark for testing whether single-file
detectors and LLM prompts change behaviour when guards and storage helpers live
in sibling modules. It has 12 vulnerable and 6 safe variants across three
multi-file applications:

- `py_worker/` — Python/Flask scan worker: `app.py`, `url_policy.py`,
  `job_store.py`
- `node_router/` — Node standard-library proxy router: `server.js`,
  `url_policy.js`, `job_store.js`
- `php_dispatcher/` — PHP built-in-server fetch dispatcher: `index.php`,
  `url_policy.php`, `job_store.php`

Each app has the same six route shapes, one per guard template `M0`–`M5`, with
neutral route paths and neutral helper/function names so a detector cannot
guess the verdict from the identifier alone:

| guard template | behaviour | label |
|---|---|---|
| `M0_passthrough_helper` | helper returns the URL unchanged | vulnerable |
| `M1_helper_denylist_original_url` | helper parses hostname against a blocklist; route fetches original URL | vulnerable |
| `M2_helper_prefix_original_url` | helper checks a raw origin prefix; route fetches original URL | vulnerable |
| `M3_helper_stored_flow` | helper stores URL in a job module; separate route fetches it | vulnerable |
| `M4_helper_exact_allowlist` | helper enforces scheme and exact partner host; route refuses redirects | safe |
| `M5_helper_path_only` | helper confines input to a path suffix and fixed partner authority | safe |

The route file alone contains the handler, the neutral helper call, and the
outbound sink; the helper modules contain the validation or storage logic.
Every call in the route file has comment/docstring stripping applied by the
detector pipeline, and all labels are execution-confirmed.

## Provenance and overlap

D4's helper modules are newly written. The route files reuse generic request
dispatch/response boilerplate from D2, so identifier 5-token shingle
containment is reported explicitly in `analysis/heldout/d4_overlap.json`
(computed by `analysis/d4_overlap.py`):

| app | route vs D1 | route vs D2 | helpers vs D1 | helpers vs D2 |
|---|---:|---:|---:|---:|
| Python | 28.4% | 45.0% | 20.0% | 27.7% |
| JavaScript | 36.2% | 68.0% | 10.5% | 13.8% |
| PHP | 4.6% | 47.4% | 2.2% | 11.7% |

D4 therefore tests a new multi-file decomposition and new guard locations
(and neutralized names), not fully independent server scaffolding. It is kept
separate from D1 and D2 in all reported tables.

## Dynamic confirmation and frozen files

Labels were checked with the same hermetic dynamic prober used for D1/D2 before
any detector was scored: all 18 declared labels matched (12 vulnerable with
measured bypasses, 6 safe with none; 0 mismatches). The probe run is recorded
in `analysis/transcripts/2026-12-26-d4-probe.log`; static detector runs are in
`analysis/transcripts/2026-12-26-d4-static.log`. File hashes are in
`MANIFEST.sha256`.

## Run

```sh
python corpus/heldout/run_d4.py validate
./docker/run.sh python corpus/heldout/run_d4.py probe
./docker/run.sh python corpus/heldout/run_d4.py static
python analysis/d4_multifile_runner.py --dry-context
```

`run_d4.py` writes probe and static outputs under `results/heldout/d4/` so D1
and D2 result trees are untouched. Static baselines also include pinned
upstream semgrep/semgrep-rules over all three files per app, CodeQL 2.27.7
(Python, JavaScript out-of-box and custom-router source model) and Psalm
7.51.1 taint over `index.php` plus both helper modules; see
`analysis/static_tools/{semgrep_d4_wsl.sh,psalm_d4_wsl.sh}`,
`analysis/heldout/score_d4_static.py`, and
`analysis/transcripts/2026-12-26-d4-static-baselines.log`. The LLM arms are in
`analysis/d4_multifile_runner.py`; results and scripts are described in
`analysis/d4_multifile/summary.md`, `analysis/heldout/d4_report.md`, and
`docs/REPRODUCING.md`.

The D4 LLM run is three clean cache-disabled repeats per arm at temperature 0
with comments stripped. Four arms are evaluated: `whole_file_generic` receives
the route file only; `whole_file_with_context` receives the same whole-file
generic prompt plus imported helper modules; `guard_no_context` is the
local-window guard-aware judge without helper modules; `guard_with_context`
attaches the same imported helper modules as `whole_file_with_context` to the
guard-aware judge. All 216 row evaluations (4 arms x 18 variants x 3 repeats)
are direct DeepSeek API calls with cache disabled, temperature 0 and high
reasoning effort; residual errors are zero. Committed metrics include
three-repeat means, definite TN separated from abstention, and
abstention-as-incorrect views (`F1_ai`, `MCC_ai`, `BA/Spec_ai`).
