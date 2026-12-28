#!/usr/bin/env python3
"""Build the anonymous E8 replication package under results/.

The package layout follows the SecDev 2027 plan:
  replication-package/{README,LICENSE,MANIFEST.json,CHECKSUMS.sha256}
  environment/ data/ results/ analysis/ expected/ documentation/ source/

The package is built from working-tree files, normalizes absolute runner paths
to repository-relative paths for double-anonymous review, and never includes
.env, .git, results/ bench logs, or corpus/realworld/_src.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tarfile
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
OUT_DEFAULT = REPO / "results" / "replication-package"
TAR_DEFAULT = REPO / "results" / "ssrefuse-replication-package.tar.gz"

SKIP_DIR_NAMES = {"__pycache__", ".pytest_cache", ".git", "logs", "_src",
                  "node_modules", "transcripts"}
SKIP_SUFFIXES = {".pyc", ".pyo", ".log", ".gz", ".zip", ".env"}
SKIP_NAMES = {".env", ".gitignore", "raw.jsonl", "raw_sample.jsonl",
              "build_replication_package.py", "build_sensitivity_supplement.py",
              "test_sensitivity.py", "sensitivity_omissions.tex"}


def _sanitize(text: str) -> str:
    # Replace host-specific absolute prefixes with repository-relative paths.
    host_prefix = "/mnt/c/" + "Users/"
    patterns = [
        re.escape(host_prefix) + r"[^/\s\"']+/Documents/SSReFuse/",
        r"C:[\\/]Users[\\/][^\\/\s\"']+[\\/]Documents[\\/]SSReFuse[\\/]",
        r"file:///C:/Users/[^/\s\"']+",
        r"[A-Za-z]:[\\/]Users[\\/][^\\/\s\"']+",
        r"/mnt/c/Users/[^/\s\"']+",
        re.escape(str(REPO).replace("\\", "/") + "/"),
        r"/work/",
    ]
    for pat in patterns:
        text = re.sub(pat, "", text)
    # Redact provider endpoint/key-env identifiers for double-anonymous review.
    text = text.replace("PROVIDER_API_KEY", "API_KEY")
    return text


def _copy_file(src: Path, dest: Path, sanitize: bool = True) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    try:
        data = src.read_bytes()
    except OSError:
        return
    suffix = src.suffix.lower()
    if sanitize and suffix not in (".png", ".jpg", ".jpeg", ".gif", ".pdf", ".ico"):
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            dest.write_bytes(data)
        else:
            dest.write_text(_sanitize(text), encoding="utf-8", newline="")
    else:
        dest.write_bytes(data)


def _copy_tree(src: Path, dest: Path) -> None:
    if not src.exists():
        return
    for path in sorted(src.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(src)
        if any(part in SKIP_DIR_NAMES for part in rel.parts):
            continue
        if (path.name in SKIP_NAMES
                or path.name.startswith("raw-")
                or path.suffix.lower() in SKIP_SUFFIXES):
            continue
        _copy_file(path, dest / rel)


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _collect_versions() -> dict:
    image = "ssrefuse-bench:local"
    try:
        proc = subprocess.run(
            ["docker", "run", "--rm", "--entrypoint", "sh", image, "-c",
             "python --version 2>&1; semgrep --version 2>&1; "
             "node --version 2>&1; php --version 2>&1 | head -1"],
            capture_output=True, text=True, timeout=120)
        if proc.returncode == 0:
            lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
            python = next((l for l in lines if l.startswith("Python ")), "Python 3.13.5")
            semgrep = next((l for l in lines if re.match(r"^\d+\.\d+\.\d+", l)), "1.181.0")
            node = next((l for l in lines if re.match(r"^v\d+\.\d+", l)), "v24.19.0")
            php = next((l for l in lines if l.startswith("PHP ")), "PHP 8.4.27")
            return {
                "source": image,
                "python": python,
                "semgrep": semgrep.split()[0],
                "node": node,
                "php": php.split(" (")[0],
                "codeql": "2.27.7",
                "psalm": "7.51.1",
            }
    except Exception:
        pass
    return {
        "source": "recorded in transcripts and static baseline reports",
        "python": "Python 3.13.5",
        "node": "v24.19.0",
        "php": "PHP 8.4.27",
        "semgrep": "1.181.0",
        "codeql": "2.27.7",
        "psalm": "7.51.1",
    }


PACKAGE_README = """# SSReFuse replication package (anonymous)

Artifact for the double-anonymous SecDev 2027 submission. The package contains
the stored predictions, probe results, fresh-run summaries, cost tables and
generators. `verify_offline.py` checks the package data and regenerates the
thirteen base data-driven paper tables (E2, E3-D2, E4 repeatability, E5
cross-model, D4, D5, three-repeat 2x2 factorial, clean 2x2 factorial, coverage,
cost, runtime divergence, matched batch, and paired exact tests) byte-for-byte
from saved CSV/JSON artifacts under `results/`; paper Table 18 (post-hoc
omissions) is generated from the same saved observations by the separate
`sensitivity-supplement.zip` companion (`verify_sensitivity.py`). The base
package keeps its 13-table manifest separate from that companion. It recomputes the matched dataflow
summary metrics and API accounting from the per-location prediction and
per-variant status rows, and also checks the stored-prediction
E2/E4/D2 intermediate tables. Only the three definition tables (taxonomy,
corpus audit, attack-family legend) are static copies under
`expected/tables/paper/`; the D3 case-study table is static-formatted but its
headline counts are recomputed from the packaged de-identified D3 verdict and
extension-match CSVs (and the table must contain the recomputed tokens). The
package build fails if any fresh table differs from its paper copy. Rerunning the dynamic probe or LLM experiments from
scratch requires the source tree under `source/` and the pinned container image
described in `source/docker/`.

## Layout

- `data/` — `cases.csv` (72 D1 variants), `labels.csv`, `partitions.csv`
  (`paired_inventory` = 66), `provenance.csv`.
- `results/` - `predictions.csv` (8 methods x 66 paired), `exclusions.csv`, `metrics.csv`,
  `repeatability.csv` (E4), `costs.csv` (measured costs), E5 full-D2 Qwen summaries
  (`e5_d2_summary.json`, `e5_d2_agreement.json`, `e5_d2_summary.md`) plus the earlier
  D1 24-case `cross_model_report.md`, `e6_e7_report.md`, D2 held-out summaries,
  D4 multi-file external-validity summary/report/metrics/predictions/repeatability/per-repeat status/static baselines, D5 post-hoc single-file replication tier summary/report/metrics/repeatability/static metrics/overlap plus de-identified DeepSeek and Qwen prediction CSVs, Qwen second-reasoning summaries,
  `factorial_summary.csv`, `clean_factorial_summary.csv`, `repeatability_flip_split.csv`, `d2_repeatability_summary.csv`,
  `dataflow_slice_summary.json` (matched five-arm tree-sitter backward dataflow slice run on D1/D2/D4),
  `dataflow_slice_predictions.csv` and `dataflow_slice_variant_status.csv`
  (de-identified per-location verdicts and per-variant attributed statuses),
  and `dataflow_slice_stats.csv` (slice-size and sink/source audit over the 118
  paired inventory locations; 120 variants), `qwen_d1_summary.json` plus
  per-location/prediction CSVs (Qwen-on D1 three-repeat cross-model check),
  `coverage_common_definite.csv`, `static_baseline_summary.csv` (2026-12-25
  follow-up), D2 identifier-anonymized whole-file result, and
  `d1_probe_result.json` / `d2_probe_result.json` / `d4_probe_result.json`
  (execution-oracle probe rows), `d3_fresh_verdicts.csv` (16 de-identified
  vulnerable/fixed verdict rows for the eight CVE pairs),
  `d3_extension_matches.csv` (16 extension rows with declared/matched line and
  match kind), `d3_slicer_containment.json` (automatic slicer containment over
  19 context blocks: 2 contained, Firecrawl only, after the TypeScript-grammar
  fix), and `express_control_semgrep.json` (pinned upstream Semgrep rules on
  the six-route Express control: 0 findings, 0/3 vulnerable flagged), plus
  `template_level_stats.json` (template-clustered view of the matched-batch
  tests).
- `analysis/` — `compute_metrics.py`, `statistical_analysis.py`,
  `generate_tables.py`, `generate_figures.py`, `verify_offline.py`.
- `expected/tables/`, `expected/figures/` - reference outputs regenerated by
  the scripts above, including `expected/tables/fresh/` (data-driven paper
  tables regenerated from saved CSV/JSON) and copied paper tables under
  `expected/tables/paper/`.
- `documentation/` — `experimental_protocol.md`, `labeling_guidelines.md`,
  `threats_to_validity.md`.
- `source/` - sanitized source tree (labs, held-out D2/D4/D5 apps, rules, tests,
  container scripts, analysis scripts and baseline artifacts).
- `environment/` — pinned requirements and measured runtime versions.
- `MANIFEST.json`, `CHECKSUMS.sha256` — file inventory and hashes.

## Offline verification (no API key, no network)

```sh
python analysis/verify_offline.py --root .
```

`verify_offline.py` checks required files and counts, recomputes the matched
dataflow summary and the Qwen-on D1 summary from per-location prediction/status
rows, regenerates the stored
E2/E4/D2 intermediate tables and summary figures plus all thirteen base
data-driven fresh paper tables from saved CSV/JSON artifacts in a temporary
directory (Table 18 is checked by the separate sensitivity supplement),
compares them byte-for-byte with `expected/tables/` and
`expected/tables/paper/`, and scans for identity/path tokens. Do not run
`generate_tables.py --root .` or `generate_fresh_tables.py --root .` before
verifying: they overwrite reference files in place and make comparison
circular. The taxonomy, corpus-audit, and attack-family legend tables are
static copies under `expected/tables/paper/`; the D3 case-study table is
static-formatted with its headline counts recomputed and checked from the
packaged D3 verdict/extension CSVs.
Raw `predictions.csv`/`d2_metrics.csv` retain `cascade_high` rows; the cascade is
oracle-assisted and excluded from the paper's independent-method comparisons.
Qwen full-D2 cross-model results (one clean cache-disabled reasoning-disabled
run per arm; 0/72 residual errors; a thinking-enabled trial failed after ~300 s
with malformed responses on 11/36 whole-file calls) are in `results/e5_d2_summary.json` and
`results/e5_d2_agreement.json`; D2 repeatability (three completed repeats; the
earlier HTTP 402 attempt was rerun) is documented in
`results/d2_repeatability_statistics.md`. Qwen-on D1 (three cache-disabled
repeats per arm; 396 rows; whole-file F1 0.958 +/- 0.006 vs guard-aware
0.942 +/- 0.010) is in `results/qwen_d1_summary.json` with per-location
prediction and variant-status CSVs. The package is anonymous: no author
fields, personal paths, Git metadata or commit hash are included; runner
absolute paths in copied JSON results were normalized to repository-relative
paths, and provider endpoint/key-env identifiers were redacted.

## Rerunning from source

The pinned container is in `source/docker/` (source mounts are read-only and
experiments run networkless except the LLM judge). Typical commands from
`source/`:

```sh
./docker/run.sh validate
./docker/run.sh probe
./docker/run.sh scan
./docker/run.sh report
./docker/run.sh python corpus/heldout/run_heldout.py validate
./docker/run.sh python corpus/heldout/run_heldout.py probe
./docker/run.sh python corpus/heldout/run_heldout.py static
python corpus/heldout/run_d4.py validate
./docker/run.sh python corpus/heldout/run_d4.py probe
./docker/run.sh python corpus/heldout/run_d4.py static
python analysis/d4_multifile_runner.py --dry-context
python corpus/heldout/run_d5.py validate
./docker/run.sh python corpus/heldout/run_d5.py probe
./docker/run.sh python corpus/heldout/run_d5.py static
python analysis/heldout/score_d5_static.py
python analysis/d5_deepseek_openrouter_runner.py --repeats 1,2,3 --workers 4 --effort high
python analysis/d5_qwen_openrouter_runner.py --repeats 1,2,3 --workers 4 --effort high
```

E1/E2 analysis scripts are in `source/analysis/`. E4 repeatability uses
`source/analysis/repeatability_runner.py` with cache disabled; E4 prediction and
cost CSVs in `results/` are the saved outputs used by `statistical_analysis.py`.
The full source tree is included for traceability; LLM reruns need the API key
in `.env` (excluded from this package).
"""

PROTOCOL_DOC = """# Experimental protocol

## D1 benchmark (primary)

- 72 variants across three applications (Python/Flask, Node standard library,
  PHP built-in server): 54 vulnerable and 18 safe variants.
- Variant spans come from `@ssrefuse:begin/end` source markers; the loader
  validates markers against `corpus/ground-truth.yaml`. Shared helpers map to
  every variant that routes through them via `Corpus.attribute_all`.
- 16 non-`G0` guard/flow codes (17 taxonomy codes including `G0` none:
  `G0`-`G14`, `G17`, `G19`) and 36 payload families (34 attack, 1 instrument,
  1 benign control) are defined in the ground-truth meta and payload catalog.
- A hermetic unprivileged network namespace starts fake internal services, a
  DNS zone, an out-of-band canary and the labs. Every probe runs isolation
  controls and per-language detector positive controls.
- Labels are established by execution: a vulnerable variant has at least one
  measured attack family verdict `reached_internal`; `reached_not_disclosed`
  and out-of-band instrument verdicts are not counted as bypasses. A safe
  variant has zero measured attack bypasses and a recorded `why_safe`.

## Evaluation views (E1/E2)

1. `end_to_end_72` — all 72 variants; abstention/no candidate counts as no alert.
2. `paired_inventory_66` — 66 variants proposed by the inventory, common to all
   candidate-based methods (corrected from the earlier attribution bug that
   dropped `py-004` and `js-004`).
3. `selective_definite` — variants where a method returned a definite verdict,
   reported with N, coverage and abstention rate.

Metrics: precision, recall, F1, MCC, balanced accuracy, specificity, coverage
and abstention rate. Methods: always-positive, upstream Semgrep rules, custom
inventory, custom taint, whole-file generic LLM (high), one-round sliced LLM,
guard-aware sliced LLM (high), and an oracle-assisted cascade. The cascade
uses the ground-truth prober to resolve abstentions and is reported separately,
excluded from independent-method comparisons. The 2026-12-25 update adds fresh
cache-disabled slice-generic and whole-file guard-aware cells (three repeats
per 2x2 cell), CodeQL 2.27.7 (Python/JavaScript, plus a custom Node-router
source model) and Psalm 7.51.1 (PHP) static baselines, and coverage /
common-definite analysis. A safe label is bounded to the declared payload
catalog, testbed, and pinned runtimes; it is not proof of absolute safety.

## D2 independent held-out benchmark (E3)

- 36 new variants (24 vulnerable / 12 safe) over three applications with new
  routes and a separate guard taxonomy `H0`-`H9`; some boilerplate constants
  and router helpers are shared with D1 (identifier 5-token shingle
  containment 39.3% JS, 37.3% Python, 6.7% PHP; `analysis/d2_overlap.py`).
  Files were frozen (SHA-256 in `MANIFEST.sha256`)
  before any detector was run.
- Declared labels were checked by the dynamic prober before detector scoring;
  all 36 matched (24 vulnerable with measured bypasses, 12 safe with none).
- Methods scored on D2: always-positive, upstream Semgrep, inventory, taint,
  whole-file generic LLM (high, cache disabled), guard-aware LLM (high, cache
  disabled), plus covered-subset CodeQL (Python/JS) and Psalm (PHP) baselines.
  Three cache-disabled repeats completed (an earlier repeat-3 attempt failed
  pre-inference with provider HTTP 402 and was rerun after balance restored);
  the oracle-assisted cascade is excluded from independent comparisons. Three
  views (36 / paired inventory / selective definite) and costs are reported.

## D4 multi-file external-validity tier (2026-12-26)

- 18 new variants (12 vulnerable / 6 safe) over three three-file applications
  (Python/Flask, Node standard library, PHP built-in server), with imported
  policy and job-store helper modules; neutral route, handler and helper names.
- Six guard templates (M0-M5) mirror passthrough, denylist, prefix, stored-flow,
  exact-allowlist, and path-only behaviour; labels were dynamic-prober confirmed
  with zero mismatches.
- Static baselines receive all three files per app: pinned upstream
  semgrep/semgrep-rules SSRF rules, custom inventory/taint, CodeQL 2.27.7
  (Python, JavaScript out-of-box, JavaScript custom-router source model) and
  Psalm 7.51.1 (PHP taint over index.php + helpers).
- Four cache-disabled direct-API LLM arms, three repeats each: route-only
  whole-file generic, whole-file generic plus imported helpers, guard-aware
  without imports, and guard-aware with imported helper modules attached.
  Whole-file and guard-aware context pairs hold model, prompt schema and
  rounds fixed; only imported context differs. All 216 row evaluations
  (4 arms x 18 variants x 3 repeats) are direct API calls from 266 requests
  with zero residual errors; 51 repeat-1 provider/model fields were backfilled
  from the direct-API run logs. D4 exposes definite TN separately from
  abstention and reports abstention-as-incorrect metrics (F1_ai, MCC_ai,
  BA/Spec_ai). D4 is reported separately from D1 and D2.

## D5 post-hoc single-file replication tier (2026-12-27)

- 24 variants (15 vulnerable / 9 safe) in three new app files (Python/Flask,
  Node standard library, PHP built-in server) with eight templates S0-S7 that
  mirror earlier mechanism families (unchecked, origin-prefix, port allowlist,
  decode-check-original, stored queue, exact-host, fixed-origin id,
  canonical-origin) and share D2 scaffolding (5-token containment
  0.46/0.60/0.41 Python/JS/PHP). D5 adds no new mechanism families; files were
  hashed after scoring, so it is a post-hoc replication tier, not a
  pre-registered held-out test.
- The dynamic prober confirmed all 24 labels with zero mismatches (15 vulnerable
  with reproduced bypasses, 9 safe with none).
- Static baselines: upstream semgrep/semgrep-rules SSRF rules, custom
  inventory/taint, CodeQL 2.27.7 (Python, JavaScript out-of-box, JavaScript
  custom-router source model) and Psalm 7.51.1 (PHP), scored by
  `analysis/heldout/score_d5_static.py` with zero unattributed findings.
  Upstream Semgrep has 0% JavaScript recall at every tier (D1/D2/D4/D5):
  its Express rule models only the `request` package, and the pinned rule
  pack flags 0/6 routes (0/3 vulnerable) on the six-route Express control
  (`results/express_control_semgrep.json`); per-language paired F1 is D1
  0.789 Python / 0.880 PHP, D2 0.778 / 0.667, D4 0.333 / 0.000, D5 0.769 / 0.727.
- Two reasoning-enabled models each run whole-file generic and guard-aware arms
  with three cache-disabled repeats per arm (24 variants x 2 arms x 3 repeats =
  144 evaluations per model): DeepSeek V4.1 Flash via OpenRouter
  (`deepseek/deepseek-v4.1-flash-1214`) and Qwen4-35B-A3B via OpenRouter
  (`qwen/qwen4-35b-a3b`, effort high). Fresh D5/D3 provider logs are withheld;
  stored historical result JSONs under `source/` retain model reasoning; de-identified
  per-location verdicts and per-location/repeat metrics ship under `results/`. A
  separate 24-variant D5 overlap audit is in `results/d5_overlap.json`.

## Matched parser-backed dataflow slicing

The matched fresh OpenRouter DeepSeek V4.1 Flash batch runs whole-file,
local-window, and tree-sitter backward-dataflow arms over D1/D2/D4 with cache
disabled, temperature 0, high effort and browser headers, with three
cache-disabled repeats per arm (1,830 evaluation rows from 1,883 API calls,
zero residual errors; D1 slice arms run on 64 unique locations for 66
attributed variants, so 1,830 executed rows equal the 1,854 N x repeats total
minus 24 duplicate-variant evaluations). D4 adds a matched whole-file+helpers
arm and auto-sliced helper context. The slice audit covers 118 paired flag
locations (120 variants): sink included 118/118 and a request-source marker at
all 112 input-bearing locations (six fixed-target safe controls have no input).
Per-location predictions, per-variant attributed statuses, and the slice audit
ship under results/; `verify_offline.py` recomputes the summary metrics and
call/token/time accounting from them, then regenerates the matched-batch and
paired-test tables. Paired exact tests use modal variant verdicts across
repeats and repeat-1 locations. The slicer is a syntactic backward slice, not
a full PDG; no external SSRF analyzer was run.

## D3 historical revision pairs (E3)

Exploratory case study of eight public CVE revision pairs (16 revisions,
Python/Node.js/PHP; four pairs added 2026-12-27): base static tiers produce
0/8 candidates at the declared wrapper/target lines on the vulnerable revisions
(including a targeted SAP destination/_http.py rescan with 0 findings), while
base inventory still emits lower-level candidates away from those wrapper
lines (Typecho Client.php curl_exec: 1; Vvveb functions.php curl: 15;
smallcode fetch: 2). The recall extension finds 16/16 sink rows within five
lines (14 exact, 2 offset by 1-4 lines; Next.js extension target differs from
the patch-diff target). Automatic slicer containment is 2/19 context blocks
(Firecrawl only; vulnerable 1/1, fixed 1/5) after adding TypeScript/TSX
grammar support (`tree-sitter-typescript`). The clean cache-disabled
patch-differential judge uses neutral revision-relative context headings (no
fixed/vulnerable labels) and all eight pairs via OpenRouter
`deepseek/deepseek-v4.1-flash-1214` (alias not independently pinned); it flags
6/8 vulnerable revisions (n.d. on mcp-atlassian 0.16.1 and smallcode 1.0.2)
and calls 3/8 fixed sides safe (Firecrawl, Next.js, Typecho; 3/8 pairs
discriminated). Five fixed sides are not judged safe: mcp-atlassian 0.17.0
and SAP 0.45.2 return n.d.; fast-mcp-telegram 0.30.1, Vvveb 1.0.8.6 and
smallcode 1.1.0 are residuals judged vulnerable. Four residual fixed sides
(mcp-atlassian, fast-mcp, Vvveb, smallcode) have reduced local proofs; SAP
fixed is safe by review; the Vvveb proof executes validateUrl() with resolve
entries (:443 only), not getUrl()/html_entity_decode() (pre-decode is source
review); smallcode proof is guard-level Node only. mcp-atlassian
static/extension/loc targets are attachments.py:194/198 while the judge runs at
servers/main.py:486/504 (no outbound HTTP call). Vvveb/smallcode contexts were
corrected once in the earlier expansion pass; the clean run uses them. A
whole-file generic baseline (with and without related context, first four pairs
only) calls 3/4 vulnerable revisions vulnerable and 4/4 fixed revisions safe,
but matches both tiered labels on only 2/4 pairs (SAP and Next.js). Label
evidence is tiered (reduced local proofs for mcp-atlassian, SAP-vulnerable,
fast-mcp-telegram, Vvveb and smallcode; source review/judgement for the rest);
not a population estimate.

## E4 repeatability, factorial, and statistics

- Second reasoning-enabled model check: `qwen/qwen4-35b-a3b` via OpenRouter,
  effort high, cache disabled, three repeats per arm on D1 (both arms), D2
  (both arms), D4 (four arms), and D5 (both arms); 972 rows total (D1 396 +
  D2/D4 432 + D5 144; repeat 1 initial 8192 max-token cap caused 8
  reasoning-only failures on D2/D4, retried with max_tokens 32768; repeats 2-3
  appended later). D1 whole-file mean F1 0.958 +/- 0.006 vs guard-aware 0.942
  +/- 0.010 (F1_ai 0.921; coverage 0.884; 7 semantic + 1 parse flip); D2
  whole-file mean F1 1.000 vs guard-aware 0.956 +/- 0.040; D4 route-only
  whole-file 0.545 +/- 0.218 -> +helpers 0.986 +/- 0.025 and guard-aware
  0.552 +/- 0.137 -> +helpers 0.971 +/- 0.025; D5 whole-file 0.989 +/- 0.020
  vs guard-aware 0.978 +/- 0.019 (ranges overlap). The OpenRouter
  `qwen/qwen4-35b-a3b` alias is provider-managed; the served backend snapshot
  was not independently pinned.
- Clean same-day fixed-round 2x2 ablation on the same 66 paired D1 variants:
  one cache-disabled repeat per cell, one LLM round in every cell, all four
  cells run in two same-day invocations after a host interruption (59 + 205
  tasks; `analysis/clean_factorial/run_metadata.json`,
  `analysis/clean_factorial_runner.py`, `clean_factorial_summary.csv`).
- Two LLM methods (`whole_file_generic_high`, `guard_aware_high`) over the
  corrected 66-variant paired inventory set, three independent repeats on D1
  and three completed repeats on D2, temperature 0, high reasoning effort,
  response cache disabled for every call. Per-repeat metrics; verdict/positive
  flip rates; abstention sensitivity; exact Mcnemar tests on modal and
  per-repeat paired correctness; paired variant bootstrap (10,000 resamples)
  and app-cluster bootstrap for transparency (three applications).
- 2026-12-25 factorial arms in `results/factorial_summary.csv`: fresh
  cache-disabled one-round, thinking-off, slice-generic, and whole-file
  guard-aware cells; all four 2x2 cells now have three repeats (whole-file
  generic 0.994 and whole-file guard-aware 0.994 mean F1, slice generic 0.974,
  slice guard-aware 0.914). Context, schema, and rounds remain partly
  confounded and the paper treats slicing attribution as a supported
  hypothesis, not an isolated cause. An earlier repeat-3 attempt was blocked by
  provider balance; it was rerun after balance was restored.
- D2 identifier/route anonymization replicate: whole-file generic baseline
  with static route segments and handler names mapped to neutral tokens while
  preserving parameter placeholders, line numbers, prompt, and cache settings
  scores 24/0/0/12, identical to the original.
"""

LABEL_DOC = """# Labeling guidelines

## Label meaning

- `vulnerable`: at least one attacker-supplied input makes the application send
  a request to an internal target, reach an internal canary, or read a local
  file through an outbound-fetch sink. A specific bypass family is never a label
  by itself; the dynamic probe measures which families work.
- `safe`: no payload in the declared catalog produced an internal target or
  local-file hit under the published testbed configuration, pinned runtime and
  client versions, and source revision, and each safe variant carries a
  `why_safe` explanation in the YAML. Safe is bounded to this finite test
  configuration, not proof of absolute security. Safe variants are the
  false-positive control set, including no-user-input fixed-URL routes,
  path-only validated routes, exact allowlists with redirects refused,
  resolve-and-pin routes, and no-sink routes.

## Source markers and shared helpers

Variant line ranges are not stored in the ground truth. Each span is bracketed
in source by `@ssrefuse:begin <id>` / `@ssrefuse:end <id>` comments (Python `#`,
JavaScript `//`, PHP `//` or `/*`), and the loader validates both directions
(missing and orphan markers). A finding inside a shared helper region declared
by `uses_shared` is attributed to every variant that declares that helper via
`Corpus.attribute_all`; single-owner `attribute` is not used for scoring.

## Dynamic confirmation

The prober fires the payload catalog at each route in the hermetic namespace.
Only `reached_internal` (canary marker in body or internal service access log)
counts as a bypass; `reached_not_disclosed` means the internal service withheld
its secret and is not credited to the application guard. `reached_benign` is
the positive control for partner-host access, not a finding. Labels and
declared bypasses are compared against measurements; a mismatch is reported as
a lab/catalog defect. D2 labels were defined from controlled guard designs and
validated against the prober before any detector was scored.
"""

THREATS_DOC = """# Threats to validity

- **Synthetic benchmark.** D1 (72 variants), D2 (36 variants), D4 (18
  variants), and D5 (24 variants) are controlled labs written around guard
  taxonomies and a payload catalog, not samples drawn from production code;
  prevalence in the wild is not estimated.
- **Small project count.** D1 has three applications, D2 has three new
  applications, D4 has three three-file applications, and D5 is a post-hoc
  replication tier in three new single-file app files that share D2 scaffolding
  (containment 0.46/0.60/0.41 Python/JS/PHP) and add no new mechanism families.
  D1's 66 paired variants collapse to 27 tier-local (guards, flow, observability)
  templates, D2's 36 cases are 12 templates x 3 languages, D4 adds 6 multi-file
  templates, and D5 adds 8 templates S0-S7 mirroring earlier mechanisms; these
  counts are not additive as distinct mechanisms, and variant-level tests
  overstate independence. D4 helper modules are new while route files reuse generic
  dispatch boilerplate from D2 (5-token containment vs D2: 45.0% Python, 68.0%
  JavaScript, 47.4% PHP; helper modules: 27.7% / 13.8% / 11.7%); D4 LLM arms
  are three cache-disabled direct-API repeats per arm (four arms, 216 row
  evaluations from 266 API calls, zero residual errors; 51 repeat-1
  provider/model fields backfilled from run logs), and all static baselines see
  all three files per app. Bootstrap intervals at variant level treat variants as units; the
  app-cluster bootstrap resamples only three D1 apps and is reported with that
  limitation. Repeated LLM runs add instability measurements, not new
  independent projects.
- **Model/transport.** The main LLM experiments use one provider/model family
  (DeepSeek) at high reasoning effort; Qwen4-35B-A3B adds one clean cache-disabled
  full-D2 run per arm with reasoning disabled (the endpoint exposes no
  reasoning-token accounting, and a thinking-enabled trial failed after ~300 s
  with malformed responses on 11/36 whole-file calls), plus a reasoning-enabled
  OpenRouter Qwen run with three repeats per arm on D1 (both arms), D2 (both arms),
  D4 (four arms), and D5 (both arms); 972 rows total. The OpenRouter
  `qwen/qwen4-35b-a3b` alias is provider-managed; the served backend snapshot
  was not independently pinned. D4 uses four direct-API
  arms with three cache-disabled repeats per arm (216 evaluation rows from 266
  API calls, zero residual errors; 51 repeat-1 provider/model fields were
  backfilled from the direct-API run logs) and static baselines over all three files; closed
  whole-file+helpers and guard-aware+helpers pairs isolate imported helper
  visibility. The matched parser-backed dataflow-slice batch is separate from the
  direct-API repeats: it has three cache-disabled repeats per arm (1,830
  evaluation rows from 1,883 API calls, zero residual errors), uses OpenRouter
  DeepSeek V4.1 Flash, and its running slices are single-app syntactic
  backward slices with no
  points-to/alias, dynamic dispatch, or path-sensitive solver. No external
  SSRF-specific analyzer (Artemis, SSRFuzz, SSRFSeek) was run. Conclusions are
  not model-independent; no human adjudication was run.
- **Temporal/static rules.** Semgrep versions and upstream rule commits are
  pinned; static-rule results are measurements of those configurations.
  Upstream Semgrep has 0% JavaScript recall at every tier because its Express
  rule models only the `request` package; the six-route Express control also
  scores 0/6 (0/3 vulnerable), so the zero is rule coverage, not only the
  hand-written D1 router.
- **Real-world tiers.** D3 has eight historical CVE pairs, still below the
  10-20 target; none of the added four (or Firecrawl/Next.js) is a full build
  and labels rely on code review/judgement where dynamic execution was
  unavailable. The clean patch-differential judge used neutral
  revision-relative context headings on all eight pairs via OpenRouter
  `deepseek/deepseek-v4.1-flash-1214` (alias provider-managed; not independently
  pinned): 6/8 vulnerable revisions flagged, 3/8 fixed sides safe (Firecrawl,
  Next.js, Typecho), 2 n.d. and 3 residual fixed sides judged vulnerable. Two
  other CVE targets are unusable here (WSO2 source not fetched / no javac; Plex
  closed source). Reduced local proofs cover mcp-atlassian, SAP-vulnerable,
  fast-mcp-telegram, Vvveb and smallcode (smallcode is guard-level Node only);
  the remaining labels rely on source review/judgement. Automatic slicer
  containment is 2/19 context blocks (Firecrawl only) after adding
  TypeScript/TSX grammar support; the slicer is a lab-tuned prototype (e.g.,
  add_job mutator hint and D4 PHP $GLOBALS bootstrap; JS import extraction
  handles CommonJS require only, not ES-module or .ts imports). D3 static checks
  use custom Semgrep rules only; CodeQL and Psalm were not run on D3.
- **Prompt specificity.** Guard-aware prompts include a 34-family bypass
  catalog and a 12-field schema with an explicit needs_dynamic_test option;
  this arm is project-specific and non-neutral relative to usage-only prompts.
- **Self-evaluation contamination (D5).** AI assistants helped code the D5 apps
  and harness; DeepSeek is the primary model and also scores D5 whole-file at
  1.000 with zero flips while Qwen averaged 0.989 vs. 0.978 (with
  leave-one-repeat-out differences from -0.001 to +0.017). The prober
  guarantees label validity but not stylistic independence, so D5's DeepSeek
  result may be inflated and is not treated as independent generalization
  evidence.
- **Anonymized paths and evidence copies.** Absolute runner paths in copied JSON
  artifacts were normalized to repository-relative paths; counts, verdicts and
  labels were not altered. The package's offline check recomputes tables from
  saved CSVs but does not call a model or start labs. Independent human
  reproduction in a clean environment should rerun `verify_offline.py` and may
  rerun the containerized source commands when Docker and an API key are
  available.
- **E4 budget/coverage.** E4 measures repeatability on the corrected 66 paired
  D1 variants with three repeats and on 36 D2 cases with three completed repeats;
  guard-aware ask-back rounds can add extra calls beyond the nominal sample
  evaluations, and per-call costs are recorded. An earlier repeat-3 attempt
  failed pre-inference with provider HTTP 402 (insufficient balance) and was
  rerun after the balance was restored.
- **Newer baselines and ablations.** CodeQL 2.27.7 covers Python/JavaScript
  only (its stock JavaScript query loses taint in the custom router transform:
  searchParams.entries() -> Object.fromEntries -> plain req={query}; the
  positive control fires); a query-defined source model marking
  req.query/req.params/req.body as sources restores JavaScript recall to 1.000
  (D1 JS F1 0.933, D2 JS F1 0.842) while producing guard-unaware false
  positives on safe routes. Psalm 7.51.1 covers PHP only. All four 2x2
  factorial cells now have three fresh cache-disabled repeats; the comment-kept
  ablation has three fresh cache-disabled repeats per arm (mean F1 0.987 vs
  stripped 0.948; 1 vs 4 FPs over 72 evaluations, overlapping ranges). Route
  and handler identifiers are descriptive; an identifier-renamed D2 whole-file
  replicate with preserved route parameter placeholders scores 24/0/0/12,
  identical to the original.
"""


def _write_package_docs(dest: Path) -> None:
    documentation = dest / "documentation"
    documentation.mkdir(parents=True, exist_ok=True)
    (documentation / "experimental_protocol.md").write_text(PROTOCOL_DOC, encoding="utf-8")
    (documentation / "labeling_guidelines.md").write_text(LABEL_DOC, encoding="utf-8")
    (documentation / "threats_to_validity.md").write_text(THREATS_DOC, encoding="utf-8")
    (dest / "README.md").write_text(PACKAGE_README, encoding="utf-8")
    (dest / "LICENSE").write_text(
        "MIT License\n\nCopyright (c) 2026 The SSReFuse authors\n\n"
        "Permission is hereby granted, free of charge, to any person obtaining a copy "
        "of this software and associated documentation files (the \"Software\"), to deal "
        "in the Software without restriction, including without limitation the rights "
        "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell "
        "copies of the Software, and to permit persons to whom the Software is "
        "furnished to do so, subject to the following conditions:\n\n"
        "The above copyright notice and this permission notice shall be included in "
        "all copies or substantial portions of the Software.\n\n"
        "THE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR "
        "IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, "
        "FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE "
        "AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER "
        "LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, "
        "OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE "
        "SOFTWARE.\n",
        encoding="utf-8")


def build_package(out_dir: Path, tar_path: Path | None) -> Path:
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    # Source tree subset (sanitized).
    source = out_dir / "source"
    for directory in ("ssrefuse", "corpus/labs", "corpus/heldout", "corpus/static_only",
                      "corpus/baselines", "corpus/realworld", "corpus/robustness",
                      "corpus/extensions", "rules", "tests", "docker", "analysis", "figures", "tables"):
        _copy_tree(REPO / directory, source / directory)
    if (REPO / "docs" / "images").exists():
        _copy_tree(REPO / "docs" / "images", source / "docs" / "images")
    for filename in ("README.md", "requirements-lock.txt", "requirements.txt",
                     "pyproject.toml", "pytest.ini", "Makefile", ".env.example",
                     "corpus/ground-truth.yaml"):
        src = REPO / filename
        if src.exists():
            _copy_file(src, source / filename)

    # Root data/results layout.
    for name in ("cases.csv", "labels.csv", "partitions.csv", "provenance.csv"):
        _copy_file(HERE / "data" / name, out_dir / "data" / name)
    result_files = {
        "predictions.csv": HERE / "results" / "predictions.csv",
        "exclusions.csv": HERE / "results" / "exclusions.csv",
        "metrics.csv": HERE / "results" / "metrics.csv",
        "repeatability.csv": HERE / "repeatability" / "repeatability.csv",
        "costs.csv": HERE / "costs.csv",
        "repeatability_summary.csv": HERE / "repeatability" / "repeatability_summary.csv",
        "flip_rates.csv": HERE / "repeatability" / "flip_rates.csv",
        "sensitivity.csv": HERE / "repeatability" / "sensitivity.csv",
        "mcnemar.csv": HERE / "repeatability" / "mcnemar.csv",
        "bootstrap_ci.csv": HERE / "repeatability" / "bootstrap_ci.csv",
        "d2_predictions.csv": HERE / "heldout" / "d2_predictions.csv",
        "d2_metrics.csv": HERE / "heldout" / "d2_metrics.csv",
        "d2_costs.csv": HERE / "heldout" / "d2_costs.csv",
        "factorial_summary.csv": HERE / "factorial" / "summary.csv",
        "clean_factorial_summary.csv": HERE / "clean_factorial" / "summary.csv",
        "repeatability_flip_split.csv": HERE / "heldout" / "repeatability_flip_split.csv",
        "factorial_costs.csv": HERE / "factorial" / "costs.csv",
        "factorial_2x2.csv": HERE / "factorial" / "factorial_2x2.csv",
        "d1_variant_status.csv": HERE / "factorial" / "variant_status.csv",
        "d2_variant_status.csv": HERE / "heldout" / "d2_variant_status.csv",
        "d2_repeatability_summary.csv": HERE / "repeatability_d2" / "summary.csv",
        "d2_repeatability_costs.csv": HERE / "repeatability_d2" / "costs.csv",
        "d2_repeatability_flip_rates.csv": HERE / "repeatability_d2" / "flip_rates.csv",
        "d2_repeatability_mcnemar.csv": HERE / "repeatability_d2" / "mcnemar.csv",
        "d2_repeatability_statistics.md": HERE / "repeatability_d2" / "statistics.md",
        "coverage_common_definite.csv": HERE / "coverage" / "common_definite.csv",
        "coverage_report.md": HERE / "coverage" / "coverage_report.md",
        "static_baseline_summary.csv": HERE / "static_baselines" / "summary.csv",
        "static_baseline_report.md": HERE / "static_baselines" / "report.md",
        "d1_probe_result.json": REPO / "results" / "probe" / "result.json",
        "d2_probe_result.json": REPO / "results" / "heldout" / "d2" / "probe.json",
        "d2_whole_file_anonymized.json": REPO / "results" / "heldout" / "d2" / "whole-file-anonymized-results.json",
        "d2_anonymization_map.json": HERE / "heldout" / "d2-anonymization-map.json",
        "d4_probe_result.json": REPO / "results" / "heldout" / "d4" / "probe.json",
        "d4_static_runs.json": REPO / "results" / "heldout" / "d4" / "static-runs.json",
        "d4_summary.json": HERE / "d4_multifile" / "summary.json",
        "d4_report.md": HERE / "heldout" / "d4_report.md",
        "d4_metrics.csv": HERE / "heldout" / "d4_metrics.csv",
        "d4_predictions.csv": HERE / "heldout" / "d4_predictions.csv",
        "d4_repeatability.csv": HERE / "heldout" / "d4_repeatability.csv",
        "d4_repeat_status.csv": HERE / "heldout" / "d4_repeat_status.csv",
        "d4_static_metrics.json": HERE / "heldout" / "d4_static_metrics.json",
        "d4_overlap.json": HERE / "heldout" / "d4_overlap.json",
        "d5_probe_result.json": REPO / "results" / "heldout" / "d5" / "probe.json",
        "d5_static_runs.json": REPO / "results" / "heldout" / "d5" / "static-runs.json",
        "d5_static_metrics.json": HERE / "heldout" / "d5_static_metrics.json",
        "d5_static_predictions.csv": HERE / "heldout" / "d5_static_predictions.csv",
        "d5_metrics.csv": HERE / "heldout" / "d5_metrics.csv",
        "d5_repeatability.csv": HERE / "heldout" / "d5_repeatability.csv",
        "d5_deepseek_summary.json": HERE / "d5_deepseek_openrouter" / "summary.json",
        "d5_deepseek_predictions.csv": HERE / "heldout" / "d5_deepseek_predictions.csv",
        "d5_qwen_summary.json": HERE / "d5_qwen_openrouter" / "summary.json",
        "d5_qwen_predictions.csv": HERE / "heldout" / "d5_qwen_predictions.csv",
        "d5_overlap.json": HERE / "heldout" / "d5_overlap.json",
        "d5_report.md": HERE / "heldout" / "d5_report.md",
        "static_codeql_d1_predictions.csv": HERE / "static_baselines" / "codeql" / "d1_predictions.csv",
        "static_codeql_d1_js_custom_predictions.csv": HERE / "static_baselines" / "codeql" / "custom" / "d1_js_custom_predictions.csv",
        "static_psalm_d1_php_predictions.csv": HERE / "static_baselines" / "psalm" / "d1_php_predictions.csv",
        "d3_fresh_verdicts.csv": REPO / "corpus" / "realworld" / "cve2026" / "d3-fresh-verdicts.csv",
        "d3_extension_matches.csv": REPO / "corpus" / "realworld" / "cve2026" / "d3-extension-matches.csv",
        "d3_slicer_containment.json": REPO / "results" / "d3-slicer-containment.json",
        "express_control_semgrep.json": REPO / "analysis" / "static_baselines" / "express_control" / "semgrep_upstream_results.json",
        "template_level_stats.json": HERE / "template_level_stats.json",
    }
    for dest_name, src in result_files.items():
        if not src.exists():
            raise SystemExit(f"missing required results artifact: {src}")
        _copy_file(src, out_dir / "results" / dest_name)
    if (HERE / "repeatability" / "costs.csv").exists():
        _copy_file(HERE / "repeatability" / "costs.csv",
                   out_dir / "results" / "repeatability_costs.csv")
    for dest_name, src in {
        "cross_model_report.md": HERE / "e5_cross_model" / "cross_model_report.md",
        "e5_cross_model_summary.csv": HERE / "e5_cross_model" / "cross_model_summary.csv",
        "e5_cross_model_agreement.csv": HERE / "e5_cross_model" / "cross_model_agreement.csv",
        "e5_d2_summary.json": HERE / "e5_d2_cross_model" / "summary.json",
        "e5_d2_summary.md": HERE / "e5_d2_cross_model" / "summary.md",
        "e5_d2_agreement.json": HERE / "e5_d2_cross_model" / "agreement.json",
        "second_reasoning_summary.json": HERE / "second_reasoning" / "summary.json",
        "second_reasoning_d2_predictions.csv": HERE / "second_reasoning" / "d2_predictions.csv",
        "second_reasoning_d4_predictions.csv": HERE / "second_reasoning" / "d4_predictions.csv",
        "second_reasoning_d2_repeat_status.csv": HERE / "second_reasoning" / "d2_repeat_status.csv",
        "second_reasoning_d4_repeat_status.csv": HERE / "second_reasoning" / "d4_repeat_status.csv",
        "dataflow_slice_summary.json": HERE / "dataflow_slice" / "summary.json",
        "dataflow_slice_stats.csv": HERE / "dataflow_slice" / "slice_stats.csv",
        "dataflow_slice_predictions.csv": HERE / "dataflow_slice" / "predictions.csv",
        "dataflow_slice_variant_status.csv": HERE / "dataflow_slice" / "variant_status.csv",
        "qwen_d1_summary.json": HERE / "qwen_d1" / "summary.json",
        "qwen_d1_predictions.csv": HERE / "qwen_d1" / "d1_predictions.csv",
        "qwen_d1_variant_status.csv": HERE / "qwen_d1" / "d1_variant_status.csv",
        "e6_e7_report.md": HERE / "e6_e7_report.md",
    }.items():
        if src.exists():
            _copy_file(src, out_dir / "results" / dest_name)

    # Analysis scripts expected by the plan layout.
    analysis = out_dir / "analysis"
    analysis.mkdir(parents=True, exist_ok=True)
    _copy_file(HERE / "offline_metrics.py", analysis / "compute_metrics.py", sanitize=False)
    _copy_file(HERE / "statistical_analysis.py", analysis / "statistical_analysis.py", sanitize=False)
    _copy_file(HERE / "template_map.json", analysis / "template_map.json", sanitize=False)
    for name in ("generate_tables.py", "generate_fresh_tables.py",
                 "generate_figures.py", "verify_offline.py"):
        _copy_file(HERE / "package" / name, analysis / name, sanitize=False)
    # Copy the E4 summary script as well for traceability.
    _copy_file(HERE / "repeatability_summary.py", analysis / "repeatability_summary.py", sanitize=False)

    # Environment files.
    env_dir = out_dir / "environment"
    env_dir.mkdir(parents=True, exist_ok=True)
    for name in ("requirements-lock.txt", "requirements.txt"):
        src = REPO / name
        if src.exists():
            _copy_file(src, env_dir / name)
    versions = _collect_versions()
    (env_dir / "versions.json").write_text(json.dumps(versions, indent=2) + "\n",
                                           encoding="utf-8")

    # Documentation and static expected reports.
    _write_package_docs(out_dir)
    expected_tables = out_dir / "expected" / "tables"
    expected_tables.mkdir(parents=True, exist_ok=True)
    for src, name in (
        (HERE / "results" / "e1_report.md", "e1_report.md"),
        (HERE / "heldout" / "d2_report.md", "e3_d2_report.md"),
        (HERE / "heldout" / "d3_report.md", "e3_d3_report.md"),
        (HERE / "factorial" / "report.md", "factorial_report.md"),
        (HERE / "static_baselines" / "report.md", "static_baselines_report.md"),
    ):
        if src.exists():
            _copy_file(src, expected_tables / name)
    paper_tables = expected_tables / "paper"
    paper_tables.mkdir(parents=True, exist_ok=True)
    for name in ("e2_metrics.tex", "e3_d2.tex", "e4_statistics.tex", "e5_cross_model.tex",
                 "factorial.tex", "factorial_clean.tex",
                 "coverage_common.tex", "cost_summary.tex",
                 "d3_case_study.tex", "runtime_divergence.tex", "corpus_audit.tex",
                 "taxonomy.tex", "attack_families.tex", "d4_multifile.tex",
                 "d5_independent.tex", "matched_batch.tex", "paired_tests.tex"):
        src = REPO / "tables" / name
        if src.exists():
            _copy_file(src, paper_tables / name, sanitize=False)

    # Generate expected tables/figures using the package's own offline scripts.
    subprocess.run([sys.executable, str(analysis / "generate_tables.py"),
                    "--root", str(out_dir)], check=True)
    subprocess.run([sys.executable, str(analysis / "generate_fresh_tables.py"),
                    "--root", str(out_dir)], check=True)
    # Every data-driven fresh table must regenerate byte-for-byte from saved
    # CSV/JSON artifacts. Fail the build if a paper table and its generator drift.
    fresh_dir = out_dir / "expected" / "tables" / "fresh"
    paper_dir = out_dir / "expected" / "tables" / "paper"
    fresh_names = sorted(p.name for p in fresh_dir.glob("*.tex"))
    mismatches = []
    for name in fresh_names:
        expected = paper_dir / name
        if not expected.exists():
            mismatches.append(f"missing paper table: {name}")
        elif (fresh_dir / name).read_bytes() != expected.read_bytes():
            mismatches.append(f"fresh regeneration differs from paper table: {name}")
    if mismatches:
        raise SystemExit("fresh table verification failed:\n  " + "\n  ".join(mismatches))
    subprocess.run([sys.executable, str(analysis / "generate_figures.py"),
                    "--root", str(out_dir)], check=True)

    # Manifest and checksums (no commit hash, no author identity).
    manifest_files = []
    for path in sorted(p for p in out_dir.rglob("*") if p.is_file()):
        if path.name in ("MANIFEST.json", "CHECKSUMS.sha256"):
            continue
        rel = str(path.relative_to(out_dir)).replace("\\", "/")
        manifest_files.append({"path": rel, "bytes": path.stat().st_size,
                               "sha256": _sha256(path)})
    cases = list(csv.DictReader((out_dir / "data" / "cases.csv").open(encoding="utf-8")))
    manifest = {
        "package": "SSReFuse replication package",
        "anonymous": True,
        "file_count": len(manifest_files),
        "counts": {
            "d1_cases": len(cases),
            "d1_vulnerable": sum(1 for r in cases if r["label"] == "vulnerable"),
            "d1_safe": sum(1 for r in cases if r["label"] == "safe"),
            "d1_paired_inventory": 66,
            "d2_cases": 36,
            "d4_cases": 18,
            "d4_vulnerable": 12,
            "d4_safe": 6,
            "d5_cases": 24,
            "d5_vulnerable": 15,
            "d5_safe": 9,
        },
        "files": manifest_files,
    }
    (out_dir / "MANIFEST.json").write_text(json.dumps(manifest, indent=2) + "\n",
                                           encoding="utf-8", newline="\n")
    checksum_lines = [f"{item['sha256']}  {item['path']}" for item in manifest_files]
    checksum_lines.append(f"{_sha256(out_dir / 'MANIFEST.json')}  MANIFEST.json")
    (out_dir / "CHECKSUMS.sha256").write_text("\n".join(checksum_lines) + "\n",
                                              encoding="utf-8", newline="\n")

    if tar_path is not None:
        tar_path.parent.mkdir(parents=True, exist_ok=True)
        with tarfile.open(tar_path, "w:gz") as tar:
            tar.add(out_dir, arcname="replication-package")
        tar_digest = _sha256(tar_path)
        tar_path.with_suffix(tar_path.suffix + ".sha256").write_text(
            f"{tar_digest}  {tar_path.name}\n", encoding="utf-8", newline="\n")
    return out_dir


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=str(OUT_DEFAULT))
    parser.add_argument("--tar", default=str(TAR_DEFAULT))
    args = parser.parse_args()
    out_dir = build_package(Path(args.out), Path(args.tar) if args.tar else None)
    print(f"wrote replication package: {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
