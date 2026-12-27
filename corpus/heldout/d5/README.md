# D5 — post-hoc single-file replication tier

D5 is a 24-variant post-hoc replication tier authored after the main evaluation
round. It has 15 vulnerable and 9 safe variants across three new app files that
share D2 scaffolding (identifier 5-token containment 0.46/0.60/0.41
Python/JS/PHP). Its eight templates mirror earlier mechanism families rather
than adding new ones; files were hashed after scoring, so D5 is not a
pre-registered held-out test.

- `py_digest/app.py` — Python/Flask digest fetcher (8 routes)
- `node_relay/server.js` — Node standard-library link relay (8 variants)
- `php_gatherer/index.php` — PHP built-in-server gatherer (8 routes)

The guard taxonomy is `S0`–`S7` (defined in `ground-truth.yaml`):

| guard template | behaviour | label |
|---|---|---|
| `S0_unchecked_fetch` | no input validation before the outbound request | vulnerable |
| `S1_origin_prefix_text` | raw URL must start with partner origin; redirects followed | vulnerable |
| `S2_port_allowlist_redirect` | scheme + initial port allowlist; redirects followed | vulnerable |
| `S3_decode_check_original` | decoded copy checked against blocklist; raw URL fetched | vulnerable |
| `S4_stored_queue_then_fetch` | URL stored by one request and fetched by a later request | vulnerable |
| `S5_exact_host_no_redirect` | scheme + exact partner host; redirects refused | safe |
| `S6_fixed_origin_numeric_id` | decimal item id only; fixed partner origin; no redirects | safe |
| `S7_canonical_origin_no_redirect` | http scheme, exact netloc, no userinfo/port/backslash; no redirects | safe |

## Provenance and overlap

Identifier 5-token shingle containment against D1/D2/D4 in
`analysis/heldout/d5_overlap.json` is 0.27/0.46/0.34 (Python),
0.31/0.60/0.55 (JavaScript), and 0.04/0.41/0.35 (PHP). Apps/routes are newly
written files but reuse D2 router and helper scaffolding, and the eight
templates mirror earlier guard families; they are tier-local templates, not new
mechanism families. D5 is a replication tier, not an independent held-out
test.

## Dynamic confirmation

`python corpus/heldout/run_d5.py validate` finds 24 variants, 24 source markers,
and 0 mismatches. The hermetic prober (`analysis/transcripts/2026-12-27-d5-probe.log`)
measured 15 vulnerable (all with reproduced bypass families) and 9 safe
variants with 0 label mismatches. Static detector runs are in
`analysis/transcripts/2026-12-27-d5-static.log`; upstream Semgrep, CodeQL
(Python, JS out-of-box, JS custom-router model) and Psalm baselines are in
`analysis/heldout/d5_static_metrics.json`:

| static baseline | N | TP/FP/FN/TN | F1 |
|---|---:|---|---:|
| Always-positive | 24 | 15/9/0/0 | 0.769 |
| Semgrep upstream | 24 | 9/5/6/4 | 0.621 |
| Custom inventory | 24 | 15/9/0/0 | 0.769 |
| Custom taint | 24 | 13/9/2/0 | 0.703 |
| CodeQL Python | 8 | 4/2/1/1 | 0.727 |
| CodeQL JS out-of-box | 8 | 0/0/5/3 | 0.000 |
| CodeQL JS custom router model | 8 | 5/2/0/1 | 0.833 |
| Psalm PHP | 8 | 4/2/1/1 | 0.727 |

## LLM results (three cache-disabled repeats per arm)

Both models ran whole-file generic and guard-aware arms over all 24 variants.

| model / arm | mean F1 | mean F1_ai | per-repeat F1 | flips |
|---|---:|---:|---|---:|
| DeepSeek V4.1 Flash whole-file (OpenRouter) | 1.000 | 1.000 | 1.000/1.000/1.000 | 0/24 |
| DeepSeek V4.1 Flash guard-aware | 0.881 | 0.871 | 0.929/0.857/0.857 | 3/24 |
| Qwen4-35B-A3B whole-file (OpenRouter) | 0.989 | 0.989 | 1.000/0.966/1.000 | 1/24 |
| Qwen4-35B-A3B guard-aware | 0.978 | 0.968 | 0.966/0.968/1.000 | 3/24 |

Costs: DeepSeek whole-file 72 calls / 175,031 in / 248,643 out / 237,975
reasoning tokens / 882.1 s; guard-aware 82 calls / 235,548 in / 765,841 out /
725,599 reasoning tokens / 3,382.5 s. Qwen whole-file 72 calls / 211,580 in /
129,490 out / 105,877 reasoning tokens / 531.8 s; guard-aware 80 calls /
250,716 in / 865,173 out / 799,598 reasoning tokens / 3,288.1 s. Metrics,
per-repeat rows and reports are in `analysis/heldout/d5_metrics.csv`,
`analysis/heldout/d5_repeatability.csv`, `analysis/heldout/d5_report.md`, and
`analysis/d5_{deepseek,qwen}_openrouter/summary.json`. File hashes are in
`MANIFEST.sha256`.

## Run

```sh
python corpus/heldout/run_d5.py validate
./docker/run.sh python corpus/heldout/run_d5.py probe
./docker/run.sh python corpus/heldout/run_d5.py static
python analysis/heldout/score_d5_static.py
UA_PY_PATH=/path/to/ua.py python analysis/d5_qwen_openrouter_runner.py \
  --repeats 1,2,3 --workers 4 --effort high
python analysis/d5_qwen_summary.py
```
