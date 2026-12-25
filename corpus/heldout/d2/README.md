# D2 — independent controlled held-out benchmark (E3)

D2 is a separately written 36-case benchmark for the E3 held-out evaluation:
24 vulnerable and 12 safe variants across three new applications:

- `py_service/` — Python/Flask bookmark preview service
- `node_gateway/` — Node standard-library webhook relay gateway
- `php_importer/` — PHP built-in-server media import gateway

The apps use new routes and a separate guard taxonomy `H0`–`H9` (defined in
`ground-truth.yaml`); they share some boilerplate constants and router helpers
with D1 (identifier 5-token shingle containment 39.3% JS, 37.3% Python, 6.7% PHP;
computed by `analysis/d2_overlap.py`), so D2 tests
new routes rather than fully independent source.

The benchmark was frozen before any detector was run on it; file hashes are in
`MANIFEST.sha256`. Labels are verified against the dynamic prober: every
declared vulnerable variant has at least one measured bypass family and every
declared safe variant has none. The probe run is recorded in
`analysis/transcripts/2026-12-17-d2-probe.log`.

Run:

```sh
./docker/run.sh python corpus/heldout/run_heldout.py validate
./docker/run.sh python corpus/heldout/run_heldout.py probe
```

`run_heldout.py` writes its outputs under `results/heldout/d2/` so the D1
results tree is untouched. Detector scoring and saved tables are under
`analysis/heldout/`; see `analysis/heldout/d2_report.md`.
