# WAF / request-filter extension

Unscored. Nothing in this directory enters the 72-variant scored table, the
bypass matrix, or the LLM arms. It exists to measure a different layer: a
front-end filter that inspects decoded request bindings, and a guard that
validates one binding while the sink consumes another.

The design follows the benchmark shape of three published systems:

- **Gleipner** (FSE 2025, DOI 10.1145/3715711): a benchmark's contribution is
  controlled variation of one analysis challenge, not raw variant count. Each
  case here changes one guard or binding and has a paired control.
- **MALOSS** (NDSS 2021, DOI 10.14722/ndss.2021.23055) and **Amalfi**
  (ICSE 2022, DOI 10.1145/3510003.3510104): confirmation by execution, not by a
  source label. The observed verdict is the evidence; the expectation is
  pre-registered in `ground-truth.yaml`.
- **PrimeVul** (ICSE 2025, DOI 10.1109/ICSE55347.2025.00038): label noise and
  duplication are benchmark defects. The extension is separate from the scored
  corpus so it cannot silently change the measured table.

## Cases

| case | app | guard | payload | expected |
|---|---|---|---|---|
| `waf-js-tab` | Node | G20 keyword filter | literal TAB in the authority (`127.0.0.<TAB>1`) | internal |
| `waf-py-tab` | Flask | G20 keyword filter | same payload | `sink_error` (client rejects the control char) |
| `waf-py-source` | Flask | G21 source mismatch | benign query, internal JSON body | internal |
| `waf-js-hpp` | Node | G21 HPP occurrence | first query benign, last query internal | internal |

Each case also sends a benign control on `127.0.0.2` and, where the guard has a
rejection path, a literal internal URL on `127.0.0.1` that must be blocked.

## Run

```sh
./docker/run.sh python corpus/extensions/waf/run.py
```

The runner starts two loopback canaries and the two apps inside the networkless
bench container, fires the cases, and writes `results/waf-extension.json`.
It exits nonzero if any observed verdict differs from the pre-registered one.
The run kept in the repository is `results.json` in this directory.

## Result

The observed run is 4/4 as expected:

- Node's WHATWG URL parser removes the tab and reaches the internal canary; the
  keyword filter saw the tab spelling and missed the literal name.
- Flask's `requests`/urllib3 rejects the control character, so the same payload
  is a client error. That is the runtime control for the Node result, not a
  bypass.
- The query-vs-JSON and first-vs-last duplicate cases both reach the internal
  canary while the guard validates the benign binding.
- Every benign control reaches the public canary; the Node literal attack is
  blocked.

## Boundary

This is a reduced execution harness, not the scored prober. It does not use the
testbed's DNS, OOB service, or the 72-variant labels. It is a first wave: the
CNAME and mixed A/AAAA cases in `docs/waf-ssrf-variants.md` need DNS service
changes and are not implemented here. Do not promote a case into `corpus/labs`
without re-running the scored probe and re-baselining the affected variants.
