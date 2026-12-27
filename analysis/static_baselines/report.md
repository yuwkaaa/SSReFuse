# Static baseline summary (CodeQL + Psalm)

| tool | dataset | subset | N | TP | FP | FN | TN | P | R | F1 | MCC | BA | Spec |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| CodeQL 2.27.7 (CWE-918) | D1 | python+javascript | 56 | 17 | 2 | 25 | 12 | 0.895 | 0.405 | 0.557 | 0.240 | 0.631 | 0.857 |
| CodeQL 2.27.7 (CWE-918) | D1 | python | 28 | 17 | 2 | 4 | 5 | 0.895 | 0.810 | 0.850 | 0.486 | 0.762 | 0.714 |
| CodeQL 2.27.7 (CWE-918) | D1 | javascript | 28 | 0 | 0 | 21 | 7 | n/a | 0.000 | 0.000 | 0.000 | 0.500 | 1.000 |
| CodeQL 2.27.7 (CWE-918) | D1 | python+javascript (paired) | 50 | 17 | 2 | 25 | 6 | 0.895 | 0.405 | 0.557 | 0.117 | 0.577 | 0.750 |
| Psalm 7.51.1 (taint) | D1 | php | 16 | 12 | 2 | 0 | 2 | 0.857 | 1.000 | 0.923 | 0.655 | 0.750 | 0.500 |
| CodeQL 2.27.7 + custom source model | D1 | javascript | 28 | 21 | 3 | 0 | 4 | 0.875 | 1.000 | 0.933 | 0.707 | 0.786 | 0.571 |
| CodeQL 2.27.7 + custom source model | D1 | javascript (paired) | 25 | 21 | 3 | 0 | 1 | 0.875 | 1.000 | 0.933 | 0.468 | 0.625 | 0.250 |
| CodeQL 2.27.7 (CWE-918) | D2 | python+javascript | 24 | 7 | 3 | 9 | 5 | 0.700 | 0.438 | 0.538 | 0.060 | 0.531 | 0.625 |
| CodeQL 2.27.7 (CWE-918) | D2 | python | 12 | 7 | 3 | 1 | 1 | 0.700 | 0.875 | 0.778 | 0.158 | 0.562 | 0.250 |
| CodeQL 2.27.7 (CWE-918) | D2 | javascript | 12 | 0 | 0 | 8 | 4 | n/a | 0.000 | 0.000 | 0.000 | 0.500 | 1.000 |
| Psalm 7.51.1 (taint) | D2 | php | 12 | 7 | 3 | 1 | 1 | 0.700 | 0.875 | 0.778 | 0.158 | 0.562 | 0.250 |
| CodeQL 2.27.7 + custom source model | D2 | javascript | 12 | 8 | 3 | 0 | 1 | 0.727 | 1.000 | 0.842 | 0.426 | 0.625 | 0.250 |

Controls: CodeQL `control.py` -> `py/full-ssrf` at line 10;
`control.js` -> `js/request-forgery` at line 5;
Psalm `control.php` -> `TaintedSSRF` at line 3.

Custom-model rows add a query-defined source class marking
`req.query`/`req.params`/`req.body` on a parameter named `req`
as remote sources (`codeql/custom/CustomRequestForgery.ql`),
then run the same CWE-918 sinks. False positives are safe routes
whose guards are custom code the query does not model.

Language coverage limits: CodeQL has no PHP query or extractor in this bundle;
Psalm targets PHP only, so neither tool covers all 72/36 variants.

Express framework-shape control (`express_control/app.js`, stock
`js/request-forgery`, CodeQL 2.27.7): on six ordinary Express routes the stock
query flags 3/3 vulnerable routes (`fetch`, `axios.get`, `http.get`) and 2/3
safe routes whose custom guards its query does not model. Thus the 0/21 D1
JavaScript result reflects the lab's hand-written router, not an inability of
the stock query to recognize request sources in Express; the custom source
model is a benchmark-router adapter, not a suggested production patch.
Raw SARIF and row scores: `express_control/stock.sarif`,
`express_control/results.json`.
