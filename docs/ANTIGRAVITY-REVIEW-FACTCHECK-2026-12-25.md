# Fact-check of the Antigravity review (2026-12-25)

Antigravity's review was checked against the current paper and the official
SecDev 2027 CFP (`https://conf.researchr.org/track/secdev-2027/secdev-2027-papers`,
fetched 2026-12-25).

## Wrong or outdated

- **IEEE template claim is wrong for 2027.** The 2027 SecDev is the **ACM**
  Secure Development Conference (co-located with FSE 2027, Shenzhen). The CFP
  requires two-column ACM Proceedings style, `acmart.cls` with
  `\documentclass[sigconf,review]{acmart}` and `ACM-Reference-Format.bst`,
  10 pages content excluding references and well-marked appendices. The paper's
  ACM `acmart` template and header are correct; switching to IEEEtran would
  violate the CFP. (IEEE SecDev was used through 2025; since 2026 it is ACM.)
- **"2/4 fixed sides read by eye" undercounts.** D3 fixed sides: mcp-atlassian
  0.17.0 has a reduced local rebinding proof; SAP 0.45.2, Firecrawl 2.11.586,
  and Next.js 15.5.16 rely on code review (3/4 fixed sides, not 2/4).
- **Shingle overlap applies to identifier tokens.** Reproducible identifier
  5-token shingle containment of D2 in D1 (`analysis/d2_overlap.py`): 39.3% JS,
  37.3% Python, 6.7% PHP. The paper, README and ground-truth comment now report
  these values; the old 62/58/25 figures had no saved generator.

## Correct and already addressed or fixed now

- **Appendix holds core evidence:** 7 tables (Tables 5--11) and 2 figures
  (Figures 4--5) are in the appendix. True. (Moving them to the 10-page main
  body would require cutting equivalent prose; left as a layout decision.)
- **Appendix title singular** "Supplementary Tables and Figure": fixed to
  "Figures".
- **Table 8 orphan footnote markers** (`§`, `¶`): fixed; `§` is attached to the
  SAP row and `¶` is now a plain "Whole-file baseline" note.
- **17 references:** true; references are excluded from the page limit, so
  expanding toward ~30 is low-risk (not done here).
- **py-014 TLS/IPv6 caveat:** true. `socket.gethostbyname` is IPv4-only and
  rewriting netloc with a Host header breaks HTTPS SNI/certificate checks in
  production. Added an explicit HTTP-only lab caveat and production guidance.
- **CI guidance thin / `unshare` portability:** fair. Added a sentence that the
  prober needs unprivileged user namespaces and CI runners that block them need
  a privileged sidecar or VM.
- **D2 not truly OOD; semantic route/handler names:** true; the paper now
  discloses the 39.3/37.3/6.7% identifier-shingle containment, 12-template x 3-language
  structure, and reports the identifier-renamed D2 whole-file replicate
  (neutral route/handler tokens, parameter placeholders and line numbers
  preserved) scoring 24/0/0/12, identical to the original.
- **CodeQL 0/28 JS unfair:** fair. The paper now states taint is lost in the
  custom router transform (`entries()` -> `fromEntries()` -> plain `req`) and
  reports a query-defined source model marking `req.query`/`req.params`/
  `req.body` as remote sources: JavaScript recall 1.000 (D1 JS 21/3/0/4,
  F1 0.933; D2 JS 8/3/0/1, F1 0.842), with guard-unaware false positives.
- **Guard-aware slicer coarseness / common-definite parity:** true and already
  stated (JS character scanner, module-level ask-back only, common-definite
  0.982--1.000 D1 / 1.000 D2).
- **D3 thin, stored judge run not cache-disabled:** true. Patch-diff results
  came from a cached run (12 hits, 0 misses). A cache-disabled repeat now exists
  (`results/patch-diff-fresh.json`, transcript
  `2026-12-25-d3-patch-diff-fresh.log`): it discriminated 3/4 pairs and
  returned `needs_dynamic_test` on both mcp-atlassian sides; the paper table
  footnote and body note this run sensitivity.
- **Qwen cross-model noisy:** addressed with a clean full-D2 36-case run, both
  arms, one cache-disabled run per arm (reasoning disabled; 0/72 residual
  errors): whole-file F1 0.979 vs guard-aware 0.902; agreement with DeepSeek
  modal status 35/36 and 29/36. The endpoint exposes no reasoning-token
  accounting and a thinking-enabled trial timed out on 11/36 whole-file calls;
  both are disclosed, and the old 24-case run is kept only as historical.
- **2x2 ablation:** true. All four cells now have three cache-disabled repeats:
  whole-file generic 0.994 and whole-file guard-aware 0.994 mean F1, slice
  generic 0.974, slice guard-aware 0.914; the table is in the appendix and mixes
  2026-12-17/25 batches. The paper frames the ablation as a hypothesis with
  co-varying factors; the table stays in the appendix for space.
- **Top-3 ROI suggestions:** all three now ran: identifier/route-renamed D2
  whole-file rerun identical at 24/0/0/12; custom CodeQL JS source model D1 F1
  0.933 / D2 F1 0.842 with recall 1.000; clean full-D2 Qwen run per arm
  (whole-file 0.979, guard-aware 0.902, 0/72 residual errors, reasoning
  disabled). Remaining caveats (reasoning not matched, endpoint latency) stay
  disclosed.
- **Acceptance-probability estimates (35--45% / 70--80%):** subjective and
  unverified; the three independent sub-agent reviewers returned Weak Reject
  (4, 4, 5/10), so the current evidence points lower.
