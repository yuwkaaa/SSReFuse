# SecDev 2027 submission checklist

Venue changed from EASE 2027 to ACM SecDev 2027 (12--13 July 2027,
Shenzhen, China, co-located with FSE 2027).

Key dates and rules from the SecDev 2027 Research Track CFP
(https://conf.researchr.org/track/secdev-2027/secdev-2027-papers, read
2026-12-25):

- Paper submission deadline: 29 January 2027 (AoE, UTC-12h)
- Author notification: 12 March 2027
- Camera-ready: 26 March 2027
- Category: long paper, up to 10 pages excluding references and well-marked
  appendices
- Format: ACM two-column proceedings, `acmart` `sigconf,review`; light-weight
  double-blind review; non-anonymous `acmart` modifications forbidden
- Artifact: anonymous replication package encouraged (with light-weight
  identity obfuscation)
- Mandatory in-person attendance; ACM Open Access / APC rules apply
- AI-use disclosure required in the acknowledgment section (writing assistance
  and revised prose)

## Draft and artifact

- [x] `paper/main.tex`, `paper/refs.bib`, compiled `paper/main.pdf`
      (10 pages content + 1 page references + 2 pages appendix; SecDev template
      `sigconf,review,anonymous` for double-blind)
- [x] E1/E2 corrected tables and views in `analysis/`
- [x] E3 D2 frozen benchmark and results in `corpus/heldout/d2/` and `analysis/heldout/`
- [x] E3 D3 four historical CVE pairs documented as exploratory case study
      (unified revision denominators; below 10--20 target)
- [x] E4 three cache-disabled D1 repeats, exact McNemar on modal predictions,
      bootstrap CIs, flip rates, abstention sensitivity in `analysis/repeatability/`
- [x] D2 repeatability: two cache-disabled repeats completed in
      `analysis/repeatability_d2/`; a third repeat was blocked before inference
      by the provider HTTP 402 insufficient-balance error and is excluded
      (see `analysis/transcripts/2026-12-25-d2-repeatability.log`)
- [x] Fresh cache-disabled one-round, thinking-off, slice-generic, and
      whole-file guard-aware runs in `analysis/factorial/`
- [x] CodeQL 2.27.7 (Python/JS CWE-918) and Psalm 7.51.1 (PHP taint) baselines
      in `analysis/static_baselines/` with positive controls
- [x] Coverage/abstention and common-definite analysis in `analysis/coverage/`
- [x] E5 cross-model result inserted into paper (paired 24-case sample,
      one fresh cache-disabled repeat per method)
- [x] E6 cost table/figure and `analysis/e6_e7_report.md` updated for models,
      D1/D2 repeats, and Qwen wall-clock ratio
- [x] E7 leakage/robustness audit and report; comment-kept ablation narrowed to
      a single-run preliminary observation
- [x] E8 anonymous package builder and offline verification pass (must be
      rebuilt after the latest result artifacts before upload)
- [ ] E8 independent human clean-room reproduction (another person, separate
      machine/container; record discrepancies and fixes)
- [ ] Final author-side checks before HotCRP submission: strip any remaining
      identifying metadata from upload; confirm Data Availability text and
      Acknowledgment/AI disclosure match the final package; upload PDF and
      anonymous artifact; keep all raw evidence private until decision.
