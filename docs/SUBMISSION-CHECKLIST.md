# SecDev 2027 submission checklist

Venue changed from EASE 2027 to ACM SecDev 2027 (12--13 July 2027,
Shenzhen, China, co-located with FSE 2027).

Key dates and rules from the SecDev 2027 Research Track CFP
(https://conf.researchr.org/track/secdev-2027/secdev-2027-papers, read
2026-12-25):

- Paper submission deadline: 29 January 2027 (AoE, UTC-12h)
- Author notification: 12 March 2027
- Camera-ready: 26 March 2027
- Format: ACM two-column proceedings, `acmart` `sigconf,review`, 10 pages
  content excluding references and well-marked appendices; light-weight
  double-blind review; non-anonymous `acmart` modifications forbidden
- Compiled draft: 13 pages total - content and Acknowledgment end on p.10,
  references on p.10, appendix pp.11-13; 12 tables, 5 figures (nine core tables in body in first-mention order)
- AI-use disclosure in Acknowledgment names tools, sections, and instruction
  summary (update if further AI writing assistance is used)
- Artifact: anonymous replication package encouraged (with light-weight
  identity obfuscation)
- Mandatory in-person attendance; ACM Open Access / APC rules apply

## Draft and artifact

- [x] `paper/main.tex`, `paper/refs.bib`, compiled `paper/main.pdf`
      (13 pages total: content and Acknowledgment end on p.10, references on
      p.10, appendix pp.11-13; core tables 1-9 in body, appendix tables 10-12;
      Figure 5 cited; SecDev template `sigconf,review,anonymous` for double-blind)
- [x] E1/E2 corrected tables and views in `analysis/`
- [x] E3 D2 frozen benchmark and results in `corpus/heldout/d2/` and `analysis/heldout/`
- [x] E3 D4 multi-file external-validity tier (18 variants, three three-file
      apps; 0 label mismatches; four cache-disabled direct-API arms:
      route-only whole-file F1 0.696, whole-file + imported helpers
      1.000, guard-aware no imports 0.588, guard-aware + imported helpers
      0.957; all 72 rows direct API) in `corpus/heldout/d4/`,
      `analysis/d4_multifile/`, `analysis/heldout/d4_report.md`
- [x] E3 D3 four historical CVE pairs documented as exploratory case study
      (unified revision denominators; below 10--20 target; whole-file generic
      baseline matches both tiered labels on 2/4 pairs)
- [x] E4 three cache-disabled D1 repeats, exact McNemar on modal predictions,
      bootstrap CIs, flip rates, abstention sensitivity in `analysis/repeatability/`
- [x] D2 repeatability: three cache-disabled repeats completed in
      `analysis/repeatability_d2/` after the provider balance was restored
      (repeat 3 transcript `analysis/transcripts/2026-12-25-d2-repeat3.log`;
      earlier 402 failure in `2026-12-25-d2-repeatability.log`)
- [x] Fresh cache-disabled one-round, thinking-off, slice-generic, and
      whole-file guard-aware runs in `analysis/factorial/`; all four 2x2 cells
      have three repeats (means: whole-file generic 0.994, whole-file
      guard-aware 0.994, slice generic 0.974, slice guard-aware 0.914)
- [x] CodeQL 2.27.7 (Python/JS CWE-918) and Psalm 7.51.1 (PHP taint) baselines
      in `analysis/static_baselines/` with positive controls; custom CodeQL
      Node-router source model gives JS recall 1.000 (D1 JS F1 0.933, D2 JS
      F1 0.842) with guard-unaware FPs
- [x] D2 identifier/route anonymized whole-file replicate: 24/0/0/12 (F1
      1.000), identical to original, parameter placeholders and line numbers
      preserved (`analysis/transcripts/2026-12-25-d2-anonymized.log`)
- [x] Coverage/abstention and common-definite analysis in `analysis/coverage/`
- [x] E5 cross-model result inserted into paper (clean full-D2 36-case run,
      both arms, one cache-disabled reasoning-disabled run per arm, 0/72
      residual errors; whole-file F1 0.979 vs guard-aware 0.902; agreement with
      DeepSeek 35/36 and 29/36)
- [x] E6 cost table/figure and `analysis/e6_e7_report.md` updated for models,
      D1/D2 repeats, and Qwen wall-clock ratio
- [x] E7 leakage/robustness audit and report; comment-kept ablation repeated
      three times per arm on the same sample (mean F1 0.987 vs 0.948; 1 vs 4
      FPs over 72 evaluations, overlapping ranges, non-conclusive)
- [x] E8 anonymous package builder, clean-extraction offline verification, and
      anonymity scan; latest rebuild 2026-12-26 (tar sha256
      `ba91f4299a083a802e07b9c30766d6ea10f59e8bd34ff17d7787b9dfcdc0f44f`;
      fresh paper tables byte-verified; clean-extraction verification
      `analysis/transcripts/2026-12-26-d4-e8-clean-verify.log` and clean
      networkless Docker-container verification
      `analysis/transcripts/2026-12-26-d4-e8-docker-verify.log` passed)
- [ ] E8 independent human clean-room reproduction (another person, separate
      machine/container; record discrepancies and fixes)
- [ ] Final author-side checks before HotCRP submission: strip any remaining
      identifying metadata from upload; confirm Data Availability text and
      Acknowledgment/AI disclosure match the final package; upload PDF and
      anonymous artifact; keep all raw evidence private until decision.
