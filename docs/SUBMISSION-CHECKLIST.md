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
- Compiled draft: 17 pages total - content and Acknowledgment end on p.9,
  references p.10, appendix pp.11-17; 18 tables, 5 figures (eight body tables
  in first-mention order, including D3 Table 2 and clean 2x2 Table 4; ten
  appendix tables: cost 9, D4 10, D5 11, taxonomy 12, corpus audit 13,
  attack-family legend 14, three-repeat 2x2 15, matched batch 16, paired exact
  tests 17, post-hoc omissions 18)
- AI-use disclosure in Acknowledgment names tools, sections, and instruction
  summary (update if further AI writing assistance is used)
- Artifact: anonymous replication package encouraged (with light-weight
  identity obfuscation)
- Mandatory in-person attendance; ACM Open Access / APC rules apply

## Draft and artifact

- [x] `paper/main.tex`, `paper/refs.bib`, compiled `paper/main.pdf`
      (sha256 `385c83291b5a609f892405481f74d172b8215d24f4073908abb44948d865d369`;
      17 pages total: content and Acknowledgment end on p.9, references
      p.10, appendix pp.11-17; eight body tables 1-8, appendix cost/D4/D5/
      taxonomy/corpus-audit/attack-family/three-repeat-2x2/matched-batch/
      paired-test/post-hoc-omissions tables 9-18; five figures with matched
      code pair in Appendix A; SecDev template `sigconf,review,anonymous`)
- [x] E1/E2 corrected tables and views in `analysis/`
- [x] E3 D2 frozen benchmark and results in `corpus/heldout/d2/` and `analysis/heldout/`
- [x] E3 D4 multi-file external-validity tier (18 variants, three three-file
      apps; 0 label mismatches; static baselines over all three files per app:
      Semgrep 0.133, inventory 0.800, taint 0.714, CodeQL Python 0.667, JS
      out-of-box 0.000, JS custom model 0.889, Psalm PHP 0.667; four
      cache-disabled direct-API arms over three repeats: route-only whole-file
      mean F1 0.611 with 12/18 flips, whole-file + helpers 1.000, guard-aware no
      imports 0.525 (F1_ai 0.385, definite TN 0), guard-aware + helpers 0.957;
      216 evaluation rows from 266 API calls, 51 repeat-1 provider fields
      backfilled from run logs) in `corpus/heldout/d4/`, `analysis/d4_multifile/`,
      `analysis/heldout/d4_report.md`
- [x] E3 D3 eight historical CVE pairs (16 revisions, PHP included; four added
      2026-12-27) documented as exploratory case study (unified revision
      denominators; below 10--20 target; base 0/8 candidates at declared wrapper/target lines, extension
      16/16 sink rows; clean neutral-label judge 6/8 vulnerable revisions flagged,
      3/8 fixed sides safe, 2 n.d. + 3 residuals, 3/8 pairs discriminated; whole-file generic baseline on first
      four pairs matches both tiered labels on 2/4 pairs)
- [x] E4 three cache-disabled repeats on D1/D2/D4, exact McNemar on modal
      predictions, bootstrap CIs, flip rates, abstention sensitivity in
      `analysis/repeatability/`, `analysis/repeatability_d2/`, and D4 summary;
      tables separate definite TN from abstention and report F1_ai/MCC_ai/BA_ai
- [x] D2 repeatability: three cache-disabled repeats completed in
      `analysis/repeatability_d2/` after the provider balance was restored
      (repeat 3 transcript `analysis/transcripts/2026-12-25-d2-repeat3.log`;
      earlier 402 failure in `2026-12-25-d2-repeatability.log`)
- [x] Fresh cache-disabled one-round, thinking-off, slice-generic, and
      whole-file guard-aware runs in `analysis/factorial/`; all four mixed-batch
      2x2 cells have three repeats (means: whole-file generic 0.994, whole-file
      guard-aware 0.994, slice generic 0.974, slice guard-aware 0.914)
- [x] Clean same-day fixed-round 2x2 (one cache-disabled repeat per cell, one
      LLM round in all four cells, two same-day invocations (59 + 205 tasks); `analysis/clean_factorial/`):
      whole-file generic F1 1.000, whole-file guard-aware 0.991, local-slice
      generic 0.981, local-slice guard-aware 0.911; 0.061/0.080 guard-aware drop
      coincides with the checklist on context-poor slices (0.019 from context
      loss), matching the three-repeat table (kept in Appendix Table 14)
- [x] CodeQL 2.27.7 (Python/JS CWE-918), Psalm 7.51.1 (PHP taint), and pinned
      upstream Semgrep baselines in `analysis/static_baselines/` with positive
      controls; six-route Express control shows stock CodeQL JS flags 3/3 vulnerable
      routes (2/3 safe also flagged); custom CodeQL Node-router source model gives
      JS recall 1.000 (D1 JS F1 0.933, D2 JS F1 0.842, D4 JS 0.889) with guard-unaware FPs
- [x] D2 identifier/route anonymized whole-file replicate: 24/0/0/12 (F1
      1.000), identical to original, parameter placeholders and line numbers
      preserved (`analysis/transcripts/2026-12-25-d2-anonymized.log`)
- [x] Coverage/abstention and common-definite analysis in `analysis/coverage/`
- [x] E5 cross-model result inserted into paper (clean full-D2 36-case run,
      both arms, one cache-disabled reasoning-disabled run per arm, 0/72
      residual errors; whole-file F1 0.979 vs guard-aware 0.902; agreement with
      DeepSeek 35/36 and 29/36)
- [x] Second reasoning-enabled Qwen run on D1/D2/D4 via OpenRouter (effort
      high, cache disabled, three repeats per arm): D1 whole-file F1 0.958 +/- 0.006
      vs guard-aware 0.942 +/- 0.010 (F1_ai 0.921; coverage 0.884; 7 semantic +
      1 parse flip; 396 rows); D2 whole-file F1 1.000 vs guard-aware 0.956 +/-
      0.040 (range 0.909-0.979; ? vs DeepSeek modal 0.896; zero safe FPs vs
      four reasoning-off safe FPs); D4 whole-file route-only 0.545 +/- 0.218 ->
      +helpers 0.986 +/- 0.025, guard-aware 0.552 +/- 0.137 -> +helpers
      0.971 +/- 0.025; 828 rows complete (D1 396 + D2/D4 432) with zero residual
      missing rows, transcripts `2026-12-26-second-reasoning*.log` and
      `2026-12-27-qwen-d1-*.log`
- [x] Reviewer-8 paper fixes: Table 5 includes Qwen-on rows and semantic/parse
      flip split; Table 7 includes Qwen-on P/R, F1_ai, coverage, and ?; D3 Table 2
      marks Firecrawl L263 fallback and text separates stored cached judge from
      fresh n.d./n.d.; Figure 1 and mechanism caption updated; comment-leakage
      arm/model and semgrep timing context stated; 6 untagged vs 6 no-sink
      variants clarified
- [x] Reviewer-9 paper fixes: D3 4/4 fallback vs 3/4 fresh repeat disambiguated; Figure 1 no label-to-detector arrow; Section 4.2 vs Table 4 rounds wording; stored local-disk cache mechanism (29/66 hits) explained; 24-case ablation sample composition; E2-E5 codes replaced by Table numbers; D4 added to Intro/RQ4/Sec 4.3/Figure 4; timing labels; showstringspaces=false; Data availability states anonymized supplementary material
- [x] R2 dataflow-slicing response: parser-backed tree-sitter backward slicer
      (`ssrefuse/dataflow_slicing.py`), dataflow mode in `LLMJudge`, matched
      batch (five arms + D4 whole-file+helpers) over 118 paired locations/120
      variants (D1/D2/D4; 1,830 evaluation rows from 1,883 API calls, zero
      residual errors, cache disabled, browser headers, OpenRouter DeepSeek
      V4.1 Flash; three cache-disabled repeats per arm), slice audit (sink
      118/118; source marker 112/112 input-bearing; D1/D2/D4 slice lines
      14.0/12.6/17.8 vs 35.3/26.8/96.4), results (D1 dataflow+guard mean F1
      0.982, F1_ai 0.979 vs local guard 0.908 and matched whole-file 0.991,
      modal exact McNemar p=0.008 vs local guard and p=0.5 vs whole-file; D2
      dataflow+guard 0.973 vs local guard 0.921, dataflow+generic 0.965 and
      whole-file 1.000; D4 dataflow+generic 1.000, dataflow+guard 0.972 vs
      matched local guard+full helpers 0.928 and matched whole-file+helpers
      1.000), paper Tables 3/8/10 rows plus appendix matched-batch/paired-test
      tables 15/16 and RQ2/RQ4/Discussion/Threats updates,
      `docs/R2-DATAFLOW-SLICE-2026-12-26.md`
- [x] Group B repeat update (2026-12-27): all matched-batch arms have three
      cache-disabled repeats (1,830 rows/1,883 calls, zero residual errors);
      paired tests use modal-variant across repeats plus repeat-1 locations;
      Qwen-on D1 three-repeat check (396 rows) added to Tables 5/9; RQ2/RQ3/
      RQ4/Discussion/Threats updated; multi-file and main text page limit kept
      (content + Acknowledgment end p.10)
- [x] E6 cost table/figure and `analysis/e6_e7_report.md` updated for models,
      D1/D2 repeats, and Qwen wall-clock ratio
- [x] E7 leakage/robustness audit and report; comment-kept ablation repeated
      three times per arm on the same sample (mean F1 0.987 vs 0.948; 1 vs 4
      FPs over 72 evaluations, overlapping ranges, non-conclusive)
- [x] E8 anonymous package builder, clean-extraction offline verification, and
      anonymity scan; latest rebuild 2026-12-28 after sensitivity analyses and
      paper shortening (base tar sha256
      `8235eaabf0d20f5314882a32842a17dcae1255dc0248e7cf2dee4300186bd4ae`;
      separate companion `sensitivity-supplement.zip` sha256
      `df778b375982400e2cc61f895aec08862285370a20f9ff79d1cb897bf2a9bfef`;
      13 base fresh tables byte-verified; clean-extraction log
      `analysis/transcripts/2026-12-28-clean-verify.log`; supplement has
      900 counts / 318 folds / 50 summary rows and passed package-mode and
      counts-only checks in `analysis/transcripts/2026-12-28-sensitivity-verify.log`;
      networkless Docker verification passed for an earlier build, log
      `analysis/transcripts/2026-12-26-d4-e8-docker-verify.log`)
- [x] Advisor-feedback integration (2026-12-28): read the Vietnamese E8/two-analysis
      working guide; produced post-hoc S1 template-omission results (D1 27/27
      positive, D2 11/12 with Delta=-0.008 reversal, D2 F1_ai 12/12 with
      +0.007, D2-M 12/12, D4-W min +0.292, D4-G min +0.298) and S2 sensitivity
      (D1/D2 application ranges +0.064..+0.097 / +0.044..+0.067; Qwen D5 repeat
      range -0.001..+0.017); added Table 18 and Appendix A explanation; replaced
      all Qwen D5 "tie" wording with mean gap 0.011 and repeat-omission range;
      added omission-overlap and application-language confounds; clarified
      13 base verifier tables + 1 supplementary table; added AI-disclosure
      sentence for the adapted working guide; shortened body from 10 full pages
      to end of p.9 (PDF 18 -> 17 pages); built `sensitivity-supplement.zip`
      and clean handover sheet `docs/Phieu_E8_nguoi_tai_lap.md` (companion zip
      and sheet were absent from the downloaded guide, so rebuilt and hashes
      recorded; original guide's SHA `a1cd9a...` could not be matched locally);
      fixed LF line endings for `.sha256`/`CHECKSUMS.sha256`, verified both
      packages cleanly on Linux/WSL with GNU sha256sum, offline verifier,
      supplement package/counts-only modes and Table 18 cmp; prepared
      `results/e8-handover/` (sheet + inbox) and `results/submission-packet/`.
- [x] Round-11 reviewer fixes (2026-12-27): abstract removes orphan 675/278/96 and 14/13/18; D4 dataflow+generic Abst. V/S 0/0.3 (parse error accounted); Sec 5 roadmap lists Tables 9-17 and Figures 3-5; OpenRouter/direct token gap explained and Tables 3/8 matched rows marked (m) with rule; Sec 5.1 names both base static tiers; Table 2 strict-judge value later corrected by the round-13 fresh-JSON/extension metadata fixes; raw-response withholding reason and AI-role Acknowledgment clarified; dataflow error modes paragraph added; `figures/build_fig3_data.py` reads `analysis/costs.csv`; package rebuilt/verified
- [x] Round-14 structural strengthening (2026-12-27): added post-hoc D5 replication tier (24 variants, 15 vulnerable / 9 safe, 3 new app files, 8 templates S0-S7 mirroring earlier mechanisms; shares D2 scaffolding, hashed after scoring; probe 0 mismatches; static baselines with CodeQL JS custom 0.833; DeepSeek/Qwen three-repeat LLM arms; Qwen D5 arms tied; D5 table 11 in appendix); added reduced local D3 dynamic proofs for fast-mcp-telegram, Vvveb, smallcode (plus existing mcp-atlassian/SAP); added D3 judge fix-patch-location/curated-context precondition, D3 model-alias caveat, D5 overlap in Threats, D5 table 72/144 fix; paper reframed as synthetic guard-semantics benchmark; content + Acknowledgment still end on p.10; package rebuilt/clean-verified (13 fresh tables, tar sha256 `657ed649b49ff4610527fd8184d1d57d34efbc7c216e9c990113081ab09a7901`).
- [x] Round-13 reviewer fixes (2026-12-27): fixed abstract N (Semgrep 66, CodeQL Python 25, Psalm 16; CodeQL JS 0/0.933), removed variant-level p=0.008 claim and added template-level sign tests (D1 0/4 p=0.125, D4 0/5 p=0.0625; `analysis/template_level_stats.json`, package result); D3 extension metadata now programmatically records declared/matched line and offset (14 exact, 2 offset; Next.js extension target differs from patch-diff target); D3 fresh verdicts packaged (`results/d3_fresh_verdicts.csv`) and verifier recomputes D3 counts (6/8 vulnerable flagged, 4/8 fixed safe = 2 n.d. + 2 reduced-proof residuals, 3/8 discriminated, 16/16 extension); express control wording fixed (stock F1 0.75; 0.889 is D4 JS custom, 0.933 D1 JS custom); Qwen D4 overclaim narrowed; D4 control wording qualified (controls from prior D1/D2 run); D2 stored-report note and heldout README updated; paper page limit kept (content + Acknowledgment end p.10); package rebuilt/verified
- [x] Round-12 D3 expansion + Express control (2026-12-27): D3 doubled from four to eight CVE-2026 pairs (16 revisions; PHP added via Typecho/Vvveb, plus fast-mcp-telegram and smallcode); base static 0/8 sink-line candidates, extension 16/16 rows within five lines (14 exact, 2 offset by 1-4; Next.js proxy target differs from patch-diff target); fresh cache-disabled judge: original four direct DeepSeek 3/4 vulnerable/3/4 fixed safe, added four OpenRouter (model alias not verified) 3/4 vulnerable/1/4 fixed safe, combined 6/8 vulnerable revisions flagged and 4/8 fixed sides safe (3/8 discriminated); Vvveb/smallcode fixed sides are source-read residuals, fast-mcp/Typecho n.d. on one side; corrected Firecrawl fresh table value (L299 vulnerable/safe, no L263 fallback counted); six-route Express control for stock CodeQL JS (3/3 vulnerable, 2/3 safe FP); paper Table 2/text/RQ1/RQ4/Threats/Conclusion and package docs updated; page limit kept (content + Acknowledgment end p.10).
- [x] Round-15 anti-fabrication/Gemini audit fixes (2026-12-27): D3 slicer containment corrected to 2/19 after TypeScript/TSX grammar support (`tree-sitter-typescript==0.23.2` in `pyproject.toml`/`requirements-lock.txt`; Firecrawl only, vulnerable 1/1 + fixed 1/5); Semgrep upstream JS recall disclosed as 0% at all tiers with per-language F1 and six-route Express control 0/6 (new `results/express_control_semgrep.json`, package verifier checks both 2/19 and 0/6); D3 wrapper/target-line nuance (base 0/8 at declared lines; lower-level inventory candidates), Vvveb/smallcode retry and smallcode guard-level Node proof, mcp-atlassian judge-file mismatch footnoted; Table 2 spacing/footnotes fixed; unified tier-local template definition (27/12/6/8; Table 13/17 note), D5 rows added to Tables 5/9 (including Qwen D5 7.6x reasoning-token contrast); token ratio corrected to 0.88-5.83x; prompt-catalog/schema bias and D5 self-evaluation contamination disclosed; Qwen model-alias caveat; `d2-py-011` FP added; unparsable counts corrected; Figures 1/2/4 text/labels updated and rebuilt; package rebuilt/clean-verified (18 pages total, content+Acknowledgment end p.10).
- [x] Round-16 source/audit fixes (2026-12-27): removed `(fixed/vulnerable revision)` labels and descriptions from D3 context headings (`patch_diff._context_label` neutral revision-relative paths) and reran clean 8-pair judge via OpenRouter (26 calls/251,445 reasoning tokens; 6/8 vulnerable flagged, 3/8 fixed safe, 2 n.d.+3 residuals, 3/8 discriminated: Firecrawl/Next.js/Typecho); updated Table 2/footnotes, paper/D3 reports/verifier/package docs; Table 13 caption corrected (separate tuple duplicates vs structural near-duplicates); Figure 1 bottom note wrapped; Sec 5.4 matched-batch token/time replaced with matched-batch numbers (87,641 vs 148,287/167,516 tokens, 1.7-1.9x; 371.5 vs 1,178.3/635.6 s, 1.7-3.2x) while direct-arm 25,577/123,387 and 3.8x moved to direct arms; Sec 7 Table 11 ref fixed; D1/D2 parser-era unparsable counts corrected (2 repaired+3 unparsable / 1 repaired+1 unparsable); Table 4 two-invocation caption fixed; py-012 FP and py-027/js-027 first-sink dedup note added; Vvveb proof scope qualified (validateUrl :443 only, pre-decode source review); exact status-row recomputation fixes 0.928/0.552/0.944/0.181 cells; template_level_stats repo/package paths clarified; slicer lab-tuned heuristics/CommonJS-only imports and D3 Semgrep-only caveats added.
- [ ] E8 independent human clean-room reproduction (another person, separate
      machine/container; record discrepancies and fixes)
- [ ] Final author-side checks before HotCRP submission: strip any remaining
      identifying metadata from upload; confirm Data Availability text and
      Acknowledgment/AI disclosure match the final package; upload PDF and
      anonymous artifact; keep all raw evidence private until decision.
