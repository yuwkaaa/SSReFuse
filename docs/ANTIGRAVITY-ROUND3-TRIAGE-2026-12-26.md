# Antigravity round-3 review triage (2026-12-26)

Antigravity's summary reported WA / WR / WA (~55-60%) and proposed five
ROI fixes. Checked against the repository at `d3afff4` and applied where
feasible; the subjective acceptance estimate is not independently validated
(our four local reviewers scored the prior HEAD 4/10 each).

## Applied

1. **CodeQL rows split in Tables 1 and 4.** Table 1 now has separate CodeQL
   (Python), CodeQL (JS, out-of-box), and CodeQL (JS, custom source model)
   rows; Table 4 likewise has D2 Python 7/3/1/1 F1 0.778, JS 0/0/8/4, JS custom
   8/3/0/1 F1 0.842. Section 5.2/5.4 text matches.
2. **D3 fresh run promoted.** Table 8 Judge V/F column now reports the
   cache-disabled repeat (3/4; 3/4; both mcp-atlassian sides n.d.); stored
   cached run is in footnote. Main D3 paragraph starts with the fresh run.
3. **Unified JSON parser.** `corpus/baselines/whole_file.py::_parse` now calls
   the same `_extract_json` as LLMJudge: up to three missing trailing braces
   are repaired deterministically and the repair is recorded; other malformed
   JSON remains abstention/parse error. No existing scored response had a
   missing-brace repair in the whole-file arm; the one guard-aware repair is
   disclosed in Threats.
4. **Page/Appendix rebalance.** Removed the redundant "Three findings shape
   the work" paragraph; moved Table 5 (runtime divergence) into main body;
   added explicit Appendix A reference; normalized US spelling
   (canonicalize/behavior); content + Acknowledgment still end p.10, refs
   p.10-11, appendix pp.12-14; no overfull boxes.
5. **Reproducibility/claim precision.** Added Python 3.13.5, Flask 3.1.3,
   requests 2.34.2, httpx 0.28.1, urllib3 2.8.0, curl 8.14.1; explained
   7,806 executed probe rows vs 72x141 Cartesian product; stated exactly which
   tables are regenerated vs static copies; renamed the method "local-window
   slicing with module-level-only ask-back"; preserved the D2
   abstention/coverage-penalty statement in abstract and RQ4.

## Not run (optional in the review)

- Repeats 2-3 for `one_round_guard_high`.
- A second reasoning-enabled model on D2 (Qwen thinking-enabled trial remains
  unreliable; no frontier model available).

## Residual limitations

Synthetic single-file D1/D2 saturation (0.994/0.993), no SSRF-specific external
tool baseline, four-pair D3 with tiered evidence/run sensitivity, one clean
reasoning-disabled Qwen run per arm, and external E8 human reproduction.
