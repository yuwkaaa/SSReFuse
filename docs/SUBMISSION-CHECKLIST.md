# EASE 2027 submission checklist

Key dates from the advisor's plan (AoE):

- Abstract deadline: 15 January 2027
- Full paper deadline: 22 January 2027
- Format: 10 pages content + up to 2 pages references, double-anonymous,
  `acmart` `sigconf,review,anonymous`
- Open Science: SIGSOFT policy, Data Availability statement after Conclusion

## Draft and artifact

- [x] `paper/main.tex`, `paper/refs.bib`, compiled `paper/main.pdf`
- [x] E1/E2 corrected tables and views in `analysis/`
- [x] E3 D2 frozen benchmark and results in `corpus/heldout/d2/` and `analysis/heldout/`
- [x] E3 D3 four historical CVE pairs documented as preliminary (below 10--20 target)
- [x] E4 three cache-disabled repeats, exact McNemar, bootstrap CIs, flip rates,
      abstention sensitivity in `analysis/repeatability/`
- [x] E5 cross-model result inserted into paper (paired 24-case sample,
      one fresh cache-disabled repeat per method; finalized with
      `analysis/finalize_e5.py`; table `tables/e5_cross_model.tex`)
- [x] E6 cost table/figure and `analysis/e6_e7_report.md`
- [x] E7 leakage/robustness audit and report
- [x] E8 anonymous package builder, clean-extraction offline verification, and
      anonymity scan (`analysis/transcripts/2026-12-17-e8-package.log`)
- [ ] E8 independent human clean-room reproduction (another person, separate
      machine/container; record discrepancies and fixes)
- [ ] Final author-side checks before EasyChair submission: strip any remaining
      identifying metadata from upload; confirm Data Availability text matches
      the final package; confirm abstract date and full-paper date; upload PDF
      and artifact link/form; keep all raw evidence private until decision.
