# Paper figures

Standalone PGFPlots/TikZ figures in the same muted, thin-axis, serif style as
the attached paper figures (Okabe-Ito palette, no heavy grids or gradients;
schematic figures use the hand-drawn layer for boxes and annotations).

- `fig1_workflow.tex` — benchmark and evaluation workflow (D1/D2/D3, prober,
  labels, methods, E1-E4/E8).
- `fig2_decision.tex` — candidate coverage, abstention statuses and the three
  reporting views.
- `fig3_cost_effectiveness.tex` — (a) held-out D2 F1 by method and (b) measured
  reason-token cost of the two LLM arms. Its data CSVs come from committed D2
  metrics/costs via `python figures/build_fig3_data.py`.

Compile from this directory with `pdflatex -interaction=nonstopmode <file>.tex`.
Style files: `handdrawn.sty`, `plotstyle.tex`.
