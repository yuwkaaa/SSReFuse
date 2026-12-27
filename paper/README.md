# SecDev 2027 paper draft

Anonymous `acmart` full paper draft in the ACM SecDev 2027 Research Track
format. The compiled PDF is 17 pages total: content and Acknowledgment end on
p.10 (within the 10-page content limit excluding references/appendices),
references run on p.11, and the well-marked appendix runs on pp.12-17. The
paper contains 17 tables and 5 figures in total: 8 body tables in first-mention
order (Tables 1-8) and 9 appendix tables (cost 9, D4 10, D5 11, taxonomy 12,
corpus-audit 13, attack-family legend 14, factorial 15, matched batch 16,
paired exact tests 17), plus 5 figures.

Compile from this directory:

```sh
pdflatex main.tex
bibtex main
pdflatex main.tex
pdflatex main.tex
```

Figures are included from `../figures/` and booktabs tables from `../tables/`.
The anonymous submission uses `\documentclass[sigconf,review,anonymous]{acmart}`.
`main.pdf` is the compiled draft (not for public disclosure before the review
decision). The Acknowledgment section carries the SecDev-required disclosure of
specific generative AI assistance.
