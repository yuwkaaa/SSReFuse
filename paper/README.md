# SecDev 2027 paper draft

Anonymous `acmart` full paper draft in the ACM SecDev 2027 Research Track
format. The compiled PDF is 16 pages total: content and Acknowledgment end on
p.10 (within the 10-page content limit excluding references/appendices),
references run on p.11, and the well-marked appendix runs on pp.12-16. The
paper contains 16 tables and 5 figures in total: 8 body tables in first-mention
order (Tables 1-8) and 8 appendix tables (cost 9, D4 10, taxonomy 11,
corpus-audit 12, attack-family legend 13, factorial 14, matched batch 15,
paired exact tests 16), plus 5 figures.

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
