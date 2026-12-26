# SecDev 2027 paper draft

Anonymous `acmart` full paper draft in the ACM SecDev 2027 Research Track
format. The compiled PDF is 14 pages total: content and Acknowledgment end on
p.10 (within the 10-page content limit excluding references/appendices),
references begin on p.10 and continue on p.11, and the well-marked appendix
runs on pp.12-14. The paper contains 14 tables and 5 figures in total: 10 body
tables in first-mention order, 4 appendix tables, and 5 figures.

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
