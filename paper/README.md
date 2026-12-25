# SecDev 2027 paper draft

Anonymous `acmart` full paper draft in the ACM SecDev 2027 Research Track
format (10 pages content, 1 page references, 2 pages well-marked appendix).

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
generative AI assistance.
