# EASE 2027 paper draft

Anonymous `acmart` full paper draft in the EASE 2027 Research Papers format.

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
decision).
