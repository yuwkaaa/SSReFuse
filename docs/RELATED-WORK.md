# Related work

SSReFuse sits between SSRF-specific detection, static taint analysis, and
LLM-assisted program analysis. The five references in the T09 brief answer
different questions, so the comparison below is about what each one measures,
not about a single leaderboard.

| work | main idea | what it optimises | what SSReFuse does differently |
|---|---|---|---|
| Jabiyev et al. (2021) | Preventing SSRF at the application/network layer | Defence: stop a user-controlled URL from reaching an internal address | SSReFuse is a measurement framework, not a prevention layer. It asks which guards actually hold and which bypasses survive them. |
| Wang et al. (2024) | Automated discovery of SSRF in web applications | Finding candidate vulnerabilities at scale | SSReFuse fuses static candidates with an LLM judge and a dynamic prober. The prober, not a static pattern, is the final oracle. |
| Ji et al. (2025), Artemis | LLM-assisted inter-procedural, path-sensitive taint analysis | Precision of LLM-assisted taint on real code | SSReFuse uses a smaller slice around a static candidate, lets the judge request more code, and scores the result against a running lab with a false-positive control set. |
| Zhou et al. (2025), SSRFSeek | LLM-based static analysis for PHP SSRF | PHP-specific sink and guard reasoning | SSReFuse has a runnable PHP lab and measures the PHP-specific parser behaviour (`parse_url` does not canonicalise; `filter_var` misses CGNAT/Alibaba ranges) rather than inferring it. |
| Al-talak et al. (2021) | Deep-learning detection of SSRF | Classifier accuracy on request/URL features | SSReFuse does not train a classifier. It uses a reasoning model over a code slice and a dynamic oracle, so a verdict can name the expression it checked and the expression it fetched. |

## The gap this project targets

A static rule can show that request input reaches a sink. It cannot, by itself,
show that the guard constrains the value that is actually fetched. `py-013` and
`py-014` differ by one line: one resolves and validates, then fetches by name;
the other connects to the validated address. A pattern sees the same guard
shape in both. The difference is a property of the value flow at the moment the
socket opens, and the only way to settle it is to run the code or reason about
the exact expression.

SSReFuse therefore uses a three-stage pipeline:

1. **Inventory** finds every outbound sink (recall-oriented).
2. **Taint** finds the sinks request input reaches (still no claim about the
   guard).
3. **LLM judge** answers whether the validated expression is the fetched
   expression, and may ask for a wider slice.
4. **Prober** settles what the judge declines to decide.

The dynamic prober is also what makes the labels in this repository different
from a hand-labelled benchmark: a `vulnerable` label must be reproduced by a
payload that reaches an internal canary.

## What is not claimed

- SSReFuse does not claim to find every SSRF; the payload catalog is a named
  cross product of axes, not a completeness proof.
- The `bypass × rule` matrix is not a measure of whether a rule "understands" a
  technique. A static rule flags a location, and that location does not change
  with the payload. The informative column is the one naming techniques that
  every rule missed.
- The current LLM table is a measurement over the repository's corpus, not a
  claim that the model generalises to arbitrary applications. The Juice Shop
  proof in `corpus/realworld/juice-shop/` is a sanity check in that direction,
  not a replacement for a labelled evaluation.

## References

- Jabiyev et al. (2021). *Preventing server-side request forgery attacks*.
  Proceedings of the 36th Annual ACM Symposium on Applied Computing.
  doi:10.1145/3412841.3442036
- Wang et al. (2024). *Where URLs Become Weapons: Automated Discovery of SSRF
  Vulnerabilities in Web Applications*. 2024 IEEE Symposium on Security and
  Privacy (SP). doi:10.1109/sp54263.2024.00198
- Ji et al. (2025). *Artemis: Toward Accurate Detection of Server-Side Request
  Forgeries through LLM-Assisted Inter-procedural Path-Sensitive Taint
  Analysis*. Proceedings of the ACM on Programming Languages.
  doi:10.1145/3720488
- Zhou et al. (2025). *SSRFSeek: An LLM-based Static Analysis Framework for
  Detecting SSRF Vulnerabilities in PHP Applications*. 2025 IEEE 6th
  International Seminar on Artificial Intelligence, Networking and Information
  Technology (AINIT). doi:10.1109/ainit65432.2025.11035424
- Al-talak et al. (2021). *Detecting Server-Side Request Forgery (SSRF) Attack
  by using Deep Learning Techniques*. International Journal of Advanced
  Computer Science and Applications. doi:10.14569/ijacsa.2021.0121230
