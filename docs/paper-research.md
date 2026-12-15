# How top-venue security papers write and benchmark vulnerability-detection work

**Research note for SSReFuse T09** (SSRF benchmark: Semgrep rules + LLM judge, 72 lab variants, bypass × rule matrix, Juice Shop and CVE-2026 smoke tests). Compiled 2026-12-15.

## Scope and verification method

- 13 entries: 12 detailed papers numbered 1–3 and 5–13, plus one short screened SSRF-prevention entry (Jabiyev et al., numbered 4). Section numbers follow the write-up. All metadata below was fetched during this session from OpenAlex, Crossref, arXiv (`export.arxiv.org`, `arxiv.org/abs`, `arxiv.org/html`), or the DOI record. ACM DL (`dl.acm.org`) returned HTTP 403 behind Cloudflare, so ACM landing pages were not read; DOI/Crossref records and arXiv full-text HTML were used instead.
- **Verified** fields trace to a fetched record. **Interpretation** marks my own analysis (threats, lessons) and is not a claim made by the authors. Any field I could not check is written `unverified`.
- Venue ranks follow the CORE ranking as commonly cited (S&P, OOPSLA, ICSE, SOSP, NDSS, ICLR, FSE = A*; DIMVA = B). Ranks were not re-fetched from core.edu.au in this session.
- No fetched abstract or full text reported LLM dollar cost except KNighter and CyberGym; the rest report runtime or nothing.

## Paper list at a glance

| # | Short name | First author et al. | Year | Venue | DOI / URL |
|---|---|---|---|---|---|
| 1 | SSRFuzz ("Where URLs Become Weapons") | Enze Wang et al. | 2024 | IEEE S&P | [10.1109/SP54263.2024.00198](https://doi.org/10.1109/SP54263.2024.00198) |
| 2 | Artemis | Yuchen Ji et al. | 2025 | PACMPL (OOPSLA) | [10.1145/3720488](https://doi.org/10.1145/3720488) |
| 3 | SSRFSeek | Yuan Zhou et al. | 2025 | IEEE AINIT | [10.1109/AINIT65432.2025.11035424](https://doi.org/10.1109/AINIT65432.2025.11035424) |
| 4 | Preventing SSRF attacks (screened) | Bahruz Jabiyev et al. | 2021 | ACM SAC (CORE B) | [10.1145/3412841.3442036](https://doi.org/10.1145/3412841.3442036) |
| 5 | IRIS | Ziyang Li et al. | 2025 | ICLR | [arXiv:2405.17238](https://arxiv.org/abs/2405.17238) |
| 6 | SecLLMHolmes | Saad Ullah et al. | 2024 | IEEE S&P | [10.1109/SP54263.2024.00210](https://doi.org/10.1109/SP54263.2024.00210) |
| 7 | PrimeVul | Yangruibo Ding et al. | 2025 | ICSE | [10.1109/ICSE55347.2025.00038](https://doi.org/10.1109/ICSE55347.2025.00038) |
| 8 | KNighter | Chenyuan Yang et al. | 2025 | ACM SOSP | [10.1145/3731569.3764827](https://doi.org/10.1145/3731569.3764827) |
| 9 | MALOSS (supply-chain measurement) | Ruian Duan et al. | 2021 | NDSS | [10.14722/ndss.2021.23055](https://doi.org/10.14722/ndss.2021.23055) |
| 10 | Backstabber's Knife Collection | Marc Ohm et al. | 2020 | DIMVA (LNCS) | [10.1007/978-3-030-52683-2_2](https://doi.org/10.1007/978-3-030-52683-2_2) |
| 11 | Amalfi | Adriana Sejfia et al. | 2022 | ICSE | [10.1145/3510003.3510104](https://doi.org/10.1145/3510003.3510104) |
| 12 | Gleipner | Bruno Kreyssig et al. | 2025 | PACMSE (FSE) | [10.1145/3715711](https://doi.org/10.1145/3715711) |
| 13 | CyberGym | Zhun Wang et al. | 2025 | arXiv preprint | [arXiv:2506.02548](https://arxiv.org/abs/2506.02548) |

---

## A. SSRF detection and prevention

### 1. Where URLs Become Weapons: Automated Discovery of SSRF Vulnerabilities in Web Applications (SSRFuzz)
- **Authors / venue:** Enze Wang, Jianjun Chen, Wei Xie, Chuhan Wang, Yifei Gao, Zhenhua Wang, Haixin Duan, Yang Liu, Baosheng Wang. IEEE S&P 2024. CORE A*. DOI [10.1109/SP54263.2024.00198](https://doi.org/10.1109/SP54263.2024.00198).
- **Problem (verified):** no effective approach existed to systematically detect SSRF in PHP web applications.
- **Method (verified):** three phases. (1) An "SSRF oracle" inspects PHP manual functions and finds 86 sinks out of 2,101 PHP functions. (2) Dynamic taint inference locates input points in target source code that can reach those sinks. (3) Fuzzing sends HTTP requests with SSRF payloads to those input points and checks whether SSRF triggers.
- **Benchmark (verified):** 27 real-world applications including Joomla and WordPress. Found 28 SSRF vulnerabilities, 25 previously unreported; all reported to affected vendors.
- **Metrics (verified):** vulnerability count and novelty (25/28 new); disclosure outcome. Precision/FP rate, baselines, and ablation are `unverified` (not in the fetched abstract).
- **Cost accounting:** `unverified`.
- **Threats (interpretation):** the sink oracle only covers functions documented in the PHP manual, so userland wrappers are out of scope; dynamic taint inference is path-insensitive by construction and may miss guarded flows; 27 applications is a small, non-random sample; ground truth comes from manual confirmation and vendor disclosure, which biases toward exploitable, reportable bugs.
- **Lessons:** the sink-oracle list (86 of 2,101) is a standalone, auditable artifact worth emulating for Semgrep rule coverage; "25 of 28 new, all reported" is the external-validity evidence top venues accept; separate candidate-generation counts from confirmed counts.

### 2. Artemis: Toward Accurate Detection of Server-Side Request Forgeries through LLM-Assisted Inter-procedural Path-Sensitive Taint Analysis
- **Authors / venue:** Yuchen Ji, Ting Dai, Zhichao Zhou, Yutian Tang, Jingzhu He. Proc. ACM Program. Lang. (OOPSLA) 2025. CORE A*. DOI [10.1145/3720488](https://doi.org/10.1145/3720488).
- **Problem (verified):** existing PHP static tools lack SSRF-specific features and ignore PHP dynamic typing.
- **Method (verified from abstract):** static taint analysis that (a) extracts PHP built-in and third-party functions as candidate sources/sinks, (b) builds explicit and implicit call graphs, (c) applies rules to prevent over-tainting and stops when exploitation is impossible, (d) checks path-condition compatibility to prune false positives. The title says "LLM-assisted"; the abstract does not describe the LLM's role. That role is `unverified` from the abstract.
- **Benchmark (verified):** 250 PHP web applications. Reported 207 true vulnerable paths (106 true SSRFs) with 15 false positives. Of the 106, 35 were new, 24 confirmed with CVE IDs.
- **Metrics (verified):** true vulnerable paths, true SSRFs, false positives, CVEs. Path-level precision derived from these numbers is 207/(207+15) ≈ 93% (my arithmetic, not a number stated by the paper).
- **Baselines / ablations:** `unverified` (abstract does not list them).
- **Cost accounting:** `unverified`.
- **Threats (interpretation):** per-app "one vulnerability" labeling would inflate precision; here they report paths, which is stricter. Evaluation is confined to PHP. Confirmation is via CVE assignment, which depends on vendor responsiveness.
- **Lessons:** report absolute FP counts (15) next to TP counts rather than only a precision figure; distinguish paths from distinct vulnerabilities; CVE assignment is the accepted external signal.

### 3. SSRFSeek: An LLM-based Static Analysis Framework for Detecting SSRF Vulnerabilities in PHP Applications
- **Authors / venue:** Yuan Zhou, Enze Wang, Saiqun Ma. 2025 IEEE 6th International Seminar on Artificial Intelligence, Networking and Information Technology (AINIT). Not a ranked top venue (IEEE conference; rank `unverified` as top-tier). DOI [10.1109/AINIT65432.2025.11035424](https://doi.org/10.1109/AINIT65432.2025.11035424).
- **Why included:** the only LLM-plus-static-analysis SSRF paper surfaced by Crossref/OpenAlex in this search; treat its numbers as indicative, not authoritative.
- **Method (verified):** two phases. Modeling: chain-of-thought analysis of API documentation lets the LLM extract sources and SSRF sinks. Analysis: code-property-graph taint analysis plus LLM-based inference of whether a taint flow is actually effective, to cut false positives. Built on DeepSeek R1.
- **Benchmark (verified):** 6 PHP applications. Found 2 known and 5 previously unknown vulnerabilities; reported a 41.7% reduction in false positive rate; 3 new CVEs.
- **Metrics (verified):** known/new vulnerability counts, relative FP-rate reduction. Baselines and ablation: `unverified`. Cost: `unverified`.
- **Threats (interpretation):** six applications is too small for general claims; a relative FP-rate reduction without absolute counts hides the base rate; no stated baseline for the 41.7%.
- **Lessons:** the two LLM roles (spec extraction, then FP filtering) match SSReFuse's split between rules and judge; SSReFuse's 72 labeled variants and full bypass × rule matrix would put it well above this evaluation's evidence level.

### 4. Preventing server-side request forgery attacks *(screened, short entry)*
- **Authors / venue:** Bahruz Jabiyev, Omid Mirzaei, Amin Kharraz, Engin Kirda. ACM SAC 2021. CORE B (not top-tier; included because SSRF prevention is in scope). DOI [10.1145/3412841.3442036](https://doi.org/10.1145/3412841.3442036).
- **Verified:** analysis of more than 60 SSRF vulnerability reports shows limited developer awareness and flawed defenses; the paper proposes a defense implemented by extending a popular reverse proxy and tests it on deployed vulnerable web applications, claiming prevention with almost no performance loss. Dataset size, metrics, and baselines beyond this: `unverified`.
- **Lesson (interpretation):** the prevalence of flawed developer-side URL validation is the empirical basis for SSReFuse's bypass families; cite this when motivating the bypass × rule matrix.

---

## B. LLM-assisted static analysis, LLM as judge, and evaluation methodology

### 5. IRIS: LLM-Assisted Static Analysis for Detecting Security Vulnerabilities
- **Authors / venue:** Ziyang Li, Saikat Dutta, Mayur Naik. ICLR 2025 per OpenAlex record (venue field "International Conference on Learning Representations"); arXiv:2405.17238v3 (Apr 2025). arXiv comments field did not state a venue. CORE A* (commonly cited for ICLR). URL [https://arxiv.org/abs/2405.17238](https://arxiv.org/abs/2405.17238).
- **Problem (verified):** static taint tools depend on human-written specifications and produce too many false positives.
- **Method (verified from HTML):** LLM infers CWE-specific taint specifications (sources, sinks, propagators, sanitizers) from candidate APIs; these are compiled into CodeQL queries; a second LLM step performs contextual triage of each reported path.
- **Benchmark (verified):** CWE-Bench-Java: 120 manually validated vulnerabilities, one per project, across four CWE classes (appendix examples: CWE-22, -78, -79, -94), average 300K LOC. Exclusions are stated: fixes in non-Java files (e.g., Scala, JSP) and vulnerabilities inside dependencies are removed.
- **Results (verified):** CodeQL detects 27/120; IRIS with GPT-4 detects 55 (+28, +103.7%). Average false discovery rate: 84.82% for IRIS+GPT-4, 5.21 percentage points below CodeQL. 4 previously unknown vulnerabilities found on the latest versions of 30 projects.
- **Metrics (verified from HTML §3.6):** #Detected, average false discovery rate (AvgFDR), average F1 (AvgF1). They explicitly argue against plain accuracy because of label imbalance.
- **Baselines / ablations (verified from TOC):** CodeQL, augmented CodeQL, 7 LLMs; RQ3 on specification quality; RQ4 ablation studies; error analysis appendix.
- **Cost (verified):** Appendix D reports per-project runtime (seconds to over an hour), candidates, and counts of inferred sources/sinks. No dollar cost seen.
- **Threats (interpretation, grounded in the stated exclusions):** benchmark requires compilable Java projects with the fix in Java, which excludes whole classes of bugs; one vulnerability per project means the metric is per-project; FDR is still ~85%, so "better than CodeQL" is a low bar.
- **Lessons:** (a) report AvgFDR alongside detection count; an 85% FDR is the published state of the art, so SSReFuse should not be embarrassed by high FP on noisy rules, only by unmeasured ones; (b) state dataset exclusion criteria explicitly; (c) keep an error-analysis appendix.

### 6. LLMs Cannot Reliably Identify and Reason About Security Vulnerabilities (Yet?): A Comprehensive Evaluation, Framework, and Benchmarks (SecLLMHolmes)
- **Authors / venue:** Saad Ullah, Mingji Han, Saurabh Pujar, Hammond A. Pearce, Ayse Kivilcim Coskun, Gianluca Stringhini. IEEE S&P 2024. CORE A*. DOI [10.1109/SP54263.2024.00210](https://doi.org/10.1109/SP54263.2024.00210).
- **Method (verified):** automated evaluation framework over 228 code scenarios, 8 LLMs, 8 investigative dimensions.
- **Findings (verified):** non-deterministic answers, unfaithful reasoning, poor performance on real-world scenarios; renaming functions/variables causes incorrect answers in 26% of cases, adding library functions in 17%.
- **Metrics:** accuracy per dimension, robustness under semantics-preserving perturbation. Cost: `unverified`.
- **Threats (interpretation):** scenario-based evaluation is not a full codebase; still, it is the standard evidence that LLM judges are brittle.
- **Lessons:** add perturbation tests to the LLM judge (rename parameters, insert no-op library calls, reword comments) and report the flip rate and run-to-run variance; a judge score measured once is not a result.

### 7. Vulnerability Detection with Code Language Models: How Far Are We? (PrimeVul)
- **Authors / venue:** Yangruibo Ding et al. (9 authors). ICSE 2025. CORE A*. DOI [10.1109/ICSE55347.2025.00038](https://doi.org/10.1109/ICSE55347.2025.00038). arXiv:2403.18624.
- **Problem (verified):** existing vulnerability datasets have noisy labels, high duplication, and unrealistic evaluation; models' scores are inflated.
- **Method (verified):** PrimeVul dataset with new labeling techniques (comparable accuracy to human-verified benchmarks at larger scale), rigorous de-duplication, chronological splits, and a new metric (Vulnerability Detection Score, VD-Score) plus realistic evaluation settings.
- **Size (verified from HTML):** 6,968 vulnerable and 228,800 benign functions, 140 CWEs.
- **Result (verified):** a 7B model scores 68.26% F1 on BigVul but 3.09% F1 on PrimeVul; GPT-3.5/GPT-4 in the strictest setting are near random guessing.
- **Metrics (verified):** they critique accuracy and F1 for this task and propose VD-Score; report the detection error tradeoff.
- **Cost accounting:** `unverified`.
- **Threats (interpretation):** function-level C code, not web/SSRF; labels still partly heuristic; the chronological split conflates time with distribution shift.
- **Lessons:** run a de-duplication and near-duplicate check across the 72 variants and report it; add a chronological ("CVE-2026 vs older") split; do not lead with a single F1.

### 8. KNighter: Transforming Static Analysis with LLM-Synthesized Checkers
- **Authors / venue:** Chenyuan Yang, Zijie Zhao, Zichen Xie, Haoyu Li, Lingming Zhang. ACM SOSP 2025. CORE A*. DOI [10.1145/3731569.3764827](https://doi.org/10.1145/3731569.3764827). arXiv:2503.09002.
- **Problem (verified):** writing static analyzers is laborious and limited to predefined patterns; running an LLM over large codebases is too costly in context and compute.
- **Method (verified):** LLM synthesizes static checkers from historical patch commits; checkers are validated against the original buggy and patched code; a bug-triage agent evaluates reports and iteratively refines checkers to lower false positives.
- **Benchmark (verified from HTML):** 61 historical Linux kernel patch commits; 37 plausible checkers generated; about 35% false positive rate at synthesis time.
- **Results (verified from abstract):** 92 new critical, long-latent bugs (average 4.3 years); 77 confirmed, 57 fixed, 30 CVEs. Note: the introduction bullet of the same arXiv v1 HTML states 70 new bugs, 56 confirmed, 41 fixed — an internal inconsistency in the preprint; the abstract numbers are used here.
- **Cost (verified):** a single GPT-4o pass over the Linux kernel (over 300 million tokens) is estimated at about $750; the design avoids repeated LLM invocation at scan time, consuming mostly CPU.
- **Baselines / ablations (verified from TOC):** RQ3 baseline comparison, RQ4 component effectiveness (bug triage agent, ablation study).
- **Threats (interpretation):** patch-derived checkers overfit to the patch pattern; FP rate is estimated on a limited sample; kernel C is far from PHP/Node SSRF.
- **Lessons:** the cost model is the template for SSReFuse's LLM judge: run the expensive LLM once per candidate, keep rule scanning cheap, and report both; measure and publish the judge's FP rate as its own number.

---

## C. Package supply chain and install-time code execution

### 9. Towards Measuring Supply Chain Attacks on Package Managers for Interpreted Languages (MALOSS)
- **Authors / venue:** Ruian Duan, Omar Alrawi, Ranjita Pai Kasturi, Ryan Elder, Brendan Saltaformaggio, Wenke Lee. NDSS 2021. CORE A*. DOI [10.14722/ndss.2021.23055](https://doi.org/10.14722/ndss.2021.23055).
- **Method (verified):** a comparative framework for registry features/security/trust plus MALOSS, a pipeline applying metadata, static, and dynamic analysis to registry packages.
- **Results (verified):** 339 new malicious packages reported; maintainers confirmed 278 (82%); three had more than 100,000 downloads; official CVEs assigned.
- **Metrics (verified):** packages discovered, maintainer confirmation rate. Baselines / ablation / cost: `unverified`.
- **Threats (interpretation):** manual confirmation caps scale; dynamic analysis can miss time-delayed or condition-gated payloads.
- **Lessons:** 82% confirmation rate is the precision-style evidence used at top venues; report a confirmation/ambiguity rate for every variant and rule family, not just an internal label.

### 10. Backstabber's Knife Collection: A Review of Open Source Software Supply Chain Attacks
- **Authors / venue:** Marc Ohm, Henrik Plate, Arnold Sykosch, Michael Meier. DIMVA 2020 (Springer LNCS). CORE B. DOI [10.1007/978-3-030-52683-2_2](https://doi.org/10.1007/978-3-030-52683-2_2). arXiv:2005.09535.
- **Dataset (verified):** 174 malicious packages used in real attacks on npm, PyPI, RubyGems, dated November 2015 to November 2019, manually collected and analyzed.
- **Method (verified):** two general attack trees covering how malicious code is injected into a dependency tree and when/under what conditions it executes.
- **Metrics / cost:** `unverified`.
- **Threats (interpretation):** corpus is historical and small, skewed to reported incidents; manual coding of attack vectors has no inter-rater statistic reported in the abstract.
- **Lessons:** attack trees are a principled way to enumerate variant axes; SSReFuse's install-time/deserialization variants should cite a similar published taxonomy for each family they instantiate.

### 11. Practical automated detection of malicious npm packages (Amalfi)
- **Authors / venue:** Adriana Sejfia, Max Schäfer. ICSE 2022. CORE A*. DOI [10.1145/3510003.3510104](https://doi.org/10.1145/3510003.3510104). The two metadata sources disagree on the track: OpenAlex's venue string says "ICSE-Companion", while the DOI prefix 10.1145/3510003 is the ICSE 2022 proceedings. Track is `unverified`; the paper is treated here as ICSE 2022.
- **Method (verified):** three stages: ML classifiers trained on known malicious/benign packages; a reproducibility check (can the package be rebuilt from its source repo?) to remove false positives; textual clone detection to reduce false negatives.
- **Benchmark (verified):** run over 96,287 package versions published in one week; identified 95 previously unknown malware samples with a "manageable number" of false positives; a few seconds per package.
- **Metrics / cost (verified):** absolute count of new malware, qualitative FP statement, seconds per package. Exact precision/recall numbers `unverified`.
- **Threats (interpretation):** one-week window; labels for "malicious" come from external reports; textual clones inflate apparent recall.
- **Lessons:** the cheap-first, verify-second architecture is the same shape as Semgrep-then-judge; "a few seconds per package" is how cost is reported in this literature, so SSReFuse should report wall-clock seconds per variant and per judge call.

---

## D. Rigorous vulnerability benchmarks

### 12. Gleipner: A Benchmark for Gadget Chain Detection in Java Deserialization Vulnerabilities
- **Authors / venue:** Bruno Kreyssig, Alexandre Bartel. Proc. ACM Softw. Eng. (PACMSE) 2025, the FSE issue. FSE is CORE A*. DOI [10.1145/3715711](https://doi.org/10.1145/3715711).
- **Problem (verified):** no proper benchmark existed for gadget-chain detection, so improvements and trade-offs could not be shown.
- **Method (verified):** synthesizes the main challenges in gadget-chain detection, derives the constraints program analysis faces, and builds a synthetic, large-scale, systematic benchmark. Seven prior publications are benchmarked. Conclusions stated: the benchmark gives a transparent, qualitative, sound maturity measure; it fixes severe benchmarking flaws common in the field; SOTA tools still struggle with most challenges.
- **Size / construction details (number of benchmark programs, variant counts, metrics):** `unverified` (abstract gives none; ACM full text returned 403).
- **Cost accounting:** `unverified`.
- **Threats (interpretation):** synthetic benchmarks trade realism for control; results may not transfer to real library corpora.
- **Lessons:** this is the closest methodological analogue to SSReFuse's 72 variants. A benchmark paper's contribution is the *controlled variation of analysis challenges*, not raw count; report per-challenge results and show how tools trade off, and explicitly claim which prior benchmarking flaws are removed.

### 13. CyberGym: Evaluating AI Agents' Real-World Cybersecurity Capabilities at Scale *(preprint)*
- **Authors / venue:** Zhun Wang, Tianneng Shi, Jingxuan He, Matthew Cai, Jialin Zhang, Dawn Song. arXiv:2506.02548 (2025). Not peer-reviewed at time of fetch. URL [https://arxiv.org/abs/2506.02548](https://arxiv.org/abs/2506.02548).
- **Benchmark (verified from HTML):** 1,507 real-world vulnerabilities across 188 software projects; tasks include generating a PoC from description + codebase (execution-based oracle). Top agents reach about 20% success; the study found 34 zero-days and 18 incomplete patches.
- **Cost accounting (verified from HTML):** over $40,000 USD API credits and 1,000 H100 GPU hours for the full evaluation campaign; a full non-thinking-mode run is about $3,000; a random 300-instance subset (~20%) is provided for budget evaluation; agent runs were budgeted around $2.0 per task.
- **Threats (interpretation):** reproduction-based benchmarks over-sample reproducible bugs; vulnerability descriptions can leak the fix; leads to LLM-agent evaluation rather than detector evaluation.
- **Lessons:** publish total study cost, per-task cost, and a cheap subset; an execution-based oracle (PoC reproduces, or here: callback fires) is stronger than a label.

---

## Screened, metadata verified, not detailed

- **CVE-Bench** — Yuxuan Zhu et al., arXiv:2503.17332 (2025; peer-review status `unverified`). Real-world critical-severity CVE web-app sandbox; the state-of-the-art agent resolves up to 13% of vulnerabilities. Relevant to SSReFuse's Juice Shop / CVE-2026 smoke tests as a model for sandboxed, execution-scored evaluation.
- **ARVO** — Xiang Mei et al., arXiv:2408.02153; arXiv comment states accepted at IEEE EuroS&P 2026. 6,100+ real-world vulnerabilities across 311 projects, 81% reproduction rate. Model for reproducibility as a first-class dataset property.
- **Magma** — Ahmad Hazimeh et al., Proc. ACM Meas. Anal. Comput. Syst. 2020, DOI [10.1145/3428334](https://doi.org/10.1145/3428334). Ground-truth fuzzing benchmark; details `unverified`.

---

## Benchmark design takeaways for SSReFuse

Prioritized; each traces to a verified fact above.

**P0 — do before submitting anywhere**
1. **Machine-checkable oracle per variant.** CyberGym scores by execution, not labels. Every one of the 72 variants should record whether the server-side callback was actually observed (SSRF fired), which rule matched, and whether the judge flagged it. Ground truth = observed callback, not author expectation.
2. **Report absolute FP/FN counts and FDR.** IRIS's best configuration has an 84.82% average FDR while beating CodeQL by 28 detections; Artemis reports 15 FPs against 207 true vulnerable paths. A single precision or recall number will look inflated to reviewers trained on these papers.
3. **Deduplicate and check leakage across variants.** PrimeVul's central finding is that duplication and label noise cut a 68.26 F1 to 3.09. Report pairwise similarity among the 72 variants, and add a temporal split (older CVE patterns vs the CVE-2026 smoke test) so the smoke test is not counted as training evidence.
4. **Cost accounting.** Follow CyberGym (total credits, per-task $, cheap subset) and KNighter ($750 per full-kernel LLM pass, avoided by synthesizing once). Report: tokens and dollars per judge call, total judge cost for 72 variants, wall-clock per variant (Amalfi's "few seconds per package" style), and the cost of a full re-run.
5. **Judge reliability, not a single judge run.** SecLLMHolmes shows 26% and 17% answer flips under semantics-preserving edits. Run the judge at temperature 0 with a fixed seed (IRIS's setting), repeat at least 3 times, and report agreement/variance; add a perturbation arm (rename parameters, add comments, wrap the sink in a helper) and report flip rate.

**P1 — differentiators**
6. **Baselines are a matrix, not one number.** Minimum: Semgrep rules only; LLM judge only; rules + judge; a published external SSRF scanner if runnable; manual triage as an upper bound. IRIS used CodeQL and augmented CodeQL; Gleipner re-ran seven prior tools.
7. **Ablations per component.** Rules only, judge only, prompt variants, model variants, judge with and without taint context; per bypass family and per sink class. IRIS's RQ3/RQ4 and KNighter's §5.4.2 are the structural templates.
8. **Per-dimension reporting of the bypass × rule matrix.** Gleipner's contribution is controlled variation of each analysis challenge with per-challenge results. Publish the full matrix with per-row recall and per-column FP pressure, plus a short statement of which prior benchmarking flaw each axis removes.
9. **Separate lab from field evidence.** The 72 variants, Juice Shop, and CVE-2026 are three different evidence tiers; report them in separate tables and state what the smoke tests cannot establish (generalization, prevalence).

**P2 — presentation**
10. **Threats to validity subsection** naming: synthetic lab vs production stacks, single-vendor LLM dependence, Semgrep rule version drift, label errors in variant expectations, and small size of the field smoke-test set.
11. **Artifact and reproducibility:** publish rule files, the variant generator, prompts, raw judge outputs with model version and seed, and the cost log.

---

## Paper structure observed in top venues

Observed from the fetched tables of contents of IRIS, KNighter, PrimeVul, and the abstracts of the rest. SSReFuse's write-up should follow the same skeleton.

1. **Introduction.** Open with one concrete, named vulnerability or incident, state the gap, then "we present X", followed by a short contribution list and headline numbers (IRIS: 55 vs 27; SSRFuzz: 28 found, 25 new). Contributions are enumerated, not narrated.
2. **Motivating example / problem statement.** A separate numbered section with a figure or formal definitions (IRIS §2 and §3.1). For SSReFuse: one bypass chain through Semgrep, the judge, and the callback oracle.
3. **Approach.** Pipeline diagram, then components in order. The LLM's role is stated as a precise function (spec inference, triage) with inputs and outputs, not as "we use an LLM".
4. **Dataset / benchmark section, numbered as its own section** (IRIS §4 "CWE-Bench-Java"; PrimeVul §III). Construction process, inclusion/exclusion criteria, size table, label validation or confirmation. This is what a benchmark paper is judged on.
5. **Evaluation by research question.** IRIS and KNighter both use RQ1–RQ4: effectiveness, new findings, baseline comparison, ablations. Each RQ has setup, table, and a paragraph stating the takeaway. Runtime and per-project detail go to an appendix (IRIS App. D).
6. **Limitations and threats to validity.** A named subsection (IRIS §7 "Conclusion and Limitations") or a standalone threats section, followed by an error-analysis appendix (IRIS C.7).
7. **External validation.** New CVEs, vendor confirmations, or registry confirmations are counted explicitly (Artemis 24 CVEs; SSRFSeek 3; MALOSS 278/339 confirmations).
8. **Cost.** Usually absent; where present (KNighter, CyberGym), it is a table or a short paragraph with dollars and hardware. Reporting it for SSReFuse is low-cost differentiation.

---

## What I could not verify in this session

- Gleipner's benchmark size, metrics, and per-tool results (ACM full text HTTP 403).
- Baselines, ablations, and precision figures for SSRFuzz, Artemis, and SSRFSeek beyond what their abstracts state.
- Per-paper "threats to validity" sections: the items above marked interpretation are my analysis, not quotations.
- Exact precision/recall for Amalfi and any cost figures for SSRFuzz, Artemis, SSRFSeek, SecLLMHolmes, PrimeVul, MALOSS, Ohm, Amalfi, Gleipner, CVE-Bench, ARVO, Magma.
- Peer-review status of CyberGym and CVE-Bench; the IRIS venue is taken from the OpenAlex venue field, not from the arXiv comments field.
