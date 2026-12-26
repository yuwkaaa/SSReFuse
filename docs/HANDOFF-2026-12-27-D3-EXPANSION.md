# Handoff — 2026-12-27 early morning (D3 expansion + Acknowledgment truth)

Base commit: `11f542a` (`Fix round-11 reviewer issues`).
Work below is **uncommitted at the time this file was written** (will be in the
next WIP commit) and continues into the 2026-12-27/28 session.

## Done this turn

### 1. Acknowledgment honesty (paper/main.tex + rebuilt paper/main.pdf)
Replaced the absolute "did not write or modify" clause with the truthful
statement: OpenCode/DeepSeek V4.1 Flash and Antigravity drafted/edited prose in
all sections and assisted with analysis scripts, tables, figures, LaTeX, and
benchmark/harness coding under author specifications and review; D1/D2/D4 labels
are prober-confirmed, not LLM judgments; D3 uses tiered dynamic/source-review
labels; authors reviewed all AI-assisted changes, verified measurements, and
take responsibility.

Paper compiled: 16 pages; content + complete Acknowledgment end on p.10
(only line-wrap makes a literal substring check fail; visual/end text is
`...take responsibility for the content.`); references p.11; no overfull hbox.
`paper/main.pdf` is rebuilt but uncommitted.

### 2. D3 expansion — four new 2026 SSRF CVEs selected and fetched
Added four pairs to double D3 from 4 to 8 CVEs (16 revisions) and to add PHP
coverage, which had been a disclosed limitation:

| CVE | app / lang | fixed tag | vulnerable tag | sink entry line (vuln/fixed) |
|---|---|---|---|---|
| CVE-2026-55096 | fast-mcp-telegram / Python | 0.30.1 | 0.30.0 | `src/tools/messages/file_handling.py:221` (fixed also 221) |
| CVE-2026-117552 | Typecho / PHP | v1.3.1-rc | v1.3.0 | `var/IXR/Pingback.php:40` / `:42` |
| CVE-2026-55232 | Vvveb / PHP | 1.0.8.6 | 1.0.8.5 | `admin/controller/editor/editor.php:66` (both) |
| CVE-2026-158899 | smallcode / JavaScript | v1.1.0 | v1.0.2 | `src/tools/builtin/web_browse.js:156` / `:170` |

- Sources are already extracted under gitignored
  `corpus/realworld/_src/`:
  `fast-mcp-telegram-0.30.0`, `-0.30.1`, `typecho-v1.3.0`,
  `typecho-v1.3.1-rc`, `vvveb-1.0.8.5`, `vvveb-1.0.8.6`,
  `smallcode-v1.0.2`, `smallcode-v1.1.0`.
- Added YAMLs:
  `corpus/realworld/cve2026/CVE-2026-55096.yaml`,
  `CVE-2026-117552.yaml`, `CVE-2026-55232.yaml`, `CVE-2026-158899.yaml`.
- Updated `manifest.csv` and `fetch.sh` for the four pairs.
- Updated `static_bench.py`: PHP control selection + 8 new cases.
- Updated `extension_bench.py`: 8 new cases + `tests/fixtures/realworld_control.php`.
- Added real-world inventory rules in `rules/semgrep/realworld-inventory.yaml`:
  - `ssrefuse-realworld-python-client-get` (`$CLIENT.get($URL, ...)` for client objects)
  - `ssrefuse-realworld-php-client-send` (`$CLIENT->send($URL, ...)`)
  - `ssrefuse-realworld-php-geturl` (`getUrl($URL, ...)`)
  and added `client.get(url)` to `tests/fixtures/realworld_control.py`.

### 3. Static base scan for expanded D3: COMPLETED
Ran `static_bench.py` inside the existing Docker image
`ssrefuse-bench:local` (networkless, with `corpus/realworld/_src` mounted at
`/src`); output copied to `corpus/realworld/cve2026/static-results.json`
(32 rows total: 16 old + 16 new).

Result for the four new pairs: **all new sink entries miss base rules**
(`sink_hit=False` for every row), consistent with the existing D3 pattern:
- fast-mcp-telegram: 0 candidates (inventory and taint)
- Typecho: 1 candidate in `php-inventory` (the curl_exec in `Client.php`), not
  near the `Pingback.php` sink line; taint 0
- Vvveb: 15 candidates in `php-inventory` (functions.php curl calls), not near
  the `editor.php` sink line; taint 0
- smallcode: 2 candidates in `js-inventory` (fetch calls), not near the
  `page.goto` sink line; taint 0

Raw host copy is also at `results/cve-static.json` (ignored); transcript of the
Docker stdout is in the background shell output, not yet saved to
`analysis/transcripts/`.

## Next steps (resume here)

1. **Extension scan for expanded D3 (next command).** Run
   `extension_bench.py` in the same Docker setup (PHP control fixture is now
   mounted via `tests`). Copy `/work/results/extension-results.json` from host
   `results/extension-results.json` to
   `corpus/realworld/cve2026/extension-results.json`. Expected: old 8 rows still
   hit; new 8 rows should hit via the new Python/PHP rules and existing
   Playwright rule (verify `candidate`/`sink_hit`; fix rules if Semgrep pattern
   does not match, e.g. PHP chain `$client->setTimeout(5)->send($url)`).
   Docker command template used:
   ```powershell
   $repo=(Get-Location).Path
   docker run --rm --network none --user 1000:1000 --cap-drop ALL `
     --security-opt seccomp=unconfined --read-only `
     --tmpfs /tmp:rw,noexec,nosuid,size=512m `
     -v "${repo}\ssrefuse:/work/ssrefuse:ro" `
     -v "${repo}\rules:/work/rules:ro" `
     -v "${repo}\tests:/work/tests:ro" `
     -v "${repo}\corpus\realworld\cve2026:/work/corpus/realworld/cve2026:ro" `
     -v "${repo}\corpus\realworld\_src:/src:ro" `
     -v "${repo}\results:/work/results:rw" `
     -w /work -e PYTHONPATH=/work ssrefuse-bench:local `
     python /work/corpus/realworld/cve2026/extension_bench.py
   ```
   Docker Desktop was started for this work and may still be running.

2. **Fresh patch-differential judge for the 4 new pairs (8 calls).**
   Add four new entries to `patch_diff.py` CASES. Suggested locations/context
   (verify by inspection before calling):
   - fast-mcp-telegram: vulnerable/fixed `file_handling.py:221` (sink
     `http_client.get`) or guards in `security.py:67` vs `:74+`; fixed context:
     `fast-mcp-telegram-0.30.1/src/tools/messages/security.py:82`
     (`socket.getaddrinfo` check); vulnerable context: old denylist lines
     `security.py:42` or `:58`.
   - Typecho: vulnerable `var/IXR/Pingback.php:40`, fixed `:42` (adds
     `->setSafeMode()`); fixed context:
     `typecho-v1.3.1-rc/var/Typecho/Http/Client.php:412` (`pinSafeAddress`) and
     `var/Typecho/Common.php:1089` (`resolveSafeHost`); vulnerable context:
     `typecho-v1.3.0/var/Typecho/Common.php:1006` (`checkSafeHost`).
   - Vvveb: `admin/controller/editor/editor.php:66` both sides; vulnerable
     context `vvveb-1.0.8.5/system/functions.php:1775` (`validateUrl`);
     fixed context `vvveb-1.0.8.6/system/functions.php:1780` and `:1790`
     (`validateUrl` returning CURLOPT_RESOLVE / rejecting empty resolution).
   - smallcode: `src/tools/builtin/web_browse.js:156` vulnerable vs `:170`
     fixed; fixed context lines 156–169 (page.route revalidation) and
     `ssrf_guard.js` hostVariants; vulnerable context old `ssrf_guard.js:41`.
   Do **not** rerun the old four direct-DeepSeek calls (direct balance is
   negative; use OpenRouter with remaining ~$1.59). `analysis/d3_patch_diff_fresh.py`
   currently hardcodes direct `deepseek`; adapt a copy/flag to `openrouter`
   with model `deepseek/deepseek-v4.1-flash-1214`, cache disabled, browser
   headers from `ua.py`, and write e.g. `results/patch-diff-fresh-expansion.json`
   (do not overwrite the old `results/patch-diff-fresh.json`; merge in table).
   Keep API use minimal (8 calls).

3. **Update D3 table/paper/docs/package.**
   - `tables/d3_case_study.tex`: add four rows and update Total row, caption
     (eight pairs, PHP now included; note expansion rows are static/LLM
     judgement, not dynamic; whole-file baseline and Loc/Regex fallback were
     run on the original four pairs only, so mark dashes/not run for new rows
     unless executed). Strict target-line judge count must be recomputed
     (currently old four: 2/4 strict, 3/4* with fallback; new judge results
     determine whether total changes).
   - Update `results.md`, `corpus/realworld/README.md`, and paper main text
     occurrences of "four CVE pairs", "0/4", "no PHP", "four pairs" → eight
     pairs and actual counts. Check abstract/Introduction/Threats/Conclusion.
   - Keep 10-page content limit: p.10 currently ends complete Acknowledgment;
     adding table rows may spill; trim prose if needed (do not drop science).
   - Rebuild stage tables if generator touches D3? D3 table is static
     (`tables/d3_case_study.tex` copied directly); rebuild package
     (`analysis/build_replication_package.py`), clean-verify, update sha in
     `docs/SECDEV-2027-COMPLIANCE.md`, `docs/SUBMISSION-CHECKLIST.md`,
     `docs/E8-REPRODUCTION-CHECKLIST.md`; update docs.
   - Save sanitized transcript(s) for the new run.

4. **Not started from the reviewer upgrade list (optional later):**
   #1 move D4/matched summary into body by collapsing Tables 6/7 (not done;
   10-page limit currently tight); #2 Express mini-control for CodeQL JS;
   #3 tree-sitter slicer containment on D3; #4 HTTPS/SNI/IPv6 safe control;
   #5 small/frontier model on D2/D4/D3. Anonymous artifact URL + E8 independent
   clean-room reproduction remain external.

## Working tree at handoff
Modified/untracked (besides this handoff) are the files listed above plus
rebuilt `paper/main.pdf`, `paper/main.tex`, updated
`corpus/realworld/cve2026/static-results.json`. No `.env`/`_src` changes are
tracked. Do not commit `_src`; it is gitignored.
