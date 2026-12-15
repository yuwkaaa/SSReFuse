#!/usr/bin/env python3
"""External baseline: the official semgrep/semgrep-rules SSRF rules.

The project's own Semgrep tiers are hand-written for this lab. This baseline
uses the upstream SSRF rules for Python, JavaScript/TypeScript and PHP without
modifying them, so a reviewer can see what an off-the-shelf rule pack catches.

The rules are not vendored into the repository. The script uses an existing
clone at /tmp/semgrep-rules (pinned by commit in the result) or clones upstream
at the pinned commit when asked.

Run from the repository root in the host Python environment with Semgrep:

    python corpus/baselines/semgrep_official.py

Writes `corpus/baselines/semgrep-official-results.json`.
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from ssrefuse.corpus import Corpus  # noqa: E402

RULES_COMMIT = "bcee624f7732fd29d7fea9a3256a4aa9d3a9bbe3"
OUT = Path(__file__).resolve().parent / "semgrep-official-results.json"

RULE_FILES = [
    "python/flask/security/injection/ssrf-requests.yaml",
    "python/django/security/injection/ssrf/ssrf-injection-requests.yaml",
    "python/django/security/injection/ssrf/ssrf-injection-urllib.yaml",
    "javascript/express/security/audit/express-ssrf.yaml",
    "javascript/apollo/security/apollo-axios-ssrf.yaml",
    "javascript/playwright/security/audit/playwright-goto-injection.yaml",
    "javascript/puppeteer/security/audit/puppeteer-goto-injection.yaml",
    "php/lang/security/php-ssrf.yaml",
    "php/wordpress-plugins/security/audit/wp-ssrf-audit.yaml",
]

RULE_TESTS = {
    "python/flask/security/injection/ssrf-requests.yaml":
        "python/flask/security/injection/ssrf-requests.py",
    "javascript/express/security/audit/express-ssrf.yaml":
        "javascript/express/security/audit/express-ssrf.ts",
    "php/lang/security/php-ssrf.yaml":
        "php/lang/security/php-ssrf.php",
}


def _semgrep() -> str:
    for candidate in ("/tmp/ssrefuse-venv/bin/semgrep", shutil.which("semgrep")):
        if candidate and Path(candidate).exists():
            return str(candidate)
    raise SystemExit("semgrep binary not found")


def _rules_dir(explicit: str | None) -> Path:
    path = Path(explicit) if explicit else Path("/tmp/semgrep-rules")
    if path.exists():
        return path
    path.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "clone", "https://github.com/semgrep/semgrep-rules",
                    str(path)], check=True)
    subprocess.run(["git", "-C", str(path), "fetch", "--depth", "1", "origin",
                    RULES_COMMIT], check=True)
    subprocess.run(["git", "-C", str(path), "checkout", RULES_COMMIT], check=True)
    return path


def _run_semgrep(binary: str, rules: list[Path], targets: list[Path]) -> dict:
    cmd = [binary, "--json", "--quiet"]
    for rule in rules:
        cmd += ["--config", str(rule)]
    cmd += [str(target) for target in targets]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    try:
        data = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        raise SystemExit(f"semgrep output was not JSON (exit {proc.returncode}):\n"
                         f"{proc.stderr[-1200:]}")
    data["_exit"] = proc.returncode
    return data


def _rule_test(binary: str, rules_dir: Path) -> dict:
    out = {}
    for rule, fixture in RULE_TESTS.items():
        rule_path = rules_dir / rule
        fixture_path = rules_dir / fixture
        if not rule_path.exists() or not fixture_path.exists():
            out[rule] = {"status": "fixture missing"}
            continue
        data = _run_semgrep(binary, [rule_path], [fixture_path])
        out[rule] = {
            "status": "ok" if data.get("results") else "silent",
            "findings": len(data.get("results", [])),
            "errors": len(data.get("errors", [])),
        }
    return out


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rules", help="path to a semgrep-rules checkout")
    parser.add_argument("--out", default=str(OUT))
    args = parser.parse_args()
    rules_dir = _rules_dir(args.rules)
    binary = _semgrep()
    commit = subprocess.run(["git", "-C", str(rules_dir), "rev-parse", "HEAD"],
                            capture_output=True, text=True).stdout.strip()
    rule_paths = [rules_dir / rule for rule in RULE_FILES
                  if (rules_dir / rule).exists()]
    missing = [rule for rule in RULE_FILES if not (rules_dir / rule).exists()]

    corpus = Corpus()
    lab_files = sorted({REPO / app.file for app in corpus.apps.values()})
    data = _run_semgrep(binary, rule_paths, lab_files)
    controls = _rule_test(binary, rules_dir)

    findings = []
    flagged = set()
    unattributed = []
    per_rule = {}
    for result in data.get("results", []):
        path = result["path"]
        line = result["start"]["line"]
        check = result["check_id"].split(".")[-1]
        variant = corpus.attribute(path, line)
        per_rule[check] = per_rule.get(check, 0) + 1
        entry = {"path": path, "line": line, "rule": check,
                 "variant": variant.id if variant else None}
        findings.append(entry)
        if variant is None:
            unattributed.append(entry)
        else:
            flagged.add(variant.id)

    vulnerable = {v.id for v in corpus.variants if v.label == "vulnerable"}
    safe = {v.id for v in corpus.variants if v.label == "safe"}
    tp = len(flagged & vulnerable)
    fp = len(flagged & safe)
    fn = len(vulnerable - flagged)
    tn = len(safe - flagged)
    precision = tp / (tp + fp) if (tp + fp) else None
    recall = tp / (tp + fn) if (tp + fn) else None
    f1 = (2 * precision * recall / (precision + recall)
          if precision and recall else None)
    result = {
        "baseline": "upstream semgrep/semgrep-rules SSRF rules",
        "rules_dir": str(rules_dir),
        "rules_commit": commit,
        "rules_commit_expected": RULES_COMMIT,
        "rule_files": RULE_FILES,
        "missing_rule_files": missing,
        "semgrep_exit": data.get("_exit"),
        "semgrep_errors": data.get("errors", []),
        "rule_controls": controls,
        "findings": len(findings),
        "findings_by_rule": per_rule,
        "flagged_variants": sorted(flagged),
        "unattributed": unattributed,
        "scores": {
            "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": precision, "recall": recall, "f1": f1,
        },
        "finding_rows": findings,
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(f"rules commit {commit}")
    print(f"findings {len(findings)}; flagged variants {len(flagged)}; "
          f"unattributed {len(unattributed)}")
    print(f"TP={tp} FP={fp} FN={fn} TN={tn} "
          f"P={precision if precision is None else round(precision, 3)} "
          f"R={recall if recall is None else round(recall, 3)} "
          f"F1={f1 if f1 is None else round(f1, 3)}")
    print("controls:", {k: v.get("status") for k, v in controls.items()})
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
