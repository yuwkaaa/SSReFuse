"""Judge repeatability and perturbation experiment on four lab variants.

For each case the judge is called twice on the original source (cache disabled,
same model and high thinking budget) and once on a semantics-preserving copy
with one dead assignment inserted before the sink. The stored high-arm verdict
from `results/llm-judgements.json` is included as the earlier observation.

Run from the repository root with the key in .env:

    python corpus/robustness/run.py

Writes `corpus/robustness/results.json`. The raw model text stays in the
judgement objects under the run's key; this file is the evidence table, not a
log archive.
"""
from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from ssrefuse.corpus import Corpus  # noqa: E402
from ssrefuse.detectors.llm_judge import LLMJudge  # noqa: E402
from ssrefuse.env import describe, load  # noqa: E402
from ssrefuse.evaluation.robustness import apply_to_file  # noqa: E402
from ssrefuse.llm.cache import ResponseCache  # noqa: E402
from ssrefuse.llm.client import LLMClient  # noqa: E402

OUT = Path(__file__).resolve().parent / "results.json"

# (variant, judged line in the high-arm result, language, framework, repeats)
CASES = [
    ("py-013", 281, "python", "flask", 2),
    ("py-014", 306, "python", "flask", 2),
    ("js-013", 453, "javascript", "node", 2),
    ("php-013", 459, "php", "php", 2),
]


def _stored_verdicts() -> dict[str, dict]:
    path = REPO / "results" / "llm-judgements.json"
    if not path.exists():
        return {}
    raw = json.loads(path.read_text(encoding="utf-8"))
    out = {}
    for judgement in raw.get("judgements", []):
        rel = judgement["file"]
        if rel.startswith("/work/"):
            rel = rel[len("/work/"):]
        key = f"{rel}:{judgement['line']}"
        out[key] = {
            "verdict": judgement.get("verdict"),
            "confidence": judgement.get("confidence"),
            "same_value": judgement.get("same_value_validated_and_fetched"),
        }
    return out


def _one(judge: LLMJudge, path: Path, line: int, lang: str, framework: str) -> dict:
    result = judge.judge_location(
        str(path), line, "robustness", hint={"lang": lang, "framework": framework})
    return {
        "verdict": result.verdict,
        "confidence": result.confidence,
        "same_value": result.same_value_validated_and_fetched,
        "guard_survives": result.guard_survives,
        "rounds": result.rounds,
        "slice_lines": result.slice_lines,
        "reasoning_tokens": result.reasoning_tokens,
        "reasoning_chars": result.reasoning_chars,
        "parse_error": result.parse_error,
    }


def main() -> int:
    print("env:", describe(load()))
    corpus = Corpus()
    stored = _stored_verdicts()
    client = LLMClient(provider="deepseek", model="deepseek-flash",
                       reasoning_effort="high",
                       cache=ResponseCache(enabled=False))
    client.check_ready()
    judge = LLMJudge(client, max_rounds=2, slice_depth=2, strip_comments=True)
    temp = Path(tempfile.mkdtemp(prefix="ssrefuse-robustness-"))
    rows = []
    for variant_id, line, lang, framework, repeats in CASES:
        variant = corpus.by_id(variant_id)
        source = REPO / variant.file
        original = source.read_text(encoding="utf-8")
        prior = stored.get(f"{variant.file}:{line}", {})
        original_runs = []
        for _ in range(repeats):
            original_runs.append(_one(judge, source, line, lang, framework))
        target = temp / f"{variant_id}{source.suffix}"
        new_line = apply_to_file(source, line, target)
        perturbed = _one(judge, target, new_line, lang, framework)
        original_verdicts = [run["verdict"] for run in original_runs]
        rows.append({
            "variant": variant_id,
            "app": variant.app,
            "label": variant.label,
            "guards": variant.guards,
            "file": variant.file,
            "line": line,
            "perturbed_line": new_line,
            "stored": prior,
            "repeat": original_runs,
            "perturbed": perturbed,
            "repeat_stable": len(set(original_verdicts)) == 1,
            "matches_stored": bool(prior) and all(
                verdict == prior.get("verdict") for verdict in original_verdicts),
            "perturbation_stable": (
                all(verdict == original_verdicts[0] for verdict in original_verdicts)
                and perturbed["verdict"] == original_verdicts[0]
            ),
        })
        print(f"{variant_id:<8} stored={prior.get('verdict'):<18} "
              f"repeat={original_verdicts} perturbed={perturbed['verdict']} "
              f"stable={rows[-1]['perturbation_stable']}")

    repeat_flips = sum(1 for row in rows if not row["repeat_stable"])
    perturb_flips = sum(
        1 for row in rows
        if row["repeat_stable"]
        and row["perturbed"]["verdict"] != row["repeat"][0]["verdict"])
    matches = sum(1 for row in rows if row["matches_stored"])
    result = {
        "model": client.model,
        "effort": client.reasoning_effort,
        "cases": len(rows),
        "repeats_per_case": CASES[0][4],
        "stored_matches": matches,
        "repeat_flips": repeat_flips,
        "perturbation_flips": perturb_flips,
        "notes": [
            "repeat_flips counts cases whose two fresh original runs disagree",
            "perturbation_flips counts cases that were repeat-stable but changed "
            "verdict when one dead assignment was inserted before the sink",
            "a stored match is agreement with the earlier high-arm judgement, "
            "not an independent label",
        ],
        "rows": rows,
        "client": client.describe(),
    }
    OUT.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(f"\nrepeat flips {repeat_flips}/{len(rows)}; "
          f"perturbation flips {perturb_flips}/{len(rows)}; "
          f"stored matches {matches}/{len(rows)}")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
