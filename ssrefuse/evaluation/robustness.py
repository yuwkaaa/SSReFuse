"""Judge robustness: semantics-preserving perturbation of the sink site.

SecLLMHolmes found that renaming functions or adding library calls flips 26%
and 17% of LLM vulnerability answers. A judge that changes its verdict when a
dead assignment appears above the sink is reading style, not semantics. This
module implements the smallest such perturbation -- one statement that assigns
an unused name immediately before the flagged line -- and reports whether the
verdict and the guard fields survive.

The perturbation is deliberately conservative. It does not rename identifiers
or restructure control flow, so a changed answer cannot be blamed on the
transformation breaking the program. That is a lower bound on instability, not
an upper bound.
"""
from __future__ import annotations

from pathlib import Path

NOOP = {
    ".py": "_ssrefuse_noop = 0",
    ".js": "const _ssrefuse_noop = 0;",
    ".ts": "const _ssrefuse_noop = 0;",
    ".php": "$ssrefuse_noop = 0;",
}


def dead_statement(source: str, line: int, suffix: str) -> tuple[str, int]:
    """Insert an unused assignment before ``line``; return text and new line.

    ``line`` is 1-based and points at the flagged sink statement. The
    insertion keeps the original indentation so the statement lands in the same
    block. The sink moves down by exactly one line.
    """
    if suffix not in NOOP:
        raise ValueError(f"no perturbation for {suffix!r}")
    lines = source.splitlines()
    if not 1 <= line <= len(lines):
        raise ValueError(f"line {line} is outside the file")
    target = lines[line - 1]
    indent = target[:len(target) - len(target.lstrip())]
    lines.insert(line - 1, indent + NOOP[suffix])
    return "\n".join(lines) + "\n", line + 1


def apply_to_file(source: Path, line: int, target: Path) -> int:
    """Write the perturbed copy and return the new line."""
    text, new_line = dead_statement(source.read_text(encoding="utf-8"),
                                    line, source.suffix)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    return new_line
