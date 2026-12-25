#!/usr/bin/env python3
"""Generate deterministic offline SVG figures from saved metrics CSVs.

Visual style: muted Okabe-Ito palette, thin ink axes, serif tick labels, no
heavy grids/boxes/gradients. Matches the paper's PGFPlots style while staying
dependency-free for offline artifact verification.
"""
from __future__ import annotations

import argparse
import csv
from pathlib import Path
from xml.sax.saxutils import escape

INK = "#2B2B2B"
PENCIL = "#6B6B6B"
PAPER = "#FFFFFF"
CB_BLUE = "#0072B2"
CB_ORANGE = "#E69F00"
CB_GREEN = "#009E73"
CB_RED = "#D55E00"
CB_PURPLE = "#CC79A7"
CB_SKY = "#56B4E9"
SERIF = "'TeX Gyre Pagella', 'Palatino Linotype', Georgia, serif"


def _bar_svg(title: str, rows: list[tuple[str, float, str]], width: int = 700) -> str:
    left, top, bar_h, gap = 188, 46, 15, 9
    height = top + len(rows) * (bar_h + gap) + 38
    plot_w = width - left - 58
    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}">',
        f'<rect width="100%" height="100%" fill="{PAPER}"/>',
        f'<text x="12" y="22" font-family="{SERIF}" font-size="13" '
        f'fill="{INK}">{escape(title)}</text>',
        f'<line x1="{left}" y1="{top - 5}" x2="{left}" y2="{height - 24}" '
        f'stroke="{INK}" stroke-width="0.6"/>',
        f'<line x1="{left}" y1="{height - 24}" x2="{left + plot_w}" y2="{height - 24}" '
        f'stroke="{INK}" stroke-width="0.6"/>',
    ]
    for tick in (0.0, 0.25, 0.5, 0.75, 1.0):
        x = left + plot_w * tick
        lines.append(
            f'<line x1="{x:.1f}" y1="{top - 5}" x2="{x:.1f}" y2="{height - 24}" '
            f'stroke="{INK}" stroke-opacity="0.12" stroke-width="0.4"/>')
        lines.append(
            f'<line x1="{x:.1f}" y1="{height - 24}" x2="{x:.1f}" y2="{height - 18}" '
            f'stroke="{INK}" stroke-width="0.5"/>')
        lines.append(
            f'<text x="{x:.1f}" y="{height - 6}" text-anchor="middle" '
            f'font-family="{SERIF}" font-size="9" fill="{PENCIL}">{tick:g}</text>')
    lines.append(
        f'<text x="{left + plot_w / 2:.1f}" y="{height - 0.5}" text-anchor="middle" '
        f'font-family="{SERIF}" font-size="9" fill="{PENCIL}">F1</text>')
    for i, (label, value, color) in enumerate(rows):
        y = top + i * (bar_h + gap)
        clamped = max(0.0, min(1.0, value))
        w = max(1.0, plot_w * clamped) if clamped > 0 else 0.0
        lines.append(
            f'<text x="{left - 7}" y="{y + 11}" text-anchor="end" '
            f'font-family="{SERIF}" font-size="10" fill="{INK}">{escape(label)}</text>')
        if w > 0:
            lines.append(
                f'<rect x="{left}" y="{y}" width="{w:.1f}" height="{bar_h}" '
                f'fill="{color}" fill-opacity="0.42" stroke="{color}" stroke-width="0.3"/>')
        lines.append(
            f'<text x="{left + w + 4:.1f}" y="{y + 11}" font-family="{SERIF}" '
            f'font-size="9.5" fill="{INK}">{value:.3f}</text>')
    lines.append("</svg>")
    return "\n".join(lines) + "\n"


def _repeat_svg(title: str, series: dict[str, list[tuple[int, float]]],
                width: int = 700, height: int = 250) -> str:
    left, top, right, bottom = 62, 46, 150, 42
    plot_w = width - left - right
    plot_h = height - top - bottom
    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}">',
        f'<rect width="100%" height="100%" fill="{PAPER}"/>',
        f'<text x="12" y="22" font-family="{SERIF}" font-size="13" '
        f'fill="{INK}">{escape(title)}</text>',
    ]
    def x_at(rep: int) -> float:
        return left + (rep - 1) * plot_w / max(1, 2)
    def y_at(value: float) -> float:
        return top + (1.0 - max(0.0, min(1.0, value))) * plot_h
    for tick in (0.0, 0.25, 0.5, 0.75, 1.0):
        y = y_at(tick)
        lines.append(
            f'<line x1="{left}" y1="{y:.1f}" x2="{left + plot_w}" y2="{y:.1f}" '
            f'stroke="{INK}" stroke-opacity="0.12" stroke-width="0.4"/>')
        lines.append(
            f'<text x="{left - 6}" y="{y + 3:.1f}" text-anchor="end" '
            f'font-family="{SERIF}" font-size="9" fill="{PENCIL}">{tick:.2f}</text>')
    lines.append(
        f'<line x1="{left}" y1="{top}" x2="{left}" y2="{top + plot_h}" '
        f'stroke="{INK}" stroke-width="0.6"/>')
    lines.append(
        f'<line x1="{left}" y1="{top + plot_h}" x2="{left + plot_w}" y2="{top + plot_h}" '
        f'stroke="{INK}" stroke-width="0.6"/>')
    reps = sorted({rep for pts in series.values() for rep, _ in pts})
    for rep in reps:
        x = x_at(rep)
        lines.append(
            f'<line x1="{x:.1f}" y1="{top + plot_h}" x2="{x:.1f}" y2="{top + plot_h + 5}" '
            f'stroke="{INK}" stroke-width="0.5"/>')
        lines.append(
            f'<text x="{x:.1f}" y="{top + plot_h + 18}" text-anchor="middle" '
            f'font-family="{SERIF}" font-size="9" fill="{PENCIL}">{rep}</text>')
    lines.append(
        f'<text x="{left + plot_w / 2:.1f}" y="{height - 4}" text-anchor="middle" '
        f'font-family="{SERIF}" font-size="9" fill="{PENCIL}">repeat</text>')
    lines.append(
        f'<text x="14" y="{top + plot_h / 2:.1f}" text-anchor="middle" '
        f'transform="rotate(-90 14 {top + plot_h / 2:.1f})" '
        f'font-family="{SERIF}" font-size="9" fill="{PENCIL}">F1</text>')
    colors = [CB_BLUE, CB_ORANGE, CB_GREEN, CB_RED, CB_PURPLE, CB_SKY]
    for index, (name, pts) in enumerate(series.items()):
        color = colors[index % len(colors)]
        ordered = sorted(pts)
        coords = " ".join(f"{x_at(rep):.1f},{y_at(val):.1f}" for rep, val in ordered)
        lines.append(
            f'<polyline points="{coords}" fill="none" stroke="{color}" stroke-width="0.9" '
            f'stroke-dasharray="{"3 1.6" if index % 2 else "none"}"/>')
        for rep, val in ordered:
            lines.append(
                f'<circle cx="{x_at(rep):.1f}" cy="{y_at(val):.1f}" r="2.0" '
                f'fill="{color}" stroke="white" stroke-width="0.4"/>')
        last_rep, last_val = ordered[-1]
        lines.append(
            f'<text x="{x_at(last_rep) + 6:.1f}" y="{y_at(last_val) + 3:.1f}" '
            f'font-family="{SERIF}" font-size="9" fill="{color}">{escape(name)} '
            f'{last_val:.3f}</text>')
    lines.append("</svg>")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=".")
    args = parser.parse_args()
    root = Path(args.root).resolve()
    out_dir = root / "expected" / "figures"
    out_dir.mkdir(parents=True, exist_ok=True)

    e2_csv = root / "results" / "offline_metrics" / "metrics.csv"
    if e2_csv.exists():
        rows = []
        for row in csv.DictReader(e2_csv.open(encoding="utf-8")):
            if row["view"] != "end_to_end_72":
                continue
            if row["f1"] in ("", "None", None):
                continue
            rows.append((row["method_label"], float(row["f1"]), CB_BLUE))
        (out_dir / "f1_methods.svg").write_text(
            _bar_svg("E2 baseline comparison: F1 (N=72)", rows),
            encoding="utf-8", newline="\n")

    e4_csv = root / "results" / "offline_repeatability" / "repeatability_summary.csv"
    if e4_csv.exists():
        series: dict[str, list[tuple[int, float]]] = {}
        for row in csv.DictReader(e4_csv.open(encoding="utf-8")):
            if row.get("f1") in ("", "None", None):
                continue
            series.setdefault(row["method"], []).append(
                (int(row["repeat"]), float(row["f1"])))
        (out_dir / "f1_repeatability.svg").write_text(
            _repeat_svg("E4 F1 across three independent repeats (paired N=66)", series),
            encoding="utf-8", newline="\n")
    print(f"figures written under {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
