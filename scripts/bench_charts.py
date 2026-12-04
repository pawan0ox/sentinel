"""Render SVG charts from a bench_comparative.py results directory (no third-party dependencies).

Every value plotted is read from <results>/aggregated.json - nothing is entered by hand.
One line chart per metric (never two y-scales): x = consumer count (log2 spacing),
one series per approach, for each (events, batch_size) configuration present.

    python scripts/bench_charts.py <results-dir>
"""
from __future__ import annotations

import json
import math
import sys
from pathlib import Path
from xml.sax.saxutils import escape

# Reference palette (dataviz skill), categorical slots 1-3: validated all-pairs in light and dark.
SERIES = [
    ("independent", "Independent pipelines (A)", "#2a78d6", "#3987e5"),
    ("usef", "Shared USEF (B)", "#eb6834", "#d95926"),
    ("shared-direct", "Shared, no fabric (C, reference)", "#1baf7a", "#199e70"),
]

METRICS = [
    ("throughput_logical_eps", "Throughput (logical events/s)", "throughput", lambda v: f"{v:,.0f}"),
    ("cpu_s", "CPU time (s, user+sys)", "cpu", lambda v: f"{v:.3f}"),
    ("rss_peak_delta_kb", "Peak RSS growth during run (KB)", "memory", lambda v: f"{v:,.0f}"),
    ("latency_p95_us", "P95 latency (µs)", "latency_p95", lambda v: f"{v:,.1f}"),
]

W, H = 760, 420
ML, MR, MT, MB = 84, 200, 84, 56


def _nice_max(v: float) -> float:
    if v <= 0:
        return 1.0
    exp = 10 ** math.floor(math.log10(v))
    for m in (1, 1.2, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10):
        if v <= m * exp:
            return m * exp
    return 10 * exp


def chart_svg(rows: list[dict], key: str, label: str, fmt, events: int, batch: int) -> str:
    sel = [r for r in rows if r["events"] == events and r["batch_size"] == batch and r.get(key) is not None]
    ks = sorted({r["consumers"] for r in sel})
    if not ks:
        return ""
    ymax = _nice_max(max(r[key] for r in sel))
    pw, ph = W - ML - MR, H - MT - MB
    lx = (lambda k: ML + (math.log2(k) - math.log2(ks[0])) / max(1e-9, math.log2(ks[-1]) - math.log2(ks[0])) * pw) \
        if len(ks) > 1 else (lambda k: ML + pw / 2)
    ly = lambda v: MT + ph - (v / ymax) * ph  # noqa: E731
    css = ["svg{font-family:system-ui,-apple-system,'Segoe UI',sans-serif}",
           ".bg{fill:#fcfcfb}.t1{fill:#0b0b0b}.t2{fill:#52514e}.grid{stroke:#e4e3df}.axis{stroke:#bdbcb6}",
           ".ring{stroke:#fcfcfb}"]
    dark = [".bg{fill:#1a1a19}.t1{fill:#f0efec}.t2{fill:#c3c2b7}.grid{stroke:#33332f}.axis{stroke:#55544f}",
            ".ring{stroke:#1a1a19}"]
    for i, (_, _, light, dk) in enumerate(SERIES):
        css.append(f".s{i}{{stroke:{light}}}.f{i}{{fill:{light}}}")
        dark.append(f".s{i}{{stroke:{dk}}}.f{i}{{fill:{dk}}}")
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" role="img" '
           f'aria-label="{escape(label)} versus consumer count">',
           "<style>" + "".join(css) + "@media (prefers-color-scheme: dark){" + "".join(dark) + "}</style>",
           f'<rect class="bg" width="{W}" height="{H}"/>',
           f'<text class="t1" x="{ML}" y="26" font-size="16" font-weight="600">{escape(label)} vs consumers</text>',
           f'<text class="t2" x="{ML}" y="46" font-size="12">{events:,} logical events · batch size {batch} · '
           f'median of valid repetitions · source: aggregated.json</text>']
    for i in range(6):  # recessive hairline grid + y labels (text tokens)
        v = ymax * i / 5
        y = ly(v)
        out.append(f'<line class="grid" x1="{ML}" x2="{ML + pw}" y1="{y:.1f}" y2="{y:.1f}" stroke-width="1"/>')
        out.append(f'<text class="t2" x="{ML - 8}" y="{y + 4:.1f}" font-size="11" text-anchor="end">{escape(fmt(v))}</text>')
    out.append(f'<line class="axis" x1="{ML}" x2="{ML + pw}" y1="{MT + ph}" y2="{MT + ph}" stroke-width="1"/>')
    for k in ks:
        out.append(f'<text class="t2" x="{lx(k):.1f}" y="{MT + ph + 18}" font-size="11" text-anchor="middle">{k}</text>')
    out.append(f'<text class="t2" x="{ML + pw / 2}" y="{H - 14}" font-size="12" text-anchor="middle">consumers (log₂ spacing)</text>')
    ends = []
    for i, (approach, name, _, _) in enumerate(SERIES):
        pts = sorted((r["consumers"], r[key]) for r in sel if r["approach"] == approach)
        if not pts:
            continue
        d = " ".join(f"{'M' if j == 0 else 'L'}{lx(k):.1f},{ly(v):.1f}" for j, (k, v) in enumerate(pts))
        out.append(f'<path class="s{i}" d="{d}" fill="none" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>')
        for k, v in pts:  # >= 8px markers with surface ring; native hover tooltip
            out.append(f'<circle class="f{i} ring" cx="{lx(k):.1f}" cy="{ly(v):.1f}" r="4.5" stroke-width="2">'
                       f'<title>{escape(name)} · {k} consumers · {escape(fmt(v))}</title></circle>')
        ends.append((ly(pts[-1][1]), i, name, pts[-1][1]))
    # direct end labels (text tokens, colored key dot), nudged apart to avoid collisions
    ends.sort()
    last = -1e9
    for y, i, name, v in ends:
        y = max(y, last + 30)
        last = y
        x = ML + pw + 14
        out.append(f'<circle class="f{i}" cx="{x}" cy="{y - 4:.1f}" r="4"/>')
        out.append(f'<text class="t1" x="{x + 10}" y="{y:.1f}" font-size="12">{escape(name.split(" (")[0])}</text>')
        out.append(f'<text class="t2" x="{x + 10}" y="{y + 14:.1f}" font-size="11">{escape(fmt(v))}</text>')
    # legend (always present for >= 2 series)
    lxp = ML
    for i, (approach, name, _, _) in enumerate(SERIES):
        if any(r["approach"] == approach for r in sel):
            out.append(f'<line class="s{i}" x1="{lxp}" x2="{lxp + 18}" y1="{MT - 22}" y2="{MT - 22}" stroke-width="2"/>')
            out.append(f'<text class="t2" x="{lxp + 24}" y="{MT - 18}" font-size="11">{escape(name)}</text>')
            lxp += 24 + 7 * len(name) + 20
    out.append("</svg>")
    return "\n".join(out)


def render_charts(results_dir: str | Path) -> list[Path]:
    results_dir = Path(results_dir)
    rows = json.loads((results_dir / "aggregated.json").read_text())
    charts = results_dir / "charts"
    charts.mkdir(exist_ok=True)
    written = []
    for events, batch in sorted({(r["events"], r["batch_size"]) for r in rows}):
        for key, label, slug, fmt in METRICS:
            svg = chart_svg(rows, key, label, fmt, events, batch)
            if svg:
                p = charts / f"{slug}_n{events}_b{batch}.svg"
                p.write_text(svg, encoding="utf-8")
                written.append(p)
    return written


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__)
        sys.exit(2)
    for path in render_charts(sys.argv[1]):
        print(path)
