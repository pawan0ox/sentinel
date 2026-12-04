"""SVG charts for a bench_collection_paired.py results directory (no third-party dependencies).

All plotted values are read from aggregated.json / paired.json (themselves verified against raw_runs.json by
scripts/verify_collection_paired.py). Individual runs/blocks are drawn as small points next to the medians so the
spread is visible. One y-axis per chart. Writes <dir>/charts/*.svg (refuses to overwrite an existing charts dir).

    python scripts/bench_collection_paired_charts.py <results-dir>
"""
from __future__ import annotations

import json
import math
import sys
from pathlib import Path
from xml.sax.saxutils import escape

# Reference categorical palette (dataviz skill) slots 1-3, validated all-pairs light and dark; same mapping as
# the Phase 1 charts: independent = blue, USEF = orange, direct = aqua.
APPROACH_STYLE = {
    "independent": ("Independent collectors (A)", "#2a78d6", "#3987e5"),
    "usef": ("Shared via USEF (B)", "#eb6834", "#d95926"),
    "single-direct": ("Shared, direct calls (C)", "#1baf7a", "#199e70"),
}
PAIR_STYLE = {
    "independent/usef": ("Independent ÷ USEF", "#2a78d6", "#3987e5"),
    "independent/single-direct": ("Independent ÷ direct", "#eb6834", "#d95926"),
    "usef/single-direct": ("USEF ÷ direct", "#1baf7a", "#199e70"),
}
W, H = 780, 440
ML, MR, MT, MB = 84, 210, 88, 56


def _nice(v: float) -> float:
    if v <= 0:
        return 1.0
    e = 10 ** math.floor(math.log10(v))
    return next(m * e for m in (1, 1.2, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10) if v <= m * e)


def line_chart(title: str, subtitle: str, series: list[dict], fmt, log_y: bool = False,
               ref_line: float | None = None) -> str:
    """series: [{name, light, dark, points: [(k, median)], scatter: [(k, value)]}]"""
    ks = sorted({k for s in series for k, _ in s["points"]})
    vals = [v for s in series for _, v in s["points"]] + [v for s in series for _, v in s.get("scatter", [])]
    if ref_line is not None:
        vals.append(ref_line)
    pw, ph = W - ML - MR, H - MT - MB
    lx = lambda k: ML + (math.log2(k) - math.log2(ks[0])) / max(1e-9, math.log2(ks[-1]) - math.log2(ks[0])) * pw  # noqa: E731
    if log_y:
        lo, hi = math.floor(math.log2(min(vals) * 0.9)), math.ceil(math.log2(max(vals) * 1.1))
        ly = lambda v: MT + ph - (math.log2(v) - lo) / (hi - lo) * ph  # noqa: E731
        ticks = [2 ** e for e in range(lo, hi + 1)]
    else:
        top = _nice(max(vals) * 1.05)
        ly = lambda v: MT + ph - v / top * ph  # noqa: E731
        ticks = [top * i / 5 for i in range(6)]
    css = ["svg{font-family:system-ui,-apple-system,'Segoe UI',sans-serif}",
           ".bg{fill:#fcfcfb}.t1{fill:#0b0b0b}.t2{fill:#52514e}.grid{stroke:#e4e3df}.axis{stroke:#bdbcb6}.ref{stroke:#8a8983}",
           ".ring{stroke:#fcfcfb}"]
    dark = [".bg{fill:#1a1a19}.t1{fill:#f0efec}.t2{fill:#c3c2b7}.grid{stroke:#33332f}.axis{stroke:#55544f}.ref{stroke:#8a8983}",
            ".ring{stroke:#1a1a19}"]
    for i, s in enumerate(series):
        css.append(f".s{i}{{stroke:{s['light']}}}.f{i}{{fill:{s['light']}}}")
        dark.append(f".s{i}{{stroke:{s['dark']}}}.f{i}{{fill:{s['dark']}}}")
    o = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" role="img" '
         f'aria-label="{escape(title)}">',
         "<style>" + "".join(css) + "@media (prefers-color-scheme: dark){" + "".join(dark) + "}</style>",
         f'<rect class="bg" width="{W}" height="{H}"/>',
         f'<text class="t1" x="{ML}" y="26" font-size="16" font-weight="600">{escape(title)}</text>',
         f'<text class="t2" x="{ML}" y="46" font-size="12">{escape(subtitle)}</text>']
    for t in ticks:
        y = ly(t)
        o.append(f'<line class="grid" x1="{ML}" x2="{ML + pw}" y1="{y:.1f}" y2="{y:.1f}" stroke-width="1"/>')
        o.append(f'<text class="t2" x="{ML - 8}" y="{y + 4:.1f}" font-size="11" text-anchor="end">{escape(fmt(t))}</text>')
    if ref_line is not None:
        y = ly(ref_line)
        o.append(f'<line class="ref" x1="{ML}" x2="{ML + pw}" y1="{y:.1f}" y2="{y:.1f}" stroke-width="1"/>')
        o.append(f'<text class="t2" x="{ML + 4}" y="{y - 5:.1f}" font-size="11">{escape(fmt(ref_line))} = parity</text>')
    o.append(f'<line class="axis" x1="{ML}" x2="{ML + pw}" y1="{MT + ph}" y2="{MT + ph}" stroke-width="1"/>')
    for k in ks:
        o.append(f'<text class="t2" x="{lx(k):.1f}" y="{MT + ph + 18}" font-size="11" text-anchor="middle">{k}</text>')
    o.append(f'<text class="t2" x="{ML + pw / 2}" y="{H - 14}" font-size="12" text-anchor="middle">consumers k (log₂ spacing)'
             + (" · log₂ y-axis" if log_y else "") + '</text>')
    ends = []
    n = len(series)
    for i, s in enumerate(series):
        off = (i - (n - 1) / 2) * 7  # small horizontal offset so per-run points of different series don't overlap
        for k, v in s.get("scatter", []):
            o.append(f'<circle class="f{i}" cx="{lx(k) + off:.1f}" cy="{ly(v):.1f}" r="2.5" opacity="0.55">'
                     f'<title>{escape(s["name"])} · k={k} · {escape(fmt(v))} (single block/run)</title></circle>')
        pts = sorted(s["points"])
        d = " ".join(f"{'M' if j == 0 else 'L'}{lx(k):.1f},{ly(v):.1f}" for j, (k, v) in enumerate(pts))
        o.append(f'<path class="s{i}" d="{d}" fill="none" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>')
        for k, v in pts:
            o.append(f'<circle class="f{i} ring" cx="{lx(k):.1f}" cy="{ly(v):.1f}" r="4.5" stroke-width="2">'
                     f'<title>{escape(s["name"])} · k={k} · median {escape(fmt(v))}</title></circle>')
        ends.append((ly(pts[-1][1]), i, s["name"], pts[-1][1]))
    ends.sort()
    last = -1e9
    for y, i, name, v in ends:
        y = max(y, last + 30)
        last = y
        x = ML + pw + 16
        o.append(f'<circle class="f{i}" cx="{x}" cy="{y - 4:.1f}" r="4"/>')
        o.append(f'<text class="t1" x="{x + 10}" y="{y:.1f}" font-size="12">{escape(name.split(" (")[0])}</text>')
        o.append(f'<text class="t2" x="{x + 10}" y="{y + 14:.1f}" font-size="11">median {escape(fmt(v))}</text>')
    lxp = ML
    for i, s in enumerate(series):
        o.append(f'<line class="s{i}" x1="{lxp}" x2="{lxp + 18}" y1="{MT - 26}" y2="{MT - 26}" stroke-width="2"/>')
        o.append(f'<text class="t2" x="{lxp + 24}" y="{MT - 22}" font-size="11">{escape(s["name"])}</text>')
        lxp += 24 + 7 * len(s["name"]) + 22
    o.append(f'<text class="t2" x="{ML}" y="{MT - 6}" font-size="10">line = median · small dots = individual '
             f'{"blocks" if log_y else "runs"}</text>')
    o.append("</svg>")
    return "\n".join(o)


def render(d: Path) -> list[Path]:
    agg = json.loads((d / "aggregated.json").read_text())
    paired = json.loads((d / "paired.json").read_text())
    n_rep = json.loads((d / "metadata.json").read_text())["parameters"]["repetitions"]
    out = d / "charts"
    if out.exists():
        raise SystemExit(f"error: {out} exists; refusing to overwrite")
    out.mkdir()
    sub = f"median of {n_rep} paired blocks per k (primary analysis) · source: aggregated.json"

    def approach_series(metric, scale=1.0, key="median"):
        res = []
        for a, (name, lt, dk) in APPROACH_STYLE.items():
            rows = [r for r in agg if r["approach"] == a and r[metric]]
            res.append({"name": name, "light": lt, "dark": dk,
                        "points": [(r["consumers"], r[metric][key] * scale) for r in rows],
                        "scatter": [(r["consumers"], v * scale) for r in rows for v in r[metric]["values"]]})
        return res

    written = []
    charts = {
        "monitor_cpu_by_k.svg": line_chart("Monitor CPU time per run vs consumers", sub,
                                           approach_series("monitor_cpu_s"), lambda v: f"{v:.2f} s"),
        "cpu_per_cycle_by_k.svg": line_chart("Monitor CPU per poll cycle vs consumers", sub,
                                             approach_series("cpu_per_cycle_ms"), lambda v: f"{v:.1f} ms"),
        "cpu_per_useful_event_by_k.svg": line_chart("Monitor CPU per useful (ground-truth) event vs consumers", sub,
                                                    approach_series("cpu_per_useful_event_ms"),
                                                    lambda v: f"{v:.2f} ms"),
        "activity_cpu_by_k.svg": line_chart("Activity-side CPU (generator + kernel fan-out) vs consumers", sub,
                                            approach_series("activity_cpu_s"), lambda v: f"{v:.2f} s"),
        "processing_latency_p95_by_k.svg": line_chart(
            "Processing latency p95 (hand-off → consumer) vs consumers", sub,
            approach_series("processing_latency_p95_us", 1 / 1000), lambda v: f"{v:.2f} ms"),
        "collection_latency_p95_by_k.svg": line_chart(
            "Collection latency p95 (action → observing poll) vs consumers", sub + " · independent: pipeline 0",
            approach_series("collection_latency_primary_p95_us", 1 / 1000), lambda v: f"{v:.0f} ms"),
        "rss_growth_by_k.svg": line_chart("Peak RSS growth during run (coarse, secondary) vs consumers", sub,
                                          approach_series("rss_peak_delta_kb"), lambda v: f"{v:,.0f} KB"),
    }
    ps = []
    for pair, (name, lt, dk) in PAIR_STYLE.items():
        rows = {int(k): v[pair] for k, v in paired["primary"].items()}
        ps.append({"name": name, "light": lt, "dark": dk,
                   "points": [(k, r["median_ratio"]) for k, r in sorted(rows.items())],
                   "scatter": [(k, x) for k, r in sorted(rows.items()) for x in r["ratios"]]})
    charts["paired_cpu_ratio_by_k.svg"] = line_chart(
        "Paired monitor-CPU ratio per block vs consumers", "ratio > 1: first-named approach used more CPU · "
        "primary analysis · source: paired.json", ps, lambda v: f"{v:g}×", log_y=True, ref_line=1.0)
    for name, svg in charts.items():
        p = out / name
        p.write_text(svg, encoding="utf-8")
        written.append(p)
    return written


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__)
        sys.exit(2)
    for p in render(Path(sys.argv[1])):
        print(p)
