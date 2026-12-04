"""Render the reviewed Phase 7 measurements as vector figures."""

import argparse
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
from matplotlib.ticker import PercentFormatter

from review import read


LEVELS = ("moderate", "elevated")
PROFILES = ("alone", "polling", "events", "hybrid", "context-hybrid", "managed-hybrid")
NAMES = ("Workload alone", "Polling", "Event only", "Hybrid", "Context hybrid", "Managed hybrid")
PALETTE = ("#525d6a", "#872f28", "#164b78", "#277152", "#75509a", "#006b78")


def save(fig, folder, name, raster):
    fig.savefig(folder / f"{name}.{'png' if raster else 'svg'}", dpi=132, metadata={"Date": None})
    plt.close(fig)


def lifecycle(data, folder, raster):
    fig, grid = plt.subplots(2, 2, figsize=(10.4, 6.8), layout="constrained", sharey=True)
    for i, level in enumerate(LEVELS):
        for j, kind in enumerate(("short", "long")):
            ax = grid[i, j]
            for x, profile in enumerate(PROFILES[1:4]):
                values = data["capture"][level][profile][kind]
                for offset, event, hatch in ((-.17, "created", ""), (.17, "exited", "///")):
                    value = 100 * values[f"{event}_fraction"]
                    bar = ax.bar(x + offset, value, width=.32, color=PALETTE[x+1], edgecolor="white", hatch=hatch)
                    ax.bar_label(bar, [f"{values[f'exact_{event}']}/{values['eligible']}"], padding=3, fontsize=8)
            ax.set(title=f"{level.title()} · {kind.title()}-lived", ylim=(0, 115), xticks=range(3), xticklabels=NAMES[1:4])
            ax.yaxis.set_major_formatter(PercentFormatter())
            if j == 0:
                ax.set_ylabel("Exactly attributed capture")
            ax.grid(axis="y", alpha=.25)
            ax.set_axisbelow(True)
    fig.suptitle("Native Kali lifecycle coverage\nFive trials per cell · solid = creation · hatched = exit · labels = captured / eligible")
    save(fig, folder, "native-lifecycle", raster)


def resource(projection, folder, raster):
    fig, grid = plt.subplots(2, 2, figsize=(11, 7.8), layout="constrained")
    getters = (("Active workload wall time (s)", lambda r: r["active"]["elapsed_s"]),
               ("Evaluation / Sentinel worker CPU (ms)", lambda r: 1000 * r["active"]["worker_cpu_s"]),
               ("Peak sampled worker RSS (MiB)", lambda r: r["summaries"]["rss_kib"]["max"] / 1024),
               ("Normalized receipts per active second", lambda r: (r["active"]["normalized_during_active"] / r["active"]["elapsed_s"]
                                                                      if r["active"]["normalized_during_active"] is not None else None)))
    from statistics import median
    for ax, (label, measure) in zip(grid.flat, getters, strict=True):
        for j, (profile, colour) in enumerate(zip(PROFILES, PALETTE, strict=True)):
            for i, level in enumerate(LEVELS):
                x = i + (j - 2.5) * .105
                values = [measure(row) for row in projection["rows"] if row["profile"] == profile and row["level"] == level]
                values = [n for n in values if n is not None]
                if values:
                    ax.scatter([x] * len(values), values, color=colour, alpha=.57, s=19)
                    ax.scatter([x], [median(values)], color=colour, marker="_", s=160, linewidths=2)
        ax.set(xticks=(0, 1), xticklabels=("Moderate", "Elevated"), ylabel=label, xlim=(-.41, 1.41))
        ax.grid(axis="y", alpha=.25)
        ax.set_axisbelow(True)
    handles = [Line2D([], [], marker="o", color=c, linestyle="", label=n) for c, n in zip(PALETTE, NAMES, strict=True)]
    fig.legend(handles=handles, loc="outside lower center", ncol=3, frameon=False)
    fig.suptitle("Native Kali workload and resource cost\nDots = trials · bars = five-trial cell medians")
    save(fig, folder, "native-resources", raster)


def stability(projection, folder, raster):
    fig, (memory, store, queue) = plt.subplots(3, 1, figsize=(10, 8), sharex=True, layout="constrained")
    offset = 0
    for i, row in enumerate(projection["sustained"]):
        spectrum = row["timeline_5s"]
        times = [(offset + r["elapsed_s"]) / 60 for r in spectrum]
        memory.scatter(times, [r["rss_kib"] / 1024 for r in spectrum], s=12, color=PALETTE[i + 2], label=f"Segment {i+1}")
        store.scatter(times, [r["sqlite_bytes"] / 1024**2 for r in spectrum], s=12, color=PALETTE[i + 2])
        queue.scatter(times, [r["connector_pending"] for r in spectrum], s=13, color=PALETTE[2], marker="o", label="Connector" if i == 0 else None)
        queue.scatter(times, [r["fabric_pending"] for r in spectrum], s=16, color=PALETTE[1], marker="+", label="Fabric" if i == 0 else None)
        offset += row["active"]["elapsed_s"]
        if i == 0:
            for ax in (memory, store, queue):
                ax.axvline(offset / 60, color="#555555", linestyle="--", linewidth=1)
    memory.set_ylabel("Worker RSS (MiB)")
    store.set_ylabel("SQLite + sidecars (MiB)")
    queue.set(ylabel="Pending records sampled", xlabel="Cumulative active minutes · dashed line marks restart")
    for ax in (memory, store, queue):
        ax.grid(alpha=.2)
    memory.legend(loc="upper left")
    queue.legend(loc="upper right")
    fig.suptitle("Native sustained audit and restart\nLast recorded sample in each 5-second interval; per-segment maxima are reported separately")
    save(fig, folder, "native-sustained", raster)


def quality(data, folder, raster):
    fig, axes = plt.subplots(1, 3, figsize=(11.8, 4.75), layout="constrained", gridspec_kw={"width_ratios": (1, 1, 1.7)})
    for ax, profile in zip(axes[:2], ("legacy", "contextual"), strict=True):
        d = data["detection"][profile]
        values = ((d["tn"], d["fp"]), (d["fn"], d["tp"]))
        ax.imshow(values, cmap="Blues", vmin=0, vmax=54)
        for i, row in enumerate(values):
            for j, n in enumerate(row):
                ax.text(j, i, str(n), ha="center", va="center", color="white" if n >= 30 else "#152338", fontsize=15)
        ax.set(title=f"{profile.title()} detection", xticks=(0, 1), xticklabels=("No alert", "Alert"),
               yticks=(0, 1), yticklabels=("Benign", "Suspicious"), xlabel="Observed decision")
    ax = axes[2]
    for i, profile in enumerate(("legacy", "contextual")):
        p = data["policy"][profile]
        marks = ax.bar([x + (i - .5) * .33 for x in range(3)],
                       [p["correct"], p["unjustified_strong"], p["missed_justified_strong"]], .31,
                       color=PALETTE[2 + i], label="Band policy" if i == 0 else "Evidence policy")
        ax.bar_label(marks, padding=3)
    ax.set(title="Recommendations · 80 matched cases", ylim=(0, 94), ylabel="Cases",
           xticks=(0, 1, 2), xticklabels=("Correct\n(n=80)", "Unjustified\nstrong (n=72)", "Missed justified\nstrong (n=8)"))
    ax.legend(loc="upper right", fontsize=8)
    ax.grid(axis="y", alpha=.2)
    ax.set_axisbelow(True)
    fig.suptitle("Constructed Phase 7 holdouts · 108 binary detector scenarios; 36 ambiguous scenarios reported separately")
    save(fig, folder, "controlled-quality", raster)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("projection", "review", "output"):
        parser.add_argument(arg, type=Path)
    parser.add_argument("--png", action="store_true", help="raster preview for visual review")
    args = parser.parse_args()
    args.output.mkdir()
    matplotlib.rcParams.update({"svg.hashsalt": "sentinel-phase7-closure", "font.size": 10})
    result, projection = read(args.review), read(args.projection)
    lifecycle(result["native"], args.output, args.png)
    resource(projection, args.output, args.png)
    stability(projection, args.output, args.png)
    quality(result["controlled"], args.output, args.png)


if __name__ == "__main__":
    main()
