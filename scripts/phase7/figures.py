"""Publication-safe SVG figures from aggregate reports. Requires Matplotlib only to render."""
import argparse
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

from .common import read

COLOURS = ("#172a46", "#006e7f", "#933d24", "#236643")
PROFILES = ("alone", "polling", "context-polling", "managed-polling")
LEVELS = ("idle", "light", "moderate", "elevated")
TITLES = ("Workload alone", "Polling", "Contextual polling", "Managed polling")


def save(fig, target):
    if target.exists():
        raise FileExistsError(target)
    fig.savefig(target, format="svg", bbox_inches="tight", metadata={"Date": None})
    plt.close(fig)


def resources(live, folder):
    metrics = (("active", "elapsed_s", "Workload completion (s)", 1),
               ("active", "worker_cpu_s", "Evaluation / Sentinel worker CPU (s)", 1),
               ("summaries", "rss_kib", "Peak sampled worker RSS (MiB)", 1 / 1024),
               ("active", "normalized_during_active", "Normalized receipts per active second", 1))
    fig, axs = plt.subplots(2, 2, figsize=(10, 7), layout="constrained")
    for ax, (area, metric, label, scale) in zip(axs.flat, metrics, strict=True):
        for i, (profile, name, color) in enumerate(zip(PROFILES, TITLES, COLOURS, strict=True)):
            for j, level in enumerate(LEVELS):
                x = j + .15 * (i - 1.5)
                source = [r for r in live["rows"] if r["status"] == "complete" and r["profile"] == profile and r["level"] == level]
                raw = [row[area][metric] for row in source if row[area][metric] is not None]
                if metric == "rss_kib":
                    raw = [value["max"] for value in raw]
                if metric == "normalized_during_active" and raw:
                    raw = [row[area][metric] / row["active"]["elapsed_s"] for row in source]
                if raw:
                    y = np.asarray(raw) * scale
                    ax.scatter([x] * len(y), y, color=color, alpha=.42, s=22)
                    ax.scatter([x], [np.median(y)], color=color, marker="_", s=210, linewidths=2.6)
        ax.set_xticks(range(4), LEVELS)
        ax.set_ylabel(label)
        ax.grid(axis="y", alpha=.23)
        ax.set_axisbelow(True)
    markers = [plt.Line2D([], [], marker="o", linestyle="", color=c, label=t) for c, t in zip(COLOURS, TITLES, strict=True)]
    fig.suptitle("Integrated WSL2 workload and resource measurements\nDots: individual trials; bars: cell medians; five planned blocks")
    axs[0, 0].legend(handles=markers, fontsize=8, loc="upper left")
    save(fig, folder / "wsl-system-resources.svg")


def quality(data, folder):
    fig, axs = plt.subplots(1, 2, figsize=(10, 4.5), layout="constrained")
    names = ("legacy", "contextual")
    for i, name in enumerate(names):
        d = data["detection"][name]
        values = [100*d[key] for key in ("precision", "recall", "f1", "fpr")]
        bars = axs[0].bar(np.arange(4) + (i-.5)*.34, values, .32, color=COLOURS[i], label=name.title())
        axs[0].bar_label(bars, fmt="%.1f", padding=2, fontsize=7)
        p = data["policy"][name]
        quantities = [p["correct"], p["unjustified_strong"], p["missed_justified_strong"]]
        bars = axs[1].bar(np.arange(3) + (i-.5)*.34, quantities, .32, color=COLOURS[i])
        axs[1].bar_label(bars, padding=2)
    axs[0].set(xticks=range(4), xticklabels=("Precision", "Recall", "F1", "FPR"), ylabel="Rate (%)", ylim=(0, 110),
               title="Detection · 108 binary cases")
    axs[0].legend(loc="upper left")
    axs[1].set(xticks=range(3), xticklabels=("Correct", "Unjustified\nstrong", "Missed\njustified strong"),
               ylabel="Scenarios", title="Recommendations · 80 matched cases", ylim=(0, 87))
    for ax in axs:
        ax.grid(axis="y", alpha=.2)
        ax.set_axisbelow(True)
    fig.suptitle("Constructed holdouts · 36 ambiguous detector cases reported separately")
    save(fig, folder / "controlled-quality.svg")


def sustained(data, folder):
    if not data["sustained"]:
        return
    fig, axs = plt.subplots(2, 1, figsize=(10, 6), sharex=True, layout="constrained")
    span = 0
    for i, row in enumerate(data["sustained"]):
        if not row.get("timeline_5s"):
            continue
        sample = row["timeline_5s"]
        x = [span + r["elapsed_s"] for r in sample]
        axs[0].scatter(x, [r["rss_kib"]/1024 for r in sample], color=COLOURS[i], label=f"Segment {i+1}")
        axs[1].scatter(x, [r["sqlite_bytes"]/1024**2 for r in sample], color=COLOURS[i])
        span += row["active"]["elapsed_s"]
        if i == 0:
            for ax in axs:
                ax.axvline(span, color="#555555", linestyle="--", linewidth=1)
    axs[0].set_ylabel("Sampled worker RSS (MiB)")
    axs[1].set_ylabel("SQLite and sidecars (MiB)")
    axs[1].set_xlabel("Cumulative active seconds · dashed line marks restart")
    axs[0].legend()
    for ax in axs:
        ax.grid(alpha=.2)
    fig.suptitle(f"{data['mode'].upper()} sustained local audit\nLast recorded sample in each 5 s interval")
    save(fig, folder / "sustained-storage-rss.svg")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for path in ("live", "controlled", "output"):
        parser.add_argument(path, type=Path)
    args = parser.parse_args()
    matplotlib.rcParams.update({"svg.hashsalt": "sentinel-phase7", "font.size": 10})
    args.output.mkdir()
    data = read(args.live)
    resources(data, args.output)
    quality(read(args.controlled), args.output)
    sustained(data, args.output)


if __name__ == "__main__":
    main()
