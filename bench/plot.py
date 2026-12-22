"""Render hookrelay before/after SQLite write_guard benchmark chart.

    python bench/plot.py        # writes docs/bench.png
"""

from __future__ import annotations

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

SURFACE, INK, INK_2, GRID, AXIS = "#ffffff", "#191919", "#666666", "#e7e7e7", "#c2c2c2"
BLUE, GREEN, RED = "#257de0", "#0aac23", "#c8102e"
OUT = Path(__file__).resolve().parent.parent / "docs" / "bench.png"


def style(ax, ylabel: str) -> None:
    ax.set_facecolor(SURFACE)
    ax.set_ylabel(ylabel, color=INK_2)
    ax.grid(axis="y", color=GRID, linewidth=0.6)
    ax.set_axisbelow(True)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(AXIS)
    ax.tick_params(colors=INK_2, length=0)


def main() -> None:
    plt.rcParams.update({"font.family": ["Segoe UI", "DejaVu Sans"], "font.size": 9})
    fig, (ax_thr, ax_lat) = plt.subplots(
        1, 2, figsize=(10, 4.3), dpi=160, facecolor=SURFACE, gridspec_kw={"width_ratios": [1, 1.45]}
    )

    states = ["Before fix\n(SQLITE_BUSY)", "After fix\n(write_guard + NORMAL)"]
    thr = [331.8, 550.4]
    bars = ax_thr.bar([0, 1], thr, width=0.52, color=[RED, GREEN])
    for bar, val in zip(bars, thr):
        ax_thr.text(bar.get_x() + bar.get_width() / 2, val + 12, f"{val:.1f}/s", ha="center", color=INK, fontweight="bold", fontsize=9)
    ax_thr.set_xticks([0, 1], states)
    ax_thr.set_ylim(0, 670)
    style(ax_thr, "deliveries / second")
    ax_thr.set_title("Throughput (2,000 events @ 32)", loc="left", color=INK, fontsize=10.5, pad=6)

    pcts = ["p50", "p95", "p99"]
    before = [1639.67, 2833.33, 2844.68]
    after = [3.93, 9.81, 15.13]
    x = np.arange(len(pcts))
    w = 0.34
    b1 = ax_lat.bar(x - w / 2, before, width=w, color=RED, label="Before fix (database is locked)")
    b2 = ax_lat.bar(x + w / 2, after, width=w, color=BLUE, label="After fix (0 errors)")
    for bar, val in zip(b1, before):
        ax_lat.text(bar.get_x() + bar.get_width() / 2, val * 1.12, f"{val:,.0f} ms", ha="center", fontsize=7.5, color=INK_2)
    for bar, val in zip(b2, after):
        ax_lat.text(bar.get_x() + bar.get_width() / 2, val * 1.15, f"{val:.2f} ms", ha="center", fontsize=7.5, color=INK, fontweight="bold")
    ax_lat.set_yscale("log")
    ax_lat.set_ylim(1, 12000)
    ax_lat.set_xticks(x, pcts)
    style(ax_lat, "end-to-end latency (ms, log scale)")
    ax_lat.set_title("Tail Latency Collapse (417× lower p50)", loc="left", color=INK, fontsize=10.5, pad=6)
    ax_lat.legend(frameon=False, loc="upper left", fontsize=8, labelcolor=INK_2)

    fig.suptitle(
        "hookrelay: serializing SQLite WAL writes eliminated SQLITE_BUSY errors",
        x=0.06,
        ha="left",
        color=INK,
        fontsize=12.5,
        fontweight="bold",
    )
    fig.text(
        0.06,
        0.01,
        "Windows 11 AMD64, Ryzen 3 3200G, median of 5 runs (2026-12-22), loopback HTTP, 2,000/2,000 HMAC verified  |  source: bench/results.md",
        color=INK_2,
        fontsize=8,
    )
    fig.tight_layout(rect=(0, 0.04, 1, 0.92))
    OUT.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(OUT, facecolor=SURFACE)
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
