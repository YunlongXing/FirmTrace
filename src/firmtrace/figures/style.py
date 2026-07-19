"""Matplotlib style helpers for FIRMTRACE publication figures."""

from __future__ import annotations

from contextlib import contextmanager

import matplotlib.pyplot as plt

PALETTE = {
    "blue": "#0000ff",
    "green": "#008000",
    "orange": "#ff7f00",
    "red": "#ff0000",
    "purple": "#7a1fa2",
    "gray": "#5f6b7a",
    "light_gray": "#7f7f7f",
    "dark": "#000000",
}

BAR_HATCHES = ("///", "\\\\\\", "xxx", "++", "...", "ooo", "---")


@contextmanager
def publication_style():
    """Apply the FIRMTRACE reference publication style.

    The style intentionally follows the project's earlier GNU-like figures:
    Times New Roman-compatible serif text, black framed axes, strong primary
    colors, and hatched bars for grayscale legibility.
    """

    with plt.rc_context(
        {
            "figure.dpi": 160,
            "savefig.dpi": 300,
            "savefig.bbox": "tight",
            "savefig.pad_inches": 0,
            "font.family": "serif",
            "font.serif": ["Times New Roman", "TimesNewRomanPSMT", "Times", "Nimbus Roman", "Liberation Serif", "DejaVu Serif"],
            "font.size": 13,
            "axes.titlesize": 14,
            "axes.labelsize": 15,
            "xtick.labelsize": 13,
            "ytick.labelsize": 13,
            "legend.fontsize": 13,
            "axes.edgecolor": PALETTE["dark"],
            "axes.linewidth": 1.6,
            "grid.color": PALETTE["light_gray"],
            "grid.linewidth": 0.0,
            "xtick.major.width": 1.4,
            "ytick.major.width": 1.4,
            "xtick.major.size": 4.5,
            "ytick.major.size": 4.5,
            "patch.linewidth": 1.2,
            "hatch.linewidth": 1.2,
            "pdf.fonttype": 42,
            "ps.fonttype": 42,
            "svg.fonttype": "none",
        }
    ):
        yield


def clean_axes(ax, grid_axis: str = "x") -> None:
    for spine in ax.spines.values():
        spine.set_visible(True)
        spine.set_linewidth(1.6)
        spine.set_color(PALETTE["dark"])
    ax.grid(False)
    ax.set_axisbelow(True)
    ax.tick_params(width=1.4, colors=PALETTE["dark"])
    apply_bar_hatches(ax)


def apply_bar_hatches(ax) -> None:
    for index, patch in enumerate(ax.patches):
        patch.set_edgecolor(PALETTE["dark"])
        patch.set_linewidth(1.2)
        patch.set_hatch(BAR_HATCHES[index % len(BAR_HATCHES)])


def save_all_formats(fig, output_dir, stem: str) -> dict:
    output_dir.mkdir(parents=True, exist_ok=True)
    paths = {}
    # Keep the architecture diagram flush, but give axis-heavy figures a
    # hairline margin so rotated labels are not clipped by tight rendering.
    pad_inches = 0 if stem == "figure_01_architecture" else 0.03
    for extension in ["svg", "pdf", "png"]:
        path = output_dir / f"{stem}.{extension}"
        fig.savefig(path, bbox_inches="tight", pad_inches=pad_inches)
        paths[extension] = path
    plt.close(fig)
    return paths
