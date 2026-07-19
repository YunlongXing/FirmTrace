"""Artifact-backed publication figure generation."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import date
import csv
import json
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

import matplotlib.pyplot as plt
import matplotlib.patheffects as path_effects
import networkx as nx

from firmtrace.figures.style import PALETTE, apply_bar_hatches, clean_axes, publication_style, save_all_formats
from firmtrace.figures.ticks import year_axis_from_counts


class ArtifactPublicationFigureGenerator:
    """Render the nine FIRMTRACE publication figures from frozen artifacts."""

    def generate_all(
        self,
        *,
        measurement_run_dir: str,
        graph_run_dir: str,
        timeline_run_dir: str,
        output_dir: Path,
        top_n: int = 15,
    ) -> Dict[str, Dict[str, Path]]:
        if top_n < 0:
            raise ValueError("top_n must be non-negative")
        measurement_dir = Path(measurement_run_dir)
        graph_dir = Path(graph_run_dir)
        timeline_dir = Path(timeline_run_dir)
        context = _load_context(measurement_dir, graph_dir, timeline_dir, top_n=top_n)
        figure_dir = Path(output_dir) / "figures"
        renderers: List[tuple[str, Callable[[dict], Any]]] = [
            ("figure_01_architecture", self.figure_01_architecture),
            ("figure_02_dataset_overview", self.figure_02_dataset_overview),
            ("figure_03_firmware_collection_timeline", self.figure_03_firmware_collection_timeline),
            ("figure_04_top_reused_components", self.figure_04_top_reused_components),
            ("figure_05_component_reuse_distribution", self.figure_05_component_reuse_distribution),
            ("figure_06_vulnerability_propagation_graph", self.figure_06_vulnerability_propagation_graph),
            ("figure_07_patch_delay_distribution", self.figure_07_patch_delay_distribution),
            ("figure_08_long_lived_vulnerabilities", self.figure_08_long_lived_vulnerabilities),
            ("figure_09_vendor_comparison", self.figure_09_vendor_comparison),
        ]
        paths: Dict[str, Dict[str, Path]] = {}
        with publication_style():
            for stem, renderer in renderers:
                paths[stem] = save_all_formats(renderer(context), figure_dir, stem)
        summary = {
            "measurement_run_dir": str(measurement_dir),
            "graph_run_dir": str(graph_dir),
            "timeline_run_dir": str(timeline_dir),
            "top_n": top_n,
            "figures": {
                figure: {extension: str(path) for extension, path in outputs.items()}
                for figure, outputs in paths.items()
            },
        }
        output = Path(output_dir)
        output.mkdir(parents=True, exist_ok=True)
        (output / "figures.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return paths

    def figure_01_architecture(self, context: dict):
        fig, ax = plt.subplots(figsize=(8.0, 1.35))
        ax.set_axis_off()
        nodes = [
            ("Collection", 0.086, 0.50, "Vendor APIs\nFirmware metadata"),
            ("Extraction", 0.293, 0.50, "Recursive unpack\nFilesystems"),
            ("Components", 0.50, 0.50, "Evidence fusion\nNormalization"),
            ("Vulnerabilities", 0.707, 0.50, "NVD / OSV\nEPSS / KEV"),
            ("Graph", 0.914, 0.50, "Propagation graph\nMeasurements"),
        ]
        half_width = 0.078
        half_height = 0.48
        for title, x, y, subtitle in nodes:
            ax.add_patch(
                plt.Rectangle(
                    (x - half_width, y - half_height),
                    half_width * 2,
                    half_height * 2,
                    transform=ax.transAxes,
                    facecolor="#f7f9fc",
                    edgecolor=PALETTE["blue"],
                    linewidth=1.6,
                )
            )
            ax.text(x, y + 0.12, title, transform=ax.transAxes, ha="center", va="center", fontsize=11, fontweight="bold")
            ax.text(x, y - 0.10, subtitle, transform=ax.transAxes, ha="center", va="center", fontsize=8)
        for (_, x1, y1, _), (_, x2, y2, _) in zip(nodes, nodes[1:]):
            ax.annotate(
                "",
                xy=(x2 - half_width - 0.002, y2),
                xytext=(x1 + half_width + 0.002, y1),
                xycoords=ax.transAxes,
                arrowprops={
                    "arrowstyle": "-|>",
                    "edgecolor": PALETTE["dark"],
                    "facecolor": "white",
                    "lw": 1.8,
                    "mutation_scale": 13,
                    "shrinkA": 0,
                    "shrinkB": 0,
                },
            )
        return fig

    def figure_02_dataset_overview(self, context: dict):
        stats = context["graph_summary"].get("graph_stats", {}).get("node_types", {})
        labels = ["Vend.", "Prod.", "Firm.", "Comp.", "Comp.\nvers.", "CVEs"]
        values = [
            stats.get("Vendor", 0),
            stats.get("Product", 0),
            stats.get("Firmware", 0),
            stats.get("Component", 0),
            stats.get("ComponentVersion", 0),
            stats.get("CVE", 0),
        ]
        fig, ax = plt.subplots(figsize=(4.2, 2.35))
        ax.bar(labels, values, color=[PALETTE["blue"], PALETTE["green"], PALETTE["orange"], PALETTE["purple"], PALETTE["gray"], PALETTE["red"]])
        ax.set_ylabel("Count")
        if values:
            ax.set_ylim(top=max(values) * 1.12)
        ax.tick_params(axis="x", rotation=25)
        clean_axes(ax, "y")
        _label_bars(ax)
        return fig

    def figure_03_firmware_collection_timeline(self, context: dict):
        by_year = Counter()
        for row in context["timeline_releases"]:
            year = _year(row.get("release_date") or row.get("collected_at"))
            if year:
                by_year[year] += 1
        years, values, tick_positions, tick_labels = year_axis_from_counts(by_year)
        cumulative = []
        running = 0
        for value in values:
            running += value
            cumulative.append(running)
        fig, ax = plt.subplots(figsize=(4.8, 2.35))
        x = list(range(len(years)))
        ax.bar(x, values, color=PALETTE["blue"], label="New releases")
        ax.plot(x, cumulative, color=PALETTE["red"], marker="o", linewidth=1.2, label="Cumulative")
        ax.set_xticks(tick_positions)
        ax.set_xticklabels(tick_labels)
        ax.set_ylabel("Firmware releases")
        ax.tick_params(axis="x", rotation=0)
        ax.legend(frameon=False, loc="upper left")
        clean_axes(ax, "y")
        return fig

    def figure_04_top_reused_components(self, context: dict):
        return _horizontal_bar(
            context["rq1"][:10],
            "canonical_component",
            "vendor_count",
            "Vendors using component",
            PALETTE["blue"],
        )

    def figure_05_component_reuse_distribution(self, context: dict):
        values = sorted([_number(row.get("firmware_count")) or 0 for row in context["component_reuse"]], reverse=True)
        fig, ax = plt.subplots(figsize=(3.45, 2.35))
        if values:
            ranks = list(range(1, len(values) + 1))
            ax.plot(ranks, values, color=PALETTE["blue"], marker=".", linewidth=1.0)
        ax.set_xlabel("Component rank")
        ax.set_ylabel("Firmware images")
        if len(values) > 3 and max(values) > 10:
            ax.set_xscale("log")
            ax.set_yscale("log")
            ax.set_ylim(top=max(values) * 2.2)
        clean_axes(ax, "both")
        return fig

    def figure_06_vulnerability_propagation_graph(self, context: dict):
        top_cves = [row["vulnerability_id"] for row in context["rq2"][:3]]
        by_cve = defaultdict(lambda: {"vendors": Counter(), "components": Counter()})
        for row in context["firmware_cve_index"]:
            cve = row.get("vulnerability_id")
            if cve not in top_cves:
                continue
            by_cve[cve]["vendors"][row.get("vendor") or "UNKNOWN"] += 1
            for component in _json_list(row.get("components")):
                by_cve[cve]["components"][component] += 1
        graph = nx.Graph()
        for cve in top_cves:
            graph.add_node(cve, label=cve, kind="CVE")
            for vendor, _count in by_cve[cve]["vendors"].most_common(3):
                node = f"vendor:{vendor}"
                graph.add_node(node, label=vendor, kind="Vendor")
                graph.add_edge(node, cve)
            for component, _count in by_cve[cve]["components"].most_common(3):
                node = f"component:{component}"
                graph.add_node(node, label=component, kind="Component")
                graph.add_edge(node, cve)
        fig, ax = plt.subplots(figsize=(7.0, 3.6))
        ax.set_axis_off()
        if graph.number_of_nodes() == 0:
            ax.text(0.5, 0.5, "No vulnerability mappings", ha="center", va="center")
            return fig
        pos = nx.spring_layout(graph, seed=9, k=0.9)
        colors = [
            PALETTE["red"] if graph.nodes[node]["kind"] == "CVE" else PALETTE["blue"] if graph.nodes[node]["kind"] == "Vendor" else PALETTE["green"]
            for node in graph.nodes
        ]
        sizes = [900 if graph.nodes[node]["kind"] == "CVE" else 620 for node in graph.nodes]
        nx.draw_networkx_edges(graph, pos, ax=ax, edge_color=PALETTE["light_gray"], width=1.0)
        nx.draw_networkx_nodes(graph, pos, ax=ax, node_color=colors, node_size=sizes, linewidths=0.9, edgecolors=PALETTE["dark"])
        _draw_contrast_graph_labels(graph, pos, ax)
        xs = [point[0] for point in pos.values()]
        ys = [point[1] for point in pos.values()]
        if xs and ys:
            xpad = max(0.18, (max(xs) - min(xs)) * 0.12)
            ypad = max(0.18, (max(ys) - min(ys)) * 0.12)
            ax.set_xlim(min(xs) - xpad, max(xs) + xpad)
            ax.set_ylim(min(ys) - ypad, max(ys) + ypad)
        fig.subplots_adjust(left=0.03, right=0.97, bottom=0.04, top=0.96)
        return fig

    def figure_07_patch_delay_distribution(self, context: dict):
        delays = [_patch_delay_value(row) for row in context["patch_delays"]]
        delays = [value for value in delays if value is not None]
        fig, ax = plt.subplots(figsize=(3.45, 2.35))
        if delays:
            display_delays, bins, xmax = _delay_histogram_inputs(delays)
            ax.hist(display_delays, bins=bins, color=PALETTE["orange"], edgecolor="white")
            ax.axvline(_median(delays), color=PALETTE["dark"], linestyle="--", linewidth=1.0, label="Median")
            ax.set_xlim(0, xmax)
            _label_histogram_bars(ax)
            ax.legend(frameon=False, fontsize=10)
        ax.set_xlabel("Patch delay (days)")
        ax.set_ylabel("Tuples")
        clean_axes(ax, "y")
        fig.subplots_adjust(left=0.20, right=0.97, bottom=0.28, top=0.94)
        return fig

    def figure_08_long_lived_vulnerabilities(self, context: dict):
        return _horizontal_bar(
            context["rq3"][:10],
            "vulnerability_id",
            "survival_days",
            "Observed survival (days)",
            PALETTE["red"],
        )

    def figure_09_vendor_comparison(self, context: dict):
        rows = context["rq4"][:8]
        vendors = [row["vendor"] for row in rows]
        delay_values = [_patch_delay_value(row) for row in rows]
        delays = [value if value is not None else 0 for value in delay_values]
        unpatched = [_number(row.get("unpatched_vulnerability_count")) or 0 for row in rows]
        x = list(range(len(vendors)))
        width = 0.38
        fig, ax1 = plt.subplots(figsize=(8.2, 3.15))
        ax2 = ax1.twinx()
        delay_bars = ax1.bar([item - width / 2 for item in x], delays, width=width, color=PALETTE["orange"], label="Median delay")
        unpatched_bars = ax2.bar([item + width / 2 for item in x], unpatched, width=width, color=PALETTE["red"], label="Unpatched")
        ax1.set_ylabel("Median delay (days)", labelpad=8)
        ax2.set_ylabel("Unpatched tuples", labelpad=8)
        ax1.set_xticks(x)
        ax1.set_xticklabels(vendors, rotation=30, ha="right")
        if any(delays):
            ax1.set_ylim(top=max(delays) * 1.72)
        if any(unpatched):
            ax2.set_ylim(top=max(unpatched) * 1.62)
        clean_axes(ax1, "y")
        apply_bar_hatches(ax2)
        for spine in ax2.spines.values():
            spine.set_visible(True)
            spine.set_linewidth(1.6)
            spine.set_color(PALETTE["dark"])
        ax2.tick_params(width=1.4, colors=PALETTE["dark"])
        label_fontsize = 9
        _label_vertical_bars(ax1, delay_bars, delay_values, missing_label="n/a", fontsize=label_fontsize)
        _label_vertical_bars(ax2, unpatched_bars, unpatched, fontsize=label_fontsize)
        lines1, labels1 = ax1.get_legend_handles_labels()
        lines2, labels2 = ax2.get_legend_handles_labels()
        ax1.legend(lines1 + lines2, labels1 + labels2, frameon=False, loc="upper right", fontsize=label_fontsize)
        fig.subplots_adjust(left=0.15, right=0.86, bottom=0.34, top=0.96)
        return fig


def _load_context(measurement_dir: Path, graph_dir: Path, timeline_dir: Path, *, top_n: int) -> Dict[str, Any]:
    required = {
        "rq1": measurement_dir / "csv" / "rq1_component_reuse.csv",
        "rq2": measurement_dir / "csv" / "rq2_vulnerability_propagation.csv",
        "rq3": measurement_dir / "csv" / "rq3_vulnerability_survival.csv",
        "rq4": measurement_dir / "csv" / "rq4_vendor_patch_delay.csv",
        "rq5": measurement_dir / "csv" / "rq5_dominant_components.csv",
        "component_reuse": graph_dir / "component_reuse_summary.csv",
        "firmware_cve_index": graph_dir / "firmware_cve_index.csv",
        "timeline_releases": timeline_dir / "timeline_releases.csv",
        "patch_delays": timeline_dir / "patch_delays.csv",
        "graph_summary": graph_dir / "propagation_graph_summary.json",
    }
    missing = [str(path) for path in required.values() if not path.exists()]
    if missing:
        raise FileNotFoundError("missing publication figure inputs: " + ", ".join(missing))
    return {
        "rq1": _load_csv(required["rq1"])[:top_n],
        "rq2": _load_csv(required["rq2"])[:top_n],
        "rq3": _load_csv(required["rq3"])[:top_n],
        "rq4": _load_csv(required["rq4"])[:top_n],
        "rq5": _load_csv(required["rq5"])[:top_n],
        "component_reuse": _load_csv(required["component_reuse"]),
        "firmware_cve_index": _load_csv(required["firmware_cve_index"]),
        "timeline_releases": _load_csv(required["timeline_releases"]),
        "patch_delays": _load_csv(required["patch_delays"]),
        "graph_summary": json.loads(required["graph_summary"].read_text(encoding="utf-8")),
    }


def _load_csv(path: Path) -> List[Dict[str, Any]]:
    with path.open(newline="", encoding="utf-8") as handle:
        return [dict(row) for row in csv.DictReader(handle)]


def _patch_delay_value(row: Dict[str, Any]) -> Optional[float]:
    return _number(
        row.get("median_published_patch_delay_days")
        or row.get("published_patch_delay_days")
        or row.get("median_patch_delay_days")
        or row.get("patch_delay_days")
    )


def _horizontal_bar(rows: Sequence[Dict[str, Any]], label_key: str, value_key: str, xlabel: str, color: str):
    rows = [row for row in rows if _number(row.get(value_key)) is not None]
    rows = list(reversed(rows))
    labels = [_short(str(row.get(label_key) or "unknown"), 28) for row in rows]
    values = [_number(row.get(value_key)) or 0 for row in rows]
    fig, ax = plt.subplots(figsize=(3.45, max(2.35, 0.27 * max(1, len(rows)) + 0.8)))
    ax.barh(labels, values, color=color)
    ax.set_xlabel(xlabel)
    if values:
        ax.set_xlim(right=max(values) * 1.22)
    clean_axes(ax, "x")
    _label_bars(ax, horizontal=True)
    return fig


def _label_bars(ax, horizontal: bool = False) -> None:
    for patch in ax.patches:
        if horizontal:
            value = patch.get_width()
            ax.text(value, patch.get_y() + patch.get_height() / 2, f" {value:g}", va="center", ha="left", fontsize=7)
        else:
            value = patch.get_height()
            ax.text(patch.get_x() + patch.get_width() / 2, value, f"{value:g}", va="bottom", ha="center", fontsize=7)


def _draw_contrast_graph_labels(graph: nx.Graph, pos: Dict[Any, Any], ax) -> None:
    labels = {node: graph.nodes[node]["label"] for node in graph.nodes}
    text_artists = nx.draw_networkx_labels(
        graph,
        pos,
        ax=ax,
        labels=labels,
        font_size=8,
        font_family="serif",
        font_weight="bold",
        font_color="white",
    )
    for text in text_artists.values():
        text.set_path_effects([path_effects.withStroke(linewidth=2.4, foreground=PALETTE["dark"])])


def _delay_histogram_inputs(delays: Sequence[float]):
    display_max = 6000.0
    if not delays:
        return [], [], display_max
    if max(delays) <= display_max:
        bins = min(14, max(4, len(set(delays))))
        return list(delays), bins, max(delays) * 1.05
    step = 500.0
    bins = [index * step for index in range(int(display_max / step) + 1)]
    return [min(value, display_max) for value in delays], bins, display_max


def _label_histogram_bars(ax) -> None:
    ymin, ymax = ax.get_ylim()
    values = [patch.get_height() for patch in ax.patches]
    if not values:
        return
    ax.set_ylim(top=max(values) * 1.38)
    ymin, ymax = ax.get_ylim()
    offset = (ymax - ymin) * 0.018
    for patch in ax.patches:
        value = patch.get_height()
        if value <= 0:
            continue
        ax.text(
            patch.get_x() + patch.get_width() / 2,
            value + offset,
            _format_bar_value(value),
            ha="center",
            va="bottom",
            fontsize=7,
            rotation=90,
        )


def _label_vertical_bars(
    ax,
    bars,
    values: Sequence[Optional[float]],
    *,
    missing_label: Optional[str] = None,
    fontsize: int = 8,
    ha: str = "center",
) -> None:
    ymin, ymax = ax.get_ylim()
    offset = (ymax - ymin) * 0.025
    for bar, value in zip(bars, values):
        x = bar.get_x() + bar.get_width() / 2
        if value is None:
            if missing_label:
                ax.text(x, ymin + offset, missing_label, ha=ha, va="bottom", fontsize=fontsize)
            continue
        ax.text(x, bar.get_height() + offset, _format_bar_value(value), ha=ha, va="bottom", fontsize=fontsize)


def _format_bar_value(value: float) -> str:
    return f"{int(value):,}" if float(value).is_integer() else f"{value:,.1f}"


def _json_list(value: Any) -> List[str]:
    if value in (None, ""):
        return []
    if isinstance(value, list):
        return [str(item) for item in value]
    try:
        parsed = json.loads(str(value))
    except json.JSONDecodeError:
        return [str(value)]
    if isinstance(parsed, list):
        return [str(item) for item in parsed]
    return [str(value)]


def _year(value: Optional[str]) -> Optional[int]:
    if not value:
        return None
    try:
        return date.fromisoformat(str(value)[:10]).year
    except ValueError:
        return None


def _median(values: Sequence[float]) -> float:
    values = sorted(values)
    if not values:
        return 0.0
    midpoint = len(values) // 2
    if len(values) % 2:
        return values[midpoint]
    return (values[midpoint - 1] + values[midpoint]) / 2


def _number(value: object) -> Optional[float]:
    if value in (None, ""):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _short(value: str, limit: int) -> str:
    return value if len(value) <= limit else value[: limit - 3] + "..."
