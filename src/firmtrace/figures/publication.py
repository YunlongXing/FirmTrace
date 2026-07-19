"""Generate the nine FIRMTRACE publication figures."""

from __future__ import annotations

from collections import Counter
from datetime import date
import json
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

import matplotlib.pyplot as plt
import matplotlib.patheffects as path_effects
import networkx as nx

from firmtrace.figures.style import PALETTE, apply_bar_hatches, clean_axes, publication_style, save_all_formats
from firmtrace.figures.ticks import year_axis_from_counts
from firmtrace.measurements.analysis import MeasurementAnalyzer
from firmtrace.propagation.api import PropagationGraphAPI
from firmtrace.propagation.graph import (
    EDGE_CONTAINS,
    EDGE_MATCHES_ADVISORY,
    EDGE_REUSES,
    NODE_COMPONENT,
    NODE_COMPONENT_VERSION,
    NODE_CVE,
    NODE_FIRMWARE,
    NODE_PRODUCT,
    NODE_VENDOR,
    PropagationGraph,
)


class PublicationFigureGenerator:
    """Render all USENIX-style FIRMTRACE figures as SVG/PDF/PNG."""

    def __init__(self, repository) -> None:
        self.repository = repository

    def generate_all(
        self,
        output_dir: Path,
        top_n: int = 15,
        vendor: Optional[str] = None,
        product: Optional[str] = None,
        min_component_confidence: float = 0.0,
        min_mapping_confidence: float = 0.0,
        mapping_status: Optional[str] = "VERSION_RANGE_MATCH",
    ) -> Dict[str, Dict[str, Path]]:
        output_dir = Path(output_dir)
        graph = PropagationGraphAPI(self.repository).build_graph(
            vendor=vendor,
            product=product,
            min_component_confidence=min_component_confidence,
            min_mapping_confidence=min_mapping_confidence,
            mapping_status=mapping_status,
        )
        firmware_rows = self.repository.graph_firmware_rows(vendor=vendor, product=product)
        component_rows = self.repository.graph_component_rows(
            vendor=vendor,
            product=product,
            min_confidence=min_component_confidence,
        )
        vulnerability_rows = self.repository.graph_vulnerability_rows(
            vendor=vendor,
            product=product,
            min_confidence=min_mapping_confidence,
            mapping_status=mapping_status,
        )
        analyzer = MeasurementAnalyzer(graph, firmware_rows, vulnerability_rows)
        context = {
            "graph": graph,
            "firmware_rows": firmware_rows,
            "component_rows": component_rows,
            "vulnerability_rows": vulnerability_rows,
            "rq1": analyzer.rq1_component_reuse(top_n=top_n).rows,
            "rq2": analyzer.rq2_vulnerability_propagation(top_n=top_n).rows,
            "rq3": analyzer.rq3_vulnerability_survival(top_n=top_n).rows,
            "rq4": analyzer.rq4_vendor_patch_delay(top_n=top_n).rows,
            "rq5": analyzer.rq5_dominant_components(top_n=top_n).rows,
            "top_n": top_n,
        }
        figure_dir = output_dir / "figures"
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
            figure: {extension: str(path) for extension, path in outputs.items()}
            for figure, outputs in paths.items()
        }
        output_dir.mkdir(parents=True, exist_ok=True)
        (output_dir / "figures.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return paths

    def figure_01_architecture(self, context: dict):
        fig, ax = plt.subplots(figsize=(8.0, 1.35))
        ax.set_axis_off()
        nodes = [
            ("Collection", 0.086, 0.50, "Vendor pages\nFirmware metadata"),
            ("Extraction", 0.293, 0.50, "Binwalk\nFilesystems"),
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
        graph: PropagationGraph = context["graph"]
        stats = graph.stats()["node_types"]
        labels = ["Vend.", "Prod.", "Firm.", "Comp.", "Comp.\nvers.", "CVEs"]
        values = [
            stats.get(NODE_VENDOR, 0),
            stats.get(NODE_PRODUCT, 0),
            stats.get(NODE_FIRMWARE, 0),
            stats.get(NODE_COMPONENT, 0),
            stats.get(NODE_COMPONENT_VERSION, 0),
            stats.get(NODE_CVE, 0),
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
        for row in context["firmware_rows"]:
            year = _year(row.get("release_date") or row.get("collected_at"))
            if year:
                by_year[year] += 1
        years, values, tick_positions, tick_labels = year_axis_from_counts(by_year)
        cumulative = []
        running = 0
        for value in values:
            running += value
            cumulative.append(running)
        fig, ax = plt.subplots(figsize=(3.45, 2.35))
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
        rows = context["rq1"][:10]
        return _horizontal_bar(
            rows,
            "canonical_component",
            "vendor_count",
            "Vendors using component",
            PALETTE["blue"],
        )

    def figure_05_component_reuse_distribution(self, context: dict):
        rows = _component_usage(context["graph"])
        values = sorted([row["firmware_count"] for row in rows if row["firmware_count"] > 0], reverse=True)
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
        source_graph = context["graph"].graph
        subgraph = nx.Graph()
        top_cves = [row["vulnerability_id"] for row in context["rq2"][:3]]
        for cve in top_cves:
            cve_nodes = [node for node, data in source_graph.nodes(data=True) if data.get("node_type") == NODE_CVE and data.get("vulnerability_id") == cve]
            for cve_node in cve_nodes:
                subgraph.add_node(cve_node, label=cve, kind=NODE_CVE)
                for firmware in source_graph.predecessors(cve_node):
                    fw_data = source_graph.nodes[firmware]
                    edge = source_graph.get_edge_data(firmware, cve_node, default={})
                    if fw_data.get("node_type") != NODE_FIRMWARE or edge.get("edge_type") != EDGE_MATCHES_ADVISORY:
                        continue
                    vendor_node = f"vendor:{fw_data['vendor']}"
                    subgraph.add_node(vendor_node, label=fw_data["vendor"], kind=NODE_VENDOR)
                    subgraph.add_edge(vendor_node, cve_node)
                    for component in edge.get("components", []):
                        component_node = f"component:{component}"
                        subgraph.add_node(component_node, label=component, kind=NODE_COMPONENT)
                        subgraph.add_edge(component_node, cve_node)
        fig, ax = plt.subplots(figsize=(7.0, 3.6))
        ax.set_axis_off()
        if subgraph.number_of_nodes() == 0:
            ax.text(0.5, 0.5, "No vulnerability mappings", ha="center", va="center")
            return fig
        pos = nx.spring_layout(subgraph, seed=7, k=0.9)
        colors = [
            PALETTE["red"] if subgraph.nodes[node]["kind"] == NODE_CVE else PALETTE["blue"] if subgraph.nodes[node]["kind"] == NODE_VENDOR else PALETTE["green"]
            for node in subgraph.nodes
        ]
        sizes = [900 if subgraph.nodes[node]["kind"] == NODE_CVE else 620 for node in subgraph.nodes]
        nx.draw_networkx_edges(subgraph, pos, ax=ax, edge_color=PALETTE["light_gray"], width=1.0)
        nx.draw_networkx_nodes(subgraph, pos, ax=ax, node_color=colors, node_size=sizes, linewidths=0.9, edgecolors=PALETTE["dark"])
        _draw_contrast_graph_labels(subgraph, pos, ax)
        return fig

    def figure_07_patch_delay_distribution(self, context: dict):
        delays = [
            value
            for row in context["rq4"]
            for value in [_patch_delay_value(row)]
            if value is not None
        ]
        fig, ax = plt.subplots(figsize=(3.45, 2.35))
        if delays:
            display_delays, bins, xmax = _delay_histogram_inputs(delays)
            ax.hist(display_delays, bins=bins, color=PALETTE["orange"], edgecolor="white")
            ax.axvline(_median(delays), color=PALETTE["dark"], linestyle="--", linewidth=1.0, label="Median")
            ax.set_xlim(0, xmax)
            _label_histogram_bars(ax)
            ax.legend(frameon=False, fontsize=10)
        ax.set_xlabel("Patch delay (days)")
        ax.set_ylabel("Vendors")
        clean_axes(ax, "y")
        fig.subplots_adjust(left=0.20, right=0.97, bottom=0.28, top=0.94)
        return fig

    def figure_08_long_lived_vulnerabilities(self, context: dict):
        rows = context["rq3"][:10]
        return _horizontal_bar(
            rows,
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
        ax1.set_ylabel("Median disclosure-aware delay (days)")
        ax2.set_ylabel("Unpatched tuples")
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
        return fig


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


def _component_usage(graph: PropagationGraph) -> List[Dict[str, Any]]:
    rows = []
    source = graph.graph
    for component_id, component in source.nodes(data=True):
        if component.get("node_type") != NODE_COMPONENT:
            continue
        firmware = set()
        for version_id in source.predecessors(component_id):
            edge = source.get_edge_data(version_id, component_id, default={})
            version_node = source.nodes[version_id]
            if edge.get("edge_type") != EDGE_REUSES or version_node.get("node_type") != NODE_COMPONENT_VERSION:
                continue
            for predecessor in source.predecessors(version_id):
                contains = source.get_edge_data(predecessor, version_id, default={})
                firmware_node = source.nodes[predecessor]
                if contains.get("edge_type") == EDGE_CONTAINS and firmware_node.get("node_type") == NODE_FIRMWARE:
                    firmware.add(firmware_node["record_id"])
        rows.append({"canonical_component": component["canonical_component"], "firmware_count": len(firmware)})
    return rows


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
        bins = min(10, max(3, len(set(delays))))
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


def _patch_delay_value(row: Dict[str, Any]) -> Optional[float]:
    return _number(
        row.get("median_published_patch_delay_days")
        or row.get("published_patch_delay_days")
        or row.get("median_patch_delay_days")
        or row.get("patch_delay_days")
    )


def _year(value: Optional[str]) -> Optional[int]:
    if not value:
        return None
    try:
        return date.fromisoformat(value[:10]).year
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
