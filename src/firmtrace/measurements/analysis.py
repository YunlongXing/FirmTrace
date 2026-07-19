"""Measurement analyses for FIRMTRACE research questions."""

from __future__ import annotations

from collections import defaultdict
from datetime import date
from statistics import mean, median
from typing import Any, Dict, List, Optional, Sequence, Tuple

from firmtrace.propagation.graph import (
    EDGE_CONTAINS,
    EDGE_MATCHES_ADVISORY,
    EDGE_REUSES,
    NODE_COMPONENT,
    NODE_COMPONENT_VERSION,
    NODE_CVE,
    NODE_FIRMWARE,
    PropagationGraph,
)
from firmtrace.measurements.records import MeasurementResult


class MeasurementAnalyzer:
    """Compute RQ1-RQ5 measurements from graph and database rows."""

    def __init__(
        self,
        propagation_graph: PropagationGraph,
        firmware_rows: Sequence[Dict[str, Any]],
        vulnerability_rows: Sequence[Dict[str, Any]],
    ) -> None:
        self.propagation_graph = propagation_graph
        self.graph = propagation_graph.graph
        self.firmware_rows = list(firmware_rows)
        self.vulnerability_rows = list(vulnerability_rows)

    def run_all(self, top_n: int = 20) -> List[MeasurementResult]:
        return [
            self.rq1_component_reuse(top_n=top_n),
            self.rq2_vulnerability_propagation(top_n=top_n),
            self.rq3_vulnerability_survival(top_n=top_n),
            self.rq4_vendor_patch_delay(top_n=top_n),
            self.rq5_dominant_components(top_n=top_n),
        ]

    def rq1_component_reuse(self, top_n: int = 20) -> MeasurementResult:
        rows = self._component_usage_rows(include_vulnerabilities=False)
        rows = sorted(rows, key=lambda item: (-int(item["vendor_count"]), -int(item["firmware_count"]), str(item["canonical_component"]).casefold()))
        return MeasurementResult(
            rq="RQ1",
            name="rq1_component_reuse",
            title="RQ1: Component Reuse",
            caption="Most widely reused software components by vendor and firmware coverage.",
            label="tab:rq1-component-reuse",
            columns=["canonical_component", "vendor_count", "product_count", "firmware_count", "version_count", "versions"],
            rows=rows[:top_n],
            figure_x="canonical_component",
            figure_y="firmware_count",
            figure_title="RQ1: Firmware coverage of reused components",
        )

    def rq2_vulnerability_propagation(self, top_n: int = 20) -> MeasurementResult:
        rows = []
        for node_id, data in self.graph.nodes(data=True):
            if data.get("node_type") != NODE_CVE:
                continue
            firmware_rows = self.propagation_graph.firmware_with_cve(data["vulnerability_id"])
            if not firmware_rows:
                continue
            vendors = {row["vendor"] for row in firmware_rows}
            products = {(row["vendor"], row["product"], row["model"]) for row in firmware_rows}
            components = set()
            dates = []
            max_confidence = 0.0
            for row in firmware_rows:
                components.update(row.get("components", []))
                max_confidence = max(max_confidence, float(row.get("max_confidence") or 0.0))
                if row.get("release_date"):
                    dates.append(row["release_date"])
            rows.append(
                {
                    "vulnerability_id": data["vulnerability_id"],
                    "vendor_count": len(vendors),
                    "product_count": len(products),
                    "firmware_count": len(firmware_rows),
                    "component_count": len(components),
                    "components": sorted(components),
                    "first_seen": min(dates) if dates else None,
                    "last_seen": max(dates) if dates else None,
                    "propagation_span_days": _days_between(min(dates), max(dates)) if dates else None,
                    "max_confidence": round(max_confidence, 4),
                }
            )
        rows = sorted(rows, key=lambda item: (-int(item["vendor_count"]), -int(item["firmware_count"]), str(item["vulnerability_id"])))
        return MeasurementResult(
            rq="RQ2",
            name="rq2_vulnerability_propagation",
            title="RQ2: Vulnerability Propagation",
            caption="Vulnerabilities observed across the widest vendor and firmware populations.",
            label="tab:rq2-vulnerability-propagation",
            columns=[
                "vulnerability_id",
                "vendor_count",
                "product_count",
                "firmware_count",
                "component_count",
                "components",
                "first_seen",
                "last_seen",
                "propagation_span_days",
            ],
            rows=rows[:top_n],
            figure_x="vulnerability_id",
            figure_y="vendor_count",
            figure_title="RQ2: Cross-vendor vulnerability propagation",
        )

    def rq3_vulnerability_survival(self, top_n: int = 20) -> MeasurementResult:
        latest_by_product = self._latest_record_by_product()
        grouped: Dict[Tuple[str, str, str, str, str], List[Dict[str, Any]]] = defaultdict(list)
        for row in self.vulnerability_rows:
            if not row.get("record_id"):
                continue
            key = (
                row.get("vendor") or "",
                row.get("product") or "",
                row.get("model") or "",
                row["vulnerability_id"],
                row["canonical_id"],
            )
            grouped[key].append(row)

        rows = []
        for (vendor, product, model, vulnerability_id, canonical_id), group in grouped.items():
            dates = [row.get("release_date") for row in group if row.get("release_date")]
            affected_ids = {row["record_id"] for row in group if row.get("record_id")}
            latest_record = latest_by_product.get((vendor, product, model))
            rows.append(
                {
                    "vulnerability_id": vulnerability_id,
                    "vendor": vendor,
                    "product": product,
                    "model": model,
                    "canonical_component": group[0]["canonical_component"],
                    "canonical_id": canonical_id,
                    "first_seen": min(dates) if dates else None,
                    "last_seen": max(dates) if dates else None,
                    "survival_days": _days_between(min(dates), max(dates)) if dates else None,
                    "affected_firmware_count": len(affected_ids),
                    "still_present_latest": bool(latest_record and latest_record["record_id"] in affected_ids),
                }
            )
        rows = sorted(
            rows,
            key=lambda item: (
                -(int(item["survival_days"]) if item["survival_days"] is not None else -1),
                -int(item["affected_firmware_count"]),
                str(item["vulnerability_id"]),
            ),
        )
        return MeasurementResult(
            rq="RQ3",
            name="rq3_vulnerability_survival",
            title="RQ3: Vulnerability Survival",
            caption="Longest observed vulnerability survival windows within product firmware timelines.",
            label="tab:rq3-vulnerability-survival",
            columns=[
                "vulnerability_id",
                "vendor",
                "product",
                "canonical_component",
                "first_seen",
                "last_seen",
                "survival_days",
                "affected_firmware_count",
                "still_present_latest",
            ],
            rows=rows[:top_n],
            figure_x="vulnerability_id",
            figure_y="survival_days",
            figure_title="RQ3: Longest observed vulnerability survival",
        )

    def rq4_vendor_patch_delay(self, top_n: int = 20) -> MeasurementResult:
        releases_by_product = self._releases_by_product()
        associated_by_product_vuln: Dict[Tuple[str, str, str, str, str], set] = defaultdict(set)
        component_by_product_vuln: Dict[Tuple[str, str, str, str, str], str] = {}
        for row in self.vulnerability_rows:
            if not row.get("record_id"):
                continue
            key = (
                row.get("vendor") or "",
                row.get("product") or "",
                row.get("model") or "",
                row["vulnerability_id"],
                row["canonical_id"],
            )
            associated_by_product_vuln[key].add(row["record_id"])
            component_by_product_vuln[key] = row["canonical_component"]

        vendor_stats: Dict[str, Dict[str, Any]] = defaultdict(lambda: {"delays": [], "patched": 0, "unpatched": 0, "products": set(), "examples": []})
        for key, affected_ids in associated_by_product_vuln.items():
            vendor, product, model, vulnerability_id, canonical_id = key
            releases = releases_by_product.get((vendor, product, model), [])
            first_affected = _first_release_index(releases, affected_ids)
            if first_affected is None:
                continue
            patch_release = _first_clean_release_after(releases, affected_ids, first_affected)
            stats = vendor_stats[vendor]
            stats["products"].add((product, model))
            if patch_release is None:
                stats["unpatched"] += 1
                continue
            stats["patched"] += 1
            delay = _days_between(releases[first_affected].get("release_date"), patch_release.get("release_date"))
            if delay is not None:
                stats["delays"].append(delay)
                stats["examples"].append(
                    {
                        "vulnerability_id": vulnerability_id,
                        "canonical_id": canonical_id,
                        "canonical_component": component_by_product_vuln[key],
                        "patch_delay_days": delay,
                    }
                )

        rows = []
        for vendor, stats in vendor_stats.items():
            delays = stats["delays"]
            rows.append(
                {
                    "vendor": vendor,
                    "patched_vulnerability_count": stats["patched"],
                    "unpatched_vulnerability_count": stats["unpatched"],
                    "mean_patch_delay_days": round(mean(delays), 2) if delays else None,
                    "median_patch_delay_days": round(median(delays), 2) if delays else None,
                    "max_patch_delay_days": max(delays) if delays else None,
                    "product_count": len(stats["products"]),
                }
            )
        rows = sorted(
            rows,
            key=lambda item: (
                -(float(item["median_patch_delay_days"]) if item["median_patch_delay_days"] is not None else -1.0),
                -int(item["unpatched_vulnerability_count"]),
                str(item["vendor"]),
            ),
        )
        return MeasurementResult(
            rq="RQ4",
            name="rq4_vendor_patch_delay",
            title="RQ4: Vendor Patch Delay",
            caption="Vendors ranked by median inferred patch delay across product vulnerability timelines.",
            label="tab:rq4-vendor-patch-delay",
            columns=[
                "vendor",
                "patched_vulnerability_count",
                "unpatched_vulnerability_count",
                "median_patch_delay_days",
                "mean_patch_delay_days",
                "max_patch_delay_days",
                "product_count",
            ],
            rows=rows[:top_n],
            figure_x="vendor",
            figure_y="median_patch_delay_days",
            figure_title="RQ4: Slowest vendor patch delays",
        )

    def rq5_dominant_components(self, top_n: int = 20) -> MeasurementResult:
        rows = self._component_usage_rows(include_vulnerabilities=True)
        rows = sorted(rows, key=lambda item: (-int(item["firmware_count"]), -int(item["vendor_count"]), -int(item["vulnerability_count"]), str(item["canonical_component"]).casefold()))
        ranked = []
        for index, row in enumerate(rows[:top_n], start=1):
            row = dict(row)
            row["dominance_rank"] = index
            ranked.append(row)
        return MeasurementResult(
            rq="RQ5",
            name="rq5_dominant_components",
            title="RQ5: Dominant Components",
            caption="Components with the largest firmware footprint in the observed IoT ecosystem.",
            label="tab:rq5-dominant-components",
            columns=[
                "dominance_rank",
                "canonical_component",
                "vendor_count",
                "product_count",
                "firmware_count",
                "version_count",
                "vulnerability_count",
                "versions",
            ],
            rows=ranked,
            figure_x="canonical_component",
            figure_y="firmware_count",
            figure_title="RQ5: Components dominating firmware images",
        )

    def _component_usage_rows(self, include_vulnerabilities: bool) -> List[Dict[str, Any]]:
        rows = []
        for component_id, component in self.graph.nodes(data=True):
            if component.get("node_type") != NODE_COMPONENT:
                continue
            vendors = set()
            products = set()
            firmware = set()
            versions = set()
            vulnerabilities = set()
            for version_id in self.graph.predecessors(component_id):
                edge = self.graph.get_edge_data(version_id, component_id, default={})
                version_node = self.graph.nodes[version_id]
                if edge.get("edge_type") != EDGE_REUSES or version_node.get("node_type") != NODE_COMPONENT_VERSION:
                    continue
                versions.add(version_node["version"])
                for predecessor in self.graph.predecessors(version_id):
                    contains = self.graph.get_edge_data(predecessor, version_id, default={})
                    firmware_node = self.graph.nodes[predecessor]
                    if contains.get("edge_type") != EDGE_CONTAINS or firmware_node.get("node_type") != NODE_FIRMWARE:
                        continue
                    firmware.add(firmware_node["record_id"])
                    vendors.add(firmware_node["vendor"])
                    products.add(firmware_node["product_node_id"])
                if include_vulnerabilities:
                    for successor in self.graph.successors(version_id):
                        advisory = self.graph.get_edge_data(version_id, successor, default={})
                        if advisory.get("edge_type") == EDGE_MATCHES_ADVISORY and self.graph.nodes[successor].get("node_type") == NODE_CVE:
                            vulnerabilities.add(self.graph.nodes[successor]["vulnerability_id"])
            rows.append(
                {
                    "canonical_component": component["canonical_component"],
                    "canonical_id": component["canonical_id"],
                    "vendor_count": len(vendors),
                    "product_count": len(products),
                    "firmware_count": len(firmware),
                    "version_count": len(versions),
                    "versions": sorted(versions),
                    "vulnerability_count": len(vulnerabilities),
                    "vulnerabilities": sorted(vulnerabilities),
                }
            )
        return rows

    def _releases_by_product(self) -> Dict[Tuple[str, str, str], List[Dict[str, Any]]]:
        releases: Dict[Tuple[str, str, str], List[Dict[str, Any]]] = defaultdict(list)
        for row in self.firmware_rows:
            releases[(row.get("vendor") or "", row.get("product") or "", row.get("model") or "")].append(row)
        return {key: sorted(value, key=_release_sort_key) for key, value in releases.items()}

    def _latest_record_by_product(self) -> Dict[Tuple[str, str, str], Dict[str, Any]]:
        return {key: rows[-1] for key, rows in self._releases_by_product().items() if rows}


def _release_sort_key(row: Dict[str, Any]) -> tuple:
    return (
        row.get("release_date") or "9999-12-31",
        row.get("collected_at") or "9999-12-31T00:00:00",
        row.get("firmware_version") or "",
        row.get("record_id") or "",
    )


def _first_release_index(releases: Sequence[Dict[str, Any]], affected_ids: set) -> Optional[int]:
    for index, release in enumerate(releases):
        if release.get("record_id") in affected_ids:
            return index
    return None


def _first_clean_release_after(
    releases: Sequence[Dict[str, Any]],
    affected_ids: set,
    first_affected: int,
) -> Optional[Dict[str, Any]]:
    for release in releases[first_affected + 1 :]:
        if release.get("record_id") not in affected_ids:
            return release
    return None


def _days_between(first: Optional[str], last: Optional[str]) -> Optional[int]:
    if not first or not last:
        return None
    try:
        return (date.fromisoformat(last) - date.fromisoformat(first)).days
    except ValueError:
        return None
