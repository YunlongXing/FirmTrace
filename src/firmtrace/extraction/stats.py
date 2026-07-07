"""Extraction statistics and evaluation helpers."""

from __future__ import annotations

from collections import defaultdict
from typing import Dict, Iterable, List


def success_rate(rows: Iterable[Dict[str, object]], group_by: str) -> List[Dict[str, object]]:
    groups: Dict[str, Dict[str, int]] = defaultdict(lambda: {"total": 0, "full": 0, "partial": 0, "failed": 0})
    for row in rows:
        key = str(row.get(group_by) or "UNKNOWN")
        status = str(row.get("extraction_status") or "FAILED")
        groups[key]["total"] += 1
        if status == "FULL":
            groups[key]["full"] += 1
        elif status == "PARTIAL":
            groups[key]["partial"] += 1
        else:
            groups[key]["failed"] += 1

    results = []
    for key, counts in sorted(groups.items()):
        total = counts["total"]
        success = counts["full"] + counts["partial"]
        results.append(
            {
                group_by: key,
                "total": total,
                "full": counts["full"],
                "partial": counts["partial"],
                "failed": counts["failed"],
                "success_rate": success / total if total else 0.0,
                "full_rate": counts["full"] / total if total else 0.0,
            }
        )
    return results
