"""Bounded official-API evidence retrieval for selected QNAP date tasks."""

from __future__ import annotations

import argparse
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re
from urllib.parse import parse_qs, urlsplit

import requests


def _version(value: str | None) -> str:
    return re.sub(r"\s+", " ", value or "").strip()


def _safe_source(url: str, model: str) -> bool:
    parsed = urlsplit(url)
    return (parsed.scheme == "https" and parsed.hostname == "www.qnap.com"
            and parsed.path == "/api/v1/download/resources"
            and parse_qs(parsed.query).get("model") == [model])


def verify(tasks_path: Path, output: Path, max_models: int = 3) -> dict:
    if max_models < 1:
        raise ValueError("max_models must be positive")
    if output.exists():
        raise FileExistsError(output)
    output.mkdir(parents=True)
    tasks = [json.loads(line) for line in tasks_path.read_text(encoding="utf-8").splitlines() if line]
    grouped = defaultdict(list)
    for task in tasks:
        if task["vendor"] == "QNAP":
            grouped[task["model"]].append(task)
    results = []
    ordered_models = sorted(grouped, key=lambda name: (max(row["release_date"] or "" for row in grouped[name]), name), reverse=True)
    for model in ordered_models[:max_models]:
        rows = grouped[model]
        source_url = rows[0]["source_url"]
        if not _safe_source(source_url, model):
            reason = "UNTRUSTED_SOURCE"
            firmware = []
            snapshot_hash = None
        else:
            try:
                response = requests.get(source_url, timeout=20, headers={"Accept": "application/json"})
                response.raise_for_status()
                if len(response.content) > 3_000_000:
                    raise ValueError("SOURCE_TOO_LARGE")
                if "json" not in response.headers.get("content-type", "").lower():
                    raise ValueError("NON_JSON_SOURCE")
                payload = response.json()
                if payload.get("model_name") != model:
                    raise ValueError("MODEL_MISMATCH")
                firmware = payload.get("downloads", {}).get("firmware", [])
                if not isinstance(firmware, list):
                    raise ValueError("INVALID_FIRMWARE_LIST")
                snapshot = output / f"qnap_{model}.json"
                snapshot.write_bytes(response.content)
                snapshot_hash = sha256(response.content).hexdigest()
                reason = None
            except requests.RequestException:
                firmware = []
                snapshot_hash = None
                reason = "SOURCE_REQUEST_FAILED"
            except (ValueError, TypeError, KeyError) as error:
                firmware = []
                snapshot_hash = None
                reason = str(error) if str(error) in {"SOURCE_TOO_LARGE", "NON_JSON_SOURCE", "MODEL_MISMATCH", "INVALID_FIRMWARE_LIST"} else "INVALID_JSON_SOURCE"
        for task in rows:
            expected_version = _version(task["firmware_version"])
            expected_path = urlsplit(task["download_url"] or "").path
            matches = [item for item in firmware if _version(item.get("version")) == expected_version
                       and any(urlsplit("https:" + link if link.startswith("//") else link).path == expected_path
                               for link in item.get("links", {}).values() if isinstance(link, str))]
            dates = {item.get("published_at") for item in matches if re.fullmatch(r"\d{4}-\d{2}-\d{2}", item.get("published_at") or "")}
            status = "EXACT_OFFICIAL_DATE" if len(dates) == 1 and reason is None else "UNRESOLVED"
            results.append({"record_id": task["record_id"], "vendor": "QNAP", "model": model,
                "firmware_version": task["firmware_version"], "existing_date": task["release_date"],
                "candidate_official_date": next(iter(dates)) if len(dates) == 1 else None,
                "status": status, "source_url": source_url, "source_snapshot_sha256": snapshot_hash,
                "matching_entries": len(matches), "unresolved_reason": reason if reason else ("NO_EXACT_MATCH" if not matches else "AMBIGUOUS_DATE" if len(dates) != 1 else None), "date_agrees_with_existing":
                    len(dates) == 1 and task["release_date"] in dates})
    with (output / "date_evidence.jsonl").open("w", encoding="utf-8") as stream:
        for row in results:
            stream.write(json.dumps(row, sort_keys=True) + "\n")
    report = {"models_queried": min(len(grouped), max_models), "tasks": len(results),
              "exact_official_dates": sum(row["status"] == "EXACT_OFFICIAL_DATE" for row in results),
              "unchanged_frozen_dataset": True}
    (output / "summary.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tasks", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--max-models", type=int, default=3)
    args = parser.parse_args()
    print(json.dumps(verify(args.tasks, args.output, args.max_models), indent=2))


if __name__ == "__main__":
    main()
