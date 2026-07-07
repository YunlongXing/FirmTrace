"""Runtime registry for firmware collector plugins."""

from __future__ import annotations

from typing import Dict, List, Type

from firmtrace.collectors.base import FirmwareCollectorPlugin
from firmtrace.collectors.vendors import BUILTIN_COLLECTORS

_REGISTRY: Dict[str, Type[FirmwareCollectorPlugin]] = {}


def register_collector(collector_cls: Type[FirmwareCollectorPlugin]) -> None:
    _REGISTRY[collector_cls.name] = collector_cls


def available_collectors() -> Dict[str, Type[FirmwareCollectorPlugin]]:
    _ensure_builtins()
    return dict(_REGISTRY)


def get_collector(name: str) -> FirmwareCollectorPlugin:
    _ensure_builtins()
    try:
        return _REGISTRY[name]()
    except KeyError as exc:
        known = ", ".join(sorted(_REGISTRY))
        raise KeyError(f"unknown collector '{name}'. Available collectors: {known}") from exc


def collector_names() -> List[str]:
    return sorted(available_collectors())


def _ensure_builtins() -> None:
    if _REGISTRY:
        return
    for collector_cls in BUILTIN_COLLECTORS:
        register_collector(collector_cls)
