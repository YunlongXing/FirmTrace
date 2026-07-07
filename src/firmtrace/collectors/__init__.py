"""Collector plugin registry."""

from firmtrace.collectors.base import FirmwareCollectorPlugin
from firmtrace.collectors.registry import (
    available_collectors,
    get_collector,
    register_collector,
)

__all__ = [
    "FirmwareCollectorPlugin",
    "available_collectors",
    "get_collector",
    "register_collector",
]
