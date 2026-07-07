"""Firmware evolution timeline tracking."""

from firmtrace.timelines.api import TimelineAPI
from firmtrace.timelines.builder import FirmwareTimelineBuilder
from firmtrace.timelines.records import (
    ComponentLifecycle,
    ComponentPresence,
    ComponentTimelineEvent,
    FirmwareReleaseNode,
    FirmwareTimeline,
)
from firmtrace.timelines.run_artifacts import build_timeline_artifacts
from firmtrace.timelines.visualization import (
    render_timeline_dict_html,
    render_timeline_html,
    write_timeline_dict_html,
    write_timeline_html,
)

__all__ = [
    "ComponentLifecycle",
    "ComponentPresence",
    "ComponentTimelineEvent",
    "FirmwareReleaseNode",
    "FirmwareTimeline",
    "FirmwareTimelineBuilder",
    "TimelineAPI",
    "build_timeline_artifacts",
    "render_timeline_dict_html",
    "render_timeline_html",
    "write_timeline_dict_html",
    "write_timeline_html",
]
