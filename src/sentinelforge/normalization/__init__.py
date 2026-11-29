"""Event normalization module."""

from __future__ import annotations

from sentinelforge.models import NormalizedEvent


def normalize_events(events: list[NormalizedEvent]) -> list[NormalizedEvent]:
    """
    Normalize a list of events to consistent format.
    Events are already normalized at ingestion; this applies any
    post-processing needed.
    """
    for event in events:
        # Ensure hostname is lowercase for consistent matching
        if event.hostname:
            event.hostname = event.hostname.lower()

        # Normalize process names to lowercase for matching
        if event.process_name:
            event.process_name = event.process_name.lower()

        if event.parent_process:
            event.parent_process = event.parent_process.lower()

        # Normalize command line to lowercase for matching
        if event.command_line:
            event.command_line = event.command_line.lower()

    return events
