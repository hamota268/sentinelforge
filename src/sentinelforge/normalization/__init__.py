"""Cross-platform event normalization module."""

from __future__ import annotations

from datetime import UTC

from sentinelforge.models import NormalizedEvent


def normalize_events(events: list[NormalizedEvent]) -> list[NormalizedEvent]:
    """
    Normalize a list of Windows/Linux events to a consistent canonical format.
    Optional fields remain optional; missing values are never fabricated.
    """
    for event in events:
        if event.timestamp is not None:
            if event.timestamp.tzinfo is None:
                event.timestamp = event.timestamp.replace(tzinfo=UTC)
            else:
                event.timestamp = event.timestamp.astimezone(UTC)

        if event.platform:
            event.platform = event.platform.strip().lower()

        if event.hostname:
            event.hostname = event.hostname.strip().lower()

        if event.process_name:
            event.process_name = event.process_name.strip().lower()

        if event.parent_process:
            event.parent_process = event.parent_process.strip().lower()

        if event.command_line:
            event.command_line = event.command_line.strip().lower()

    return events
