"""Telemetry ingestion services."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from sentinelforge.services.errors import ServiceError
from sentinelforge.storage import Database


@dataclass
class TelemetryImportSummary:
    """Outcome of a file-based telemetry import."""

    source: str
    run_id: str
    count: int
    warnings: list[str] = field(default_factory=list)


def import_telemetry(
    db: Database,
    *,
    source: str,
    file: str,
    run_id: str,
    hostname: str = "",
) -> TelemetryImportSummary:
    """Parse, normalize, and persist telemetry for a simulation run."""
    from sentinelforge.normalization import normalize_events
    from sentinelforge.telemetry import (
        TelemetryError,
        ingest_auditd_with_report,
        ingest_sysmon,
        ingest_wazuh,
    )

    file_path = Path(file)
    if not file_path.exists():
        raise ServiceError(f"File not found: {file}")

    source_lower = source.lower()
    if source_lower not in ("sysmon", "wazuh", "auditd"):
        raise ServiceError(f"Unknown source: {source}. Use 'sysmon', 'wazuh', or 'auditd'.")

    warnings: list[str] = []
    try:
        if source_lower == "sysmon":
            events = ingest_sysmon(file_path, run_id)
        elif source_lower == "wazuh":
            events = ingest_wazuh(file_path, run_id)
        else:
            events, parse_errors = ingest_auditd_with_report(
                file_path, run_id=run_id, hostname=hostname
            )
            if parse_errors:
                warnings.append(
                    f"Skipped {len(parse_errors)} malformed auditd record(s) during import."
                )
    except TelemetryError as exc:
        raise ServiceError(f"Import error: {exc}") from exc

    normalized = normalize_events(events)
    count = db.save_events(normalized)
    return TelemetryImportSummary(
        source=source,
        run_id=run_id,
        count=count,
        warnings=warnings,
    )
