"""Telemetry ingestion for Sysmon and Wazuh."""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sentinelforge.models import NormalizedEvent, TelemetrySource

logger = logging.getLogger(__name__)


class TelemetryError(Exception):
    """Error during telemetry ingestion."""


def parse_timestamp(ts: Any) -> datetime | None:
    """Parse a timestamp from various formats."""
    if ts is None:
        return None
    if isinstance(ts, datetime):
        return ts.replace(tzinfo=UTC) if ts.tzinfo is None else ts

    ts_str = str(ts).strip()
    formats = [
        "%Y-%m-%dT%H:%M:%S.%fZ",
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%dT%H:%M:%S.%f%z",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S",
        "%Y/%m/%d %H:%M:%S",
    ]
    for fmt in formats:
        try:
            dt = datetime.strptime(ts_str, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=UTC)
            return dt
        except ValueError:
            continue

    logger.warning("Could not parse timestamp: %s", ts_str)
    return None


# --- Sysmon Ingestion ---


def _extract_sysmon_event(record: dict[str, Any]) -> NormalizedEvent:
    """Extract a normalized event from a Sysmon JSON record."""
    # Sysmon records may have varying structures depending on export tool
    event_data = record.get("EventData", record)
    system_data = record.get("System", {})

    timestamp = parse_timestamp(
        record.get("UtcTime")
        or record.get("timestamp")
        or record.get("@timestamp")
        or system_data.get("TimeCreated", {}).get("SystemTime")
        or event_data.get("UtcTime")
    )

    hostname = record.get("Computer") or record.get("hostname") or system_data.get("Computer", "")

    event_id_raw = record.get("EventID") or system_data.get("EventID") or record.get("event_id")
    event_type = str(event_id_raw) if event_id_raw else ""

    executable_path = event_data.get("Image", "") or event_data.get("OriginalFileName", "")
    process_name = executable_path
    # Extract just the process name from path
    if process_name and ("\\" in process_name or "/" in process_name):
        process_name = process_name.rsplit("\\", 1)[-1].rsplit("/", 1)[-1]

    process_id = None
    pid_raw = event_data.get("ProcessId") or event_data.get("process_id")
    if pid_raw is not None:
        try:
            process_id = int(pid_raw)
        except (ValueError, TypeError):
            pass

    process_guid = str(event_data.get("ProcessGuid", "") or "")
    parent_process_id = None
    ppid_raw = event_data.get("ParentProcessId") or event_data.get("parent_process_id")
    if ppid_raw is not None:
        try:
            parent_process_id = int(ppid_raw)
        except (ValueError, TypeError):
            pass

    source_event_id = str(system_data.get("EventRecordID") or record.get("EventRecordID") or "")
    parent_process = event_data.get("ParentImage", "")
    if parent_process and ("\\" in parent_process or "/" in parent_process):
        parent_process = parent_process.rsplit("\\", 1)[-1].rsplit("/", 1)[-1]

    command_line = event_data.get("CommandLine", "") or event_data.get("command_line", "")
    user = event_data.get("User", "") or event_data.get("user", "")

    return NormalizedEvent(
        source=TelemetrySource.SYSMON,
        platform="windows",
        timestamp=timestamp,
        hostname=hostname,
        source_event_id=source_event_id,
        event_type=event_type,
        process_name=process_name,
        process_id=process_id,
        parent_process_id=parent_process_id,
        process_guid=process_guid,
        parent_process=parent_process,
        executable_path=executable_path,
        command_line=command_line,
        user=user,
        raw_data=record,
    )


def ingest_sysmon(file_path: Path, run_id: str = "") -> list[NormalizedEvent]:
    """Ingest Sysmon events from a JSON/JSONL file."""
    events: list[NormalizedEvent] = []
    errors: list[str] = []

    if not file_path.exists():
        raise TelemetryError(f"File not found: {file_path}")

    content = file_path.read_text(encoding="utf-8-sig")

    # Try as JSONL first (one JSON object per line)
    lines = [line.strip() for line in content.splitlines() if line.strip()]
    parsed_as_jsonl = False

    if len(lines) > 1 or (len(lines) == 1 and not content.strip().startswith("[")):
        for i, line in enumerate(lines, 1):
            try:
                record = json.loads(line)
                if isinstance(record, dict):
                    event = _extract_sysmon_event(record)
                    event.run_id = run_id
                    events.append(event)
                    parsed_as_jsonl = True
            except json.JSONDecodeError as e:
                errors.append(f"Line {i}: {e}")

    # Try as JSON array if JSONL didn't work
    if not parsed_as_jsonl and not events:
        try:
            data = json.loads(content)
            if isinstance(data, list):
                for record in data:
                    if isinstance(record, dict):
                        event = _extract_sysmon_event(record)
                        event.run_id = run_id
                        events.append(event)
            elif isinstance(data, dict):
                event = _extract_sysmon_event(data)
                event.run_id = run_id
                events.append(event)
        except json.JSONDecodeError as e:
            errors.append(f"JSON parse error: {e}")

    if not events and errors:
        raise TelemetryError(f"Failed to parse any events from {file_path}: {'; '.join(errors)}")

    logger.info("Ingested %d Sysmon events from %s", len(events), file_path)
    return events


# --- Wazuh Ingestion ---


def _extract_wazuh_event(record: dict[str, Any]) -> NormalizedEvent:
    """Extract a normalized event from a Wazuh alert JSON record."""
    # Wazuh alert structure varies; support common formats
    timestamp = parse_timestamp(
        record.get("timestamp")
        or record.get("@timestamp")
        or record.get("alert", {}).get("timestamp")
    )

    # Agent/hostname
    agent = record.get("agent", {})
    if not isinstance(agent, dict):
        agent = {}
    agent_id = str(agent.get("id", ""))
    hostname = (
        agent.get("name", "")
        or record.get("hostname", "")
        or record.get("manager", {}).get("name", "")
    )

    # Rule information
    rule = record.get("rule", {})
    rule_id = str(rule.get("id", ""))
    rule_description = rule.get("description", "")
    rule_level = None
    if "level" in rule:
        try:
            rule_level = int(rule["level"])
        except (ValueError, TypeError):
            pass

    # ATT&CK mapping from Wazuh
    attack_tactic = ""
    attack_technique = ""
    mitre = rule.get("mitre", {})
    if isinstance(mitre, dict):
        tactics = mitre.get("tactic", [])
        techniques = mitre.get("id", []) or mitre.get("technique", [])
        if tactics:
            attack_tactic = tactics[0] if isinstance(tactics, list) else str(tactics)
        if techniques:
            attack_technique = techniques[0] if isinstance(techniques, list) else str(techniques)

    # Process data from syscheck or data fields
    data = record.get("data", {})
    if isinstance(data, str):
        data = {}

    process_name = data.get("win", {}).get("eventdata", {}).get("image", "")
    if not process_name:
        process_name = data.get("srcip", "") or data.get("program_name", "")

    command_line = data.get("win", {}).get("eventdata", {}).get("commandLine", "")
    if not command_line:
        command_line = data.get("command", "")

    process_id = None
    pid_raw = data.get("win", {}).get("eventdata", {}).get("processId")
    if pid_raw is not None:
        try:
            process_id = int(pid_raw)
        except (ValueError, TypeError):
            pass

    parent_process = data.get("win", {}).get("eventdata", {}).get("parentImage", "")

    user = data.get("win", {}).get("eventdata", {}).get("user", "")
    if not user:
        user = data.get("dstuser", "") or data.get("srcuser", "")

    event_type = rule_id  # Use rule ID as event type for Wazuh

    return NormalizedEvent(
        source=TelemetrySource.WAZUH,
        timestamp=timestamp,
        hostname=hostname,
        agent_id=agent_id,
        event_type=event_type,
        process_name=process_name,
        process_id=process_id,
        parent_process=parent_process,
        command_line=command_line,
        user=user,
        rule_id=rule_id,
        rule_description=rule_description,
        rule_level=rule_level,
        attack_tactic=attack_tactic,
        attack_technique=attack_technique,
        raw_data=record,
    )


def ingest_wazuh(file_path: Path, run_id: str = "") -> list[NormalizedEvent]:
    """Ingest Wazuh alerts from a JSON/JSONL file."""
    events: list[NormalizedEvent] = []
    errors: list[str] = []

    if not file_path.exists():
        raise TelemetryError(f"File not found: {file_path}")

    content = file_path.read_text(encoding="utf-8-sig")

    # Try JSONL first
    lines = [line.strip() for line in content.splitlines() if line.strip()]
    parsed_as_jsonl = False

    if len(lines) > 1 or (len(lines) == 1 and not content.strip().startswith("[")):
        for i, line in enumerate(lines, 1):
            try:
                record = json.loads(line)
                if isinstance(record, dict):
                    event = _extract_wazuh_event(record)
                    event.run_id = run_id
                    events.append(event)
                    parsed_as_jsonl = True
            except json.JSONDecodeError as e:
                errors.append(f"Line {i}: {e}")

    # Try as JSON array
    if not parsed_as_jsonl and not events:
        try:
            data = json.loads(content)
            if isinstance(data, list):
                for record in data:
                    if isinstance(record, dict):
                        event = _extract_wazuh_event(record)
                        event.run_id = run_id
                        events.append(event)
            elif isinstance(data, dict):
                # Could be a wrapper with a "hits" or "alerts" key
                alerts = data.get("hits", {}).get("hits", []) or data.get("alerts", [data])
                for record in alerts:
                    if isinstance(record, dict):
                        source = record.get("_source", record)
                        event = _extract_wazuh_event(source)
                        event.run_id = run_id
                        events.append(event)
        except json.JSONDecodeError as e:
            errors.append(f"JSON parse error: {e}")

    if not events and errors:
        raise TelemetryError(f"Failed to parse any events from {file_path}: {'; '.join(errors)}")

    logger.info("Ingested %d Wazuh events from %s", len(events), file_path)
    return events


from sentinelforge.telemetry.linux.auditd import (  # noqa: E402
    ingest_auditd,
    ingest_auditd_with_report,
)

__all__ = [
    "TelemetryError",
    "ingest_auditd",
    "ingest_auditd_with_report",
    "ingest_sysmon",
    "ingest_wazuh",
    "parse_timestamp",
]
