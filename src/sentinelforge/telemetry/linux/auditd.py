"""File-based Linux auditd telemetry ingestion and record correlation."""

from __future__ import annotations

import logging
from pathlib import Path

from sentinelforge.models import NormalizedEvent, TelemetrySource
from sentinelforge.telemetry.linux.models import (
    AuditdEventGroup,
    AuditdParseError,
    AuditdRecord,
)
from sentinelforge.telemetry.linux.parsers import (
    decode_auditd_hex,
    parse_auditd_line,
)

logger = logging.getLogger(__name__)


def _safe_int(value: str | None) -> int | None:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (ValueError, TypeError):
        return None


def _extract_execve_command(fields: dict[str, str]) -> str:
    """Reconstruct command line from EXECVE a0, a1, ... fields."""
    args: list[tuple[int, str]] = []
    for k, v in fields.items():
        if k.startswith("a") and k[1:].isdigit():
            idx = int(k[1:])
            # Hex-encoded args in auditd are unquoted hex strings (e.g. a1=2D61)
            arg_val = (
                decode_auditd_hex(v)
                if (
                    len(v) >= 4
                    and not v.startswith("/")
                    and all(c in "0123456789abcdefABCDEF" for c in v)
                )
                else v
            )
            args.append((idx, arg_val))
    if not args:
        return ""
    args.sort(key=lambda item: item[0])
    return " ".join(val for _, val in args if val)


def _group_records(records: list[AuditdRecord]) -> list[AuditdEventGroup]:
    """Group related auditd records sharing the same node and audit(epoch:serial) ID."""
    grouped: dict[tuple[str, str], AuditdEventGroup] = {}

    for rec in records:
        group_key = (rec.node, rec.audit_id)
        grp = grouped.get(group_key)
        if grp is None:
            grp = AuditdEventGroup(
                audit_id=rec.audit_id,
                timestamp=rec.timestamp,
                node=rec.node,
            )
            grouped[group_key] = grp

        if not grp.node and rec.node:
            grp.node = rec.node
        if grp.timestamp is None and rec.timestamp is not None:
            grp.timestamp = rec.timestamp

        grp.record_types.append(rec.record_type)
        grp.records.append({"type": rec.record_type, "fields": rec.fields})
        grp.raw_lines.append(rec.raw_line)

        f = rec.fields
        if rec.record_type == "SYSCALL":
            if grp.pid is None:
                grp.pid = _safe_int(f.get("pid"))
            if grp.ppid is None:
                grp.ppid = _safe_int(f.get("ppid"))
            grp.uid = grp.uid or f.get("uid", "")
            grp.auid = grp.auid or f.get("auid", "")
            grp.euid = grp.euid or f.get("euid", "")
            grp.comm = grp.comm or f.get("comm", "")
            grp.exe = grp.exe or f.get("exe", "")
            grp.syscall = grp.syscall or f.get("syscall", "")
            grp.key = grp.key or f.get("key", "")
        elif rec.record_type == "EXECVE":
            cmdline = _extract_execve_command(f)
            if cmdline:
                grp.command_line = cmdline
        elif rec.record_type == "PROCTITLE":
            if not grp.command_line and f.get("proctitle"):
                grp.command_line = decode_auditd_hex(f["proctitle"])
        elif rec.record_type == "CWD":
            grp.cwd = grp.cwd or f.get("cwd", "")
        elif rec.record_type in (
            "USER_CMD",
            "USER_AUTH",
            "USER_LOGIN",
            "USER_START",
            "CRED_ACQ",
        ):
            if grp.pid is None:
                grp.pid = _safe_int(f.get("pid"))
            grp.uid = grp.uid or f.get("uid", "")
            grp.auid = grp.auid or f.get("auid", "")
            grp.acct = grp.acct or f.get("acct", "")
            grp.exe = grp.exe or f.get("exe", "")
            if not grp.command_line and f.get("cmd"):
                grp.command_line = decode_auditd_hex(f["cmd"])
        elif rec.record_type == "PATH":
            # Keep the first NORMAL path as an executable hint. It is only applied
            # below when the group is a process event (contains SYSCALL) and no
            # authoritative SYSCALL exe was present, so file events are not
            # misclassified as process executions.
            if not grp.path_executable and f.get("nametype") == "NORMAL" and f.get("name"):
                grp.path_executable = f["name"]

    for grp in grouped.values():
        if not grp.exe and grp.path_executable and "SYSCALL" in grp.record_types:
            grp.exe = grp.path_executable

    return list(grouped.values())


def _group_to_normalized_event(
    grp: AuditdEventGroup,
    run_id: str = "",
    default_hostname: str = "",
) -> NormalizedEvent:
    """Convert an AuditdEventGroup into a canonical NormalizedEvent without fabricating values."""
    executable_path = grp.exe
    process_name = ""
    if executable_path:
        process_name = executable_path.rsplit("/", 1)[-1]
    elif grp.comm:
        process_name = grp.comm

    # Preserve authentic user context without inventing usernames from numeric UIDs
    user = ""
    if grp.acct:
        user = grp.acct
    elif grp.uid:
        user = f"uid:{grp.uid}"
    elif grp.auid:
        user = f"auid:{grp.auid}"

    event_type = grp.record_types[0] if grp.record_types else "AUDITD"
    if "SYSCALL" in grp.record_types and grp.syscall:
        event_type = f"SYSCALL:{grp.syscall}"

    return NormalizedEvent(
        source=TelemetrySource.AUDITD,
        platform="linux",
        timestamp=grp.timestamp,
        hostname=(grp.node or default_hostname).lower() if (grp.node or default_hostname) else "",
        source_event_id=grp.audit_id,
        event_type=event_type,
        process_name=process_name.lower() if process_name else "",
        process_id=grp.pid,
        parent_process_id=grp.ppid,
        executable_path=executable_path,
        command_line=grp.command_line.lower() if grp.command_line else "",
        user=user,
        rule_id=grp.key,
        raw_data={
            "audit_id": grp.audit_id,
            "record_types": grp.record_types,
            "syscall": grp.syscall,
            "cwd": grp.cwd,
            "uid": grp.uid,
            "auid": grp.auid,
            "euid": grp.euid,
            "key": grp.key,
            "records": grp.records,
            "raw_lines": grp.raw_lines,
        },
        run_id=run_id,
    )


def ingest_auditd_with_report(
    file_path: Path,
    run_id: str = "",
    hostname: str = "",
) -> tuple[list[NormalizedEvent], list[AuditdParseError]]:
    """
    Ingest standard Linux auditd logs from a file.

    Returns (normalized_events, parse_errors). Raises TelemetryError if the file
    does not exist or if no valid auditd records could be parsed when errors occurred.
    """
    from sentinelforge.telemetry import TelemetryError

    if not file_path.exists():
        raise TelemetryError(f"File not found: {file_path}")

    content = file_path.read_text(encoding="utf-8-sig", errors="replace")
    records: list[AuditdRecord] = []
    parse_errors: list[AuditdParseError] = []

    for line_no, line in enumerate(content.splitlines(), 1):
        if not line.strip():
            continue
        try:
            records.append(parse_auditd_line(line, line_number=line_no))
        except ValueError as exc:
            parse_errors.append(
                AuditdParseError(
                    line_number=line_no,
                    reason=str(exc),
                    raw_line=line.strip()[:200],
                )
            )
            logger.warning("Malformed auditd record at %s:%d: %s", file_path, line_no, exc)

    if not records and parse_errors:
        summary = "; ".join(f"Line {e.line_number}: {e.reason}" for e in parse_errors[:5])
        raise TelemetryError(f"Failed to parse any auditd records from {file_path}: {summary}")

    groups = _group_records(records)
    events = [
        _group_to_normalized_event(grp, run_id=run_id, default_hostname=hostname) for grp in groups
    ]
    logger.info(
        "Ingested %d auditd event(s) from %d record(s) in %s (%d parse error(s))",
        len(events),
        len(records),
        file_path,
        len(parse_errors),
    )
    return events, parse_errors


def ingest_auditd(
    file_path: Path,
    run_id: str = "",
    hostname: str = "",
) -> list[NormalizedEvent]:
    """Ingest Linux auditd logs from file into NormalizedEvent objects."""
    events, _ = ingest_auditd_with_report(file_path, run_id=run_id, hostname=hostname)
    return events
