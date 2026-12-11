"""Low-level parsers for standard Linux auditd log records."""

from __future__ import annotations

import re
from datetime import UTC, datetime

from sentinelforge.telemetry.linux.models import AuditdRecord

# Example formats:
# type=SYSCALL msg=audit(1733600001.123:456): arch=c000003e syscall=59 ...
# node=linux-lab type=EXECVE msg=audit(1733600001.123:456): argc=2 a0="uname" a1="-a"
_HEADER_RE = re.compile(
    r"^(?:node=(?P<node>\S+)\s+)?type=(?P<rtype>[A-Z0-9_]+)\s+"
    r"msg=audit\((?P<epoch>\d+(?:\.\d+)?):(?P<serial>\d+)\):\s*(?P<body>.*)$"
)
_KV_RE = re.compile(r'([A-Za-z0-9_.-]+)=("(?:\\.|[^"])*"|\S+)')


def decode_auditd_hex(value: str) -> str:
    """
    Decode hex-encoded auditd strings (e.g. PROCTITLE or hex-encoded EXECVE args).
    Returns the original string if it is not valid even-length hex.
    """
    if not value or len(value) % 2 != 0:
        return value
    if not re.fullmatch(r"[0-9a-fA-F]+", value):
        return value
    try:
        raw_bytes = bytes.fromhex(value)
        # PROCTITLE replaces spaces/argument separators with NUL bytes
        decoded = raw_bytes.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
        return decoded
    except ValueError:
        return value


def parse_auditd_epoch(epoch_str: str) -> datetime | None:
    """Convert an auditd Unix epoch timestamp string (e.g. '1733600001.123') to UTC datetime."""
    try:
        epoch = float(epoch_str)
        return datetime.fromtimestamp(epoch, tz=UTC)
    except (ValueError, OverflowError, OSError):
        return None


def parse_auditd_kv(body: str) -> dict[str, str]:
    """Parse key=value pairs from an auditd record body without fabricating missing values."""
    fields: dict[str, str] = {}
    for match in _KV_RE.finditer(body):
        key = match.group(1)
        val = match.group(2)
        if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
            val = val[1:-1]
        fields[key] = val
    return fields


def parse_auditd_line(line: str, line_number: int = 1) -> AuditdRecord:
    """Parse a single auditd log line into an AuditdRecord, raising ValueError if malformed."""
    stripped = line.strip()
    match = _HEADER_RE.match(stripped)
    if not match:
        raise ValueError(
            "Line does not match standard auditd 'type=... msg=audit(ts:id): ...' format"
        )

    epoch_str = match.group("epoch")
    serial = match.group("serial")
    timestamp = parse_auditd_epoch(epoch_str)
    if timestamp is None:
        raise ValueError(f"Invalid auditd epoch timestamp: {epoch_str}")

    fields = parse_auditd_kv(match.group("body"))
    return AuditdRecord(
        line_number=line_number,
        record_type=match.group("rtype"),
        audit_id=f"{epoch_str}:{serial}",
        timestamp=timestamp,
        node=match.group("node") or "",
        fields=fields,
        raw_line=stripped,
    )
