"""Linux telemetry ingestion adapters (auditd)."""

from sentinelforge.telemetry.linux.auditd import (
    ingest_auditd,
    ingest_auditd_with_report,
)
from sentinelforge.telemetry.linux.models import (
    AuditdEventGroup,
    AuditdParseError,
    AuditdRecord,
)
from sentinelforge.telemetry.linux.parsers import (
    decode_auditd_hex,
    parse_auditd_epoch,
    parse_auditd_kv,
    parse_auditd_line,
)

__all__ = [
    "AuditdEventGroup",
    "AuditdParseError",
    "AuditdRecord",
    "decode_auditd_hex",
    "ingest_auditd",
    "ingest_auditd_with_report",
    "parse_auditd_epoch",
    "parse_auditd_kv",
    "parse_auditd_line",
]
