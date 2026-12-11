"""Structured models for Linux auditd telemetry records."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class AuditdRecord(BaseModel):
    """Single parsed auditd log line."""

    line_number: int
    record_type: str
    audit_id: str
    timestamp: datetime | None = None
    node: str = ""
    fields: dict[str, str] = Field(default_factory=dict)
    raw_line: str = ""


class AuditdParseError(BaseModel):
    """Structured error emitted when an auditd line cannot be parsed."""

    line_number: int
    reason: str
    raw_line: str = ""


class AuditdEventGroup(BaseModel):
    """Grouped auditd records sharing a single audit(epoch.ms:serial) event ID."""

    audit_id: str
    timestamp: datetime | None = None
    node: str = ""
    record_types: list[str] = Field(default_factory=list)
    pid: int | None = None
    ppid: int | None = None
    uid: str = ""
    auid: str = ""
    euid: str = ""
    acct: str = ""
    comm: str = ""
    exe: str = ""
    command_line: str = ""
    syscall: str = ""
    key: str = ""
    cwd: str = ""
    path_executable: str = ""
    records: list[dict[str, Any]] = Field(default_factory=list)
    raw_lines: list[str] = Field(default_factory=list)
