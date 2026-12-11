"""Structured response models for Wazuh REST API and Indexer integration."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class WazuhManagerInfo(BaseModel):
    """Metadata returned by GET /manager/info."""

    name: str = ""
    version: str = ""
    type: str = ""
    ruleset_version: str = ""
    max_agents: str = ""
    path: str = ""
    tz_name: str = ""
    tz_offset: str = ""
    raw: dict[str, Any] = Field(default_factory=dict)


class WazuhManagerStatus(BaseModel):
    """Daemon health returned by GET /manager/status."""

    daemons: dict[str, str] = Field(default_factory=dict)
    is_healthy: bool = False
    unhealthy_daemons: list[str] = Field(default_factory=list)


class WazuhAgent(BaseModel):
    """Agent record returned by GET /agents."""

    id: str
    name: str = ""
    ip: str = ""
    status: str = "unknown"
    os_name: str = ""
    os_platform: str = ""
    os_version: str = ""
    version: str = ""
    last_keep_alive: datetime | None = None
    node_name: str = ""
    group: list[str] = Field(default_factory=list)
    raw: dict[str, Any] = Field(default_factory=dict)


class WazuhConnectionTestResult(BaseModel):
    """Detailed connectivity and authentication diagnostic result."""

    host: str
    port: int
    dns_resolved: bool = False
    resolved_ip: str = ""
    tcp_reachable: bool = False
    https_reachable: bool = False
    tls_verified: bool = False
    authenticated: bool = False
    api_healthy: bool = False
    manager_info: WazuhManagerInfo | None = None
    manager_status: WazuhManagerStatus | None = None
    latency_ms: float | None = None
    errors: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class WazuhAlertQuery(BaseModel):
    """Filter parameters for querying Wazuh alerts."""

    start_time: datetime | None = None
    end_time: datetime | None = None
    agent_id: str | None = None
    agent_name: str | None = None
    rule_ids: list[str] = Field(default_factory=list)
    min_level: int | None = None
    limit: int = Field(default=500, ge=1, le=10000)
    page_size: int = Field(default=200, ge=1, le=1000)
