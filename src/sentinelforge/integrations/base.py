"""Base abstractions for SIEM and monitoring integrations."""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import UTC, datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field

from sentinelforge.models import MonitoringHealth, NormalizedEvent


class MonitoringStatus(str, Enum):
    """Granular SIEM and endpoint agent health states."""

    MANAGER_REACHABLE = "manager_reachable"
    MANAGER_UNAVAILABLE = "manager_unavailable"
    AUTHENTICATION_FAILED = "authentication_failed"
    API_UNHEALTHY = "api_unhealthy"
    AGENT_ACTIVE = "agent_active"
    AGENT_DISCONNECTED = "agent_disconnected"
    AGENT_NEVER_CONNECTED = "agent_never_connected"
    AGENT_STATUS_UNKNOWN = "agent_status_unknown"


class MonitoringAssessment(BaseModel):
    """Result of evaluating SIEM manager and/or agent monitoring health."""

    status: MonitoringStatus
    overall_health: MonitoringHealth
    manager_reachable: bool = False
    api_healthy: bool = False
    agent_id: str = ""
    agent_name: str = ""
    agent_status: str = ""
    detail: str = ""
    checked_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    metadata: dict[str, Any] = Field(default_factory=dict)


class SiemAdapter(ABC):
    """Abstract adapter decoupling SentinelForge core from concrete SIEM APIs."""

    @abstractmethod
    def test_connection(self) -> dict[str, Any]:
        """Verify connectivity, TLS, authentication, and API readiness."""

    @abstractmethod
    def check_monitoring_health(
        self, agent_id: str | None = None, hostname: str | None = None
    ) -> MonitoringAssessment:
        """Assess SIEM manager and optional target agent health."""

    @abstractmethod
    def collect_alerts(
        self,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        agent_id: str | None = None,
        hostname: str | None = None,
        rule_ids: list[str] | None = None,
        min_level: int | None = None,
        limit: int = 500,
    ) -> list[NormalizedEvent]:
        """Retrieve and normalize alerts matching query criteria."""
