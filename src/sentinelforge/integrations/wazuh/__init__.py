"""Wazuh SIEM integration adapter."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

import requests

from sentinelforge.integrations.base import MonitoringAssessment, SiemAdapter
from sentinelforge.integrations.wazuh.agents import WazuhAgentMonitor
from sentinelforge.integrations.wazuh.alerts import (
    WazuhAlertCollector,
    deduplicate_events,
    normalize_wazuh_alert,
)
from sentinelforge.integrations.wazuh.authentication import WazuhAuthenticator
from sentinelforge.integrations.wazuh.client import WazuhHTTPClient
from sentinelforge.integrations.wazuh.exceptions import (
    WazuhAPIError,
    WazuhAuthenticationError,
    WazuhConfigError,
    WazuhConnectionError,
    WazuhError,
    WazuhTimeoutError,
    WazuhTLSError,
)
from sentinelforge.integrations.wazuh.models import (
    WazuhAgent,
    WazuhAlertQuery,
    WazuhConnectionTestResult,
    WazuhManagerInfo,
    WazuhManagerStatus,
)
from sentinelforge.models import NormalizedEvent, WazuhConfig


class WazuhAdapter(SiemAdapter):
    """Concrete SiemAdapter backed by Wazuh Manager API and Wazuh Indexer API."""

    def __init__(
        self,
        config: WazuhConfig,
        session: requests.Session | None = None,
    ):
        self.config = config
        self.client = WazuhHTTPClient(config, session=session)
        self.agent_monitor = WazuhAgentMonitor(self.client)
        self.alert_collector = WazuhAlertCollector(config, session=session)

    def test_connection(self) -> dict[str, Any]:
        """Run layered Wazuh Manager API diagnostics and return serialized summary."""
        return self.client.test_connection().model_dump(mode="json")

    def test_connection_result(self) -> WazuhConnectionTestResult:
        """Run layered Wazuh Manager API diagnostics and return typed result."""
        return self.client.test_connection()

    def check_monitoring_health(
        self,
        agent_id: str | None = None,
        hostname: str | None = None,
    ) -> MonitoringAssessment:
        """Assess Wazuh Manager and target agent health."""
        return self.agent_monitor.assess_health(agent_id=agent_id, hostname=hostname)

    def list_agents(
        self,
        status: str | None = None,
        search: str | None = None,
        limit: int = 500,
    ) -> list[WazuhAgent]:
        """List registered Wazuh agents."""
        return self.agent_monitor.list_agents(status=status, search=search, limit=limit)

    def collect_alerts(
        self,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        agent_id: str | None = None,
        hostname: str | None = None,
        rule_ids: list[str] | None = None,
        min_level: int | None = None,
        limit: int = 500,
        run_id: str = "",
        alerts_file: Path | None = None,
    ) -> list[NormalizedEvent]:
        """Collect alerts from exported file (if supplied) or live Wazuh Indexer."""
        query = WazuhAlertQuery(
            start_time=start_time,
            end_time=end_time,
            agent_id=agent_id,
            agent_name=hostname,
            rule_ids=rule_ids or [],
            min_level=min_level,
            limit=limit,
        )
        if alerts_file is not None:
            return self.alert_collector.collect_from_file(alerts_file, query=query, run_id=run_id)
        return self.alert_collector.collect_from_indexer(query, run_id=run_id)


__all__ = [
    "WazuhAPIError",
    "WazuhAdapter",
    "WazuhAgent",
    "WazuhAgentMonitor",
    "WazuhAlertCollector",
    "WazuhAlertQuery",
    "WazuhAuthenticationError",
    "WazuhAuthenticator",
    "WazuhConfigError",
    "WazuhConnectionError",
    "WazuhConnectionTestResult",
    "WazuhError",
    "WazuhHTTPClient",
    "WazuhManagerInfo",
    "WazuhManagerStatus",
    "WazuhTLSError",
    "WazuhTimeoutError",
    "deduplicate_events",
    "normalize_wazuh_alert",
]
