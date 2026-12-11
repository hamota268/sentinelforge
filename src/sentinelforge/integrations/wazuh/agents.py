"""Wazuh agent querying and monitoring health assessment."""

from __future__ import annotations

import logging
from typing import Any

from sentinelforge.integrations.base import MonitoringAssessment, MonitoringStatus
from sentinelforge.integrations.wazuh.client import WazuhHTTPClient
from sentinelforge.integrations.wazuh.exceptions import (
    WazuhAuthenticationError,
    WazuhConfigError,
    WazuhConnectionError,
    WazuhError,
)
from sentinelforge.integrations.wazuh.models import WazuhAgent
from sentinelforge.models import MonitoringHealth
from sentinelforge.telemetry import parse_timestamp

logger = logging.getLogger(__name__)


def _parse_agent(raw: dict[str, Any]) -> WazuhAgent:
    os_info = raw.get("os") if isinstance(raw.get("os"), dict) else {}
    groups = raw.get("group", [])
    if isinstance(groups, str):
        groups = [groups]
    elif not isinstance(groups, list):
        groups = []

    return WazuhAgent(
        id=str(raw.get("id", "")),
        name=str(raw.get("name", "")),
        ip=str(raw.get("ip", "")),
        status=str(raw.get("status", "unknown")).lower(),
        os_name=str(os_info.get("name", "")),
        os_platform=str(os_info.get("platform", "")),
        os_version=str(os_info.get("version", "")),
        version=str(raw.get("version", "")),
        last_keep_alive=parse_timestamp(raw.get("lastKeepAlive")),
        node_name=str(raw.get("node_name", "")),
        group=[str(g) for g in groups],
        raw=raw,
    )


class WazuhAgentMonitor:
    """Monitors Wazuh manager and agent connectivity states."""

    def __init__(self, client: WazuhHTTPClient):
        self.client = client

    def list_agents(
        self,
        status: str | None = None,
        search: str | None = None,
        limit: int = 500,
    ) -> list[WazuhAgent]:
        """List agents via paginated GET /agents."""
        params: dict[str, Any] = {}
        if status:
            params["status"] = status.lower()
        if search:
            params["search"] = search

        raw_items = self.client.paginate("/agents", params=params, max_items=limit)
        return [_parse_agent(item) for item in raw_items]

    def get_agent(
        self,
        agent_id: str | None = None,
        hostname: str | None = None,
    ) -> WazuhAgent | None:
        """Look up a specific Wazuh agent by ID or hostname (case-insensitive)."""
        if agent_id:
            agents = self.client.paginate(
                "/agents",
                params={"agents_list": agent_id},
                max_items=10,
            )
            if agents:
                return _parse_agent(agents[0])
            return None

        if hostname:
            target = hostname.strip().lower()
            # Wazuh supports 'q' filtering or listing; fetch with search then exact-match
            candidates = self.list_agents(search=hostname.strip(), limit=200)
            for agent in candidates:
                if agent.name.lower() == target:
                    return agent
            # Fallback full scan if search did not match partial/case differences
            for agent in self.list_agents(limit=1000):
                if agent.name.lower() == target:
                    return agent

        return None

    def assess_health(
        self,
        agent_id: str | None = None,
        hostname: str | None = None,
    ) -> MonitoringAssessment:
        """
        Evaluate SIEM manager, API, and optional target agent health.

        Monitoring failures always map to UNHEALTHY or UNKNOWN so they never
        silently produce a NOT_DETECTED classification.
        """
        try:
            manager_info = self.client.get_manager_info()
            manager_status = self.client.get_manager_status()
        except WazuhAuthenticationError as exc:
            return MonitoringAssessment(
                status=MonitoringStatus.AUTHENTICATION_FAILED,
                overall_health=MonitoringHealth.UNHEALTHY,
                manager_reachable=True,
                api_healthy=False,
                detail=str(exc),
            )
        except (WazuhConnectionError, WazuhConfigError) as exc:
            return MonitoringAssessment(
                status=MonitoringStatus.MANAGER_UNAVAILABLE,
                overall_health=MonitoringHealth.UNHEALTHY,
                manager_reachable=False,
                api_healthy=False,
                detail=str(exc),
            )
        except WazuhError as exc:
            return MonitoringAssessment(
                status=MonitoringStatus.API_UNHEALTHY,
                overall_health=MonitoringHealth.UNHEALTHY,
                manager_reachable=True,
                api_healthy=False,
                detail=str(exc),
            )

        if not manager_status.is_healthy:
            return MonitoringAssessment(
                status=MonitoringStatus.API_UNHEALTHY,
                overall_health=MonitoringHealth.UNHEALTHY,
                manager_reachable=True,
                api_healthy=False,
                detail=(
                    "Wazuh manager API reachable, but critical daemon(s) are not running: "
                    + (", ".join(manager_status.unhealthy_daemons) or "unknown")
                ),
                metadata={"manager_version": manager_info.version},
            )

        # If no specific agent was requested, check manager + agent fleet visibility
        if not agent_id and not hostname:
            return MonitoringAssessment(
                status=MonitoringStatus.MANAGER_REACHABLE,
                overall_health=MonitoringHealth.HEALTHY,
                manager_reachable=True,
                api_healthy=True,
                detail=f"Wazuh manager {manager_info.version or 'API'} is reachable and healthy.",
                metadata={"manager_version": manager_info.version},
            )

        try:
            agent = self.get_agent(agent_id=agent_id, hostname=hostname)
        except WazuhError as exc:
            return MonitoringAssessment(
                status=MonitoringStatus.AGENT_STATUS_UNKNOWN,
                overall_health=MonitoringHealth.UNKNOWN,
                manager_reachable=True,
                api_healthy=True,
                agent_id=agent_id or "",
                agent_name=hostname or "",
                detail=f"Manager healthy, but agent status query failed: {exc}",
            )

        if agent is None:
            return MonitoringAssessment(
                status=MonitoringStatus.AGENT_STATUS_UNKNOWN,
                overall_health=MonitoringHealth.UNKNOWN,
                manager_reachable=True,
                api_healthy=True,
                agent_id=agent_id or "",
                agent_name=hostname or "",
                agent_status="unknown",
                detail=(
                    f"Wazuh manager healthy, but no matching agent found for "
                    f"{agent_id or hostname}."
                ),
            )

        if agent.status == "active":
            return MonitoringAssessment(
                status=MonitoringStatus.AGENT_ACTIVE,
                overall_health=MonitoringHealth.HEALTHY,
                manager_reachable=True,
                api_healthy=True,
                agent_id=agent.id,
                agent_name=agent.name,
                agent_status=agent.status,
                detail=f"Wazuh agent {agent.id} ({agent.name}) is active.",
                metadata={"manager_version": manager_info.version, "agent_ip": agent.ip},
            )

        if agent.status == "disconnected":
            return MonitoringAssessment(
                status=MonitoringStatus.AGENT_DISCONNECTED,
                overall_health=MonitoringHealth.UNHEALTHY,
                manager_reachable=True,
                api_healthy=True,
                agent_id=agent.id,
                agent_name=agent.name,
                agent_status=agent.status,
                detail=f"Wazuh agent {agent.id} ({agent.name}) is disconnected.",
            )

        if agent.status == "never_connected":
            return MonitoringAssessment(
                status=MonitoringStatus.AGENT_NEVER_CONNECTED,
                overall_health=MonitoringHealth.UNHEALTHY,
                manager_reachable=True,
                api_healthy=True,
                agent_id=agent.id,
                agent_name=agent.name,
                agent_status=agent.status,
                detail=f"Wazuh agent {agent.id} ({agent.name}) has never connected.",
            )

        return MonitoringAssessment(
            status=MonitoringStatus.AGENT_STATUS_UNKNOWN,
            overall_health=MonitoringHealth.UNKNOWN,
            manager_reachable=True,
            api_healthy=True,
            agent_id=agent.id,
            agent_name=agent.name,
            agent_status=agent.status,
            detail=f"Wazuh agent {agent.id} ({agent.name}) has status '{agent.status}'.",
        )
