"""Wazuh SIEM integration services."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sentinelforge.models import AppConfig, NormalizedEvent, SimulationRun
from sentinelforge.runtime import build_wazuh_adapter
from sentinelforge.services.errors import ConfigurationIncompleteError, ServiceError
from sentinelforge.storage import Database


@dataclass
class CollectedAlerts:
    """Alerts persisted for a run."""

    run: SimulationRun
    saved: int


def test_connection(config: AppConfig, adapter=None):
    """Run layered Wazuh Manager connectivity diagnostics."""
    if adapter is None:
        adapter = build_wazuh_adapter(config)
    issues = config.wazuh.validate_settings()
    if issues:
        raise ConfigurationIncompleteError(issues)
    return adapter.test_connection_result()


def monitoring_status(
    config: AppConfig,
    *,
    agent_id: str | None = None,
    hostname: str | None = None,
    adapter=None,
):
    """Assess Wazuh manager and optional agent health."""
    if not config.wazuh.is_configured:
        raise ServiceError("Wazuh is not configured. Populate WAZUH_* variables in .env.")
    if adapter is None:
        adapter = build_wazuh_adapter(config)
    return adapter.check_monitoring_health(agent_id=agent_id, hostname=hostname)


def list_agents(
    config: AppConfig,
    *,
    status: str | None = None,
    search: str | None = None,
    limit: int = 100,
    adapter=None,
):
    """List registered Wazuh agents."""
    from sentinelforge.integrations.wazuh import WazuhError

    if not config.wazuh.is_configured:
        raise ServiceError("Wazuh is not configured. Populate WAZUH_* variables in .env.")
    if adapter is None:
        adapter = build_wazuh_adapter(config)
    try:
        return adapter.list_agents(status=status, search=search, limit=limit)
    except WazuhError as exc:
        raise ServiceError(f"Failed to query Wazuh agents: {exc}") from exc


def retrieve_alerts(
    config: AppConfig,
    *,
    minutes: int = 60,
    agent_id: str | None = None,
    hostname: str | None = None,
    rule_ids: list[str] | None = None,
    min_level: int | None = None,
    limit: int = 50,
    file: str | None = None,
    adapter=None,
) -> list[NormalizedEvent]:
    """Retrieve recent Wazuh alerts from the Indexer or an exported file."""
    from sentinelforge.integrations.wazuh import WazuhError

    alerts_path = Path(file) if file else None
    if alerts_path is not None and not alerts_path.exists():
        raise ServiceError(f"File not found: {file}")

    if alerts_path is None and not config.wazuh.is_configured:
        raise ServiceError(
            "Wazuh is not configured. Set WAZUH_* in .env or pass --file <alerts.jsonl>."
        )

    if adapter is None:
        adapter = build_wazuh_adapter(config)

    end_ts = datetime.now(UTC)
    start_ts = end_ts - timedelta(minutes=minutes) if alerts_path is None else None
    try:
        return adapter.collect_alerts(
            start_time=start_ts,
            end_time=end_ts if start_ts else None,
            agent_id=agent_id,
            hostname=hostname,
            rule_ids=rule_ids or None,
            min_level=min_level,
            limit=limit,
            alerts_file=alerts_path,
        )
    except WazuhError as exc:
        raise ServiceError(f"Failed to retrieve Wazuh alerts: {exc}") from exc


def collect_alerts(
    config: AppConfig,
    db: Database,
    *,
    run_id: str,
    agent_id: str | None = None,
    rule_ids: list[str] | None = None,
    min_level: int | None = None,
    limit: int = 500,
    file: str | None = None,
    adapter=None,
) -> CollectedAlerts:
    """Collect alerts for a run window and persist them to SQLite."""
    from sentinelforge.integrations.wazuh import WazuhError
    from sentinelforge.normalization import normalize_events

    alerts_path = Path(file) if file else None
    if alerts_path is not None and not alerts_path.exists():
        raise ServiceError(f"File not found: {file}")

    if alerts_path is None and not config.wazuh.is_configured:
        raise ServiceError(
            "Wazuh is not configured. Set WAZUH_* in .env or pass --file <alerts.jsonl>."
        )

    sim_run = db.get_run(run_id)
    if not sim_run:
        raise ServiceError(f"Run not found: {run_id}")

    win_start = (
        sim_run.start_time - timedelta(seconds=config.grace_period_seconds)
        if sim_run.start_time
        else None
    )
    win_end = (
        (sim_run.end_time or sim_run.start_time)
        + timedelta(seconds=config.detection_window_seconds + config.grace_period_seconds)
        if sim_run.start_time
        else None
    )

    if adapter is None:
        adapter = build_wazuh_adapter(config)

    try:
        events = adapter.collect_alerts(
            start_time=win_start,
            end_time=win_end,
            agent_id=agent_id or sim_run.agent_id or None,
            hostname=sim_run.hostname or None,
            rule_ids=rule_ids or None,
            min_level=min_level,
            limit=limit,
            run_id=sim_run.run_id,
            alerts_file=alerts_path,
        )
    except WazuhError as exc:
        raise ServiceError(f"Alert collection failed: {exc}") from exc

    normalized = normalize_events(events)
    saved = db.save_events(normalized) if normalized else 0
    return CollectedAlerts(run=sim_run, saved=saved)
