"""Detection validation services."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from sentinelforge.models import (
    AppConfig,
    MonitoringHealth,
    SimulationRun,
    ValidationResult,
)
from sentinelforge.runtime import build_wazuh_adapter
from sentinelforge.services.errors import ServiceError
from sentinelforge.storage import Database


@dataclass
class ValidationOutcome:
    """Validated run with the resulting classification."""

    run: SimulationRun
    result: ValidationResult
    health_source: str
    health_notes: str


def validate_run(
    config: AppConfig,
    db: Database,
    run_id: str,
    *,
    monitoring_health: str = "unknown",
    use_wazuh: bool = False,
    agent_id: str | None = None,
    clock_skew: float | None = None,
    adapter=None,
) -> ValidationOutcome:
    """Correlate a run's stored telemetry and produce a validation result."""
    from sentinelforge.detection import correlate_events
    from sentinelforge.scenarios import get_scenario_by_id

    health_map = {
        "healthy": MonitoringHealth.HEALTHY,
        "unhealthy": MonitoringHealth.UNHEALTHY,
        "unknown": MonitoringHealth.UNKNOWN,
    }
    health = health_map.get(monitoring_health.lower(), MonitoringHealth.UNKNOWN)
    monitoring_detail = health.value
    health_source = "manual"
    health_notes = ""

    sim_run = db.get_run(run_id)
    if not sim_run:
        raise ServiceError(f"Run not found: {run_id}")

    actual_run_id = sim_run.run_id

    if use_wazuh:
        if adapter is None:
            adapter = build_wazuh_adapter(config)
        assessment = adapter.check_monitoring_health(
            agent_id=agent_id or sim_run.agent_id or None,
            hostname=sim_run.hostname or None,
        )
        health = assessment.overall_health
        monitoring_detail = assessment.status.value
        health_source = "wazuh"
        health_notes = assessment.detail

    scenario = get_scenario_by_id(Path(config.scenarios_dir), sim_run.scenario_id)
    if not scenario:
        raise ServiceError(f"Scenario not found: {sim_run.scenario_id}")

    events = db.get_events_for_run(actual_run_id)
    result = correlate_events(
        run=sim_run,
        scenario=scenario,
        events=events,
        monitoring_health=health,
        detection_window_seconds=config.detection_window_seconds,
        grace_period_seconds=config.grace_period_seconds,
        clock_skew_seconds=clock_skew if clock_skew is not None else config.clock_skew_seconds,
        agent_id=agent_id or sim_run.agent_id,
        monitoring_detail=monitoring_detail,
    )

    db.save_result(result)
    db.save_monitoring_health(actual_run_id, health, source=health_source, notes=health_notes)
    return ValidationOutcome(
        run=sim_run,
        result=result,
        health_source=health_source,
        health_notes=health_notes,
    )
