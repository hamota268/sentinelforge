"""Automated end-to-end purple team validation workflow."""

from __future__ import annotations

import logging
import time
from datetime import timedelta
from pathlib import Path

from pydantic import BaseModel, Field

from sentinelforge.detection import correlate_events
from sentinelforge.execution import execute_dry_run, execute_simulation
from sentinelforge.integrations.base import MonitoringAssessment, SiemAdapter
from sentinelforge.models import (
    AppConfig,
    ExecutionStatus,
    MonitoringHealth,
    NormalizedEvent,
    Scenario,
    SimulationRun,
    ValidationResult,
)
from sentinelforge.normalization import normalize_events
from sentinelforge.reporting import ReportGenerator
from sentinelforge.safety import validate_execution_safety
from sentinelforge.scenarios import validate_scenario
from sentinelforge.storage import Database
from sentinelforge.telemetry import ingest_auditd, ingest_sysmon

logger = logging.getLogger(__name__)


class WorkflowOutcome(BaseModel):
    """Structured outcome of an automated validation workflow run."""

    run: SimulationRun
    result: ValidationResult
    monitoring: MonitoringAssessment | None = None
    events_saved: int = 0
    html_report_path: str = ""
    json_report_path: str = ""
    warnings: list[str] = Field(default_factory=list)


def run_validation_workflow(
    scenario: Scenario,
    config: AppConfig,
    db: Database,
    adapter: SiemAdapter | None = None,
    execute: bool = False,
    acknowledge_lab: bool = False,
    timeout: int | None = None,
    agent_id: str | None = None,
    telemetry_file: Path | None = None,
    telemetry_source: str = "sysmon",
    alerts_file: Path | None = None,
    wait_seconds: int = 0,
    monitoring_health: MonitoringHealth = MonitoringHealth.UNKNOWN,
    generate_reports: bool = True,
) -> WorkflowOutcome:
    """
    Execute the 13-step automated validation lifecycle:
      1. Select reviewed scenario
      2. Preflight schema and safety checks
      3. Verify SIEM health
      4. Enforce explicit live execution authorization
      5-6. Record start & execute simulation (or dry-run)
      7. Collect local endpoint telemetry (if provided)
      8. Retrieve Wazuh alerts (if adapter or alerts_file provided)
      9. Normalize events
      10. Correlate events and alerts
      11-12. Preserve evidence & classification in SQLite
      13. Generate HTML and JSON reports
    """
    warnings: list[str] = []

    # 2. Preflight checks
    schema_issues = validate_scenario(scenario)
    if schema_issues:
        raise ValueError("Scenario failed schema validation: " + "; ".join(schema_issues))

    if execute:
        safety_violations = validate_execution_safety(scenario, acknowledge_lab=acknowledge_lab)
        if safety_violations:
            raise ValueError("Safety preflight failed: " + "; ".join(safety_violations))

    # 3. Verify SIEM health
    monitoring: MonitoringAssessment | None = None
    effective_health = monitoring_health
    monitoring_detail = monitoring_health.value

    if adapter is not None and (config.wazuh.is_configured or alerts_file is not None):
        if config.wazuh.is_configured:
            monitoring = adapter.check_monitoring_health(agent_id=agent_id)
            effective_health = monitoring.overall_health
            monitoring_detail = monitoring.status.value
            if effective_health != MonitoringHealth.HEALTHY:
                warnings.append(f"SIEM monitoring check: {monitoring.detail}")

    # 4-6. Explicit authorization check & simulation execution
    if execute:
        sim_run = execute_simulation(
            scenario=scenario,
            acknowledge_lab=acknowledge_lab,
            timeout=timeout or config.default_timeout,
        )
    else:
        sim_run = execute_dry_run(scenario)

    if agent_id:
        sim_run.agent_id = agent_id
    if monitoring is not None:
        sim_run.wazuh_status = monitoring.status.value
        if monitoring.agent_id and not sim_run.agent_id:
            sim_run.agent_id = monitoring.agent_id

    db.save_run(sim_run)

    # Optional settle wait before querying SIEM for live runs
    if execute and sim_run.status == ExecutionStatus.SUCCESS and wait_seconds > 0:
        time.sleep(wait_seconds)

    # 7. Collect local endpoint telemetry (optional file)
    collected_events: list[NormalizedEvent] = []
    if telemetry_file is not None:
        if telemetry_source.lower() == "auditd":
            collected_events.extend(
                ingest_auditd(telemetry_file, run_id=sim_run.run_id, hostname=sim_run.hostname)
            )
        else:
            collected_events.extend(ingest_sysmon(telemetry_file, run_id=sim_run.run_id))

    # 8. Retrieve Wazuh alerts (optional file or live Indexer query)
    if sim_run.status == ExecutionStatus.SUCCESS and sim_run.start_time is not None:
        win_start = sim_run.start_time - timedelta(seconds=config.grace_period_seconds)
        win_end = (sim_run.end_time or sim_run.start_time) + timedelta(
            seconds=config.detection_window_seconds + config.grace_period_seconds
        )
        if alerts_file is not None and adapter is not None:
            collected_events.extend(
                adapter.collect_alerts(
                    start_time=win_start,
                    end_time=win_end,
                    agent_id=sim_run.agent_id or None,
                    hostname=sim_run.hostname or None,
                    limit=500,
                    run_id=sim_run.run_id,
                    alerts_file=alerts_file,
                )
            )
        elif adapter is not None and config.wazuh.is_configured:
            try:
                wazuh_alerts = adapter.collect_alerts(
                    start_time=win_start,
                    end_time=win_end,
                    agent_id=sim_run.agent_id or None,
                    hostname=sim_run.hostname or None,
                    limit=500,
                    run_id=sim_run.run_id,
                )
                collected_events.extend(wazuh_alerts)
            except Exception as exc:
                warnings.append(f"Wazuh alert collection failed: {exc}")
                if effective_health == MonitoringHealth.HEALTHY:
                    effective_health = MonitoringHealth.UNHEALTHY
                    monitoring_detail = "alert_collection_failed"

    # 9. Normalize events
    normalized = normalize_events(collected_events)
    saved_count = db.save_events(normalized) if normalized else 0

    # 10-12. Correlate & preserve evidence/result
    result = correlate_events(
        run=sim_run,
        scenario=scenario,
        events=normalized,
        monitoring_health=effective_health,
        detection_window_seconds=config.detection_window_seconds,
        grace_period_seconds=config.grace_period_seconds,
        clock_skew_seconds=config.clock_skew_seconds,
        agent_id=sim_run.agent_id,
        monitoring_detail=monitoring_detail,
    )
    db.save_result(result)
    db.save_monitoring_health(
        sim_run.run_id,
        effective_health,
        source="wazuh" if monitoring is not None else "manual",
        notes=monitoring.detail if monitoring is not None else monitoring_detail,
    )

    # 13. Generate HTML and JSON reports
    html_path = ""
    json_path = ""
    if generate_reports:
        reporter = ReportGenerator(
            templates_dir=Path(config.templates_dir),
            reports_dir=Path(config.reports_dir),
        )
        attack_technique = (
            f"{scenario.attack_mapping.technique_id} — {scenario.attack_mapping.technique_name}"
        )
        html_path = str(reporter.generate_individual_html(sim_run, result, attack_technique))
        json_path = str(reporter.generate_individual_json(sim_run, result, attack_technique))

    return WorkflowOutcome(
        run=sim_run,
        result=result,
        monitoring=monitoring,
        events_saved=saved_count,
        html_report_path=html_path,
        json_report_path=json_path,
        warnings=warnings,
    )
