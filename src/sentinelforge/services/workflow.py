"""Automated validation workflow services."""

from __future__ import annotations

from pathlib import Path

from sentinelforge.models import AppConfig
from sentinelforge.runtime import build_wazuh_adapter
from sentinelforge.services.errors import ServiceError
from sentinelforge.storage import Database


def execute_workflow(
    config: AppConfig,
    db: Database,
    scenario_id: str,
    *,
    dry_run: bool = False,
    execute: bool = False,
    acknowledge_lab: bool = False,
    agent_id: str | None = None,
    telemetry_file: str | None = None,
    telemetry_source: str = "sysmon",
    alerts_file: str | None = None,
    wait_seconds: int = 0,
    timeout: int | None = None,
    no_report: bool = False,
    adapter=None,
):
    """Run the end-to-end purple team validation workflow."""
    from sentinelforge.core.workflow import run_validation_workflow
    from sentinelforge.scenarios import get_scenario_by_id

    if not dry_run and not execute:
        raise ServiceError("Specify --dry-run or --execute")
    if dry_run and execute:
        raise ServiceError("Cannot combine --dry-run and --execute")
    if execute and not acknowledge_lab:
        raise ServiceError("Live execution requires --acknowledge-lab")

    telemetry_path = Path(telemetry_file) if telemetry_file else None
    alerts_path = Path(alerts_file) if alerts_file else None
    if telemetry_path and not telemetry_path.exists():
        raise ServiceError(f"Telemetry file not found: {telemetry_file}")
    if alerts_path and not alerts_path.exists():
        raise ServiceError(f"Alerts file not found: {alerts_file}")

    scenario = get_scenario_by_id(Path(config.scenarios_dir), scenario_id)
    if not scenario:
        raise ServiceError(f"Scenario not found: {scenario_id}")

    if adapter is None and (config.wazuh.is_configured or alerts_path):
        adapter = build_wazuh_adapter(config)

    try:
        return run_validation_workflow(
            scenario=scenario,
            config=config,
            db=db,
            adapter=adapter,
            execute=execute,
            acknowledge_lab=acknowledge_lab,
            timeout=timeout,
            agent_id=agent_id,
            telemetry_file=telemetry_path,
            telemetry_source=telemetry_source,
            alerts_file=alerts_path,
            wait_seconds=wait_seconds,
            generate_reports=not no_report,
        )
    except ValueError as exc:
        raise ServiceError(f"Workflow blocked: {exc}") from exc
