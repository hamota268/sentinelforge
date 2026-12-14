"""Simulation execution services."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from sentinelforge.models import AppConfig, Scenario, SimulationRun
from sentinelforge.services.errors import ServiceError
from sentinelforge.storage import Database


@dataclass
class SimulationOutcome:
    """Scenario definition and resulting simulation run."""

    scenario: Scenario
    run: SimulationRun


def run_simulation(
    config: AppConfig,
    db: Database,
    scenario_id: str,
    *,
    dry_run: bool = False,
    execute: bool = False,
    acknowledge_lab: bool = False,
    timeout: int | None = None,
) -> SimulationOutcome:
    """Execute a scenario in dry-run or live mode and persist the run."""
    from sentinelforge.execution import execute_dry_run, execute_simulation
    from sentinelforge.scenarios import get_scenario_by_id

    scenario = get_scenario_by_id(Path(config.scenarios_dir), scenario_id)
    if not scenario:
        raise ServiceError(f"Scenario not found: {scenario_id}")

    if not dry_run and not execute:
        raise ServiceError("Specify --dry-run or --execute")
    if dry_run and execute:
        raise ServiceError("Cannot use both --dry-run and --execute")

    if dry_run:
        sim_run = execute_dry_run(scenario)
    else:
        sim_run = execute_simulation(
            scenario,
            acknowledge_lab=acknowledge_lab,
            timeout=timeout,
        )

    db.save_run(sim_run)
    return SimulationOutcome(scenario=scenario, run=sim_run)
