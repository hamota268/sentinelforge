"""Validation result and run inventory services."""

from __future__ import annotations

from dataclasses import dataclass

from sentinelforge.models import NormalizedEvent, SimulationRun, ValidationResult
from sentinelforge.services.errors import ServiceError
from sentinelforge.storage import Database


@dataclass
class RunOverview:
    """A simulation run paired with its optional validation result."""

    run: SimulationRun
    result: ValidationResult | None


@dataclass
class RunDetails:
    """A run with its result and associated telemetry events."""

    run: SimulationRun
    result: ValidationResult | None
    events: list[NormalizedEvent]


def list_run_overviews(db: Database) -> list[RunOverview]:
    """Return all runs with their validation result when one exists."""
    result_map = {result.run_id: result for result in db.get_all_results()}
    return [RunOverview(run=run, result=result_map.get(run.run_id)) for run in db.get_all_runs()]


def get_run_details(db: Database, run_id: str) -> RunDetails:
    """Return a run, its result, and its events, or raise a safe error."""
    sim_run = db.get_run(run_id)
    if not sim_run:
        raise ServiceError(f"Run not found: {run_id}")
    actual_run_id = sim_run.run_id
    return RunDetails(
        run=sim_run,
        result=db.get_result_for_run(actual_run_id),
        events=db.get_events_for_run(actual_run_id),
    )
