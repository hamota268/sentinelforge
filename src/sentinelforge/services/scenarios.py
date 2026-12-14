"""Scenario inventory services."""

from __future__ import annotations

from pathlib import Path

from sentinelforge.models import AppConfig, Scenario
from sentinelforge.services.errors import ServiceError


def list_scenarios(config: AppConfig) -> list[Scenario]:
    """Return every scenario definition found in the configured directory."""
    from sentinelforge.scenarios import load_all_scenarios

    return load_all_scenarios(Path(config.scenarios_dir))


def get_scenario(config: AppConfig, scenario_id: str) -> Scenario:
    """Return one scenario or raise a safe, user-facing error."""
    from sentinelforge.scenarios import get_scenario_by_id

    scenario = get_scenario_by_id(Path(config.scenarios_dir), scenario_id)
    if not scenario:
        raise ServiceError(f"Scenario not found: {scenario_id}")
    return scenario


def validate_scenarios(config: AppConfig) -> dict[str, list[str]]:
    """Validate every scenario definition, returning issues keyed by scenario."""
    from sentinelforge.scenarios import validate_all_scenarios

    return validate_all_scenarios(Path(config.scenarios_dir))
