"""Scenario loading and validation."""

from __future__ import annotations

from pathlib import Path

import yaml

from sentinelforge.models import ReviewStatus, Scenario


class ScenarioError(Exception):
    """Error loading or validating a scenario."""


def load_scenario_file(path: Path) -> Scenario:
    """Load a single scenario from a YAML file."""
    if not path.exists():
        raise ScenarioError(f"Scenario file not found: {path}")

    with open(path) as f:
        data = yaml.safe_load(f)

    if not isinstance(data, dict):
        raise ScenarioError(f"Invalid scenario format in {path}: expected mapping")

    try:
        return Scenario(**data)
    except Exception as e:
        raise ScenarioError(f"Validation error in {path}: {e}") from e


def load_all_scenarios(scenarios_dir: Path) -> list[Scenario]:
    """Load all scenarios from a directory tree."""
    scenarios: list[Scenario] = []
    if not scenarios_dir.exists():
        return scenarios

    for yaml_file in sorted(scenarios_dir.rglob("*.yaml")):
        try:
            scenario = load_scenario_file(yaml_file)
            scenarios.append(scenario)
        except ScenarioError:
            # Skip invalid files but could log
            pass

    return scenarios


def get_scenario_by_id(scenarios_dir: Path, scenario_id: str) -> Scenario | None:
    """Find a specific scenario by its ID."""
    for scenario in load_all_scenarios(scenarios_dir):
        if scenario.id == scenario_id:
            return scenario
    return None


def validate_scenario(scenario: Scenario) -> list[str]:
    """Validate a scenario and return a list of issues."""
    from sentinelforge.safety import check_args_safe, check_command_allowed

    issues: list[str] = []

    if not scenario.id:
        issues.append("Missing scenario ID")
    if not scenario.name:
        issues.append("Missing scenario name")
    if scenario.os.lower() not in ("windows", "linux", "macos", "any"):
        issues.append(f"Unsupported OS target: {scenario.os}")
    if not scenario.attack_mapping.technique_id:
        issues.append("Missing ATT&CK technique ID")
    if not scenario.attack_mapping.technique_id.startswith("T"):
        issues.append(f"Invalid technique ID format: {scenario.attack_mapping.technique_id}")
    if scenario.simulation_method.value == "builtin" and not scenario.commands:
        issues.append("Builtin simulation has no commands defined")
    if scenario.timeout_seconds <= 0:
        issues.append("Timeout must be positive")
    for cmd in scenario.commands:
        if not check_command_allowed(cmd.command, os_name=scenario.os):
            issues.append(f"Command '{cmd.command}' is not allowlisted for OS '{scenario.os}'")
        issues.extend(check_args_safe(cmd.args))

    return issues


def validate_all_scenarios(scenarios_dir: Path) -> dict[str, list[str]]:
    """Validate all scenarios, returning {scenario_id: [issues]}."""
    results: dict[str, list[str]] = {}
    for scenario in load_all_scenarios(scenarios_dir):
        issues = validate_scenario(scenario)
        results[scenario.id] = issues
    return results


def is_executable(scenario: Scenario) -> bool:
    """Check if a scenario is safe to execute."""
    return scenario.review_status == ReviewStatus.REVIEWED and scenario.risk_level.value == "low"
