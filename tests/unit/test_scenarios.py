"""Unit tests for scenario loading and validation."""

from pathlib import Path

import pytest

from sentinelforge.models import AttackMapping, ReviewStatus, RiskLevel, Scenario
from sentinelforge.scenarios import (
    ScenarioError,
    get_scenario_by_id,
    is_executable,
    load_all_scenarios,
    load_scenario_file,
    validate_all_scenarios,
    validate_scenario,
)


@pytest.fixture
def scenarios_dir():
    return Path(__file__).parents[2] / "scenarios"


def test_load_all_scenarios(scenarios_dir):
    scenarios = load_all_scenarios(scenarios_dir)
    assert len(scenarios) >= 3
    ids = {s.id for s in scenarios}
    assert "SF-WIN-001" in ids
    assert "SF-WIN-002" in ids
    assert "SF-WIN-003" in ids


def test_get_scenario_by_id(scenarios_dir):
    s = get_scenario_by_id(scenarios_dir, "SF-WIN-001")
    assert s is not None
    assert s.id == "SF-WIN-001"
    assert s.attack_mapping.technique_id == "T1082"
    assert s.review_status == ReviewStatus.REVIEWED


def test_validate_built_in_scenarios(scenarios_dir):
    results = validate_all_scenarios(scenarios_dir)
    assert len(results) >= 3
    for sc_id, issues in results.items():
        assert len(issues) == 0, f"Scenario {sc_id} had validation issues: {issues}"


def test_validate_invalid_scenario():
    invalid = Scenario(
        id="SF-INV-001",
        name="Invalid Scenario",
        description="Testing validation error detection",
        attack_mapping=AttackMapping(
            tactic="Discovery",
            technique_id="INVALID_ID",
            technique_name="Test",
        ),
        review_status=ReviewStatus.UNREVIEWED,
        timeout_seconds=-10,
    )
    issues = validate_scenario(invalid)
    assert any("technique ID" in i for i in issues)
    assert any("Timeout" in i for i in issues)


def test_is_executable(scenarios_dir):
    s = get_scenario_by_id(scenarios_dir, "SF-WIN-001")
    assert is_executable(s) is True

    unreviewed = s.model_copy(update={"review_status": ReviewStatus.UNREVIEWED})
    assert is_executable(unreviewed) is False

    high_risk = s.model_copy(update={"risk_level": RiskLevel.HIGH})
    assert is_executable(high_risk) is False


def test_load_nonexistent_file():
    with pytest.raises(ScenarioError):
        load_scenario_file(Path("nonexistent/scenario.yaml"))
