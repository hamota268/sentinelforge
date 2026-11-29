"""Unit tests for simulation execution engine."""

import platform

from sentinelforge.execution import execute_dry_run, execute_simulation
from sentinelforge.models import (
    AttackMapping,
    ExecutionStatus,
    ReviewStatus,
    RiskLevel,
    Scenario,
    SimulationCommand,
)


def test_execute_dry_run():
    scenario = Scenario(
        id="SF-TEST-DRY",
        name="Dry Run Test",
        description="Dry run scenario",
        os="windows",
        attack_mapping=AttackMapping(
            tactic="Discovery",
            technique_id="T1082",
            technique_name="System Information Discovery",
        ),
        commands=[
            SimulationCommand(command="hostname.exe", args=[]),
            SimulationCommand(command="whoami.exe", args=["/all"]),
        ],
        review_status=ReviewStatus.REVIEWED,
        risk_level=RiskLevel.LOW,
    )

    run = execute_dry_run(scenario)
    assert run.dry_run is True
    assert run.status == ExecutionStatus.DRY_RUN
    assert len(run.command_results) == 2
    assert "[DRY RUN]" in run.command_results[0].stdout
    assert run.command_results[0].exit_code is None
    assert run.run_id is not None


def test_execute_simulation_safety_blocked():
    # Attempting to execute an unreviewed scenario
    scenario = Scenario(
        id="SF-TEST-BLOCKED",
        name="Blocked Execution",
        description="Should fail safety check",
        os="windows",
        attack_mapping=AttackMapping(
            tactic="Discovery",
            technique_id="T1082",
            technique_name="System Information Discovery",
        ),
        commands=[SimulationCommand(command="hostname.exe")],
        review_status=ReviewStatus.UNREVIEWED,
        risk_level=RiskLevel.LOW,
    )

    run = execute_simulation(scenario, acknowledge_lab=True)
    assert run.status == ExecutionStatus.ERROR
    assert "Safety violations" in run.error


def test_execute_simulation_unacknowledged_lab():
    scenario = Scenario(
        id="SF-TEST-UNACK",
        name="Unack Lab",
        description="Should fail without lab ack",
        os="windows",
        attack_mapping=AttackMapping(
            tactic="Discovery",
            technique_id="T1082",
            technique_name="System Information Discovery",
        ),
        commands=[SimulationCommand(command="hostname.exe")],
        review_status=ReviewStatus.REVIEWED,
        risk_level=RiskLevel.LOW,
    )

    run = execute_simulation(scenario, acknowledge_lab=False)
    assert run.status == ExecutionStatus.ERROR
    assert "Lab environment acknowledgment required" in run.error


def test_execute_simulation_allowlisted_live():
    # Only test live command execution if running on Windows with hostname.exe
    if platform.system().lower() == "windows":
        scenario = Scenario(
            id="SF-WIN-001",
            name="System Information Discovery",
            description="Live hostname test",
            os="windows",
            attack_mapping=AttackMapping(
                tactic="Discovery",
                technique_id="T1082",
                technique_name="System Information Discovery",
            ),
            commands=[SimulationCommand(command="hostname.exe", args=[])],
            review_status=ReviewStatus.REVIEWED,
            risk_level=RiskLevel.LOW,
        )

        run = execute_simulation(scenario, acknowledge_lab=True)
        assert run.status == ExecutionStatus.SUCCESS, (
            f"Execution failed with error: {run.error}"
        )
        assert len(run.command_results) == 1
        assert run.command_results[0].exit_code == 0
        assert len(run.command_results[0].stdout.strip()) > 0
