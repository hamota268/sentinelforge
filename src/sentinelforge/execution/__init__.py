"""Simulation execution engine."""

from __future__ import annotations

import logging
import platform
import subprocess
import uuid
from datetime import UTC, datetime

from sentinelforge.models import (
    CommandResult,
    ExecutionStatus,
    Scenario,
    SimulationRun,
)
from sentinelforge.safety import (
    check_os_compatibility,
    validate_execution_safety,
)

logger = logging.getLogger(__name__)


def create_run_id() -> str:
    """Generate a unique run ID."""
    return str(uuid.uuid4())


def execute_dry_run(scenario: Scenario) -> SimulationRun:
    """Execute a scenario in dry-run mode (no actual commands)."""
    run = SimulationRun(
        run_id=create_run_id(),
        scenario_id=scenario.id,
        scenario_name=scenario.name,
        hostname=platform.node(),
        os_type=platform.system(),
        status=ExecutionStatus.DRY_RUN,
        dry_run=True,
        start_time=datetime.now(UTC),
    )

    for cmd in scenario.commands:
        result = CommandResult(
            command=cmd.command,
            args=cmd.args,
            exit_code=None,
            stdout=f"[DRY RUN] Would execute: {cmd.command} {' '.join(cmd.args)}",
            stderr="",
            start_time=datetime.now(UTC),
            end_time=datetime.now(UTC),
        )
        run.command_results.append(result)

    run.end_time = datetime.now(UTC)
    return run


def execute_simulation(
    scenario: Scenario,
    acknowledge_lab: bool = False,
    timeout: int | None = None,
) -> SimulationRun:
    """Execute a scenario with safety checks."""
    run = SimulationRun(
        run_id=create_run_id(),
        scenario_id=scenario.id,
        scenario_name=scenario.name,
        hostname=platform.node(),
        os_type=platform.system(),
        status=ExecutionStatus.SUCCESS,
        dry_run=False,
        start_time=datetime.now(UTC),
    )

    # Safety checks
    violations = validate_execution_safety(scenario, acknowledge_lab)
    if violations:
        run.status = ExecutionStatus.ERROR
        run.error = "Safety violations: " + "; ".join(violations)
        run.end_time = datetime.now(UTC)
        return run

    # OS compatibility check
    if not check_os_compatibility(scenario):
        run.status = ExecutionStatus.SKIPPED
        run.error = f"Scenario targets {scenario.os} but current OS is {platform.system()}"
        run.end_time = datetime.now(UTC)
        return run

    effective_timeout = timeout or scenario.timeout_seconds

    # Execute each command
    for cmd in scenario.commands:
        cmd_result = _run_command(cmd.command, cmd.args, effective_timeout)
        run.command_results.append(cmd_result)

        if cmd_result.exit_code is not None and cmd_result.exit_code != 0:
            run.status = ExecutionStatus.FAILED
            run.error = f"Command '{cmd.command}' exited with code {cmd_result.exit_code}"

        if cmd_result.error:
            run.status = ExecutionStatus.ERROR
            run.error = cmd_result.error

    run.end_time = datetime.now(UTC)
    return run


def _run_command(command: str, args: list[str], timeout: int) -> CommandResult:
    """Run a single allowlisted command safely."""
    start = datetime.now(UTC)
    try:
        # SECURITY: shell=False, no user-controlled input in commands
        result = subprocess.run(
            [command, *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
        )
        return CommandResult(
            command=command,
            args=args,
            exit_code=result.returncode,
            stdout=result.stdout[:10000],  # Limit captured output
            stderr=result.stderr[:10000],
            start_time=start,
            end_time=datetime.now(UTC),
        )
    except subprocess.TimeoutExpired:
        return CommandResult(
            command=command,
            args=args,
            exit_code=None,
            start_time=start,
            end_time=datetime.now(UTC),
            error=f"Command timed out after {timeout}s",
        )
    except FileNotFoundError:
        return CommandResult(
            command=command,
            args=args,
            exit_code=None,
            start_time=start,
            end_time=datetime.now(UTC),
            error=f"Command not found: {command}",
        )
    except Exception as e:
        return CommandResult(
            command=command,
            args=args,
            exit_code=None,
            start_time=start,
            end_time=datetime.now(UTC),
            error=str(e),
        )
