"""Safety controls for simulation execution."""

from __future__ import annotations

import platform

from sentinelforge.models import ReviewStatus, RiskLevel, Scenario

# Allowlisted commands that are safe to execute for discovery simulations.
# Only these exact executables are permitted.
WINDOWS_ALLOWLIST: set[str] = {
    "hostname.exe",
    "hostname",
    "whoami.exe",
    "whoami",
    "ipconfig.exe",
    "ipconfig",
    "systeminfo.exe",
    "systeminfo",
    "net.exe",
    "nslookup.exe",
    "nslookup",
    "netstat.exe",
    "netstat",
    "tasklist.exe",
    "tasklist",
}

LINUX_ALLOWLIST: set[str] = {
    "hostname",
    "whoami",
    "ifconfig",
    "ip",
    "uname",
    "id",
    "cat",
    "netstat",
    "ss",
}


class SafetyError(Exception):
    """Raised when a safety check fails."""


def get_allowlist() -> set[str]:
    """Return the allowlist for the current operating system."""
    if platform.system().lower() == "windows":
        return WINDOWS_ALLOWLIST
    return LINUX_ALLOWLIST


def check_command_allowed(command: str) -> bool:
    """Check if a command is in the allowlist."""
    allowlist = get_allowlist()
    # Only check the base command name, not the full path
    base_cmd = command.rsplit("\\", 1)[-1].rsplit("/", 1)[-1].lower()
    return base_cmd in {c.lower() for c in allowlist}


def validate_execution_safety(scenario: Scenario, acknowledge_lab: bool = False) -> list[str]:
    """
    Validate that a scenario is safe to execute.
    Returns a list of safety violations (empty = safe).
    """
    violations: list[str] = []

    if scenario.review_status != ReviewStatus.REVIEWED:
        violations.append(
            f"Scenario {scenario.id} has not been reviewed (status: {scenario.review_status.value})"
        )

    if scenario.risk_level != RiskLevel.LOW:
        violations.append(
            f"Scenario {scenario.id} risk level is {scenario.risk_level.value} "
            f"(only 'low' allowed for automated execution)"
        )

    if not acknowledge_lab:
        violations.append("Lab environment acknowledgment required. Use --acknowledge-lab flag.")

    # Validate every command is allowlisted
    for cmd in scenario.commands:
        if not check_command_allowed(cmd.command):
            violations.append(f"Command '{cmd.command}' is not in the safety allowlist")

    return violations


def check_os_compatibility(scenario: Scenario) -> bool:
    """Check if the scenario's target OS matches the current OS."""
    current_os = platform.system().lower()
    scenario_os = scenario.os.lower()

    if scenario_os == "windows" and current_os == "windows":
        return True
    if scenario_os in ("linux", "macos") and current_os != "windows":
        return True
    # Allow running on any OS if scenario is OS-agnostic
    if scenario_os == "any":
        return True
    return False
