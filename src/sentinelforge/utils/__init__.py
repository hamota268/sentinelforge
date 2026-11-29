"""Utility functions for SentinelForge."""

from __future__ import annotations

import platform
import shutil

from rich.console import Console

console = Console()


def get_system_info() -> dict[str, str]:
    """Gather current system information."""
    return {
        "os": platform.system(),
        "os_version": platform.version(),
        "hostname": platform.node(),
        "architecture": platform.machine(),
        "python_version": platform.python_version(),
    }


def check_system_readiness() -> list[tuple[str, bool, str]]:
    """Check system readiness, return list of (check_name, passed, detail)."""
    checks: list[tuple[str, bool, str]] = []

    # Python version
    py_ver = platform.python_version()
    major, minor = int(py_ver.split(".")[0]), int(py_ver.split(".")[1])
    checks.append(
        (
            "Python >= 3.12",
            major >= 3 and minor >= 12,
            f"Python {py_ver}",
        )
    )

    # OS
    os_name = platform.system()
    checks.append(("Operating System", True, os_name))

    # Git
    git_path = shutil.which("git")
    checks.append(("Git available", git_path is not None, git_path or "not found"))

    return checks
