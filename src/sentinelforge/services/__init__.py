"""Service layer shared by the classic CLI and the interactive menu.

Each service wraps existing SentinelForge engine functions, performs no
presentation, and raises :class:`sentinelforge.services.errors.ServiceError`
with a safe message on user-facing failures.
"""

from __future__ import annotations

from sentinelforge.services.demo import DemoOutcome, DemoStep, run_demo
from sentinelforge.services.errors import ConfigurationIncompleteError, ServiceError

__all__ = [
    "ConfigurationIncompleteError",
    "DemoOutcome",
    "DemoStep",
    "ServiceError",
    "run_demo",
]
