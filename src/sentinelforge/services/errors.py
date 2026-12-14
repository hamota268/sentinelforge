"""User-facing service-layer errors shared by the CLI and the interactive menu."""

from __future__ import annotations

from collections.abc import Iterable


class ServiceError(Exception):
    """A safe, user-facing operation failure.

    Messages must never contain credentials. Services are responsible for
    redacting secrets before constructing these errors.
    """

    def __init__(self, message: str, *, details: Iterable[str] | None = None):
        super().__init__(message)
        self.message = message
        self.details = list(details or [])


class ConfigurationIncompleteError(ServiceError):
    """Raised when required integration settings are missing or invalid."""

    def __init__(self, issues: Iterable[str]):
        self.issues = list(issues)
        super().__init__("Wazuh configuration incomplete", details=self.issues)
