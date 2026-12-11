"""Wazuh integration exceptions with secret-safe messages."""

from __future__ import annotations

from collections.abc import Iterable

from sentinelforge.core.env import redact_secrets


class WazuhError(Exception):
    """Base exception for Wazuh integration errors."""

    def __init__(self, message: str, secrets: Iterable[str | None] = ()):
        super().__init__(redact_secrets(message, secrets))


class WazuhConfigError(WazuhError):
    """Raised when Wazuh configuration is missing or invalid."""


class WazuhConnectionError(WazuhError):
    """Raised when the Wazuh server or indexer cannot be reached."""


class WazuhTLSError(WazuhConnectionError):
    """Raised on TLS/SSL certificate verification failure."""


class WazuhTimeoutError(WazuhConnectionError):
    """Raised when a Wazuh API request times out."""


class WazuhAuthenticationError(WazuhError):
    """Raised when Wazuh API authentication fails or token is rejected."""


class WazuhAPIError(WazuhError):
    """Raised when the Wazuh API returns an unexpected HTTP or API error."""

    def __init__(
        self,
        message: str,
        status_code: int | None = None,
        error_code: int | None = None,
        detail: str = "",
        secrets: Iterable[str | None] = (),
    ):
        self.status_code = status_code
        self.error_code = error_code
        self.detail = redact_secrets(detail, secrets)
        super().__init__(message, secrets=secrets)
