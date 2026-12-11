"""JWT token management for the Wazuh REST API."""

from __future__ import annotations

import base64
import json
import logging
import time
from typing import Any

import requests

from sentinelforge.integrations.wazuh.exceptions import (
    WazuhAuthenticationError,
    WazuhConfigError,
    WazuhConnectionError,
    WazuhTimeoutError,
    WazuhTLSError,
)
from sentinelforge.models import WazuhConfig

logger = logging.getLogger(__name__)

# Wazuh API default JWT lifetime is 900s (15 minutes)
DEFAULT_TOKEN_TTL_SECONDS = 900
DEFAULT_REFRESH_SKEW_SECONDS = 60


def decode_jwt_expiry(token: str) -> float | None:
    """Extract the 'exp' Unix timestamp from a JWT payload without verifying signature."""
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        payload_b64 = parts[1]
        padding = "=" * (-len(payload_b64) % 4)
        decoded = base64.urlsafe_b64decode(payload_b64 + padding)
        payload = json.loads(decoded.decode("utf-8"))
        exp = payload.get("exp")
        if isinstance(exp, (int, float)):
            return float(exp)
    except Exception:
        return None
    return None


class WazuhAuthenticator:
    """Handles Wazuh API authentication and cached JWT lifecycle."""

    def __init__(
        self,
        config: WazuhConfig,
        session: requests.Session | None = None,
        refresh_skew_seconds: int = DEFAULT_REFRESH_SKEW_SECONDS,
    ):
        self.config = config
        self._session = session or requests.Session()
        self._refresh_skew_seconds = refresh_skew_seconds
        self._token: str | None = None
        self._expires_at: float = 0.0

    def _secrets(self) -> tuple[str, ...]:
        secrets: list[str] = []
        pw = self.config.password.get_secret_value()
        if pw:
            secrets.append(pw)
        if self._token:
            secrets.append(self._token)
        return tuple(secrets)

    def _verify_arg(self) -> bool | str:
        if not self.config.verify_tls:
            return False
        if self.config.ca_cert.strip():
            return self.config.ca_cert.strip()
        return True

    def is_token_valid(self) -> bool:
        """Return True if a cached token exists and has not reached the refresh threshold."""
        if not self._token:
            return False
        return time.time() < (self._expires_at - self._refresh_skew_seconds)

    def invalidate(self) -> None:
        """Clear any cached JWT token."""
        self._token = None
        self._expires_at = 0.0

    def authenticate(self) -> str:
        """Authenticate against POST /security/user/authenticate and cache the JWT."""
        issues = self.config.validate_settings()
        if issues:
            raise WazuhConfigError(
                "Invalid Wazuh configuration: " + "; ".join(issues),
                secrets=self._secrets(),
            )

        url = f"https://{self.config.host}:{self.config.port}/security/user/authenticate"
        password = self.config.password.get_secret_value()

        try:
            response = self._session.post(
                url,
                auth=(self.config.username, password),
                timeout=self.config.timeout,
                verify=self._verify_arg(),
            )
        except requests.exceptions.SSLError as exc:
            raise WazuhTLSError(
                f"TLS verification failed connecting to Wazuh API at {self.config.host}:{self.config.port}: {exc}",
                secrets=self._secrets(),
            ) from exc
        except requests.exceptions.Timeout as exc:
            raise WazuhTimeoutError(
                f"Timed out authenticating to Wazuh API at {self.config.host}:{self.config.port} after {self.config.timeout}s",
                secrets=self._secrets(),
            ) from exc
        except requests.exceptions.RequestException as exc:
            raise WazuhConnectionError(
                f"Failed to connect to Wazuh API at {self.config.host}:{self.config.port}: {exc}",
                secrets=self._secrets(),
            ) from exc

        if response.status_code in (401, 403):
            raise WazuhAuthenticationError(
                f"Wazuh API authentication failed (HTTP {response.status_code}). Check username/password.",
                secrets=self._secrets(),
            )

        if response.status_code >= 400:
            raise WazuhAuthenticationError(
                f"Wazuh authentication endpoint returned HTTP {response.status_code}.",
                secrets=self._secrets(),
            )

        try:
            payload: dict[str, Any] = response.json()
        except ValueError as exc:
            raise WazuhAuthenticationError(
                "Wazuh authentication response was not valid JSON.",
                secrets=self._secrets(),
            ) from exc

        if payload.get("error", 0) != 0:
            raise WazuhAuthenticationError(
                f"Wazuh authentication rejected (API error {payload.get('error')}).",
                secrets=self._secrets(),
            )

        token = payload.get("data", {}).get("token")
        if not token or not isinstance(token, str):
            raise WazuhAuthenticationError(
                "Wazuh authentication response did not include a JWT token.",
                secrets=self._secrets(),
            )

        self._token = token
        exp = decode_jwt_expiry(token)
        self._expires_at = exp if exp is not None else (time.time() + DEFAULT_TOKEN_TTL_SECONDS)
        logger.info(
            "Authenticated to Wazuh Manager API at %s:%d", self.config.host, self.config.port
        )
        return token

    def get_token(self, force_refresh: bool = False) -> str:
        """Return a valid JWT token, authenticating or refreshing if needed."""
        if force_refresh or not self.is_token_valid():
            return self.authenticate()
        assert self._token is not None
        return self._token
