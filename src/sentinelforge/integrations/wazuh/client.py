"""HTTP client for the Wazuh Manager REST API."""

from __future__ import annotations

import logging
import socket
import time
from typing import Any

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from sentinelforge.integrations.wazuh.authentication import WazuhAuthenticator
from sentinelforge.integrations.wazuh.exceptions import (
    WazuhAPIError,
    WazuhAuthenticationError,
    WazuhConfigError,
    WazuhConnectionError,
    WazuhTimeoutError,
    WazuhTLSError,
)
from sentinelforge.integrations.wazuh.models import (
    WazuhConnectionTestResult,
    WazuhManagerInfo,
    WazuhManagerStatus,
)
from sentinelforge.models import WazuhConfig

logger = logging.getLogger(__name__)

# Daemons critical to event analysis and agent ingestion in Wazuh 4.x / 3.x
CRITICAL_MANAGER_DAEMONS = (
    ("wazuh-analysisd", "ossec-analysisd"),
    ("wazuh-remoted", "ossec-remoted"),
)


def _build_session(max_retries: int) -> requests.Session:
    session = requests.Session()
    retry = Retry(
        total=max_retries,
        connect=max_retries,
        read=max_retries,
        backoff_factor=0.3,
        status_forcelist=(429, 502, 503, 504),
        allowed_methods=frozenset(["GET", "HEAD", "OPTIONS"]),
        raise_on_status=False,
    )
    adapter = HTTPAdapter(max_retries=retry)
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    return session


class WazuhHTTPClient:
    """Resilient HTTPS client for Wazuh Manager REST API v4.x."""

    def __init__(
        self,
        config: WazuhConfig,
        session: requests.Session | None = None,
        authenticator: WazuhAuthenticator | None = None,
    ):
        self.config = config
        self._session = session or _build_session(config.max_retries)
        self._authenticator = authenticator or WazuhAuthenticator(config, session=self._session)

    @property
    def base_url(self) -> str:
        return f"https://{self.config.host}:{self.config.port}"

    def _verify_arg(self) -> bool | str:
        if not self.config.verify_tls:
            return False
        if self.config.ca_cert.strip():
            return self.config.ca_cert.strip()
        return True

    def _secrets(self) -> tuple[str, ...]:
        secrets = list(self._authenticator._secrets())
        idx_pw = self.config.indexer_password.get_secret_value()
        if idx_pw:
            secrets.append(idx_pw)
        return tuple(secrets)

    def request(
        self,
        method: str,
        path: str,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Send an authenticated request to the Wazuh Manager REST API."""
        issues = self.config.validate_settings()
        if issues:
            raise WazuhConfigError(
                "Invalid Wazuh configuration: " + "; ".join(issues),
                secrets=self._secrets(),
            )

        clean_path = path if path.startswith("/") else f"/{path}"
        url = f"{self.base_url}{clean_path}"

        for attempt in range(2):
            token = self._authenticator.get_token(force_refresh=(attempt > 0))
            headers = {
                "Authorization": f"Bearer {token}",
                "Accept": "application/json",
            }
            try:
                response = self._session.request(
                    method=method.upper(),
                    url=url,
                    headers=headers,
                    params=params,
                    json=json_body,
                    timeout=self.config.timeout,
                    verify=self._verify_arg(),
                )
            except requests.exceptions.SSLError as exc:
                raise WazuhTLSError(
                    f"TLS error requesting {clean_path} from {self.config.host}:{self.config.port}: {exc}",
                    secrets=self._secrets(),
                ) from exc
            except requests.exceptions.Timeout as exc:
                raise WazuhTimeoutError(
                    f"Request to {clean_path} timed out after {self.config.timeout}s",
                    secrets=self._secrets(),
                ) from exc
            except requests.exceptions.RequestException as exc:
                raise WazuhConnectionError(
                    f"Connection error requesting {clean_path}: {exc}",
                    secrets=self._secrets(),
                ) from exc

            if response.status_code == 401 and attempt == 0:
                logger.info("Wazuh JWT rejected (401); refreshing token once.")
                self._authenticator.invalidate()
                continue

            if response.status_code in (401, 403):
                raise WazuhAuthenticationError(
                    f"Wazuh API unauthorized for {clean_path} (HTTP {response.status_code}).",
                    secrets=self._secrets(),
                )

            try:
                payload: dict[str, Any] = response.json()
            except ValueError as exc:
                if response.status_code >= 400:
                    raise WazuhAPIError(
                        f"Wazuh API error on {clean_path} (HTTP {response.status_code}).",
                        status_code=response.status_code,
                        detail=response.text[:300],
                        secrets=self._secrets(),
                    ) from exc
                raise WazuhAPIError(
                    f"Invalid JSON response from Wazuh API on {clean_path}.",
                    status_code=response.status_code,
                    secrets=self._secrets(),
                ) from exc

            if response.status_code >= 400:
                msg = (
                    payload.get("detail")
                    or payload.get("message")
                    or f"HTTP {response.status_code}"
                )
                raise WazuhAPIError(
                    f"Wazuh API error on {clean_path}: {msg}",
                    status_code=response.status_code,
                    error_code=payload.get("error"),
                    detail=str(msg),
                    secrets=self._secrets(),
                )

            if payload.get("error", 0) != 0:
                msg = payload.get("message") or "Unknown Wazuh API error"
                raise WazuhAPIError(
                    f"Wazuh API returned error={payload.get('error')} on {clean_path}: {msg}",
                    status_code=response.status_code,
                    error_code=payload.get("error"),
                    detail=str(msg),
                    secrets=self._secrets(),
                )

            return payload

        raise WazuhAuthenticationError(
            "Wazuh API authentication failed after token refresh.",
            secrets=self._secrets(),
        )

    def paginate(
        self,
        path: str,
        params: dict[str, Any] | None = None,
        page_size: int = 500,
        max_items: int | None = None,
    ) -> list[dict[str, Any]]:
        """Retrieve all items across paginated Wazuh endpoints using offset/limit."""
        items: list[dict[str, Any]] = []
        offset = 0
        base_params = dict(params or {})

        while True:
            batch_limit = page_size
            if max_items is not None:
                remaining = max_items - len(items)
                if remaining <= 0:
                    break
                batch_limit = min(page_size, remaining)

            req_params = {**base_params, "offset": offset, "limit": batch_limit}
            payload = self.request("GET", path, params=req_params)
            data = payload.get("data", {})
            batch = data.get("affected_items", [])
            if not isinstance(batch, list) or not batch:
                break

            items.extend(batch)
            total = data.get("total_affected_items")
            offset += len(batch)

            if total is not None and offset >= int(total):
                break
            if len(batch) < batch_limit:
                break

        return items

    def get_manager_info(self) -> WazuhManagerInfo:
        """Retrieve Wazuh manager metadata from GET /manager/info."""
        payload = self.request("GET", "/manager/info")
        data = payload.get("data", {})
        affected = data.get("affected_items")
        info_dict = affected[0] if isinstance(affected, list) and affected else data
        if not isinstance(info_dict, dict):
            info_dict = {}

        return WazuhManagerInfo(
            name=str(info_dict.get("name", "")),
            version=str(info_dict.get("version", "")),
            type=str(info_dict.get("type", "")),
            ruleset_version=str(info_dict.get("ruleset_version", "")),
            max_agents=str(info_dict.get("max_agents", "")),
            path=str(info_dict.get("path", "")),
            tz_name=str(info_dict.get("tz_name", "")),
            tz_offset=str(info_dict.get("tz_offset", "")),
            raw=info_dict,
        )

    def get_manager_status(self) -> WazuhManagerStatus:
        """Retrieve Wazuh manager daemon status from GET /manager/status."""
        payload = self.request("GET", "/manager/status")
        data = payload.get("data", {})
        affected = data.get("affected_items")
        raw_daemons = affected[0] if isinstance(affected, list) and affected else data
        daemons = {
            str(k): str(v)
            for k, v in (raw_daemons.items() if isinstance(raw_daemons, dict) else [])
        }

        unhealthy: list[str] = []
        for primary, legacy in CRITICAL_MANAGER_DAEMONS:
            daemon_name = primary if primary in daemons else (legacy if legacy in daemons else "")
            if daemon_name and daemons[daemon_name].lower() != "running":
                unhealthy.append(f"{daemon_name}={daemons[daemon_name]}")

        # Healthy if we received daemon data and no critical daemon is non-running
        is_healthy = bool(daemons) and len(unhealthy) == 0
        return WazuhManagerStatus(
            daemons=daemons,
            is_healthy=is_healthy,
            unhealthy_daemons=unhealthy,
        )

    def test_connection(self) -> WazuhConnectionTestResult:
        """Perform layered diagnostics: config, DNS, TCP, HTTPS/TLS, auth, and API health."""
        result = WazuhConnectionTestResult(host=self.config.host, port=self.config.port)

        issues = self.config.validate_settings()
        if issues:
            result.errors.extend(issues)
            return result

        if not self.config.verify_tls:
            result.warnings.append(
                "TLS certificate verification is disabled (WAZUH_VERIFY_TLS=false)."
            )

        start = time.perf_counter()

        # 1. DNS resolution
        try:
            addr_info = socket.getaddrinfo(
                self.config.host, self.config.port, type=socket.SOCK_STREAM
            )
            if addr_info:
                result.dns_resolved = True
                result.resolved_ip = str(addr_info[0][4][0])
        except OSError as exc:
            result.errors.append(f"DNS resolution failed for {self.config.host}: {exc}")
            return result

        # 2. TCP reachability
        try:
            with socket.create_connection(
                (self.config.host, self.config.port), timeout=self.config.timeout
            ):
                result.tcp_reachable = True
        except OSError as exc:
            result.errors.append(
                f"TCP connection failed to {self.config.host}:{self.config.port}: {exc}"
            )
            return result

        # 3. HTTPS + TLS + Authentication
        try:
            self._authenticator.get_token(force_refresh=True)
            result.https_reachable = True
            result.tls_verified = self.config.verify_tls
            result.authenticated = True
        except WazuhTLSError as exc:
            result.https_reachable = True
            result.tls_verified = False
            result.errors.append(str(exc))
            return result
        except WazuhAuthenticationError as exc:
            result.https_reachable = True
            result.tls_verified = self.config.verify_tls
            result.errors.append(str(exc))
            return result
        except Exception as exc:
            result.errors.append(str(exc))
            return result

        # 4. Manager info and daemon status
        try:
            result.manager_info = self.get_manager_info()
            result.manager_status = self.get_manager_status()
            result.api_healthy = result.manager_status.is_healthy
            if not result.api_healthy and result.manager_status.unhealthy_daemons:
                result.warnings.append(
                    "Unhealthy manager daemons: "
                    + ", ".join(result.manager_status.unhealthy_daemons)
                )
        except Exception as exc:
            result.errors.append(str(exc))

        result.latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
        return result
