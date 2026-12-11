"""Unit tests for .env loading, Wazuh auth, TLS, pagination, agents, and alerts."""

from __future__ import annotations

import base64
import json
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import MagicMock

import pytest
import requests
from pydantic import SecretStr

from sentinelforge.core import load_config
from sentinelforge.core.env import load_dotenv, redact_secrets
from sentinelforge.integrations.base import MonitoringStatus
from sentinelforge.integrations.wazuh import (
    WazuhAdapter,
    WazuhAgentMonitor,
    WazuhAlertCollector,
    WazuhAlertQuery,
    WazuhAPIError,
    WazuhAuthenticationError,
    WazuhAuthenticator,
    WazuhConnectionError,
    WazuhHTTPClient,
    WazuhTimeoutError,
    WazuhTLSError,
)
from sentinelforge.models import MonitoringHealth, WazuhConfig


def _make_jwt(exp_offset_seconds: int = 900) -> str:
    header = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').rstrip(b"=").decode()
    payload_bytes = json.dumps(
        {"sub": "wazuh-wui", "exp": int(time.time() + exp_offset_seconds)}
    ).encode()
    payload = base64.urlsafe_b64encode(payload_bytes).rstrip(b"=").decode()
    return f"{header}.{payload}.sig"


def _mock_response(
    status_code: int = 200, json_data: dict | None = None, text: str = ""
) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.text = text
    if json_data is not None:
        resp.json.return_value = json_data
    else:
        resp.json.side_effect = ValueError("No JSON")
    return resp


def _sample_config(**overrides) -> WazuhConfig:
    defaults = {
        "host": "wazuh.lab.local",
        "port": 55000,
        "username": "wazuh-wui",
        "password": SecretStr("SuperSecretPass!99"),
        "verify_tls": True,
        "timeout": 5,
        "max_retries": 0,
    }
    defaults.update(overrides)
    return WazuhConfig(**defaults)


def test_dotenv_loading_and_secret_redaction(tmp_path, monkeypatch):
    env_file = tmp_path / ".env"
    env_file.write_text(
        'WAZUH_HOST=10.10.10.50\nWAZUH_PORT=55000\nWAZUH_USERNAME="apiuser"\n'
        "WAZUH_PASSWORD='SecretValue#42'\nWAZUH_VERIFY_TLS=false\n",
        encoding="utf-8",
    )
    for k in ("WAZUH_HOST", "WAZUH_PORT", "WAZUH_USERNAME", "WAZUH_PASSWORD", "WAZUH_VERIFY_TLS"):
        monkeypatch.delenv(k, raising=False)

    loaded = load_dotenv(env_file)
    assert "WAZUH_PASSWORD" in loaded

    cfg = load_config(project_root=tmp_path, env_path=env_file)
    assert cfg.wazuh.host == "10.10.10.50"
    assert cfg.wazuh.verify_tls is False
    assert cfg.wazuh.password.get_secret_value() == "SecretValue#42"
    assert "SecretValue#42" not in repr(cfg.wazuh)
    assert "SecretValue#42" not in str(cfg.wazuh.model_dump())

    redacted = redact_secrets("Auth failed using SecretValue#42 on host", ["SecretValue#42"])
    assert "SecretValue#42" not in redacted
    assert "***REDACTED***" in redacted


def test_authenticator_token_caching_and_expiry_refresh():
    session = MagicMock()
    token1 = _make_jwt(exp_offset_seconds=900)
    token2 = _make_jwt(exp_offset_seconds=900)
    session.post.side_effect = [
        _mock_response(200, {"data": {"token": token1}, "error": 0}),
        _mock_response(200, {"data": {"token": token2}, "error": 0}),
    ]

    auth = WazuhAuthenticator(_sample_config(), session=session, refresh_skew_seconds=60)
    assert auth.get_token() == token1
    assert auth.get_token() == token1
    assert session.post.call_count == 1

    # Simulate token about to expire
    auth._expires_at = time.time() + 10
    assert auth.get_token() == token2
    assert session.post.call_count == 2


def test_authenticator_failures_redact_secrets():
    session = MagicMock()
    session.post.return_value = _mock_response(
        401, {"detail": "Invalid credentials SuperSecretPass!99"}
    )
    auth = WazuhAuthenticator(_sample_config(), session=session)

    with pytest.raises(WazuhAuthenticationError) as exc_info:
        auth.authenticate()
    assert "SuperSecretPass!99" not in str(exc_info.value)


def test_client_tls_ca_cert_and_error_handling(tmp_path):
    ca_file = tmp_path / "ca.pem"
    ca_file.write_text("DUMMY-CERT", encoding="utf-8")

    session = MagicMock()
    token = _make_jwt(900)
    session.post.return_value = _mock_response(200, {"data": {"token": token}, "error": 0})
    session.request.return_value = _mock_response(
        200, {"data": {"affected_items": [{"version": "v4.9.0", "name": "mgr"}]}, "error": 0}
    )

    client = WazuhHTTPClient(_sample_config(ca_cert=str(ca_file)), session=session)
    info = client.get_manager_info()
    assert info.version == "v4.9.0"
    assert session.request.call_args.kwargs["verify"] == str(ca_file)

    # TLS error
    session.request.side_effect = requests.exceptions.SSLError("certificate verify failed")
    with pytest.raises(WazuhTLSError):
        client.request("GET", "/manager/info")

    # Timeout error
    session.request.side_effect = requests.exceptions.Timeout("timed out")
    with pytest.raises(WazuhTimeoutError):
        client.request("GET", "/manager/info")

    # Connection error
    session.request.side_effect = requests.exceptions.ConnectionError("refused")
    with pytest.raises(WazuhConnectionError):
        client.request("GET", "/manager/info")

    # Malformed JSON / API error
    session.request.side_effect = None
    session.request.return_value = _mock_response(500, None, text="Internal Server Error")
    with pytest.raises(WazuhAPIError):
        client.request("GET", "/manager/info")


def test_client_auto_refreshes_on_401():
    session = MagicMock()
    t1 = _make_jwt(900)
    t2 = _make_jwt(900)
    session.post.side_effect = [
        _mock_response(200, {"data": {"token": t1}, "error": 0}),
        _mock_response(200, {"data": {"token": t2}, "error": 0}),
    ]
    session.request.side_effect = [
        _mock_response(401, {"detail": "Token expired"}),
        _mock_response(200, {"data": {"affected_items": [{"version": "v4.9.0"}]}, "error": 0}),
    ]

    client = WazuhHTTPClient(_sample_config(), session=session)
    info = client.get_manager_info()
    assert info.version == "v4.9.0"
    assert session.post.call_count == 2
    assert session.request.call_count == 2


def test_client_pagination():
    session = MagicMock()
    session.post.return_value = _mock_response(200, {"data": {"token": _make_jwt()}, "error": 0})
    session.request.side_effect = [
        _mock_response(
            200,
            {
                "data": {
                    "affected_items": [{"id": "001"}, {"id": "002"}],
                    "total_affected_items": 3,
                },
                "error": 0,
            },
        ),
        _mock_response(
            200,
            {"data": {"affected_items": [{"id": "003"}], "total_affected_items": 3}, "error": 0},
        ),
    ]

    client = WazuhHTTPClient(_sample_config(), session=session)
    items = client.paginate("/agents", page_size=2)
    assert [i["id"] for i in items] == ["001", "002", "003"]


def test_agent_monitoring_all_states():
    session = MagicMock()
    session.post.return_value = _mock_response(200, {"data": {"token": _make_jwt()}, "error": 0})
    client = WazuhHTTPClient(_sample_config(), session=session)
    monitor = WazuhAgentMonitor(client)

    healthy_daemons = {
        "data": {"wazuh-analysisd": "running", "wazuh-remoted": "running"},
        "error": 0,
    }
    mgr_info = {"data": {"affected_items": [{"version": "v4.9.0"}]}, "error": 0}

    # 1. Manager reachable (no agent specified)
    session.request.side_effect = [
        _mock_response(200, mgr_info),
        _mock_response(200, healthy_daemons),
    ]
    res = monitor.assess_health()
    assert res.status == MonitoringStatus.MANAGER_REACHABLE
    assert res.overall_health == MonitoringHealth.HEALTHY

    # 2. Agent active
    session.request.side_effect = [
        _mock_response(200, mgr_info),
        _mock_response(200, healthy_daemons),
        _mock_response(
            200,
            {
                "data": {
                    "affected_items": [{"id": "001", "name": "WIN11", "status": "active"}],
                    "total_affected_items": 1,
                },
                "error": 0,
            },
        ),
    ]
    res = monitor.assess_health(agent_id="001")
    assert res.status == MonitoringStatus.AGENT_ACTIVE
    assert res.overall_health == MonitoringHealth.HEALTHY

    # 3. Agent disconnected
    session.request.side_effect = [
        _mock_response(200, mgr_info),
        _mock_response(200, healthy_daemons),
        _mock_response(
            200,
            {
                "data": {
                    "affected_items": [{"id": "002", "name": "WIN11", "status": "disconnected"}],
                    "total_affected_items": 1,
                },
                "error": 0,
            },
        ),
    ]
    res = monitor.assess_health(agent_id="002")
    assert res.status == MonitoringStatus.AGENT_DISCONNECTED
    assert res.overall_health == MonitoringHealth.UNHEALTHY

    # 4. Agent never connected
    session.request.side_effect = [
        _mock_response(200, mgr_info),
        _mock_response(200, healthy_daemons),
        _mock_response(
            200,
            {
                "data": {
                    "affected_items": [
                        {"id": "003", "name": "NEWHOST", "status": "never_connected"}
                    ],
                    "total_affected_items": 1,
                },
                "error": 0,
            },
        ),
    ]
    res = monitor.assess_health(agent_id="003")
    assert res.status == MonitoringStatus.AGENT_NEVER_CONNECTED
    assert res.overall_health == MonitoringHealth.UNHEALTHY

    # 5. Agent status unknown (not found)
    session.request.side_effect = [
        _mock_response(200, mgr_info),
        _mock_response(200, healthy_daemons),
        _mock_response(
            200, {"data": {"affected_items": [], "total_affected_items": 0}, "error": 0}
        ),
    ]
    res = monitor.assess_health(agent_id="999")
    assert res.status == MonitoringStatus.AGENT_STATUS_UNKNOWN
    assert res.overall_health == MonitoringHealth.UNKNOWN

    # 6. API unhealthy (critical daemon stopped)
    session.request.side_effect = [
        _mock_response(200, mgr_info),
        _mock_response(
            200, {"data": {"wazuh-analysisd": "stopped", "wazuh-remoted": "running"}, "error": 0}
        ),
    ]
    res = monitor.assess_health()
    assert res.status == MonitoringStatus.API_UNHEALTHY
    assert res.overall_health == MonitoringHealth.UNHEALTHY

    # 7. Manager unavailable
    session.request.side_effect = requests.exceptions.ConnectionError("unreachable")
    res = monitor.assess_health()
    assert res.status == MonitoringStatus.MANAGER_UNAVAILABLE
    assert res.overall_health == MonitoringHealth.UNHEALTHY

    # 8. Authentication failed
    session.request.side_effect = None
    session.post.return_value = _mock_response(401, {"detail": "bad creds"})
    client._authenticator.invalidate()
    res = monitor.assess_health()
    assert res.status == MonitoringStatus.AUTHENTICATION_FAILED
    assert res.overall_health == MonitoringHealth.UNHEALTHY


def test_alert_collector_indexer_pagination_and_deduplication():
    session = MagicMock()
    alert_a = {
        "_id": "hit-1",
        "sort": [1700000001000, "hit-1"],
        "_source": {
            "timestamp": "2026-12-07T12:00:05.000Z",
            "agent": {"id": "001", "name": "YOURPC"},
            "rule": {
                "id": "92001",
                "description": "Sysmon hostname.exe",
                "level": 5,
                "mitre": {"id": ["T1082"], "tactic": ["Discovery"]},
            },
            "data": {
                "win": {
                    "eventdata": {
                        "image": "C:\\Windows\\System32\\hostname.exe",
                        "commandLine": "hostname.exe",
                        "processId": "4321",
                    }
                }
            },
        },
    }
    alert_dup = {
        "_id": "hit-1",
        "sort": [1700000001000, "hit-1"],
        "_source": alert_a["_source"],
    }
    alert_b = {
        "_id": "hit-2",
        "sort": [1700000002000, "hit-2"],
        "_source": {
            "timestamp": "2026-12-07T12:00:08.000Z",
            "agent": {"id": "001", "name": "YOURPC"},
            "rule": {"id": "92002", "description": "Sysmon whoami.exe", "level": 6},
            "data": {
                "win": {
                    "eventdata": {"image": "C:\\Windows\\System32\\whoami.exe", "processId": "5001"}
                }
            },
        },
    }

    session.post.side_effect = [
        _mock_response(200, {"hits": {"hits": [alert_a, alert_dup]}}),
        _mock_response(200, {"hits": {"hits": [alert_b]}}),
    ]

    collector = WazuhAlertCollector(_sample_config(), session=session)
    now = datetime(2026, 12, 7, 12, 0, 0, tzinfo=UTC)
    query = WazuhAlertQuery(
        start_time=now,
        end_time=now + timedelta(minutes=5),
        agent_id="001",
        rule_ids=["92001", "92002"],
        min_level=5,
        page_size=2,
        limit=10,
    )
    events = collector.collect_from_indexer(query, run_id="run-idx-1")
    assert len(events) == 2
    assert events[0].agent_id == "001"
    assert events[0].alert_uid == "wazuh:hit-1"
    assert events[0].attack_technique == "T1082"
    assert events[0].process_id == 4321
    assert session.post.call_count == 2


def test_adapter_collect_from_file_filtering():
    fixtures = Path(__file__).parents[1] / "fixtures"
    adapter = WazuhAdapter(_sample_config())
    events = adapter.collect_alerts(
        rule_ids=["92001"],
        min_level=5,
        alerts_file=fixtures / "wazuh_alerts.jsonl",
    )
    assert len(events) == 1
    assert events[0].rule_id == "92001"
