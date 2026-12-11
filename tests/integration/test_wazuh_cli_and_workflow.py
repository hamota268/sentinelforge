"""Integration tests for Wazuh CLI commands and automated validation workflow."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import MagicMock

from pydantic import SecretStr
from typer.testing import CliRunner

from sentinelforge.cli import app
from sentinelforge.core.workflow import run_validation_workflow
from sentinelforge.integrations.base import MonitoringAssessment, MonitoringStatus
from sentinelforge.integrations.wazuh import (
    WazuhAdapter,
    WazuhAgent,
    WazuhConnectionTestResult,
    WazuhManagerInfo,
    WazuhManagerStatus,
)
from sentinelforge.models import (
    AppConfig,
    AttackMapping,
    DetectionClassification,
    DetectionCriteria,
    ExecutionStatus,
    ExpectedTelemetry,
    MonitoringHealth,
    NormalizedEvent,
    ReviewStatus,
    RiskLevel,
    Scenario,
    SimulationCommand,
    SimulationRun,
    TelemetrySource,
    WazuhConfig,
)
from sentinelforge.storage import Database

runner = CliRunner()


def _configured_app_config(tmp_path: Path) -> AppConfig:
    return AppConfig(
        db_path=str(tmp_path / "wf.db"),
        scenarios_dir=str(Path(__file__).parents[2] / "scenarios"),
        reports_dir=str(tmp_path / "reports"),
        templates_dir=str(Path(__file__).parents[2] / "templates"),
        wazuh=WazuhConfig(
            host="wazuh.lab.local",
            port=55000,
            username="wazuh-wui",
            password=SecretStr("LabPass!123"),
        ),
    )


def test_wazuh_cli_commands_with_mocked_adapter(monkeypatch, tmp_path):
    cfg = _configured_app_config(tmp_path)
    adapter = MagicMock(spec=WazuhAdapter)
    adapter.config = cfg.wazuh
    adapter.test_connection_result.return_value = WazuhConnectionTestResult(
        host="wazuh.lab.local",
        port=55000,
        dns_resolved=True,
        resolved_ip="10.0.0.10",
        tcp_reachable=True,
        https_reachable=True,
        tls_verified=True,
        authenticated=True,
        api_healthy=True,
        manager_info=WazuhManagerInfo(version="v4.9.0", name="wazuh-mgr"),
        manager_status=WazuhManagerStatus(daemons={"wazuh-analysisd": "running"}, is_healthy=True),
        latency_ms=12.4,
    )
    adapter.check_monitoring_health.return_value = MonitoringAssessment(
        status=MonitoringStatus.AGENT_ACTIVE,
        overall_health=MonitoringHealth.HEALTHY,
        manager_reachable=True,
        api_healthy=True,
        agent_id="001",
        agent_name="WIN11-LAB",
        agent_status="active",
        detail="Wazuh agent 001 (WIN11-LAB) is active.",
    )
    adapter.list_agents.return_value = [
        WazuhAgent(id="001", name="WIN11-LAB", ip="10.0.0.50", status="active", os_name="Windows")
    ]
    adapter.collect_alerts.return_value = [
        NormalizedEvent(
            source=TelemetrySource.WAZUH,
            timestamp=datetime.now(UTC),
            hostname="win11-lab",
            agent_id="001",
            rule_id="92001",
            rule_level=5,
            rule_description="Sysmon hostname.exe",
            alert_uid="wazuh:cli-1",
        )
    ]

    monkeypatch.setattr("sentinelforge.cli._get_wazuh_adapter", lambda: (cfg, adapter))

    res_help = runner.invoke(app, ["wazuh", "--help"])
    assert res_help.exit_code == 0
    assert "test-connection" in res_help.stdout

    res_tc = runner.invoke(app, ["wazuh", "test-connection"])
    assert res_tc.exit_code == 0
    assert "verified" in res_tc.stdout.lower()

    res_st = runner.invoke(app, ["wazuh", "status", "--agent-id", "001"])
    assert res_st.exit_code == 0
    assert "HEALTHY" in res_st.stdout

    res_ag = runner.invoke(app, ["wazuh", "agents"])
    assert res_ag.exit_code == 0
    assert "WIN11-LAB" in res_ag.stdout

    res_al = runner.invoke(app, ["wazuh", "alerts", "--minutes", "30"])
    assert res_al.exit_code == 0
    assert "92001" in res_al.stdout


def test_wazuh_collect_cli_stores_events(monkeypatch, tmp_path):
    cfg = _configured_app_config(tmp_path)
    db = Database(cfg.db_path)
    db.initialize()
    run = SimulationRun(
        run_id="run-collect-1234",
        scenario_id="SF-WIN-001",
        hostname="YOURPC",
        status=ExecutionStatus.SUCCESS,
        dry_run=False,
        start_time=datetime(2026, 11, 29, 10, 0, 0, tzinfo=UTC),
        end_time=datetime(2026, 11, 29, 10, 0, 5, tzinfo=UTC),
    )
    db.save_run(run)
    db.close()

    monkeypatch.setattr("sentinelforge.cli._get_config", lambda: cfg)
    monkeypatch.setattr("sentinelforge.cli._get_db", lambda: Database(cfg.db_path))

    fixtures = Path(__file__).parents[1] / "fixtures"
    res = runner.invoke(
        app,
        [
            "wazuh",
            "collect",
            "--run-id",
            "run-collect-1234",
            "--file",
            str(fixtures / "wazuh_alerts.jsonl"),
        ],
    )
    assert res.exit_code == 0
    assert "Collected and stored" in res.stdout

    db_check = Database(cfg.db_path)
    events = db_check.get_events_for_run("run-collect-1234")
    db_check.close()
    assert len(events) >= 1


def test_automated_validation_workflow_end_to_end(monkeypatch, tmp_path):
    cfg = _configured_app_config(tmp_path)
    db = Database(cfg.db_path)
    db.initialize()

    scenario = Scenario(
        id="SF-WIN-001",
        name="System Information Discovery",
        description="Workflow test",
        os="windows",
        attack_mapping=AttackMapping(
            tactic="Discovery",
            technique_id="T1082",
            technique_name="System Information Discovery",
        ),
        commands=[SimulationCommand(command="hostname.exe", args=[])],
        expected_telemetry=ExpectedTelemetry(
            source="sysmon", event_ids=[1], process_names=["hostname.exe"]
        ),
        detection_criteria=DetectionCriteria(
            siem_rule_ids=["92001"],
            alert_keywords=["hostname"],
            min_rule_level=5,
        ),
        review_status=ReviewStatus.REVIEWED,
        risk_level=RiskLevel.LOW,
    )

    now = datetime.now(UTC)
    monkeypatch.setattr(
        "sentinelforge.core.workflow.execute_simulation",
        lambda scenario, acknowledge_lab, timeout: SimulationRun(
            run_id="wf-live-001",
            scenario_id=scenario.id,
            scenario_name=scenario.name,
            hostname="WIN11-LAB",
            os_type="Windows",
            status=ExecutionStatus.SUCCESS,
            dry_run=False,
            start_time=now,
            end_time=now + timedelta(seconds=1),
        ),
    )

    adapter = MagicMock(spec=WazuhAdapter)
    adapter.check_monitoring_health.return_value = MonitoringAssessment(
        status=MonitoringStatus.AGENT_ACTIVE,
        overall_health=MonitoringHealth.HEALTHY,
        manager_reachable=True,
        api_healthy=True,
        agent_id="001",
        agent_name="WIN11-LAB",
        agent_status="active",
        detail="Agent active",
    )
    adapter.collect_alerts.return_value = [
        NormalizedEvent(
            source=TelemetrySource.WAZUH,
            timestamp=now + timedelta(seconds=4),
            hostname="win11-lab",
            agent_id="001",
            rule_id="92001",
            rule_description="Sysmon hostname.exe",
            rule_level=6,
            attack_technique="T1082",
            alert_uid="wazuh:wf-1",
            run_id="wf-live-001",
        )
    ]

    outcome = run_validation_workflow(
        scenario=scenario,
        config=cfg,
        db=db,
        adapter=adapter,
        execute=True,
        acknowledge_lab=True,
        agent_id="001",
    )
    db.close()

    assert outcome.result.classification == DetectionClassification.DETECTED
    assert outcome.result.detection_latency_seconds == 4.0
    assert Path(outcome.html_report_path).exists()
    assert Path(outcome.json_report_path).exists()


def test_workflow_cli_requires_acknowledge_lab():
    res = runner.invoke(app, ["workflow", "run", "--scenario", "SF-WIN-001", "--execute"])
    assert res.exit_code == 1
    assert "--acknowledge-lab" in res.stdout
