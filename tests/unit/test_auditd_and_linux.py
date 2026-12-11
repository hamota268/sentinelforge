"""Unit tests for Linux auditd ingestion, cross-platform normalization, scenarios, evidence SHA-256, and HTML escaping."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from sentinelforge.core.evidence import verify_evidence_bundle
from sentinelforge.detection import correlate_events
from sentinelforge.execution import execute_dry_run, execute_simulation
from sentinelforge.models import (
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
)
from sentinelforge.normalization import normalize_events
from sentinelforge.reporting import ReportGenerator
from sentinelforge.safety import check_command_allowed, validate_execution_safety
from sentinelforge.scenarios import (
    get_scenario_by_id,
    load_all_scenarios,
    validate_all_scenarios,
    validate_scenario,
)
from sentinelforge.storage import CURRENT_SCHEMA_VERSION, Database
from sentinelforge.telemetry import TelemetryError, ingest_auditd, ingest_auditd_with_report


@pytest.fixture
def fixtures_dir() -> Path:
    return Path(__file__).parents[1] / "fixtures"


@pytest.fixture
def scenarios_dir() -> Path:
    return Path(__file__).parents[2] / "scenarios"


def test_auditd_multi_record_parsing_and_normalization(fixtures_dir):
    events = normalize_events(ingest_auditd(fixtures_dir / "auditd_events.log", run_id="lin-run-1"))
    assert len(events) == 2

    ev1 = events[0]
    assert ev1.source == TelemetrySource.AUDITD
    assert ev1.platform == "linux"
    assert ev1.hostname == "linux-lab"
    assert ev1.timestamp is not None
    assert ev1.timestamp.tzinfo == UTC
    assert ev1.process_id == 4810
    assert ev1.parent_process_id == 2100
    assert ev1.executable_path == "/usr/bin/uname"
    assert ev1.process_name == "uname"
    assert ev1.command_line == "uname -a"
    assert ev1.user == "uid:1000"
    assert ev1.source_event_id == "1796670001.250:101"
    assert ev1.event_type == "SYSCALL:59"
    assert "raw_lines" in ev1.raw_data and len(ev1.raw_data["raw_lines"]) == 5

    ev2 = events[1]
    assert ev2.process_name == "ps"
    assert ev2.command_line == "ps -ef"
    assert ev2.rule_id == "92104"


def test_auditd_incomplete_and_malformed_records(fixtures_dir):
    events, parse_errors = ingest_auditd_with_report(
        fixtures_dir / "auditd_incomplete_and_malformed.log"
    )
    # 3 valid audit event groups (201, 202, 204), 2 malformed lines
    assert len(events) == 3
    assert len(parse_errors) == 2

    # Record 201 has SYSCALL without EXECVE -> no fabricated command_line
    ev_201 = events[0]
    assert ev_201.process_name == "id"
    assert ev_201.command_line == ""
    assert ev_201.user == "uid:0"

    # Record 202 has EXECVE without SYSCALL -> no fabricated pid or exe
    ev_202 = events[1]
    assert ev_202.process_id is None
    assert ev_202.executable_path == ""
    assert ev_202.command_line == "ip addr"

    # Record 204 has only PROCTITLE -> decoded hex "whoami", missing pid/user stay empty
    ev_204 = events[2]
    assert ev_204.command_line == "whoami"
    assert ev_204.user == ""


def test_auditd_user_login_path_fallback_and_node_grouping(fixtures_dir):
    events, parse_errors = ingest_auditd_with_report(
        fixtures_dir / "auditd_user_login_and_path.log"
    )
    assert parse_errors == []
    assert len(events) == 5

    def find(audit_id: str, hostname: str | None = None):
        matches = [
            e
            for e in events
            if e.source_event_id == audit_id and (hostname is None or e.hostname == hostname)
        ]
        assert len(matches) == 1
        return matches[0]

    # SYSCALL without exe: the PATH NORMAL entry supplies the executable path.
    ev_path = find("1796670020.100:301")
    assert ev_path.executable_path == "/usr/bin/whoami"
    assert ev_path.process_name == "whoami"
    assert ev_path.command_line == ""
    assert ev_path.user == "uid:1000"

    # USER_LOGIN records provide account and executable context.
    ev_login = find("1796670030.200:302")
    assert ev_login.event_type == "USER_LOGIN"
    assert ev_login.user == "analyst"
    assert ev_login.process_id == 7000
    assert ev_login.executable_path == "/usr/sbin/sshd"
    assert ev_login.process_name == "sshd"
    assert ev_login.command_line == ""

    # Identical audit IDs from different nodes must remain separate events.
    ev_node_b = find("1796670040.300:303", hostname="linux-b")
    ev_node_a = find("1796670040.300:303", hostname="linux-a")
    assert ev_node_b.process_id == 8001
    assert ev_node_a.process_id == 8002

    # A PATH-only group is a file event, not a process execution: no fabrication.
    ev_file = find("1796670050.400:304")
    assert ev_file.event_type == "PATH"
    assert ev_file.executable_path == ""
    assert ev_file.process_name == ""
    assert ev_file.command_line == ""
    assert ev_file.user == ""


def test_auditd_all_malformed_raises_telemetry_error(tmp_path):
    bad = tmp_path / "bad_auditd.log"
    bad.write_text("not auditd\nstill broken\n", encoding="utf-8")
    with pytest.raises(TelemetryError):
        ingest_auditd(bad)


def test_windows_and_linux_scenarios_loaded_and_valid(scenarios_dir):
    scenarios = load_all_scenarios(scenarios_dir)
    ids = {s.id for s in scenarios}
    expected_ids = {
        "SF-WIN-001",
        "SF-WIN-002",
        "SF-WIN-003",
        "SF-WIN-004",
        "SF-WIN-005",
        "SF-LIN-001",
        "SF-LIN-002",
        "SF-LIN-003",
        "SF-LIN-004",
    }
    assert expected_ids.issubset(ids)

    validation = validate_all_scenarios(scenarios_dir)
    for sc_id in expected_ids:
        assert validation[sc_id] == [], f"{sc_id} had issues: {validation[sc_id]}"


def test_unsafe_scenario_validation_and_allowlist_blocking():
    assert check_command_allowed("ps", os_name="linux") is True
    assert check_command_allowed("bash", os_name="linux") is False
    assert check_command_allowed("uname;rm", os_name="linux") is False

    unsafe = Scenario(
        id="SF-BAD-CMD",
        name="Unsafe Scenario",
        description="Should fail allowlist",
        os="linux",
        attack_mapping=AttackMapping(
            tactic="Execution",
            technique_id="T1059",
            technique_name="Command and Scripting Interpreter",
        ),
        commands=[SimulationCommand(command="bash", args=["-c", "id; whoami"])],
        review_status=ReviewStatus.REVIEWED,
        risk_level=RiskLevel.LOW,
    )
    issues = validate_scenario(unsafe)
    assert any("not allowlisted" in i for i in issues)
    assert any("disallowed token" in i for i in issues)

    safety_violations = validate_execution_safety(unsafe, acknowledge_lab=True)
    assert len(safety_violations) >= 1

    run = execute_simulation(unsafe, acknowledge_lab=True)
    assert run.status == ExecutionStatus.ERROR


def test_linux_scenario_dry_run_safe(scenarios_dir):
    sc = get_scenario_by_id(scenarios_dir, "SF-LIN-004")
    assert sc is not None
    run = execute_dry_run(sc)
    assert run.dry_run is True
    assert run.status == ExecutionStatus.DRY_RUN
    assert run.command_results[0].command == "ps"


def test_cross_platform_correlation_and_evidence_sha256(scenarios_dir, fixtures_dir, tmp_path):
    sc = get_scenario_by_id(scenarios_dir, "SF-LIN-001")
    assert sc is not None

    auditd_events = normalize_events(
        ingest_auditd(fixtures_dir / "auditd_events.log", run_id="lin-corr-1")
    )
    t0 = auditd_events[0].timestamp
    assert t0 is not None

    run = SimulationRun(
        run_id="lin-corr-1",
        scenario_id=sc.id,
        scenario_name=sc.name,
        hostname="linux-lab",
        os_type="Linux",
        status=ExecutionStatus.SUCCESS,
        dry_run=False,
        start_time=t0 - timedelta(seconds=1),
        end_time=t0 + timedelta(seconds=2),
    )

    wazuh_alert = NormalizedEvent(
        source=TelemetrySource.WAZUH,
        platform="linux",
        timestamp=t0 + timedelta(seconds=4),
        hostname="linux-lab",
        agent_id="007",
        rule_id="92101",
        rule_description="Auditd Linux System Information Discovery: uname",
        rule_level=5,
        attack_technique="T1082",
        process_name="uname",
        process_id=4810,
        command_line="uname -a",
        alert_uid="wazuh:lin-101",
        run_id="lin-corr-1",
    )

    result = correlate_events(
        run=run,
        scenario=sc,
        events=[*auditd_events, wazuh_alert],
        monitoring_health=MonitoringHealth.HEALTHY,
        monitoring_detail="agent_active",
    )
    assert result.classification == DetectionClassification.DETECTED
    assert result.detection_latency_seconds == 5.0
    assert len(result.evidence_sha256) == 64
    assert verify_evidence_bundle(result.evidence_bundle, result.evidence_sha256) is True

    # Tampering check fails verification
    tampered = dict(result.evidence_bundle)
    tampered["final_classification"] = "NOT_DETECTED"
    assert verify_evidence_bundle(tampered, result.evidence_sha256) is False

    # Persist to SQLite and verify round-trip
    db = Database(tmp_path / "evidence.db")
    db.initialize()
    assert db.get_schema_version() == CURRENT_SCHEMA_VERSION
    db.save_run(run)
    db.save_events([*auditd_events, wazuh_alert])
    db.save_result(result)

    loaded_events = db.get_events_for_run("lin-corr-1")
    assert any(e.parent_process_id == 2100 for e in loaded_events)
    loaded_res = db.get_result_for_run("lin-corr-1")
    assert loaded_res is not None
    assert loaded_res.evidence_sha256 == result.evidence_sha256
    assert loaded_res.evidence_bundle["platform"] == "linux"
    db.close()


def test_html_report_escaping_and_json_fields(tmp_path):
    reporter = ReportGenerator(
        templates_dir=Path(__file__).parents[2] / "templates",
        reports_dir=tmp_path,
    )
    now = datetime.now(UTC)
    run = SimulationRun(
        run_id="xss-test-001",
        scenario_id="SF-LIN-001",
        scenario_name="<script>alert('xss')</script>",
        hostname="host<img src=x onerror=alert(1)>",
        os_type="Linux",
        status=ExecutionStatus.SUCCESS,
        dry_run=False,
        start_time=now,
    )
    sc = Scenario(
        id="SF-LIN-001",
        name="Linux SysInfo",
        description="Test",
        os="linux",
        attack_mapping=AttackMapping(
            tactic="Discovery",
            technique_id="T1082",
            technique_name="System Information Discovery",
        ),
        commands=[SimulationCommand(command="uname", args=["-a"])],
        expected_telemetry=ExpectedTelemetry(source="auditd", process_names=["uname"]),
        detection_criteria=DetectionCriteria(siem_rule_ids=["92101"]),
        review_status=ReviewStatus.REVIEWED,
        risk_level=RiskLevel.LOW,
    )
    res = correlate_events(run, sc, [], monitoring_health=MonitoringHealth.HEALTHY)

    html_path = reporter.generate_individual_html(run, res, attack_technique="T1082")
    html = html_path.read_text(encoding="utf-8")
    assert "<script>alert" not in html
    assert "&lt;script&gt;" in html
    assert res.evidence_sha256 in html
    assert "Known Limitations" in html

    json_path = reporter.generate_individual_json(run, res, attack_technique="T1082")
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert payload["evidence_integrity"]["evidence_sha256"] == res.evidence_sha256
    assert "known_limitations" in payload


def test_sqlite_v2_to_v3_migration_preserves_data(tmp_path):
    db_path = tmp_path / "v2.db"
    conn = sqlite3.connect(str(db_path))
    conn.executescript(
        """
        CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, description TEXT NOT NULL, applied_at TEXT);
        INSERT INTO schema_migrations (version, description) VALUES (1, 'v1'), (2, 'v2');
        CREATE TABLE simulation_runs (
            run_id TEXT PRIMARY KEY, scenario_id TEXT NOT NULL, scenario_name TEXT DEFAULT '',
            hostname TEXT DEFAULT '', os_type TEXT DEFAULT '', agent_id TEXT DEFAULT '',
            wazuh_status TEXT DEFAULT '', status TEXT NOT NULL, dry_run INTEGER DEFAULT 1,
            start_time TEXT, end_time TEXT, command_results TEXT DEFAULT '[]', error TEXT
        );
        CREATE TABLE normalized_events (
            event_id TEXT PRIMARY KEY, source TEXT NOT NULL, platform TEXT DEFAULT '',
            timestamp TEXT, hostname TEXT DEFAULT '', agent_id TEXT DEFAULT '',
            event_type TEXT DEFAULT '', process_name TEXT DEFAULT '', process_id INTEGER,
            process_guid TEXT DEFAULT '', parent_process TEXT DEFAULT '',
            executable_path TEXT DEFAULT '', command_line TEXT DEFAULT '', user_name TEXT DEFAULT '',
            rule_id TEXT DEFAULT '', rule_description TEXT DEFAULT '', rule_level INTEGER,
            attack_tactic TEXT DEFAULT '', attack_technique TEXT DEFAULT '',
            alert_uid TEXT DEFAULT '', raw_data TEXT DEFAULT '{}', run_id TEXT DEFAULT '',
            import_time TEXT
        );
        CREATE TABLE validation_results (
            result_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, scenario_id TEXT NOT NULL,
            classification TEXT NOT NULL, detection_latency_seconds REAL,
            matching_alert_ids TEXT DEFAULT '[]', evidence TEXT DEFAULT '[]',
            events_collected INTEGER DEFAULT 0, alerts_observed INTEGER DEFAULT 0,
            events_considered INTEGER DEFAULT 0, alerts_considered INTEGER DEFAULT 0,
            duplicate_alerts_filtered INTEGER DEFAULT 0, matched_criteria TEXT DEFAULT '[]',
            unmatched_criteria TEXT DEFAULT '[]', monitoring_health TEXT DEFAULT 'unknown',
            monitoring_detail TEXT DEFAULT '', inconclusive_reasons TEXT DEFAULT '[]',
            clock_skew_seconds REAL DEFAULT 0.0, explanation TEXT DEFAULT '',
            recommendations TEXT DEFAULT '[]', validated_at TEXT
        );
        CREATE TABLE monitoring_health_records (
            id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL,
            health_status TEXT NOT NULL, source TEXT DEFAULT '', notes TEXT DEFAULT '', recorded_at TEXT
        );
        INSERT INTO simulation_runs (run_id, scenario_id, status) VALUES ('v2-run', 'SF-WIN-001', 'success');
        """
    )
    conn.commit()
    conn.close()

    db = Database(db_path)
    assert db.get_schema_version() == 2
    db.initialize()
    assert db.get_schema_version() == 3
    assert db.get_run("v2-run") is not None
    db.close()
