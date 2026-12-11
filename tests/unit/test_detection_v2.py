"""Unit tests for v0.2.0 advanced correlation and explainable results."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sentinelforge.detection import correlate_events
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


def _scenario() -> Scenario:
    return Scenario(
        id="SF-WIN-001",
        name="System Information Discovery",
        description="Test scenario",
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


def test_duplicate_alerts_filtered_and_explained():
    scenario = _scenario()
    now = datetime(2026, 12, 7, 12, 0, 0, tzinfo=UTC)
    run = SimulationRun(
        run_id="run-dup-1",
        scenario_id=scenario.id,
        hostname="WIN11-LAB",
        agent_id="001",
        status=ExecutionStatus.SUCCESS,
        dry_run=False,
        start_time=now,
        end_time=now + timedelta(seconds=2),
    )

    alert_1 = NormalizedEvent(
        source=TelemetrySource.WAZUH,
        timestamp=now + timedelta(seconds=5),
        hostname="win11-lab",
        agent_id="001",
        rule_id="92001",
        rule_description="Sysmon hostname.exe execution",
        rule_level=6,
        attack_technique="T1082",
        alert_uid="wazuh:alert-123",
    )
    alert_dup = alert_1.model_copy(update={"event_id": "different-uuid"})

    res = correlate_events(
        run,
        scenario,
        [alert_1, alert_dup],
        monitoring_health=MonitoringHealth.HEALTHY,
        monitoring_detail="agent_active",
    )
    assert res.classification == DetectionClassification.DETECTED
    assert res.alerts_observed == 1
    assert res.duplicate_alerts_filtered == 1
    assert len(res.matching_alert_ids) == 1
    assert "rule_id" in res.matched_criteria
    assert "attack_technique" in res.matched_criteria
    assert "process_name" in res.unmatched_criteria


def test_multi_event_process_guid_and_pid_correlation():
    scenario = _scenario()
    now = datetime(2026, 12, 7, 12, 0, 0, tzinfo=UTC)
    run = SimulationRun(
        run_id="run-pid-guid",
        scenario_id=scenario.id,
        hostname="WIN11-LAB",
        agent_id="001",
        status=ExecutionStatus.SUCCESS,
        dry_run=False,
        start_time=now,
        end_time=now + timedelta(seconds=3),
    )

    sysmon = NormalizedEvent(
        source=TelemetrySource.SYSMON,
        timestamp=now + timedelta(seconds=1),
        hostname="win11-lab",
        event_type="1",
        process_name="hostname.exe",
        process_id=9876,
        process_guid="{ABC-123}",
        parent_process="cmd.exe",
        command_line="hostname.exe",
        run_id=run.run_id,
    )
    # Alert without rule_id match in criteria, but matches via correlated PID & Process GUID
    wazuh_alert = NormalizedEvent(
        source=TelemetrySource.WAZUH,
        timestamp=now + timedelta(seconds=7),
        hostname="win11-lab",
        agent_id="001",
        rule_id="99999",
        rule_description="Generic process telemetry",
        rule_level=5,
        process_id=9876,
        process_guid="{abc-123}",
        parent_process="cmd.exe",
        alert_uid="wazuh:pid-guid-1",
    )

    res = correlate_events(
        run,
        scenario,
        [sysmon, wazuh_alert],
        monitoring_health=MonitoringHealth.HEALTHY,
    )
    assert res.classification == DetectionClassification.DETECTED
    assert res.events_considered == 1
    assert res.alerts_considered == 1
    assert "process_id" in res.matched_criteria
    assert "process_guid" in res.matched_criteria
    assert "parent_process" in res.matched_criteria


def test_clock_skew_adjustment_and_latency():
    scenario = _scenario()
    now = datetime(2026, 12, 7, 12, 0, 0, tzinfo=UTC)
    run = SimulationRun(
        run_id="run-skew",
        scenario_id=scenario.id,
        hostname="WIN11-LAB",
        status=ExecutionStatus.SUCCESS,
        dry_run=False,
        start_time=now,
        end_time=now + timedelta(seconds=2),
    )
    # SIEM clock is 10s ahead of endpoint clock
    alert = NormalizedEvent(
        source=TelemetrySource.WAZUH,
        timestamp=now + timedelta(seconds=14),
        hostname="win11-lab",
        rule_id="92001",
        rule_level=5,
    )
    res = correlate_events(
        run,
        scenario,
        [alert],
        monitoring_health=MonitoringHealth.HEALTHY,
        clock_skew_seconds=10.0,
    )
    assert res.classification == DetectionClassification.DETECTED
    assert res.detection_latency_seconds == 4.0
    assert res.clock_skew_seconds == 10.0


def test_monitoring_failure_yields_inconclusive_with_reasons():
    scenario = _scenario()
    now = datetime(2026, 12, 7, 12, 0, 0, tzinfo=UTC)
    run = SimulationRun(
        run_id="run-unhealthy",
        scenario_id=scenario.id,
        hostname="WIN11-LAB",
        status=ExecutionStatus.SUCCESS,
        dry_run=False,
        start_time=now,
    )

    res = correlate_events(
        run,
        scenario,
        [],
        monitoring_health=MonitoringHealth.UNHEALTHY,
        monitoring_detail="agent_disconnected",
    )
    assert res.classification == DetectionClassification.INCONCLUSIVE
    assert "agent_disconnected" in res.explanation
    assert len(res.inconclusive_reasons) == 1
