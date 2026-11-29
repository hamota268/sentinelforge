"""Unit tests for detection validation engine."""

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


def create_test_scenario():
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
            min_rule_level=3,
        ),
        review_status=ReviewStatus.REVIEWED,
        risk_level=RiskLevel.LOW,
    )


def test_classification_detected():
    scenario = create_test_scenario()
    now = datetime.now(UTC)
    run = SimulationRun(
        run_id="run-detected-1",
        scenario_id=scenario.id,
        status=ExecutionStatus.SUCCESS,
        dry_run=False,
        start_time=now,
        end_time=now + timedelta(seconds=5),
    )

    events = [
        NormalizedEvent(
            source=TelemetrySource.SYSMON,
            timestamp=now + timedelta(seconds=2),
            process_name="hostname.exe",
            command_line="hostname.exe",
            run_id="run-detected-1",
        ),
        NormalizedEvent(
            source=TelemetrySource.WAZUH,
            timestamp=now + timedelta(seconds=12),
            rule_id="92001",
            rule_description="Sysmon - Process creation: hostname.exe",
            rule_level=5,
            run_id="run-detected-1",
        ),
    ]

    result = correlate_events(run, scenario, events, monitoring_health=MonitoringHealth.HEALTHY)
    assert result.classification == DetectionClassification.DETECTED
    assert len(result.matching_alert_ids) == 1
    assert result.detection_latency_seconds == 12.0
    assert len(result.evidence) > 0


def test_classification_not_detected_when_healthy():
    scenario = create_test_scenario()
    now = datetime.now(UTC)
    run = SimulationRun(
        run_id="run-not-detected",
        scenario_id=scenario.id,
        status=ExecutionStatus.SUCCESS,
        dry_run=False,
        start_time=now,
        end_time=now + timedelta(seconds=5),
    )

    # Telemetry collected, SIEM healthy, but only unrelated alert
    events = [
        NormalizedEvent(
            source=TelemetrySource.SYSMON,
            timestamp=now + timedelta(seconds=2),
            process_name="hostname.exe",
            command_line="hostname.exe",
            run_id="run-not-detected",
        ),
        NormalizedEvent(
            source=TelemetrySource.WAZUH,
            timestamp=now + timedelta(seconds=10),
            rule_id="5502",
            rule_description="Login session opened",
            rule_level=3,
            run_id="run-not-detected",
        ),
    ]

    result = correlate_events(run, scenario, events, monitoring_health=MonitoringHealth.HEALTHY)
    assert result.classification == DetectionClassification.NOT_DETECTED
    assert len(result.matching_alert_ids) == 0
    assert result.detection_latency_seconds is None
    assert len(result.recommendations) > 0


def test_classification_inconclusive_when_unknown_health():
    scenario = create_test_scenario()
    now = datetime.now(UTC)
    run = SimulationRun(
        run_id="run-inconclusive",
        scenario_id=scenario.id,
        status=ExecutionStatus.SUCCESS,
        dry_run=False,
        start_time=now,
        end_time=now + timedelta(seconds=5),
    )

    # No alerts, but health is unknown -> INCONCLUSIVE
    result = correlate_events(run, scenario, [], monitoring_health=MonitoringHealth.UNKNOWN)
    assert result.classification == DetectionClassification.INCONCLUSIVE
    assert "Monitoring health was not confirmed" in result.explanation


def test_classification_skipped_dry_run():
    scenario = create_test_scenario()
    run = SimulationRun(
        run_id="run-dry",
        scenario_id=scenario.id,
        status=ExecutionStatus.DRY_RUN,
        dry_run=True,
    )
    result = correlate_events(run, scenario, [])
    assert result.classification == DetectionClassification.SKIPPED


def test_classification_error_on_failed_simulation():
    scenario = create_test_scenario()
    run = SimulationRun(
        run_id="run-err",
        scenario_id=scenario.id,
        status=ExecutionStatus.FAILED,
        error="Process crashed",
    )
    result = correlate_events(run, scenario, [])
    assert result.classification == DetectionClassification.ERROR


def test_detection_latency_calculation():
    scenario = create_test_scenario()
    start = datetime(2026, 11, 29, 12, 0, 0, tzinfo=UTC)
    alert_time = datetime(2026, 11, 29, 12, 0, 7, 500000, tzinfo=UTC)

    run = SimulationRun(
        run_id="run-lat",
        scenario_id=scenario.id,
        status=ExecutionStatus.SUCCESS,
        dry_run=False,
        start_time=start,
    )

    events = [
        NormalizedEvent(
            source=TelemetrySource.WAZUH,
            timestamp=alert_time,
            rule_id="92001",
            rule_description="hostname.exe",
            run_id="run-lat",
        )
    ]

    result = correlate_events(run, scenario, events, monitoring_health=MonitoringHealth.HEALTHY)
    assert result.classification == DetectionClassification.DETECTED
    assert result.detection_latency_seconds == 7.5
