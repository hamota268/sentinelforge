"""Unit tests for SentinelForge data models."""

from datetime import UTC, datetime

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
    SimulationMethod,
    SimulationRun,
    TelemetrySource,
    ValidationResult,
)


def test_scenario_model():
    scenario = Scenario(
        id="SF-TEST-001",
        name="Test Discovery Scenario",
        description="A scenario for testing",
        os="windows",
        attack_mapping=AttackMapping(
            tactic="Discovery",
            technique_id="T1082",
            technique_name="System Information Discovery",
        ),
        simulation_method=SimulationMethod.BUILTIN,
        risk_level=RiskLevel.LOW,
        commands=[SimulationCommand(command="hostname.exe", args=[])],
        expected_telemetry=ExpectedTelemetry(
            source="sysmon", event_ids=[1], process_names=["hostname.exe"]
        ),
        detection_criteria=DetectionCriteria(
            siem_rule_ids=["92001"], alert_keywords=["hostname"], min_rule_level=3
        ),
        review_status=ReviewStatus.REVIEWED,
    )

    assert scenario.id == "SF-TEST-001"
    assert scenario.attack_mapping.technique_id == "T1082"
    assert scenario.risk_level == RiskLevel.LOW
    assert scenario.review_status == ReviewStatus.REVIEWED


def test_simulation_run_model():
    now = datetime.now(UTC)
    run = SimulationRun(
        scenario_id="SF-WIN-001",
        scenario_name="System Information Discovery",
        hostname="TESTHOST",
        os_type="Windows",
        status=ExecutionStatus.SUCCESS,
        dry_run=False,
        start_time=now,
    )
    assert run.run_id is not None
    assert len(run.run_id) > 0
    assert run.status == ExecutionStatus.SUCCESS
    assert not run.dry_run


def test_normalized_event_model():
    now = datetime.now(UTC)
    event = NormalizedEvent(
        source=TelemetrySource.SYSMON,
        timestamp=now,
        hostname="testhost",
        event_type="1",
        process_name="hostname.exe",
        process_id=1234,
        command_line="hostname.exe",
    )
    assert event.source == TelemetrySource.SYSMON
    assert event.process_id == 1234
    assert event.process_name == "hostname.exe"


def test_validation_result_model():
    result = ValidationResult(
        run_id="test-run-123",
        scenario_id="SF-WIN-001",
        classification=DetectionClassification.DETECTED,
        detection_latency_seconds=4.5,
        matching_alert_ids=["alert-1"],
        events_collected=5,
        alerts_observed=2,
        monitoring_health=MonitoringHealth.HEALTHY,
        explanation="Detected successfully",
    )
    assert result.classification == DetectionClassification.DETECTED
    assert result.detection_latency_seconds == 4.5
    assert result.monitoring_health == MonitoringHealth.HEALTHY
