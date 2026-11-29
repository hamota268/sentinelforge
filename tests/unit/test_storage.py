"""Unit tests for SQLite storage layer."""

import tempfile
from datetime import UTC, datetime
from pathlib import Path

from sentinelforge.models import (
    CommandResult,
    DetectionClassification,
    ExecutionStatus,
    MatchEvidence,
    MonitoringHealth,
    NormalizedEvent,
    SimulationRun,
    TelemetrySource,
    ValidationResult,
)
from sentinelforge.storage import Database


def test_database_initialization():
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "test.db"
        db = Database(db_path)
        db.initialize()
        assert db_path.exists()

        # Re-initialization should be safe and idempotent
        db.initialize()
        db.close()


def test_save_and_retrieve_simulation_run():
    with tempfile.TemporaryDirectory() as tmpdir:
        db = Database(Path(tmpdir) / "test.db")
        db.initialize()

        now = datetime.now(UTC)
        run = SimulationRun(
            run_id="a1b2c3d4-e5f6-7890-abcd-ef1234567890",
            scenario_id="SF-WIN-001",
            scenario_name="System Information Discovery",
            hostname="TESTPC",
            os_type="Windows",
            status=ExecutionStatus.SUCCESS,
            dry_run=False,
            start_time=now,
            command_results=[
                CommandResult(
                    command="hostname.exe",
                    args=[],
                    exit_code=0,
                    stdout="TESTPC\n",
                )
            ],
        )

        db.save_run(run)

        # Retrieve exact
        retrieved = db.get_run("a1b2c3d4-e5f6-7890-abcd-ef1234567890")
        assert retrieved is not None
        assert retrieved.scenario_id == "SF-WIN-001"
        assert retrieved.status == ExecutionStatus.SUCCESS
        assert len(retrieved.command_results) == 1
        assert retrieved.command_results[0].stdout == "TESTPC\n"

        # Retrieve with prefix
        prefix_retrieved = db.get_run("a1b2c3d4")
        assert prefix_retrieved is not None
        assert prefix_retrieved.run_id == run.run_id

        # Nonexistent
        assert db.get_run("nonexistent") is None
        db.close()


def test_save_and_retrieve_events():
    with tempfile.TemporaryDirectory() as tmpdir:
        db = Database(Path(tmpdir) / "test.db")
        db.initialize()

        now = datetime.now(UTC)
        events = [
            NormalizedEvent(
                source=TelemetrySource.SYSMON,
                timestamp=now,
                hostname="testpc",
                event_type="1",
                process_name="hostname.exe",
                run_id="run-test-events",
            ),
            NormalizedEvent(
                source=TelemetrySource.WAZUH,
                timestamp=now,
                hostname="testpc",
                rule_id="92001",
                run_id="run-test-events",
            ),
        ]

        count = db.save_events(events)
        assert count == 2

        retrieved = db.get_events_for_run("run-test-events")
        assert len(retrieved) == 2
        sources = {e.source for e in retrieved}
        assert TelemetrySource.SYSMON in sources
        assert TelemetrySource.WAZUH in sources
        db.close()


def test_save_and_retrieve_validation_result():
    with tempfile.TemporaryDirectory() as tmpdir:
        db = Database(Path(tmpdir) / "test.db")
        db.initialize()

        result = ValidationResult(
            run_id="run-val-test",
            scenario_id="SF-WIN-001",
            classification=DetectionClassification.DETECTED,
            detection_latency_seconds=5.25,
            matching_alert_ids=["alt-123"],
            evidence=[
                MatchEvidence(
                    matched_field="rule_id",
                    expected_value="92001",
                    actual_value="92001",
                )
            ],
            monitoring_health=MonitoringHealth.HEALTHY,
            explanation="Validated",
            recommendations=["Tune alert"],
        )

        db.save_result(result)

        retrieved = db.get_result_for_run("run-val-test")
        assert retrieved is not None
        assert retrieved.classification == DetectionClassification.DETECTED
        assert retrieved.detection_latency_seconds == 5.25
        assert len(retrieved.matching_alert_ids) == 1
        assert len(retrieved.evidence) == 1
        assert retrieved.recommendations == ["Tune alert"]
        db.close()
