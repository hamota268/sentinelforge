"""Unit tests for reporting engine."""

import json
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from sentinelforge.models import (
    DetectionClassification,
    ExecutionStatus,
    MatchEvidence,
    MonitoringHealth,
    SimulationRun,
    ValidationResult,
)
from sentinelforge.reporting import ReportGenerator


def test_individual_html_and_json_reports():
    with tempfile.TemporaryDirectory() as tmpdir:
        reports_dir = Path(tmpdir)
        reporter = ReportGenerator(reports_dir=reports_dir)

        now = datetime.now(UTC)
        run = SimulationRun(
            run_id="testrun12345678",
            scenario_id="SF-WIN-001",
            scenario_name="System Information Discovery",
            hostname="testhost",
            status=ExecutionStatus.SUCCESS,
            dry_run=False,
            start_time=now,
        )
        result = ValidationResult(
            run_id="testrun12345678",
            scenario_id="SF-WIN-001",
            classification=DetectionClassification.DETECTED,
            detection_latency_seconds=3.2,
            matching_alert_ids=["wazuh-alert-1"],
            evidence=[
                MatchEvidence(
                    matched_field="rule_id",
                    expected_value="92001",
                    actual_value="92001",
                )
            ],
            events_collected=2,
            alerts_observed=1,
            monitoring_health=MonitoringHealth.HEALTHY,
            explanation="Detection criteria matched.",
            recommendations=["Verify SIEM tuning"],
        )

        html_path = reporter.generate_individual_html(
            run, result, attack_technique="T1082 - System Information Discovery"
        )
        assert html_path.exists()
        html_content = html_path.read_text(encoding="utf-8")
        assert "SF-WIN-001" in html_content
        assert "DETECTED" in html_content
        assert "T1082" in html_content
        assert "3.20 s" in html_content

        json_path = reporter.generate_individual_json(
            run, result, attack_technique="T1082 - System Information Discovery"
        )
        assert json_path.exists()
        data = json.loads(json_path.read_text(encoding="utf-8"))
        assert data["report_type"] == "individual"
        assert data["result"]["classification"] == "DETECTED"
        assert data["result"]["detection_latency_seconds"] == 3.2


def test_campaign_html_and_json_reports():
    with tempfile.TemporaryDirectory() as tmpdir:
        reports_dir = Path(tmpdir)
        reporter = ReportGenerator(reports_dir=reports_dir)

        now = datetime.now(UTC)
        runs = [
            SimulationRun(
                run_id="run-1",
                scenario_id="SF-WIN-001",
                status=ExecutionStatus.SUCCESS,
                start_time=now,
            ),
            SimulationRun(
                run_id="run-2",
                scenario_id="SF-WIN-002",
                status=ExecutionStatus.SUCCESS,
                start_time=now,
            ),
        ]
        results = [
            ValidationResult(
                run_id="run-1",
                scenario_id="SF-WIN-001",
                classification=DetectionClassification.DETECTED,
                detection_latency_seconds=5.0,
            ),
            ValidationResult(
                run_id="run-2",
                scenario_id="SF-WIN-002",
                classification=DetectionClassification.NOT_DETECTED,
            ),
        ]

        html_path = reporter.generate_campaign_html(runs, results)
        assert html_path.exists()
        html_content = html_path.read_text(encoding="utf-8")
        assert "Campaign Report" in html_content
        # Detection rate: 1 detected / (1 detected + 1 not_detected) = 50.0%
        assert "50.0%" in html_content

        json_path = reporter.generate_campaign_json(runs, results)
        assert json_path.exists()
        json_data = json.loads(json_path.read_text(encoding="utf-8"))
        assert json_data["statistics"]["total"] == 2
        assert json_data["statistics"]["detected"] == 1
        assert json_data["statistics"]["not_detected"] == 1
        assert json_data["statistics"]["detection_rate"] == 50.0
