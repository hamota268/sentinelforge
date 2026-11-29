"""Integration tests for SentinelForge end-to-end pipeline."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

from typer.testing import CliRunner

from sentinelforge.cli import app
from sentinelforge.detection import correlate_events
from sentinelforge.execution import execute_dry_run
from sentinelforge.models import (
    DetectionClassification,
    ExecutionStatus,
    MonitoringHealth,
    NormalizedEvent,
    TelemetrySource,
)
from sentinelforge.reporting import ReportGenerator
from sentinelforge.scenarios import load_all_scenarios
from sentinelforge.storage import Database

runner = CliRunner()


def test_cli_help():
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "SentinelForge" in result.stdout
    assert "scenario" in result.stdout
    assert "telemetry" in result.stdout


def test_cli_system_check():
    result = runner.invoke(app, ["system", "check"])
    assert result.exit_code == 0
    assert "System Information" in result.stdout
    assert "PASS" in result.stdout


def test_cli_scenario_commands():
    # scenario list
    res_list = runner.invoke(app, ["scenario", "list"])
    assert res_list.exit_code == 0
    assert "SF-WIN-001" in res_list.stdout

    # scenario show
    res_show = runner.invoke(app, ["scenario", "show", "SF-WIN-001"])
    assert res_show.exit_code == 0
    assert "T1082" in res_show.stdout

    # scenario validate
    res_val = runner.invoke(app, ["scenario", "validate"])
    assert res_val.exit_code == 0
    assert "All scenarios are valid" in res_val.stdout


def test_cli_dry_run():
    result = runner.invoke(app, ["run", "--scenario", "SF-WIN-001", "--dry-run"])
    assert result.exit_code == 0
    assert "DRY_RUN" in result.stdout
    assert "hostname.exe" in result.stdout


def test_cli_demo_command():
    result = runner.invoke(app, ["demo"])
    assert result.exit_code == 0
    assert "Demo Complete!" in result.stdout
    assert "DETECTED: 1" in result.stdout
    assert "NOT_DETECTED: 1" in result.stdout
    assert "INCONCLUSIVE: 1" in result.stdout


def test_end_to_end_validation_pipeline(tmp_path):
    # Setup temporary database and reports directory
    db_path = tmp_path / "pipeline.db"
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)

    db = Database(db_path)
    db.initialize()

    # Load scenarios
    scenarios_dir = Path(__file__).parents[2] / "scenarios"
    scenarios = load_all_scenarios(scenarios_dir)
    assert len(scenarios) > 0
    scenario = scenarios[0]

    # 1. Execute Dry Run
    run = execute_dry_run(scenario)
    db.save_run(run)
    assert db.get_run(run.run_id) is not None

    # 2. Correlate Dry Run (should be SKIPPED)
    result_dry = correlate_events(run, scenario, [])
    assert result_dry.classification == DetectionClassification.SKIPPED
    db.save_result(result_dry)

    # 3. Simulate Successful Live Run with Telemetry and Matching Alert
    now = datetime.now(UTC)
    live_run = run.model_copy(
        update={
            "run_id": "live-run-123456",
            "status": ExecutionStatus.SUCCESS,
            "dry_run": False,
            "start_time": now,
            "end_time": now + timedelta(seconds=2),
        }
    )
    db.save_run(live_run)

    # Ingest telemetry
    sysmon_event = NormalizedEvent(
        source=TelemetrySource.SYSMON,
        timestamp=now + timedelta(seconds=1),
        hostname="testhost",
        event_type="1",
        process_name="hostname.exe",
        command_line="hostname.exe",
        run_id=live_run.run_id,
    )
    wazuh_alert = NormalizedEvent(
        source=TelemetrySource.WAZUH,
        timestamp=now + timedelta(seconds=6),
        hostname="testhost",
        rule_id="92001",
        rule_description="Sysmon - Process creation: hostname.exe",
        rule_level=5,
        attack_technique="T1082",
        run_id=live_run.run_id,
    )

    db.save_events([sysmon_event, wazuh_alert])

    # 4. Correlate and Validate
    events = db.get_events_for_run(live_run.run_id)
    validation_res = correlate_events(
        run=live_run,
        scenario=scenario,
        events=events,
        monitoring_health=MonitoringHealth.HEALTHY,
    )
    assert validation_res.classification == DetectionClassification.DETECTED
    assert validation_res.detection_latency_seconds == 6.0
    db.save_result(validation_res)

    # 5. Generate Reports
    reporter = ReportGenerator(reports_dir=reports_dir)
    html_report = reporter.generate_individual_html(
        live_run, validation_res, attack_technique="T1082 - System Information Discovery"
    )
    json_report = reporter.generate_individual_json(
        live_run, validation_res, attack_technique="T1082 - System Information Discovery"
    )
    assert html_report.exists()
    assert json_report.exists()

    campaign_html = reporter.generate_campaign_html([live_run], [validation_res])
    campaign_json = reporter.generate_campaign_json([live_run], [validation_res])
    assert campaign_html.exists()
    assert campaign_json.exists()

    db.close()
