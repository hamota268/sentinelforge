"""Integration tests for Day 2 CLI auditd ingestion, Linux scenarios, and version."""

from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from sentinelforge import __version__
from sentinelforge.cli import app
from sentinelforge.models import AppConfig, ExecutionStatus, SimulationRun
from sentinelforge.storage import Database

runner = CliRunner()


def test_cli_version_v020():
    res = runner.invoke(app, ["--version"])
    assert res.exit_code == 0
    assert __version__ in res.stdout


def test_cli_telemetry_import_auditd(monkeypatch, tmp_path):
    cfg = AppConfig(
        db_path=str(tmp_path / "auditd_cli.db"),
        scenarios_dir=str(Path(__file__).parents[2] / "scenarios"),
        reports_dir=str(tmp_path / "reports"),
        templates_dir=str(Path(__file__).parents[2] / "templates"),
    )
    db = Database(cfg.db_path)
    db.initialize()
    db.save_run(
        SimulationRun(
            run_id="auditd-cli-run-1",
            scenario_id="SF-LIN-001",
            hostname="linux-lab",
            os_type="Linux",
            status=ExecutionStatus.SUCCESS,
            dry_run=False,
        )
    )
    db.close()

    monkeypatch.setattr("sentinelforge.cli._get_config", lambda: cfg)
    monkeypatch.setattr("sentinelforge.cli._get_db", lambda: Database(cfg.db_path))

    fixture = Path(__file__).parents[1] / "fixtures" / "auditd_events.log"
    res = runner.invoke(
        app,
        [
            "telemetry",
            "import",
            "--source",
            "auditd",
            "--file",
            str(fixture),
            "--run-id",
            "auditd-cli-run-1",
        ],
    )
    assert res.exit_code == 0
    assert "Imported 2 auditd event(s)" in res.stdout

    db_check = Database(cfg.db_path)
    events = db_check.get_events_for_run("auditd-cli-run-1")
    db_check.close()
    assert len(events) == 2
    assert all(e.platform == "linux" for e in events)


def test_cli_linux_scenario_dry_run_and_validate():
    res_list = runner.invoke(app, ["scenario", "list"])
    assert res_list.exit_code == 0
    assert "SF-LIN-001" in res_list.stdout
    assert "SF-WIN-005" in res_list.stdout

    res_val = runner.invoke(app, ["scenario", "validate"])
    assert res_val.exit_code == 0
    assert "All scenarios are valid" in res_val.stdout

    res_dry = runner.invoke(app, ["run", "--scenario", "SF-LIN-004", "--dry-run"])
    assert res_dry.exit_code == 0
    assert "DRY_RUN" in res_dry.stdout
