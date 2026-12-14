"""Integration tests for the interactive menu and no-argument launch behaviour."""

from __future__ import annotations

import sys
from io import StringIO
from pathlib import Path

import pytest
from rich.console import Console

from sentinelforge import cli
from sentinelforge.interactive import InteractiveController
from sentinelforge.models import AppConfig, WazuhConfig
from sentinelforge.storage import Database

PROJECT_ROOT = Path(__file__).parents[2]


def _config(tmp_path: Path, *, wazuh: WazuhConfig | None = None) -> AppConfig:
    reports = tmp_path / "reports"
    reports.mkdir(exist_ok=True)
    return AppConfig(
        db_path=str(tmp_path / "interactive.db"),
        scenarios_dir=str(PROJECT_ROOT / "scenarios"),
        reports_dir=str(reports),
        templates_dir=str(PROJECT_ROOT / "templates"),
        wazuh=wazuh or WazuhConfig(),
    )


def _run_menu(
    config: AppConfig, inputs: list[str], *, pause_after_actions: bool = False
) -> tuple[int, str]:
    stream = StringIO()
    console = Console(file=stream, width=160, force_terminal=False, color_system=None)
    values = iter(inputs)
    controller = InteractiveController(
        config=config,
        project_root=PROJECT_ROOT,
        console=console,
        input_func=lambda prompt: next(values),
        pause_after_actions=pause_after_actions,
    )
    code = controller.run()
    return code, stream.getvalue()


def _runs(config: AppConfig):
    db = Database(config.db_path)
    db.initialize()
    try:
        return db.get_all_runs(), db.get_all_results()
    finally:
        db.close()


def test_every_available_menu_item_has_a_handler():
    from sentinelforge.interactive.handlers import ACTIONS
    from sentinelforge.interactive.menu import all_items

    available = {item.action for _section, item in all_items() if item.available}
    assert available == set(ACTIONS)
    assert len(available) == len(ACTIONS)
    for _section, item in all_items():
        if not item.available:
            assert item.action == ""
            assert item.unavailable_reason


def test_no_argument_launch_opens_interactive(monkeypatch):
    called: list[bool] = []
    monkeypatch.setattr(sys, "argv", ["sentinelforge"])
    monkeypatch.setattr(
        "sentinelforge.interactive.run_interactive", lambda: called.append(True) or 0
    )
    with pytest.raises(SystemExit) as excinfo:
        cli.app_entry()
    assert excinfo.value.code == 0
    assert called == [True]


def test_argument_launch_uses_classic_cli(monkeypatch):
    calls: list[bool] = []
    monkeypatch.setattr(sys, "argv", ["sentinelforge", "system", "check"])
    monkeypatch.setattr(cli, "app", lambda: calls.append(True))
    cli.app_entry()
    assert calls == [True]


def test_main_menu_lists_categories_and_exits(tmp_path):
    code, output = _run_menu(_config(tmp_path), ["0"])
    assert code == 0
    for expected in (
        "Dashboard",
        "Environment & System",
        "Attack Scenarios",
        "Attack Simulation",
        "Telemetry Collection",
        "Detection Validation",
        "Results & Evidence",
        "Reports & Exports",
        "Wazuh SIEM",
        "Synthetic Demo",
        "Help & Documentation",
        "Roadmap — Not Available",
        "Goodbye.",
    ):
        assert expected in output


def test_every_section_opens_and_returns_to_main_menu(tmp_path):
    inputs: list[str] = []
    for number in range(1, 13):
        inputs.extend([str(number), "0"])
    inputs.append("0")
    code, output = _run_menu(_config(tmp_path), inputs)
    assert code == 0
    assert "Goodbye." in output
    assert output.count("Main Menu") >= 13


def test_help_docs_and_operating_limits_are_reachable(tmp_path):
    code, output = _run_menu(_config(tmp_path), ["11", "2", "0", "11", "3", "0", "0"])
    assert code == 0
    assert "Documentation" in output
    assert "Operating Limits" in output
    assert "Safety boundaries" in output


def test_invalid_menu_choices_are_rejected_then_exit(tmp_path):
    code, output = _run_menu(_config(tmp_path), ["99", "abc", "0"])
    assert code == 0
    assert "Must be at most" in output
    assert "Enter a whole number" in output


def test_scenario_list_and_validation_are_reachable(tmp_path):
    code, output = _run_menu(_config(tmp_path), ["3", "1", "0", "3", "3", "0", "0"])
    assert code == 0
    assert "Available Scenarios" in output
    assert "Scenario Validation" in output
    assert "All scenarios are valid." in output


def test_dry_run_simulation_creates_run(tmp_path):
    config = _config(tmp_path)
    code, output = _run_menu(config, ["4", "1", "1", "0", "0"])
    assert code == 0
    runs, _ = _runs(config)
    assert len(runs) == 1
    assert runs[0].dry_run is True
    assert "Simulation Result" in output
    assert "Preparing dry-run" in output


def test_live_simulation_requires_confirmation(tmp_path):
    config = _config(tmp_path)
    code, output = _run_menu(config, ["4", "2", "1", "n", "0", "0"])
    assert code == 0
    runs, _ = _runs(config)
    assert runs == []
    assert "Live execution cancelled" in output


def test_validation_and_individual_report_workflow(tmp_path):
    config = _config(tmp_path)
    inputs = [
        "4",
        "1",
        "1",
        "0",  # dry-run
        "6",
        "1",
        "1",
        "",
        "",
        "",
        "0",  # validate with defaults
        "8",
        "1",
        "1",
        "",
        "0",  # individual HTML report
        "0",
    ]
    code, output = _run_menu(config, inputs)
    assert code == 0
    _, results = _runs(config)
    assert len(results) == 1
    report_files = list((tmp_path / "reports").glob("*.html"))
    assert len(report_files) == 1
    assert "Report generated" in output


def test_unavailable_roadmap_entry_is_explained_not_executed(tmp_path):
    code, output = _run_menu(_config(tmp_path), ["12", "1", "0", "0"])
    assert code == 0
    assert "is not available in this release" in output
    assert "No coverage matrix command" in output


def test_unconfigured_wazuh_reports_safe_error(tmp_path):
    config = _config(tmp_path)
    code, output = _run_menu(config, ["9", "1", "0", "0"])
    assert code == 0
    assert "Operation failed" in output
    assert "Wazuh configuration incomplete" in output
    assert "WAZUH_HOST" in output


def test_configuration_view_redacts_password(tmp_path):
    secret = "super-secret-value"
    wazuh = WazuhConfig(host="wazuh.lab", username="analyst", password=secret)
    config = _config(tmp_path, wazuh=wazuh)
    code, output = _run_menu(config, ["2", "3", "0", "0"])
    assert code == 0
    assert "Effective Configuration" in output
    assert secret not in output
    assert "configured" in output


def test_help_menu_map_includes_cli_equivalents(tmp_path):
    code, output = _run_menu(_config(tmp_path), ["11", "1", "0", "0"])
    assert code == 0
    assert "Menu and CLI Equivalents" in output
    assert "sentinelforge workflow run" in output
    assert "sentinelforge wazuh collect" in output


def test_scenario_details_are_displayed(tmp_path):
    code, output = _run_menu(_config(tmp_path), ["3", "2", "1", "0", "0"])
    assert code == 0
    assert "Scenario:" in output
    assert "Technique" in output
    assert "Simulation method" in output


def test_system_readiness_and_database_diagnostics(tmp_path):
    config = _config(tmp_path)
    code, output = _run_menu(config, ["2", "2", "0", "2", "4", "0", "0"])
    assert code == 0
    assert "Readiness Checks" in output
    assert "Database Diagnostics" in output
    assert "Schema version" in output


def test_dry_run_workflow_runs_end_to_end(tmp_path):
    config = _config(tmp_path)
    inputs = ["4", "3", "1", "", "", "", "", "", "0", "0"]
    code, output = _run_menu(config, inputs)
    assert code == 0
    runs, results = _runs(config)
    assert len(runs) == 1
    assert len(results) == 1
    assert "Automated Validation Workflow" in output
    assert "Running automated workflow (dry-run)" in output


def test_telemetry_import_attaches_events_to_run(tmp_path):
    config = _config(tmp_path)
    # Create a run first, then import Sysmon telemetry into it.
    setup = _run_menu(config, ["4", "1", "1", "0", "0"])
    assert setup[0] == 0
    runs, _ = _runs(config)
    run_id = runs[0].run_id
    fixture = PROJECT_ROOT / "tests" / "fixtures" / "sysmon_events.jsonl"
    inputs = ["5", "1", str(fixture), run_id, "0", "0"]
    code, output = _run_menu(config, inputs)
    assert code == 0
    assert "Imported" in output
    db = Database(config.db_path)
    db.initialize()
    try:
        assert db.get_events_for_run(run_id)
    finally:
        db.close()


def test_results_details_and_campaign_report(tmp_path):
    config = _config(tmp_path)
    inputs = [
        "4",
        "1",
        "1",
        "0",  # dry-run
        "6",
        "1",
        "1",
        "",
        "",
        "",
        "0",  # validate
        "7",
        "2",
        "1",
        "0",  # run details
        "8",
        "2",
        "0",  # campaign report
        "0",
    ]
    code, output = _run_menu(config, inputs)
    assert code == 0
    assert "Validation Result" in output
    assert "Associated Events" in output or "Run:" in output
    assert "Campaign HTML report" in output
    campaign_files = list((tmp_path / "reports").glob("campaign_report_*.html"))
    assert len(campaign_files) == 1


def test_demo_flow_generates_synthetic_results(tmp_path):
    config = _config(tmp_path)
    code, output = _run_menu(config, ["10", "1", "0", "0"])
    assert code == 0
    runs, results = _runs(config)
    assert len(runs) == 3
    assert len(results) == 3
    assert "Demo Complete!" in output
    assert list((tmp_path / "reports").glob("*.html"))


def test_pause_prompts_when_enabled(tmp_path):
    code, output = _run_menu(_config(tmp_path), ["3", "1", "", "0", "0"], pause_after_actions=True)
    assert code == 0
    assert "Available Scenarios" in output
    assert "Goodbye." in output


def test_interactive_controller_factories_are_used_lazily(tmp_path):
    config = _config(tmp_path)
    created: list[bool] = []

    def factory(app_config):
        created.append(True)
        db = Database(app_config.db_path)
        db.initialize()
        return db

    stream = StringIO()
    console = Console(file=stream, width=120, force_terminal=False)
    inputs = iter(["1", "1", "0", "0"])
    controller = InteractiveController(
        config=config,
        project_root=PROJECT_ROOT,
        console=console,
        input_func=lambda prompt: next(inputs),
        db_factory=factory,
        pause_after_actions=False,
    )
    controller.run()
    assert created == [True]
    assert "Campaign Dashboard" in stream.getvalue()


def test_unexpected_action_is_reported_without_crashing(tmp_path, monkeypatch):
    controller = InteractiveController(
        config=_config(tmp_path),
        project_root=PROJECT_ROOT,
        console=Console(file=StringIO(), width=120, force_terminal=False),
        input_func=lambda prompt: "",
        pause_after_actions=False,
    )

    def explode(_controller, _action):
        raise RuntimeError("boom")

    monkeypatch.setattr("sentinelforge.interactive.handlers.dispatch", explode)
    stream = StringIO()
    controller.console = Console(file=stream, width=120, force_terminal=False)
    controller.execute("dashboard")
    assert "Operation failed" in stream.getvalue()
    assert "boom" in stream.getvalue()
