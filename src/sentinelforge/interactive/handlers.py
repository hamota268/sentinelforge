"""Interactive action handlers.

Handlers coordinate prompts, services, and display only. All engine logic lives
in the existing SentinelForge modules; the service layer adapts it for both the
classic CLI and this menu.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING

from sentinelforge.interactive import display
from sentinelforge.models import MonitoringHealth
from sentinelforge.services import errors as service_errors
from sentinelforge.services import reporting as report_service
from sentinelforge.services import results as result_service
from sentinelforge.services import scenarios as scenario_service
from sentinelforge.services import simulation, system, telemetry, validation, wazuh, workflow

if TYPE_CHECKING:
    from sentinelforge.interactive.controller import InteractiveController


def _clean_path(raw: str) -> Path:
    """Expand a user-supplied path and strip accidental surrounding quotes."""
    return Path(raw.strip().strip('"').strip("'")).expanduser()


def _existing_file(value: str) -> str | None:
    """Validate that a supplied path is an existing file."""
    path = _clean_path(value)
    if not path.exists():
        return f"File not found: {path}"
    if not path.is_file():
        return f"Not a file: {path}"
    return None


def _optional_file(controller: InteractiveController, prompt: str) -> str | None:
    """Prompt for an optional existing file."""
    value = controller.prompter.text(prompt, required=False, validator=_existing_file)
    return str(_clean_path(value)) if value else None


def _optional_text(controller: InteractiveController, prompt: str) -> str | None:
    """Prompt for an optional string."""
    value = controller.prompter.text(prompt, required=False)
    return value or None


def _parse_rule_ids(raw: str) -> list[str]:
    """Split comma- or space-separated Wazuh rule IDs."""
    return [part for part in re.split(r"[,\s]+", raw.strip()) if part]


def _optional_int(
    controller: InteractiveController, prompt: str, *, minimum: int = 0
) -> int | None:
    """Prompt for an optional non-negative integer."""
    while True:
        raw = controller.prompter.text(prompt, required=False)
        if not raw:
            return None
        try:
            value = int(raw)
        except ValueError:
            controller.console.print("[yellow]Enter a whole number or leave blank.[/yellow]")
            continue
        if value < minimum:
            controller.console.print(f"[yellow]Must be at least {minimum}.[/yellow]")
            continue
        return value


def _select_scenario(controller: InteractiveController):
    """Display scenarios and return the selected definition."""
    scenarios = scenario_service.list_scenarios(controller.config)
    if not scenarios:
        raise service_errors.ServiceError(
            "No scenarios found. Initialize the project or check scenarios_dir."
        )
    display.render_scenarios(controller.console, scenarios)
    index = controller.prompter.integer(
        "Select a scenario number", minimum=1, maximum=len(scenarios)
    )
    return scenarios[index - 1]


def _select_run(controller: InteractiveController, db) -> str:
    """Display runs and return the selected run ID."""
    overviews = result_service.list_run_overviews(db)
    if not overviews:
        raise service_errors.ServiceError(
            "No runs found. Execute a scenario or the synthetic demo first."
        )
    display.render_runs(controller.console, overviews)
    index = controller.prompter.integer("Select a run number", minimum=1, maximum=len(overviews))
    return overviews[index - 1].run.run_id


def _require_wazuh(controller: InteractiveController) -> None:
    """Fail early when live Wazuh access is not configured."""
    config = controller.config
    if not config.wazuh.is_configured:
        raise service_errors.ServiceError(
            "Wazuh is not configured. Populate WAZUH_* variables in .env, "
            "or choose a file-based option where available."
        )


# --- Dashboard ---------------------------------------------------------------


def dashboard(controller: InteractiveController) -> None:
    """Show campaign counts, readiness, and recent runs."""
    snapshot = system.collect_system_snapshot()
    snapshot.checks.extend(system.environment_checks(controller.config, controller.project_root))
    with controller.database() as db:
        overviews = result_service.list_run_overviews(db)
    display.render_dashboard(
        controller.console,
        config=controller.config,
        project_root=controller.project_root,
        overviews=overviews,
        snapshot=snapshot,
    )


# --- Environment & System ----------------------------------------------------


def system_init(controller: InteractiveController) -> None:
    """Initialize project directories and the SQLite database."""
    target = controller.prompter.text("Project directory", default=str(Path.cwd()), required=True)
    controller.console.print(f"[blue]Initializing project at {target}...[/blue]")
    summary = system.initialize_project(controller.config, target)
    display.render_init(controller.console, summary)


def system_check(controller: InteractiveController) -> None:
    """Show host information and readiness checks."""
    snapshot = system.collect_system_snapshot()
    snapshot.checks.extend(system.environment_checks(controller.config, controller.project_root))
    display.render_system_snapshot(controller.console, snapshot)


def system_config(controller: InteractiveController) -> None:
    """Show redacted effective configuration."""
    rows = system.effective_configuration(controller.config, controller.project_root)
    display.render_config(controller.console, rows)


def system_database(controller: InteractiveController) -> None:
    """Show SQLite diagnostics."""
    diagnostics = system.collect_database_diagnostics(controller.config)
    display.render_database(controller.console, diagnostics)


# --- Scenarios ---------------------------------------------------------------


def scenario_list(controller: InteractiveController) -> None:
    """List scenario definitions."""
    display.render_scenarios(controller.console, scenario_service.list_scenarios(controller.config))


def scenario_show(controller: InteractiveController) -> None:
    """Show one scenario definition."""
    scenario = _select_scenario(controller)
    display.render_scenario(controller.console, scenario)


def scenario_validate(controller: InteractiveController) -> None:
    """Validate every scenario definition."""
    results = scenario_service.validate_scenarios(controller.config)
    display.render_scenario_validation(controller.console, results)


# --- Attack Simulation -------------------------------------------------------


def simulation_dry_run(controller: InteractiveController) -> None:
    """Preview a scenario without executing it."""
    scenario = _select_scenario(controller)
    display.render_scenario(controller.console, scenario)
    controller.console.print(f"[blue]Preparing dry-run for {scenario.id}...[/blue]")
    with controller.database() as db:
        outcome = simulation.run_simulation(controller.config, db, scenario.id, dry_run=True)
    display.render_simulation(controller.console, outcome.scenario, outcome.run)
    controller.console.print(
        f"[dim]Next: validate run {outcome.run.run_id} or run the synthetic demo.[/dim]"
    )


def _confirm_live(controller: InteractiveController, scenario) -> bool:
    """Require two explicit confirmations before live command execution."""
    controller.console.print(
        "[bold red]LIVE EXECUTION[/bold red] — the following allowlisted commands "
        "will run on this host:"
    )
    for command in scenario.commands:
        controller.console.print(f"  {command.command} {' '.join(command.args)}".rstrip())
    first = controller.prompter.confirm("Execute these commands on this endpoint?", default=False)
    if not first:
        controller.console.print("[yellow]Live execution cancelled.[/yellow]")
        return False
    second = controller.prompter.confirm(
        "Confirm this is an authorized, controlled lab environment", default=False
    )
    if not second:
        controller.console.print(
            "[yellow]Lab authorization not confirmed; live execution cancelled.[/yellow]"
        )
        return False
    return True


def simulation_live(controller: InteractiveController) -> None:
    """Execute a scenario live after explicit authorization."""
    scenario = _select_scenario(controller)
    display.render_scenario(controller.console, scenario)
    if not _confirm_live(controller, scenario):
        return
    timeout = controller.prompter.integer(
        "Execution timeout in seconds",
        default=scenario.timeout_seconds,
        minimum=1,
        maximum=600,
    )
    controller.console.print(
        f"[blue]Executing live simulation for {scenario.id} (timeout {timeout}s)...[/blue]"
    )
    with controller.database() as db:
        outcome = simulation.run_simulation(
            controller.config,
            db,
            scenario.id,
            execute=True,
            acknowledge_lab=True,
            timeout=timeout,
        )
    display.render_simulation(controller.console, outcome.scenario, outcome.run)
    controller.console.print(
        f"[dim]Next: import telemetry or validate run {outcome.run.run_id}.[/dim]"
    )


def _workflow_inputs(controller: InteractiveController) -> dict[str, object]:
    """Collect optional telemetry, alert, and waiting inputs for a workflow."""
    telemetry_file = _optional_file(
        controller, "Local telemetry file (Sysmon/auditd, blank to skip)"
    )
    telemetry_source = "sysmon"
    if telemetry_file:
        source_choice = controller.prompter.integer(
            "Telemetry source: 1=Sysmon, 2=auditd", default=1, minimum=1, maximum=2
        )
        telemetry_source = "sysmon" if source_choice == 1 else "auditd"
    alerts_file = _optional_file(
        controller, "Exported Wazuh alerts file (blank to use live Indexer if configured)"
    )
    agent_id = _optional_text(controller, "Wazuh agent ID (blank to auto-detect)")
    wait_seconds = controller.prompter.integer(
        "Seconds to wait for SIEM indexing (0-300)",
        default=0,
        minimum=0,
        maximum=300,
    )
    timeout = controller.prompter.integer(
        "Command timeout in seconds (0 uses the configuration default)",
        default=0,
        minimum=0,
        maximum=600,
    )
    return {
        "telemetry_file": telemetry_file,
        "telemetry_source": telemetry_source,
        "alerts_file": alerts_file,
        "agent_id": agent_id,
        "wait_seconds": wait_seconds,
        "timeout": timeout or None,
    }


def workflow_dry_run(controller: InteractiveController) -> None:
    """Run the automated workflow in safe preview mode."""
    scenario = _select_scenario(controller)
    display.render_scenario(controller.console, scenario)
    inputs = _workflow_inputs(controller)
    controller.console.print("[blue]Running automated workflow (dry-run)...[/blue]")
    with controller.database() as db:
        outcome = workflow.execute_workflow(
            controller.config, db, scenario.id, dry_run=True, **inputs
        )
    display.render_workflow(controller.console, outcome)


def workflow_live(controller: InteractiveController) -> None:
    """Run the automated workflow with live execution and full confirmation."""
    scenario = _select_scenario(controller)
    display.render_scenario(controller.console, scenario)
    inputs = _workflow_inputs(controller)
    if not _confirm_live(controller, scenario):
        return
    controller.console.print("[blue]Running automated workflow with live execution...[/blue]")
    with controller.database() as db:
        outcome = workflow.execute_workflow(
            controller.config,
            db,
            scenario.id,
            execute=True,
            acknowledge_lab=True,
            **inputs,
        )
    display.render_workflow(controller.console, outcome)


# --- Telemetry ---------------------------------------------------------------


def telemetry_import(controller: InteractiveController, source: str) -> None:
    """Import telemetry from a file for an existing or future run."""
    file_path = _optional_file(controller, f"{source} telemetry file")
    if not file_path:
        raise service_errors.ServiceError("A telemetry file is required.")
    run_id = controller.prompter.text("Run ID to attach events to", required=True)
    hostname = ""
    if source == "auditd":
        hostname = (
            controller.prompter.text(
                "Fallback hostname (blank to use node= in the log)", required=False
            )
            or ""
        )
    with controller.database() as db:
        controller.console.print(f"[blue]Importing {source} telemetry...[/blue]")
        summary = telemetry.import_telemetry(
            db, source=source, file=file_path, run_id=run_id, hostname=hostname
        )
    display.render_telemetry_import(controller.console, summary)


def telemetry_collect(controller: InteractiveController) -> None:
    """Collect live Wazuh alerts for a run window."""
    with controller.database() as db:
        run_id = _select_run(controller, db)
    source_choice = controller.prompter.integer(
        "Source: 1=live Wazuh Indexer, 2=exported alerts file",
        default=1,
        minimum=1,
        maximum=2,
    )
    file_path = None
    if source_choice == 2:
        file_path = _optional_file(controller, "Exported Wazuh alerts file")
        if not file_path:
            raise service_errors.ServiceError("An alerts file is required.")
    else:
        _require_wazuh(controller)
    rule_raw = controller.prompter.text(
        "Rule IDs (comma/space separated, blank for all)", required=False
    )
    min_level = _optional_int(controller, "Minimum rule level (blank for any)")
    limit = controller.prompter.integer(
        "Maximum alerts to collect (1-10000)", default=500, minimum=1, maximum=10000
    )
    with controller.database() as db:
        controller.console.print("[blue]Collecting Wazuh alerts for the run window...[/blue]")
        collected = wazuh.collect_alerts(
            controller.config,
            db,
            run_id=run_id,
            rule_ids=_parse_rule_ids(rule_raw) or None,
            min_level=min_level,
            limit=limit,
            file=file_path,
            adapter=controller.build_adapter() if source_choice == 1 else None,
        )
    display.render_collected_alerts(controller.console, collected)


# --- Detection Validation ----------------------------------------------------


def validation_manual(controller: InteractiveController) -> None:
    """Validate a run using a manually declared monitoring state."""
    with controller.database() as db:
        run_id = _select_run(controller, db)
    health_choice = controller.prompter.integer(
        "Monitoring health: 1=healthy, 2=unhealthy, 3=unknown",
        default=3,
        minimum=1,
        maximum=3,
    )
    health = {
        1: MonitoringHealth.HEALTHY,
        2: MonitoringHealth.UNHEALTHY,
        3: MonitoringHealth.UNKNOWN,
    }[health_choice]
    agent_id = _optional_text(controller, "Wazuh agent ID override (blank for none)")
    skew = controller.prompter.floating(
        "Clock skew allowance in seconds", default=controller.config.clock_skew_seconds
    )
    with controller.database() as db:
        controller.console.print("[blue]Correlating events and detection criteria...[/blue]")
        outcome = validation.validate_run(
            controller.config,
            db,
            run_id,
            monitoring_health=health.value,
            agent_id=agent_id,
            clock_skew=skew,
        )
    display.render_validation(controller.console, outcome.result)


def validation_wazuh(controller: InteractiveController) -> None:
    """Validate a run after querying Wazuh manager/agent health."""
    _require_wazuh(controller)
    with controller.database() as db:
        run_id = _select_run(controller, db)
    agent_id = _optional_text(controller, "Wazuh agent ID override (blank to use the run's agent)")
    skew = controller.prompter.floating(
        "Clock skew allowance in seconds", default=controller.config.clock_skew_seconds
    )
    with controller.database() as db:
        controller.console.print("[blue]Verifying Wazuh health and correlating events...[/blue]")
        outcome = validation.validate_run(
            controller.config,
            db,
            run_id,
            use_wazuh=True,
            agent_id=agent_id,
            clock_skew=skew,
            adapter=controller.build_adapter(),
        )
    display.render_validation(controller.console, outcome.result)


# --- Results & Evidence ------------------------------------------------------


def results_list(controller: InteractiveController) -> None:
    """List runs and validation results."""
    with controller.database() as db:
        overviews = result_service.list_run_overviews(db)
    display.render_runs(controller.console, overviews)


def results_show(controller: InteractiveController) -> None:
    """Show run, result, evidence, and events."""
    with controller.database() as db:
        run_id = _select_run(controller, db)
    with controller.database() as db:
        details = result_service.get_run_details(db, run_id)
    display.render_run_details(controller.console, details)


# --- Reports -----------------------------------------------------------------


def report_individual(controller: InteractiveController) -> None:
    """Generate an individual HTML or JSON report."""
    with controller.database() as db:
        run_id = _select_run(controller, db)
        overviews = result_service.list_run_overviews(db)
    selected = next((item for item in overviews if item.run.run_id == run_id), None)
    if selected is None or selected.result is None:
        raise service_errors.ServiceError(
            f"No validation result for run {run_id}. Use Detection Validation first."
        )
    format_choice = controller.prompter.integer(
        "Format: 1=HTML, 2=JSON", default=1, minimum=1, maximum=2
    )
    report_format = "html" if format_choice == 1 else "json"
    with controller.database() as db:
        controller.console.print("[blue]Generating individual report...[/blue]")
        report = report_service.generate_individual_report(
            controller.config, db, run_id, report_format
        )
    controller.console.print(f"[green]Report generated: {report.path}[/green]")


def report_campaign(controller: InteractiveController) -> None:
    """Generate campaign HTML and JSON reports."""
    with controller.database() as db:
        controller.console.print("[blue]Generating campaign reports...[/blue]")
        report = report_service.generate_campaign_report(controller.config, db)
    if report is None:
        raise service_errors.ServiceError(
            "No validation results found. Run simulations and validate first."
        )
    controller.console.print(f"[green]Campaign HTML report: {report.html_path}[/green]")
    controller.console.print(f"[green]Campaign JSON report: {report.json_path}[/green]")


def report_files(controller: InteractiveController) -> None:
    """List generated report files."""
    display.render_reports(
        controller.console, report_service.list_generated_reports(controller.config)
    )


# --- Wazuh -------------------------------------------------------------------


def wazuh_test(controller: InteractiveController) -> None:
    """Run layered Wazuh connection diagnostics."""
    controller.console.print("[blue]Running Wazuh connection diagnostics...[/blue]")
    diagnostics = wazuh.test_connection(controller.config, adapter=controller.build_adapter())
    display.render_wazuh_diagnostics(
        controller.console, diagnostics, verify_tls=controller.config.wazuh.verify_tls
    )


def wazuh_status(controller: InteractiveController) -> None:
    """Assess manager and optional agent health."""
    _require_wazuh(controller)
    agent_id = _optional_text(controller, "Wazuh agent ID (blank for manager-only)")
    hostname = _optional_text(controller, "Agent hostname (blank for none)")
    controller.console.print("[blue]Assessing Wazuh monitoring health...[/blue]")
    assessment = wazuh.monitoring_status(
        controller.config,
        agent_id=agent_id,
        hostname=hostname,
        adapter=controller.build_adapter(),
    )
    display.render_wazuh_status(controller.console, assessment)


def wazuh_agents(controller: InteractiveController) -> None:
    """List Wazuh agents with optional filters."""
    _require_wazuh(controller)
    status = _optional_text(
        controller,
        "Filter status (active/disconnected/never_connected/pending, blank for all)",
    )
    search = _optional_text(controller, "Search name or IP (blank for all)")
    limit = controller.prompter.integer(
        "Maximum agents to display (1-5000)", default=100, minimum=1, maximum=5000
    )
    controller.console.print("[blue]Querying Wazuh agents...[/blue]")
    agents = wazuh.list_agents(
        controller.config,
        status=status,
        search=search,
        limit=limit,
        adapter=controller.build_adapter(),
    )
    display.render_agents(controller.console, agents)


def wazuh_alerts(controller: InteractiveController) -> None:
    """Preview recent Wazuh alerts without persisting them."""
    source_choice = controller.prompter.integer(
        "Source: 1=live Wazuh Indexer, 2=exported alerts file",
        default=1,
        minimum=1,
        maximum=2,
    )
    file_path = None
    minutes = 60
    if source_choice == 2:
        file_path = _optional_file(controller, "Exported Wazuh alerts file")
        if not file_path:
            raise service_errors.ServiceError("An alerts file is required.")
    else:
        _require_wazuh(controller)
        minutes = controller.prompter.integer(
            "Lookback window in minutes", default=60, minimum=1, maximum=10080
        )
    agent_id = _optional_text(controller, "Agent ID (blank for all)")
    hostname = _optional_text(controller, "Agent hostname (blank for all)")
    rule_raw = controller.prompter.text(
        "Rule IDs (comma/space separated, blank for all)", required=False
    )
    min_level = _optional_int(controller, "Minimum rule level (blank for any)")
    limit = controller.prompter.integer(
        "Maximum alerts to show (1-5000)", default=50, minimum=1, maximum=5000
    )
    controller.console.print("[blue]Retrieving Wazuh alerts...[/blue]")
    events = wazuh.retrieve_alerts(
        controller.config,
        minutes=minutes,
        agent_id=agent_id,
        hostname=hostname,
        rule_ids=_parse_rule_ids(rule_raw) or None,
        min_level=min_level,
        limit=limit,
        file=file_path,
        adapter=controller.build_adapter() if source_choice == 1 else None,
    )
    display.render_alerts(controller.console, events)


# --- Demo --------------------------------------------------------------------


def demo_run(controller: InteractiveController) -> None:
    """Run the self-contained synthetic demo."""
    from sentinelforge.services.demo import run_demo

    controller.console.print("[blue]Generating synthetic demonstration data...[/blue]")
    with controller.database() as db:
        outcome = run_demo(controller.config, db)
    display.render_demo(controller.console, outcome)


# --- Help --------------------------------------------------------------------


def help_map(controller: InteractiveController) -> None:
    """Show every menu action and its CLI equivalent."""
    from sentinelforge.interactive.menu import SECTIONS

    display.render_menu_map(controller.console, SECTIONS)


def help_docs(controller: InteractiveController) -> None:
    """Show the bundled documentation index."""
    display.render_docs(controller.console, controller.project_root)


def help_limits(controller: InteractiveController) -> None:
    """Show safety and environment limits."""
    display.render_limits(controller.console)


ACTIONS = {
    "dashboard": dashboard,
    "system.init": system_init,
    "system.check": system_check,
    "system.config": system_config,
    "system.database": system_database,
    "scenario.list": scenario_list,
    "scenario.show": scenario_show,
    "scenario.validate": scenario_validate,
    "simulation.dry_run": simulation_dry_run,
    "simulation.live": simulation_live,
    "workflow.dry_run": workflow_dry_run,
    "workflow.live": workflow_live,
    "telemetry.sysmon": lambda controller: telemetry_import(controller, "sysmon"),
    "telemetry.wazuh": lambda controller: telemetry_import(controller, "wazuh"),
    "telemetry.auditd": lambda controller: telemetry_import(controller, "auditd"),
    "telemetry.collect": telemetry_collect,
    "validation.manual": validation_manual,
    "validation.wazuh": validation_wazuh,
    "results.list": results_list,
    "results.show": results_show,
    "report.individual": report_individual,
    "report.campaign": report_campaign,
    "report.files": report_files,
    "wazuh.test": wazuh_test,
    "wazuh.status": wazuh_status,
    "wazuh.agents": wazuh_agents,
    "wazuh.alerts": wazuh_alerts,
    "demo.run": demo_run,
    "help.map": help_map,
    "help.docs": help_docs,
    "help.limits": help_limits,
}


def dispatch(controller: InteractiveController, action: str) -> None:
    """Execute one action by key."""
    try:
        handler = ACTIONS[action]
    except KeyError as exc:
        raise service_errors.ServiceError(f"Unknown menu action: {action}") from exc
    handler(controller)


__all__ = ["ACTIONS", "dispatch"]
