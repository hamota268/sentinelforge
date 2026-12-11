"""SentinelForge CLI application."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from sentinelforge.models import (
    AppConfig,
    DetectionClassification,
    ExecutionStatus,
    MonitoringHealth,
    NormalizedEvent,
    SimulationRun,
    TelemetrySource,
    ValidationResult,
)

console = Console()
app = typer.Typer(
    name="sentinelforge",
    help="🛡️ SentinelForge — Automated Purple Team Validation Platform",
    no_args_is_help=True,
)
scenario_app = typer.Typer(help="Manage attack scenarios")
telemetry_app = typer.Typer(help="Import telemetry data")
results_app = typer.Typer(help="View validation results")
report_app = typer.Typer(help="Generate reports")
system_app = typer.Typer(help="System utilities")
wazuh_app = typer.Typer(help="Wazuh SIEM API monitoring and alert collection")
workflow_app = typer.Typer(help="Automated end-to-end validation workflow")

app.add_typer(scenario_app, name="scenario")
app.add_typer(telemetry_app, name="telemetry")
app.add_typer(results_app, name="results")
app.add_typer(report_app, name="report")
app.add_typer(system_app, name="system")
app.add_typer(wazuh_app, name="wazuh")
app.add_typer(workflow_app, name="workflow")


def version_callback(value: bool):
    if value:
        from sentinelforge import __version__

        console.print(f"[blue]SentinelForge[/blue] v{__version__}")
        raise typer.Exit()


@app.callback()
def main_callback(
    version: bool | None = typer.Option(
        None,
        "--version",
        "-v",
        help="Show SentinelForge version and exit.",
        callback=version_callback,
        is_eager=True,
    ),
):
    pass


def _get_project_root() -> Path:
    """Find the project root."""
    from sentinelforge.core import get_project_root

    return get_project_root()


def _get_config() -> AppConfig:
    """Load configuration."""
    from sentinelforge.core import load_config

    root = _get_project_root()
    config_path = root / "configs" / "default.yaml"
    return load_config(config_path if config_path.exists() else None, root)


def _get_db():
    """Get database instance."""
    from sentinelforge.storage import Database

    config = _get_config()
    db = Database(config.db_path)
    db.initialize()
    return db


# ─── Init ────────────────────────────────────────────────────────────────


@app.command()
def init(
    path: str | None = typer.Argument(None, help="Project directory (default: current)"),
):
    """Initialize a SentinelForge project."""
    from sentinelforge.core import ensure_directories

    root = Path(path) if path else Path.cwd()
    config = _get_config()

    # Create directories
    for d in ("data", "reports", "configs", "scenarios/windows", "scenarios/linux"):
        (root / d).mkdir(parents=True, exist_ok=True)

    ensure_directories(config)

    # Initialize database
    db = _get_db()
    db.close()

    console.print(
        Panel(
            "[green]✓ SentinelForge project initialized![/green]\n\n"
            f"  Project root: {root}\n"
            f"  Database: {config.db_path}\n"
            f"  Scenarios: {config.scenarios_dir}\n"
            f"  Reports: {config.reports_dir}",
            title="🛡️ SentinelForge",
            border_style="blue",
        )
    )


# ─── System ──────────────────────────────────────────────────────────────


@system_app.command("check")
def system_check():
    """Check system readiness."""
    from sentinelforge.utils import check_system_readiness, get_system_info

    info = get_system_info()
    checks = check_system_readiness()

    table = Table(title="System Information", border_style="blue")
    table.add_column("Property", style="cyan")
    table.add_column("Value")

    for key, val in info.items():
        table.add_row(key, val)
    console.print(table)

    table2 = Table(title="Readiness Checks", border_style="blue")
    table2.add_column("Check", style="cyan")
    table2.add_column("Status")
    table2.add_column("Detail")

    for name, passed, detail in checks:
        status = "[green]✓ PASS[/green]" if passed else "[red]✗ FAIL[/red]"
        table2.add_row(name, status, detail)
    console.print(table2)


# ─── Scenarios ───────────────────────────────────────────────────────────


@scenario_app.command("list")
def scenario_list():
    """List all available scenarios."""
    from sentinelforge.scenarios import load_all_scenarios

    config = _get_config()
    scenarios = load_all_scenarios(Path(config.scenarios_dir))

    if not scenarios:
        console.print("[yellow]No scenarios found.[/yellow]")
        console.print(f"  Scenarios directory: {config.scenarios_dir}")
        return

    table = Table(title="Available Scenarios", border_style="blue")
    table.add_column("ID", style="cyan")
    table.add_column("Name")
    table.add_column("Technique")
    table.add_column("Risk")
    table.add_column("Status")

    for sc in scenarios:
        risk_color = {"low": "green", "medium": "yellow", "high": "red"}.get(
            sc.risk_level.value, "white"
        )
        status_color = "green" if sc.review_status.value == "reviewed" else "red"
        table.add_row(
            sc.id,
            sc.name,
            f"{sc.attack_mapping.technique_id}",
            f"[{risk_color}]{sc.risk_level.value}[/{risk_color}]",
            f"[{status_color}]{sc.review_status.value}[/{status_color}]",
        )

    console.print(table)


@scenario_app.command("show")
def scenario_show(scenario_id: str = typer.Argument(..., help="Scenario ID")):
    """Show detailed information about a scenario."""
    from sentinelforge.scenarios import get_scenario_by_id

    config = _get_config()
    scenario = get_scenario_by_id(Path(config.scenarios_dir), scenario_id)

    if not scenario:
        console.print(f"[red]Scenario not found: {scenario_id}[/red]")
        raise typer.Exit(1)

    table = Table(title=f"Scenario: {scenario.id}", border_style="blue")
    table.add_column("Property", style="cyan", width=25)
    table.add_column("Value")

    table.add_row("ID", scenario.id)
    table.add_row("Name", scenario.name)
    table.add_row("Description", scenario.description)
    table.add_row("OS", scenario.os)
    table.add_row("Tactic", scenario.attack_mapping.tactic)
    table.add_row("Technique ID", scenario.attack_mapping.technique_id)
    table.add_row("Technique Name", scenario.attack_mapping.technique_name)
    table.add_row("Simulation Method", scenario.simulation_method.value)
    table.add_row("Risk Level", scenario.risk_level.value)
    table.add_row("Review Status", scenario.review_status.value)
    table.add_row("Timeout", f"{scenario.timeout_seconds}s")

    if scenario.commands:
        cmds = "\n".join(f"  {c.command} {' '.join(c.args)}" for c in scenario.commands)
        table.add_row("Commands", cmds)

    if scenario.expected_telemetry.event_ids:
        table.add_row("Expected Events", str(scenario.expected_telemetry.event_ids))
    if scenario.expected_telemetry.process_names:
        table.add_row("Expected Processes", ", ".join(scenario.expected_telemetry.process_names))
    if scenario.detection_criteria.siem_rule_ids:
        table.add_row("SIEM Rule IDs", ", ".join(scenario.detection_criteria.siem_rule_ids))

    if scenario.references:
        table.add_row("References", "\n".join(scenario.references))

    console.print(table)


@scenario_app.command("validate")
def scenario_validate():
    """Validate all scenario files."""
    from sentinelforge.scenarios import validate_all_scenarios

    config = _get_config()
    results = validate_all_scenarios(Path(config.scenarios_dir))

    if not results:
        console.print("[yellow]No scenarios found to validate.[/yellow]")
        return

    all_valid = True
    table = Table(title="Scenario Validation", border_style="blue")
    table.add_column("Scenario", style="cyan")
    table.add_column("Status")
    table.add_column("Issues")

    for sc_id, issues in results.items():
        if issues:
            all_valid = False
            table.add_row(sc_id, "[red]✗ INVALID[/red]", "\n".join(issues))
        else:
            table.add_row(sc_id, "[green]✓ VALID[/green]", "—")

    console.print(table)
    if all_valid:
        console.print("[green]All scenarios are valid.[/green]")


# ─── Run ─────────────────────────────────────────────────────────────────


@app.command()
def run(
    scenario_id: str = typer.Option(..., "--scenario", help="Scenario ID to execute"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Dry-run mode (no actual execution)"),
    execute: bool = typer.Option(False, "--execute", help="Execute the simulation"),
    acknowledge_lab: bool = typer.Option(
        False, "--acknowledge-lab", help="Acknowledge this is a controlled lab environment"
    ),
    timeout: int | None = typer.Option(None, "--timeout", help="Execution timeout (seconds)"),
):
    """Run a simulation scenario."""
    from sentinelforge.execution import execute_dry_run, execute_simulation
    from sentinelforge.scenarios import get_scenario_by_id

    config = _get_config()
    scenario = get_scenario_by_id(Path(config.scenarios_dir), scenario_id)

    if not scenario:
        console.print(f"[red]Scenario not found: {scenario_id}[/red]")
        raise typer.Exit(1)

    if not dry_run and not execute:
        console.print("[yellow]Specify --dry-run or --execute[/yellow]")
        raise typer.Exit(1)

    if dry_run and execute:
        console.print("[yellow]Cannot use both --dry-run and --execute[/yellow]")
        raise typer.Exit(1)

    db = _get_db()

    if dry_run:
        console.print(f"[blue]Executing dry-run for {scenario_id}...[/blue]")
        sim_run = execute_dry_run(scenario)
    else:
        console.print(f"[blue]Executing simulation for {scenario_id}...[/blue]")
        sim_run = execute_simulation(scenario, acknowledge_lab=acknowledge_lab, timeout=timeout)

    db.save_run(sim_run)
    db.close()

    # Display results
    status_color = {
        "success": "green",
        "dry_run": "blue",
        "failed": "red",
        "error": "red",
        "skipped": "yellow",
        "timeout": "red",
    }.get(sim_run.status.value, "white")

    console.print(
        Panel(
            f"[{status_color}]Status: {sim_run.status.value.upper()}[/{status_color}]\n\n"
            f"  Run ID: {sim_run.run_id}\n"
            f"  Scenario: {sim_run.scenario_id}\n"
            f"  Hostname: {sim_run.hostname}\n"
            f"  Start: {sim_run.start_time}\n"
            f"  End: {sim_run.end_time}" + (f"\n  Error: {sim_run.error}" if sim_run.error else ""),
            title="Simulation Result",
            border_style=status_color,
        )
    )

    if sim_run.command_results:
        for i, cr in enumerate(sim_run.command_results, 1):
            console.print(f"\n  [cyan]Command {i}:[/cyan] {cr.command} {' '.join(cr.args)}")
            if cr.stdout:
                for line in cr.stdout.strip().split("\n")[:5]:
                    console.print(f"    {line}")

    console.print(f"\n[dim]Run ID: {sim_run.run_id}[/dim]")


# ─── Telemetry Import ────────────────────────────────────────────────────


@telemetry_app.command("import")
def telemetry_import(
    source: str = typer.Option(..., "--source", help="Telemetry source (sysmon/wazuh/auditd)"),
    file: str = typer.Option(..., "--file", help="Path to telemetry file"),
    run_id: str = typer.Option(..., "--run-id", help="Associated run ID"),
    hostname: str = typer.Option(
        "", "--hostname", help="Fallback hostname for auditd logs without node="
    ),
):
    """Import telemetry data from a file."""
    from sentinelforge.normalization import normalize_events
    from sentinelforge.telemetry import (
        TelemetryError,
        ingest_auditd_with_report,
        ingest_sysmon,
        ingest_wazuh,
    )

    file_path = Path(file)
    if not file_path.exists():
        console.print(f"[red]File not found: {file}[/red]")
        raise typer.Exit(1)

    source_lower = source.lower()
    if source_lower not in ("sysmon", "wazuh", "auditd"):
        console.print(f"[red]Unknown source: {source}. Use 'sysmon', 'wazuh', or 'auditd'.[/red]")
        raise typer.Exit(1)

    parse_warnings: list[str] = []
    try:
        if source_lower == "sysmon":
            events = ingest_sysmon(file_path, run_id)
        elif source_lower == "wazuh":
            events = ingest_wazuh(file_path, run_id)
        else:
            events, parse_errors = ingest_auditd_with_report(
                file_path, run_id=run_id, hostname=hostname
            )
            if parse_errors:
                parse_warnings.append(
                    f"Skipped {len(parse_errors)} malformed auditd record(s) during import."
                )
    except TelemetryError as e:
        console.print(f"[red]Import error: {e}[/red]")
        raise typer.Exit(1)

    # Normalize
    events = normalize_events(events)

    # Store
    db = _get_db()
    count = db.save_events(events)
    db.close()

    console.print(f"[green]✓ Imported {count} {source} event(s) for run {run_id}[/green]")
    for warn in parse_warnings:
        console.print(f"[yellow]Warning: {warn}[/yellow]")


# ─── Validate ────────────────────────────────────────────────────────────


@app.command()
def validate(
    run_id: str = typer.Option(..., "--run-id", help="Run ID to validate"),
    monitoring_health: str = typer.Option(
        "unknown",
        "--monitoring-health",
        help="Monitoring health status (healthy/unhealthy/unknown)",
    ),
    use_wazuh: bool = typer.Option(
        False,
        "--use-wazuh",
        help="Automatically verify Wazuh manager/agent monitoring health via API",
    ),
    agent_id: str | None = typer.Option(
        None, "--agent-id", help="Target Wazuh agent ID for health verification"
    ),
    clock_skew: float | None = typer.Option(
        None, "--clock-skew", help="Clock skew adjustment in seconds (SIEM - host)"
    ),
):
    """Validate detection results for a simulation run."""
    from sentinelforge.detection import correlate_events
    from sentinelforge.integrations.wazuh import WazuhAdapter
    from sentinelforge.scenarios import get_scenario_by_id

    health_map = {
        "healthy": MonitoringHealth.HEALTHY,
        "unhealthy": MonitoringHealth.UNHEALTHY,
        "unknown": MonitoringHealth.UNKNOWN,
    }
    health = health_map.get(monitoring_health.lower(), MonitoringHealth.UNKNOWN)
    monitoring_detail = health.value
    health_source = "manual"
    health_notes = ""

    db = _get_db()
    config = _get_config()

    # Get the run
    sim_run = db.get_run(run_id)
    if not sim_run:
        console.print(f"[red]Run not found: {run_id}[/red]")
        db.close()
        raise typer.Exit(1)

    actual_run_id = sim_run.run_id

    if use_wazuh:
        adapter = WazuhAdapter(config.wazuh)
        assessment = adapter.check_monitoring_health(
            agent_id=agent_id or sim_run.agent_id or None,
            hostname=sim_run.hostname or None,
        )
        health = assessment.overall_health
        monitoring_detail = assessment.status.value
        health_source = "wazuh"
        health_notes = assessment.detail

    # Get the scenario
    scenario = get_scenario_by_id(Path(config.scenarios_dir), sim_run.scenario_id)
    if not scenario:
        console.print(f"[red]Scenario not found: {sim_run.scenario_id}[/red]")
        db.close()
        raise typer.Exit(1)

    # Get events
    events = db.get_events_for_run(actual_run_id)

    # Correlate
    result = correlate_events(
        run=sim_run,
        scenario=scenario,
        events=events,
        monitoring_health=health,
        detection_window_seconds=config.detection_window_seconds,
        grace_period_seconds=config.grace_period_seconds,
        clock_skew_seconds=clock_skew if clock_skew is not None else config.clock_skew_seconds,
        agent_id=agent_id or sim_run.agent_id,
        monitoring_detail=monitoring_detail,
    )

    db.save_result(result)
    db.save_monitoring_health(actual_run_id, health, source=health_source, notes=health_notes)
    db.close()

    # Display result
    class_color = {
        "DETECTED": "green",
        "NOT_DETECTED": "red",
        "INCONCLUSIVE": "yellow",
        "ERROR": "red",
        "SKIPPED": "dim",
    }.get(result.classification.value, "white")

    matched_str = ", ".join(result.matched_criteria) if result.matched_criteria else "none"
    unmatched_str = ", ".join(result.unmatched_criteria) if result.unmatched_criteria else "none"

    console.print(
        Panel(
            f"[{class_color}]{result.classification.value}[/{class_color}]\n\n"
            f"  Explanation: {result.explanation}\n"
            f"  Events: {result.events_collected} | Alerts: {result.alerts_observed}"
            + (
                f" (duplicates filtered: {result.duplicate_alerts_filtered})"
                if result.duplicate_alerts_filtered
                else ""
            )
            + "\n"
            f"  Matching alerts: {len(result.matching_alert_ids)}\n"
            f"  Matched criteria: {matched_str}\n"
            f"  Unmatched criteria: {unmatched_str}\n"
            f"  Latency: {f'{result.detection_latency_seconds:.2f}s' if result.detection_latency_seconds is not None else 'N/A'}\n"
            f"  Monitoring: {result.monitoring_health.value} ({result.monitoring_detail})",
            title=f"Detection Validation — {sim_run.scenario_id}",
            border_style=class_color,
        )
    )

    if result.inconclusive_reasons:
        console.print("\n[yellow]Inconclusive Reasons:[/yellow]")
        for reason in result.inconclusive_reasons:
            console.print(f"  • {reason}")

    if result.recommendations:
        console.print("\n[cyan]Recommendations:[/cyan]")
        for rec in result.recommendations:
            console.print(f"  • {rec}")


# ─── Results ─────────────────────────────────────────────────────────────


@results_app.command("list")
def results_list():
    """List all validation results."""
    db = _get_db()
    results = db.get_all_results()
    runs = db.get_all_runs()
    db.close()

    if not runs:
        console.print("[yellow]No runs found.[/yellow]")
        return

    {r.run_id: r for r in runs}
    result_map = {r.run_id: r for r in results}

    table = Table(title="Simulation Runs & Results", border_style="blue")
    table.add_column("Run ID", style="cyan", max_width=12)
    table.add_column("Scenario")
    table.add_column("Status")
    table.add_column("Classification")
    table.add_column("Time")

    for r in runs:
        result = result_map.get(r.run_id)
        class_str = "—"
        if result:
            cc = {
                "DETECTED": "green",
                "NOT_DETECTED": "red",
                "INCONCLUSIVE": "yellow",
                "ERROR": "red",
                "SKIPPED": "dim",
            }.get(result.classification.value, "white")
            class_str = f"[{cc}]{result.classification.value}[/{cc}]"

        table.add_row(
            r.run_id[:12] + "…",
            r.scenario_id,
            r.status.value,
            class_str,
            str(r.start_time)[:19] if r.start_time else "—",
        )

    console.print(table)


@results_app.command("show")
def results_show(run_id: str = typer.Argument(..., help="Run ID")):
    """Show detailed results for a specific run."""
    db = _get_db()
    sim_run = db.get_run(run_id)
    if not sim_run:
        console.print(f"[red]Run not found: {run_id}[/red]")
        db.close()
        raise typer.Exit(1)

    actual_run_id = sim_run.run_id
    result = db.get_result_for_run(actual_run_id)
    events = db.get_events_for_run(actual_run_id)
    db.close()

    console.print(
        Panel(
            f"  Scenario: {sim_run.scenario_id} — {sim_run.scenario_name}\n"
            f"  Status: {sim_run.status.value}\n"
            f"  Hostname: {sim_run.hostname}\n"
            f"  Start: {sim_run.start_time}\n"
            f"  End: {sim_run.end_time}\n"
            f"  Dry run: {sim_run.dry_run}"
            + (f"\n  Error: {sim_run.error}" if sim_run.error else ""),
            title=f"Run: {sim_run.run_id}",
            border_style="blue",
        )
    )

    if result:
        class_color = {
            "DETECTED": "green",
            "NOT_DETECTED": "red",
            "INCONCLUSIVE": "yellow",
            "ERROR": "red",
            "SKIPPED": "dim",
        }.get(result.classification.value, "white")

        console.print(
            Panel(
                f"  Classification: [{class_color}]{result.classification.value}[/{class_color}]\n"
                f"  Events: {result.events_collected} | Alerts: {result.alerts_observed}\n"
                f"  Matching alerts: {len(result.matching_alert_ids)}\n"
                f"  Matched criteria: {', '.join(result.matched_criteria) if result.matched_criteria else 'none'}\n"
                f"  Unmatched criteria: {', '.join(result.unmatched_criteria) if result.unmatched_criteria else 'none'}\n"
                f"  Latency: {f'{result.detection_latency_seconds:.2f}s' if result.detection_latency_seconds is not None else 'N/A'}\n"
                f"  Health: {result.monitoring_health.value}"
                + (f" ({result.monitoring_detail})" if result.monitoring_detail else "")
                + (
                    f"\n  Evidence SHA-256: {result.evidence_sha256}"
                    if result.evidence_sha256
                    else ""
                )
                + f"\n\n  Explanation: {result.explanation}",
                title="Validation Result",
                border_style=class_color,
            )
        )
    else:
        console.print("[yellow]No validation result yet. Run 'sentinelforge validate'.[/yellow]")

    if events:
        console.print(f"\n[cyan]Associated Events ({len(events)}):[/cyan]")
        for ev in events[:10]:
            console.print(
                f"  [{ev.source.value}] {ev.timestamp} | {ev.rule_id or ev.event_type} | "
                f"{ev.process_name} | {ev.command_line[:60]}"
            )
        if len(events) > 10:
            console.print(f"  [dim]... and {len(events) - 10} more[/dim]")


# ─── Reports ─────────────────────────────────────────────────────────────


@report_app.command("generate")
def report_generate(
    run_id: str = typer.Option(..., "--run-id", help="Run ID to report on"),
    format: str = typer.Option("html", "--format", help="Report format (html/json)"),
):
    """Generate a report for a specific run."""
    from sentinelforge.reporting import ReportGenerator
    from sentinelforge.scenarios import get_scenario_by_id

    db = _get_db()
    config = _get_config()

    sim_run = db.get_run(run_id)
    if not sim_run:
        console.print(f"[red]Run not found: {run_id}[/red]")
        db.close()
        raise typer.Exit(1)

    actual_run_id = sim_run.run_id
    result = db.get_result_for_run(actual_run_id)
    db.close()
    if not result:
        console.print(f"[red]No validation result for run {run_id}. Run 'validate' first.[/red]")
        raise typer.Exit(1)

    scenario = get_scenario_by_id(Path(config.scenarios_dir), sim_run.scenario_id)
    attack_technique = ""
    if scenario:
        attack_technique = (
            f"{scenario.attack_mapping.technique_id} — {scenario.attack_mapping.technique_name}"
        )

    reporter = ReportGenerator(
        templates_dir=Path(config.templates_dir),
        reports_dir=Path(config.reports_dir),
    )

    if format.lower() == "json":
        path = reporter.generate_individual_json(sim_run, result, attack_technique)
    else:
        path = reporter.generate_individual_html(sim_run, result, attack_technique)

    console.print(f"[green]✓ Report generated: {path}[/green]")


@report_app.command("campaign")
def report_campaign():
    """Generate a campaign summary report."""
    from sentinelforge.reporting import ReportGenerator
    from sentinelforge.scenarios import load_all_scenarios

    db = _get_db()
    config = _get_config()

    runs = db.get_all_runs()
    results = db.get_all_results()
    db.close()

    if not results:
        console.print(
            "[yellow]No validation results found. Run simulations and validate first.[/yellow]"
        )
        return

    scenarios = load_all_scenarios(Path(config.scenarios_dir))
    scenario_map = {s.id: s for s in scenarios}

    reporter = ReportGenerator(
        templates_dir=Path(config.templates_dir),
        reports_dir=Path(config.reports_dir),
    )

    html_path = reporter.generate_campaign_html(runs, results, scenario_map)
    json_path = reporter.generate_campaign_json(runs, results, scenario_map)

    console.print(f"[green]✓ Campaign HTML report: {html_path}[/green]")
    console.print(f"[green]✓ Campaign JSON report: {json_path}[/green]")


# ─── Demo ────────────────────────────────────────────────────────────────


@app.command()
def demo():
    """Run a self-contained demonstration with synthetic data."""
    import uuid

    from sentinelforge.detection import correlate_events
    from sentinelforge.reporting import ReportGenerator
    from sentinelforge.scenarios import load_all_scenarios
    from sentinelforge.storage import Database

    console.print(
        Panel(
            "[bold blue]SentinelForge Demo[/bold blue]\n\n"
            "Running a self-contained demonstration using synthetic data.\n"
            "No external services required.",
            title="🛡️ Demo Mode",
            border_style="blue",
        )
    )

    config = _get_config()
    db = Database(config.db_path)
    db.initialize()

    scenarios = load_all_scenarios(Path(config.scenarios_dir))
    if not scenarios:
        console.print("[red]No scenarios found. Run 'sentinelforge init' first.[/red]")
        return

    scenario_map = {s.id: s for s in scenarios}
    all_runs: list[SimulationRun] = []
    all_results: list[ValidationResult] = []

    # --- Demo 1: DETECTED scenario (SF-WIN-001) ---
    console.print("\n[cyan]━━━ Demo 1: Simulating DETECTED scenario ━━━[/cyan]")

    sc1 = scenario_map.get("SF-WIN-001", scenarios[0])
    now = datetime.now(UTC)
    run1_id = str(uuid.uuid4())

    run1 = SimulationRun(
        run_id=run1_id,
        scenario_id=sc1.id,
        scenario_name=sc1.name,
        hostname="YOURPC",
        os_type="Windows",
        status=ExecutionStatus.SUCCESS,
        dry_run=False,
        start_time=now - timedelta(minutes=5),
        end_time=now - timedelta(minutes=4, seconds=55),
    )
    db.save_run(run1)
    all_runs.append(run1)

    # Synthetic Sysmon telemetry
    sysmon_events = [
        NormalizedEvent(
            source=TelemetrySource.SYSMON,
            timestamp=now - timedelta(minutes=4, seconds=58),
            hostname="yourpc",
            event_type="1",
            process_name="hostname.exe",
            process_id=4321,
            parent_process="cmd.exe",
            command_line="hostname.exe",
            user="LAB\\analyst",
            run_id=run1_id,
        ),
    ]

    # Synthetic Wazuh alert - matching
    wazuh_events = [
        NormalizedEvent(
            source=TelemetrySource.WAZUH,
            timestamp=now - timedelta(minutes=4, seconds=50),
            hostname="yourpc",
            event_type="92001",
            process_name="hostname.exe",
            command_line="hostname.exe",
            rule_id="92001",
            rule_description="Sysmon - Process creation: hostname.exe [SYNTHETIC]",
            rule_level=5,
            attack_tactic="Discovery",
            attack_technique="T1082",
            run_id=run1_id,
        ),
    ]

    all_events_1 = sysmon_events + wazuh_events
    db.save_events(all_events_1)

    result1 = correlate_events(
        run=run1,
        scenario=sc1,
        events=all_events_1,
        monitoring_health=MonitoringHealth.HEALTHY,
        detection_window_seconds=config.detection_window_seconds,
        grace_period_seconds=config.grace_period_seconds,
    )
    db.save_result(result1)
    all_results.append(result1)

    _print_demo_result(run1, result1)

    # --- Demo 2: NOT_DETECTED scenario (SF-WIN-002) ---
    console.print("\n[cyan]━━━ Demo 2: Simulating NOT_DETECTED scenario ━━━[/cyan]")

    sc2 = scenario_map.get("SF-WIN-002", scenarios[min(1, len(scenarios) - 1)])
    run2_id = str(uuid.uuid4())

    run2 = SimulationRun(
        run_id=run2_id,
        scenario_id=sc2.id,
        scenario_name=sc2.name,
        hostname="YOURPC",
        os_type="Windows",
        status=ExecutionStatus.SUCCESS,
        dry_run=False,
        start_time=now - timedelta(minutes=3),
        end_time=now - timedelta(minutes=2, seconds=55),
    )
    db.save_run(run2)
    all_runs.append(run2)

    # Sysmon events exist but no matching Wazuh alert
    sysmon_only = [
        NormalizedEvent(
            source=TelemetrySource.SYSMON,
            timestamp=now - timedelta(minutes=2, seconds=58),
            hostname="yourpc",
            event_type="1",
            process_name="whoami.exe",
            process_id=5678,
            parent_process="cmd.exe",
            command_line="whoami.exe /all",
            user="LAB\\analyst",
            run_id=run2_id,
        ),
    ]

    # Unrelated Wazuh alert (should NOT match)
    unrelated_wazuh = [
        NormalizedEvent(
            source=TelemetrySource.WAZUH,
            timestamp=now - timedelta(minutes=2, seconds=45),
            hostname="yourpc",
            event_type="5502",
            rule_id="5502",
            rule_description="Login session opened [SYNTHETIC]",
            rule_level=3,
            run_id=run2_id,
        ),
    ]

    all_events_2 = sysmon_only + unrelated_wazuh
    db.save_events(all_events_2)

    result2 = correlate_events(
        run=run2,
        scenario=sc2,
        events=all_events_2,
        monitoring_health=MonitoringHealth.HEALTHY,
        detection_window_seconds=config.detection_window_seconds,
        grace_period_seconds=config.grace_period_seconds,
    )
    db.save_result(result2)
    all_results.append(result2)

    _print_demo_result(run2, result2)

    # --- Demo 3: INCONCLUSIVE scenario (SF-WIN-003) ---
    console.print("\n[cyan]━━━ Demo 3: Simulating INCONCLUSIVE scenario ━━━[/cyan]")

    sc3 = scenario_map.get("SF-WIN-003", scenarios[min(2, len(scenarios) - 1)])
    run3_id = str(uuid.uuid4())

    run3 = SimulationRun(
        run_id=run3_id,
        scenario_id=sc3.id,
        scenario_name=sc3.name,
        hostname="YOURPC",
        os_type="Windows",
        status=ExecutionStatus.SUCCESS,
        dry_run=False,
        start_time=now - timedelta(minutes=1),
        end_time=now - timedelta(seconds=55),
    )
    db.save_run(run3)
    all_runs.append(run3)

    # No events at all, monitoring health unknown
    result3 = correlate_events(
        run=run3,
        scenario=sc3,
        events=[],
        monitoring_health=MonitoringHealth.UNKNOWN,
        detection_window_seconds=config.detection_window_seconds,
        grace_period_seconds=config.grace_period_seconds,
    )
    db.save_result(result3)
    all_results.append(result3)

    _print_demo_result(run3, result3)

    # --- Generate reports ---
    console.print("\n[cyan]━━━ Generating Reports ━━━[/cyan]")

    reporter = ReportGenerator(
        templates_dir=Path(config.templates_dir),
        reports_dir=Path(config.reports_dir),
    )

    for run_item, result_item in zip(all_runs, all_results):
        sc = scenario_map.get(run_item.scenario_id)
        attack_tech = ""
        if sc:
            attack_tech = f"{sc.attack_mapping.technique_id} — {sc.attack_mapping.technique_name}"
        path = reporter.generate_individual_html(run_item, result_item, attack_tech, synthetic=True)
        console.print(f"  [green]✓ Individual report: {path}[/green]")

    campaign_path = reporter.generate_campaign_html(
        all_runs, all_results, scenario_map, synthetic=True
    )
    campaign_json = reporter.generate_campaign_json(
        all_runs, all_results, scenario_map, synthetic=True
    )

    console.print(f"  [green]✓ Campaign HTML: {campaign_path}[/green]")
    console.print(f"  [green]✓ Campaign JSON: {campaign_json}[/green]")

    # --- Summary ---
    console.print(
        Panel(
            "[bold]Demo Complete![/bold]\n\n"
            f"  Scenarios tested: {len(all_results)}\n"
            f"  DETECTED: {sum(1 for r in all_results if r.classification == DetectionClassification.DETECTED)}\n"
            f"  NOT_DETECTED: {sum(1 for r in all_results if r.classification == DetectionClassification.NOT_DETECTED)}\n"
            f"  INCONCLUSIVE: {sum(1 for r in all_results if r.classification == DetectionClassification.INCONCLUSIVE)}\n\n"
            "[yellow]⚠️  All data is SYNTHETIC — for demonstration only[/yellow]",
            title="🛡️ Demo Summary",
            border_style="green",
        )
    )

    db.close()


def _print_demo_result(run: SimulationRun, result: ValidationResult):
    """Print a demo result summary."""
    class_color = {
        "DETECTED": "green",
        "NOT_DETECTED": "red",
        "INCONCLUSIVE": "yellow",
        "ERROR": "red",
        "SKIPPED": "dim",
    }.get(result.classification.value, "white")

    console.print(
        f"  Scenario: {run.scenario_id} — {run.scenario_name}\n"
        f"  Classification: [{class_color}]{result.classification.value}[/{class_color}]\n"
        f"  Events: {result.events_collected} | Alerts: {result.alerts_observed}\n"
        f"  Latency: {f'{result.detection_latency_seconds:.2f}s' if result.detection_latency_seconds else 'N/A'}\n"
        f"  Explanation: {result.explanation}"
    )


# ─── Wazuh SIEM ──────────────────────────────────────────────────────────


def _get_wazuh_adapter():
    from sentinelforge.integrations.wazuh import WazuhAdapter

    config = _get_config()
    return config, WazuhAdapter(config.wazuh)


@wazuh_app.command("test-connection")
def wazuh_test_connection():
    """Test Wazuh Manager connectivity, TLS, authentication, and API health."""
    config, adapter = _get_wazuh_adapter()
    issues = config.wazuh.validate_settings()
    if issues:
        console.print("[red]Wazuh configuration incomplete:[/red]")
        for issue in issues:
            console.print(f"  • {issue}")
        console.print("[dim]Configure credentials in your local .env file.[/dim]")
        raise typer.Exit(1)

    diag = adapter.test_connection_result()

    table = Table(title="Wazuh Connection Diagnostics", border_style="blue")
    table.add_column("Check", style="cyan")
    table.add_column("Status")
    table.add_column("Detail")

    def _row(label: str, ok: bool, detail: str = ""):
        badge = "[green]✓ PASS[/green]" if ok else "[red]✗ FAIL[/red]"
        table.add_row(label, badge, detail)

    _row("DNS Resolution", diag.dns_resolved, diag.resolved_ip or diag.host)
    _row("TCP Reachable", diag.tcp_reachable, f"{diag.host}:{diag.port}")
    _row("HTTPS Reachable", diag.https_reachable, f"https://{diag.host}:{diag.port}")
    _row(
        "TLS Verification",
        diag.tls_verified or not config.wazuh.verify_tls,
        "Verified" if diag.tls_verified else "Disabled/Failed",
    )
    _row(
        "API Authentication", diag.authenticated, "JWT acquired" if diag.authenticated else "Failed"
    )
    _row(
        "Manager API Health",
        diag.api_healthy,
        diag.manager_info.version if diag.manager_info else "Unavailable",
    )

    console.print(table)

    for warn in diag.warnings:
        console.print(f"[yellow]Warning: {warn}[/yellow]")
    for err in diag.errors:
        console.print(f"[red]Error: {err}[/red]")

    if diag.errors or not diag.authenticated or not diag.api_healthy:
        raise typer.Exit(1)

    console.print(
        f"[green]✓ Wazuh Manager connection verified in {diag.latency_ms or 0:.1f} ms[/green]"
    )


@wazuh_app.command("status")
def wazuh_status(
    agent_id: str | None = typer.Option(None, "--agent-id", help="Check a specific agent ID"),
    hostname: str | None = typer.Option(None, "--hostname", help="Check a specific agent hostname"),
):
    """Check Wazuh Manager and optional target agent monitoring health."""
    config, adapter = _get_wazuh_adapter()
    if not config.wazuh.is_configured:
        console.print("[red]Wazuh is not configured. Populate WAZUH_* variables in .env.[/red]")
        raise typer.Exit(1)

    assessment = adapter.check_monitoring_health(agent_id=agent_id, hostname=hostname)

    health_color = {
        MonitoringHealth.HEALTHY: "green",
        MonitoringHealth.UNHEALTHY: "red",
        MonitoringHealth.UNKNOWN: "yellow",
    }.get(assessment.overall_health, "white")

    console.print(
        Panel(
            f"[{health_color}]Overall Health: {assessment.overall_health.value.upper()}[/{health_color}]\n\n"
            f"  Monitoring State: {assessment.status.value}\n"
            f"  Manager Reachable: {assessment.manager_reachable}\n"
            f"  API Healthy: {assessment.api_healthy}\n"
            + (
                f"  Agent: {assessment.agent_id} ({assessment.agent_name}) — {assessment.agent_status}\n"
                if assessment.agent_id or assessment.agent_name
                else ""
            )
            + f"  Detail: {assessment.detail}",
            title="Wazuh Monitoring Status",
            border_style=health_color,
        )
    )

    if assessment.overall_health != MonitoringHealth.HEALTHY:
        raise typer.Exit(1)


@wazuh_app.command("agents")
def wazuh_agents(
    status: str | None = typer.Option(
        None,
        "--status",
        help="Filter by agent status (active, disconnected, never_connected, pending)",
    ),
    search: str | None = typer.Option(None, "--search", help="Search agents by name or IP"),
    limit: int = typer.Option(100, "--limit", min=1, max=5000, help="Maximum agents to display"),
):
    """List registered Wazuh agents and their connectivity status."""
    from sentinelforge.integrations.wazuh import WazuhError

    config, adapter = _get_wazuh_adapter()
    if not config.wazuh.is_configured:
        console.print("[red]Wazuh is not configured. Populate WAZUH_* variables in .env.[/red]")
        raise typer.Exit(1)

    try:
        agents = adapter.list_agents(status=status, search=search, limit=limit)
    except WazuhError as exc:
        console.print(f"[red]Failed to query Wazuh agents: {exc}[/red]")
        raise typer.Exit(1) from exc

    if not agents:
        console.print("[yellow]No Wazuh agents matched the filter.[/yellow]")
        return

    table = Table(title=f"Wazuh Agents ({len(agents)})", border_style="blue")
    table.add_column("ID", style="cyan")
    table.add_column("Name")
    table.add_column("IP")
    table.add_column("Status")
    table.add_column("OS")
    table.add_column("Version")

    for ag in agents:
        st_color = {
            "active": "green",
            "disconnected": "red",
            "never_connected": "yellow",
        }.get(ag.status, "dim")
        os_str = " ".join(p for p in (ag.os_name, ag.os_version) if p) or ag.os_platform or "—"
        table.add_row(
            ag.id,
            ag.name or "—",
            ag.ip or "—",
            f"[{st_color}]{ag.status}[/{st_color}]",
            os_str,
            ag.version or "—",
        )

    console.print(table)


@wazuh_app.command("alerts")
def wazuh_alerts(
    minutes: int = typer.Option(60, "--minutes", min=1, help="Lookback window in minutes"),
    agent_id: str | None = typer.Option(None, "--agent-id", help="Filter by agent ID"),
    hostname: str | None = typer.Option(None, "--hostname", help="Filter by agent hostname"),
    rule_id: list[str] = typer.Option(None, "--rule-id", help="Filter by rule ID (repeatable)"),
    min_level: int | None = typer.Option(None, "--min-level", min=0, help="Minimum rule level"),
    limit: int = typer.Option(50, "--limit", min=1, max=5000, help="Maximum alerts to return"),
    file: str | None = typer.Option(
        None, "--file", help="Optional exported Wazuh alerts JSON/JSONL file instead of live API"
    ),
):
    """Retrieve and display recent Wazuh alerts."""
    from sentinelforge.integrations.wazuh import WazuhError

    config, adapter = _get_wazuh_adapter()
    alerts_path = Path(file) if file else None
    if alerts_path is not None and not alerts_path.exists():
        console.print(f"[red]File not found: {file}[/red]")
        raise typer.Exit(1)

    if alerts_path is None and not config.wazuh.is_configured:
        console.print(
            "[red]Wazuh is not configured. Set WAZUH_* in .env or pass --file <alerts.jsonl>.[/red]"
        )
        raise typer.Exit(1)

    end_ts = datetime.now(UTC)
    start_ts = end_ts - timedelta(minutes=minutes) if alerts_path is None else None

    try:
        events = adapter.collect_alerts(
            start_time=start_ts,
            end_time=end_ts if start_ts else None,
            agent_id=agent_id,
            hostname=hostname,
            rule_ids=rule_id or None,
            min_level=min_level,
            limit=limit,
            alerts_file=alerts_path,
        )
    except WazuhError as exc:
        console.print(f"[red]Failed to retrieve Wazuh alerts: {exc}[/red]")
        raise typer.Exit(1) from exc

    if not events:
        console.print("[yellow]No matching Wazuh alerts found.[/yellow]")
        return

    table = Table(title=f"Wazuh Alerts ({len(events)})", border_style="blue")
    table.add_column("Timestamp", style="cyan")
    table.add_column("Agent")
    table.add_column("Rule")
    table.add_column("Lvl")
    table.add_column("Description")

    for ev in events:
        table.add_row(
            ev.timestamp.isoformat()[:19] if ev.timestamp else "—",
            f"{ev.agent_id}:{ev.hostname}" if ev.agent_id else (ev.hostname or "—"),
            ev.rule_id or "—",
            str(ev.rule_level) if ev.rule_level is not None else "—",
            ev.rule_description[:70] or "—",
        )

    console.print(table)


@wazuh_app.command("collect")
def wazuh_collect(
    run_id: str = typer.Option(
        ..., "--run-id", help="Simulation run ID to attach collected alerts"
    ),
    agent_id: str | None = typer.Option(None, "--agent-id", help="Filter by agent ID"),
    rule_id: list[str] = typer.Option(None, "--rule-id", help="Filter by rule ID (repeatable)"),
    min_level: int | None = typer.Option(None, "--min-level", min=0, help="Minimum rule level"),
    limit: int = typer.Option(500, "--limit", min=1, max=10000, help="Maximum alerts to collect"),
    file: str | None = typer.Option(
        None, "--file", help="Optional exported Wazuh alerts JSON/JSONL file"
    ),
):
    """Collect Wazuh alerts for a simulation run window and persist them to SQLite."""
    from sentinelforge.integrations.wazuh import WazuhError
    from sentinelforge.normalization import normalize_events

    config, adapter = _get_wazuh_adapter()
    alerts_path = Path(file) if file else None
    if alerts_path is not None and not alerts_path.exists():
        console.print(f"[red]File not found: {file}[/red]")
        raise typer.Exit(1)

    if alerts_path is None and not config.wazuh.is_configured:
        console.print(
            "[red]Wazuh is not configured. Set WAZUH_* in .env or pass --file <alerts.jsonl>.[/red]"
        )
        raise typer.Exit(1)

    db = _get_db()
    sim_run = db.get_run(run_id)
    if not sim_run:
        db.close()
        console.print(f"[red]Run not found: {run_id}[/red]")
        raise typer.Exit(1)

    win_start = (
        sim_run.start_time - timedelta(seconds=config.grace_period_seconds)
        if sim_run.start_time
        else None
    )
    win_end = (
        (sim_run.end_time or sim_run.start_time)
        + timedelta(seconds=config.detection_window_seconds + config.grace_period_seconds)
        if sim_run.start_time
        else None
    )

    try:
        events = adapter.collect_alerts(
            start_time=win_start,
            end_time=win_end,
            agent_id=agent_id or sim_run.agent_id or None,
            hostname=sim_run.hostname or None,
            rule_ids=rule_id or None,
            min_level=min_level,
            limit=limit,
            run_id=sim_run.run_id,
            alerts_file=alerts_path,
        )
    except WazuhError as exc:
        db.close()
        console.print(f"[red]Alert collection failed: {exc}[/red]")
        raise typer.Exit(1) from exc

    normalized = normalize_events(events)
    saved = db.save_events(normalized) if normalized else 0
    db.close()

    console.print(
        f"[green]✓ Collected and stored {saved} unique Wazuh alert(s) for run {sim_run.run_id}[/green]"
    )


# ─── Workflow ────────────────────────────────────────────────────────────


@workflow_app.command("run")
def workflow_run(
    scenario_id: str = typer.Option(..., "--scenario", help="Scenario ID to validate"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Dry-run mode (safe preview)"),
    execute: bool = typer.Option(False, "--execute", help="Execute live simulation"),
    acknowledge_lab: bool = typer.Option(
        False, "--acknowledge-lab", help="Acknowledge controlled lab authorization"
    ),
    agent_id: str | None = typer.Option(None, "--agent-id", help="Target Wazuh agent ID"),
    telemetry_file: str | None = typer.Option(
        None, "--telemetry-file", help="Optional local Sysmon or auditd telemetry file"
    ),
    telemetry_source: str = typer.Option(
        "sysmon", "--telemetry-source", help="Local telemetry source (sysmon/auditd)"
    ),
    alerts_file: str | None = typer.Option(
        None, "--alerts-file", help="Optional exported Wazuh alerts JSON/JSONL file"
    ),
    wait_seconds: int = typer.Option(
        0, "--wait", min=0, max=300, help="Seconds to wait for SIEM alert indexing"
    ),
    timeout: int | None = typer.Option(None, "--timeout", help="Command timeout in seconds"),
    no_report: bool = typer.Option(False, "--no-report", help="Skip HTML/JSON report generation"),
):
    """Run the automated purple team validation workflow end-to-end."""
    from sentinelforge.core.workflow import run_validation_workflow
    from sentinelforge.integrations.wazuh import WazuhAdapter
    from sentinelforge.scenarios import get_scenario_by_id

    if not dry_run and not execute:
        console.print("[yellow]Specify --dry-run or --execute[/yellow]")
        raise typer.Exit(1)
    if dry_run and execute:
        console.print("[yellow]Cannot combine --dry-run and --execute[/yellow]")
        raise typer.Exit(1)
    if execute and not acknowledge_lab:
        console.print("[red]Live execution requires --acknowledge-lab[/red]")
        raise typer.Exit(1)

    t_path = Path(telemetry_file) if telemetry_file else None
    a_path = Path(alerts_file) if alerts_file else None
    if t_path and not t_path.exists():
        console.print(f"[red]Telemetry file not found: {telemetry_file}[/red]")
        raise typer.Exit(1)
    if a_path and not a_path.exists():
        console.print(f"[red]Alerts file not found: {alerts_file}[/red]")
        raise typer.Exit(1)

    config = _get_config()
    scenario = get_scenario_by_id(Path(config.scenarios_dir), scenario_id)
    if not scenario:
        console.print(f"[red]Scenario not found: {scenario_id}[/red]")
        raise typer.Exit(1)

    db = _get_db()
    adapter = WazuhAdapter(config.wazuh) if (config.wazuh.is_configured or a_path) else None

    try:
        outcome = run_validation_workflow(
            scenario=scenario,
            config=config,
            db=db,
            adapter=adapter,
            execute=execute,
            acknowledge_lab=acknowledge_lab,
            timeout=timeout,
            agent_id=agent_id,
            telemetry_file=t_path,
            telemetry_source=telemetry_source,
            alerts_file=a_path,
            wait_seconds=wait_seconds,
            generate_reports=not no_report,
        )
    except ValueError as exc:
        db.close()
        console.print(f"[red]Workflow blocked: {exc}[/red]")
        raise typer.Exit(1) from exc
    finally:
        db.close()

    res = outcome.result
    console.print(
        Panel(
            f"Run ID: {outcome.run.run_id}\n"
            f"Scenario: {outcome.run.scenario_id}\n"
            f"Classification: {res.classification.value}\n"
            f"Monitoring: {res.monitoring_health.value} ({res.monitoring_detail})\n"
            f"Events Saved: {outcome.events_saved} | Matching Alerts: {len(res.matching_alert_ids)}\n"
            f"Explanation: {res.explanation}",
            title="Automated Validation Workflow",
            border_style="blue",
        )
    )
    for warn in outcome.warnings:
        console.print(f"[yellow]Warning: {warn}[/yellow]")
    if outcome.html_report_path:
        console.print(f"[green]✓ HTML report: {outcome.html_report_path}[/green]")
    if outcome.json_report_path:
        console.print(f"[green]✓ JSON report: {outcome.json_report_path}[/green]")


# ─── Entry point ─────────────────────────────────────────────────────────


def app_entry():
    """Main entry point for the CLI."""
    app()


if __name__ == "__main__":
    app()
