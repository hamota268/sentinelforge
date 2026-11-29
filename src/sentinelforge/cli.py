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

app.add_typer(scenario_app, name="scenario")
app.add_typer(telemetry_app, name="telemetry")
app.add_typer(results_app, name="results")
app.add_typer(report_app, name="report")
app.add_typer(system_app, name="system")


def version_callback(value: bool):
    if value:
        console.print("[blue]SentinelForge[/blue] v0.1.0")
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
    for d in ("data", "reports", "configs", "scenarios/windows"):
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
    source: str = typer.Option(..., "--source", help="Telemetry source (sysmon/wazuh)"),
    file: str = typer.Option(..., "--file", help="Path to telemetry file"),
    run_id: str = typer.Option(..., "--run-id", help="Associated run ID"),
):
    """Import telemetry data from a file."""
    from sentinelforge.normalization import normalize_events
    from sentinelforge.telemetry import TelemetryError, ingest_sysmon, ingest_wazuh

    file_path = Path(file)
    if not file_path.exists():
        console.print(f"[red]File not found: {file}[/red]")
        raise typer.Exit(1)

    source_lower = source.lower()
    if source_lower not in ("sysmon", "wazuh"):
        console.print(f"[red]Unknown source: {source}. Use 'sysmon' or 'wazuh'.[/red]")
        raise typer.Exit(1)

    try:
        if source_lower == "sysmon":
            events = ingest_sysmon(file_path, run_id)
        else:
            events = ingest_wazuh(file_path, run_id)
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


# ─── Validate ────────────────────────────────────────────────────────────


@app.command()
def validate(
    run_id: str = typer.Option(..., "--run-id", help="Run ID to validate"),
    monitoring_health: str = typer.Option(
        "unknown",
        "--monitoring-health",
        help="Monitoring health status (healthy/unhealthy/unknown)",
    ),
):
    """Validate detection results for a simulation run."""
    from sentinelforge.detection import correlate_events
    from sentinelforge.scenarios import get_scenario_by_id

    health_map = {
        "healthy": MonitoringHealth.HEALTHY,
        "unhealthy": MonitoringHealth.UNHEALTHY,
        "unknown": MonitoringHealth.UNKNOWN,
    }
    health = health_map.get(monitoring_health.lower(), MonitoringHealth.UNKNOWN)

    db = _get_db()
    config = _get_config()

    # Get the run
    sim_run = db.get_run(run_id)
    if not sim_run:
        console.print(f"[red]Run not found: {run_id}[/red]")
        db.close()
        raise typer.Exit(1)

    actual_run_id = sim_run.run_id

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
    )

    db.save_result(result)
    db.save_monitoring_health(run_id, health)
    db.close()

    # Display result
    class_color = {
        "DETECTED": "green",
        "NOT_DETECTED": "red",
        "INCONCLUSIVE": "yellow",
        "ERROR": "red",
        "SKIPPED": "dim",
    }.get(result.classification.value, "white")

    console.print(
        Panel(
            f"[{class_color}]{result.classification.value}[/{class_color}]\n\n"
            f"  Explanation: {result.explanation}\n"
            f"  Events: {result.events_collected} | Alerts: {result.alerts_observed}\n"
            f"  Matching alerts: {len(result.matching_alert_ids)}\n"
            f"  Latency: {f'{result.detection_latency_seconds:.2f}s' if result.detection_latency_seconds else 'N/A'}\n"
            f"  Monitoring: {result.monitoring_health.value}",
            title=f"Detection Validation — {sim_run.scenario_id}",
            border_style=class_color,
        )
    )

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
                f"  Latency: {f'{result.detection_latency_seconds:.2f}s' if result.detection_latency_seconds else 'N/A'}\n"
                f"  Health: {result.monitoring_health.value}\n\n"
                f"  Explanation: {result.explanation}",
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


# ─── Entry point ─────────────────────────────────────────────────────────


def app_entry():
    """Main entry point for the CLI."""
    app()


if __name__ == "__main__":
    app()
