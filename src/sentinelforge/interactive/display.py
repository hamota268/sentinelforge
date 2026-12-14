"""Rich rendering helpers for the interactive interface.

All user- or file-supplied strings are escaped before interpolation so a
scenario name or error message cannot corrupt Rich markup.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from sentinelforge.interactive.menu import MenuSection
from sentinelforge.models import (
    AppConfig,
    DetectionClassification,
    MonitoringHealth,
    SimulationRun,
    ValidationResult,
)
from sentinelforge.services.demo import DemoOutcome
from sentinelforge.services.results import RunDetails, RunOverview
from sentinelforge.services.system import (
    DatabaseDiagnostics,
    InitSummary,
    SystemSnapshot,
)

CLASSIFICATION_COLORS = {
    "DETECTED": "green",
    "NOT_DETECTED": "red",
    "INCONCLUSIVE": "yellow",
    "ERROR": "red",
    "SKIPPED": "dim",
}

STATUS_COLORS = {
    "success": "green",
    "dry_run": "blue",
    "failed": "red",
    "error": "red",
    "skipped": "yellow",
    "timeout": "red",
}

HEALTH_COLORS = {
    MonitoringHealth.HEALTHY: "green",
    MonitoringHealth.UNHEALTHY: "red",
    MonitoringHealth.UNKNOWN: "yellow",
}


def banner(console: Console, project_root: Path) -> None:
    """Render the product banner."""
    from sentinelforge import __version__

    console.print(
        Panel(
            "[bold blue]SentinelForge[/bold blue] — Automated Purple Team Validation Platform\n"
            f"Version {__version__}  |  Project: {escape(str(project_root))}\n"
            "[dim]Use the numbered menu. Press 0 to go back or exit.[/dim]",
            border_style="blue",
        )
    )


def render_sections(console: Console, sections: tuple[MenuSection, ...]) -> None:
    """Render the top-level category table."""
    table = Table(title="Main Menu", border_style="blue")
    table.add_column("#", style="cyan", justify="right", width=3)
    table.add_column("Category", style="bold")
    table.add_column("What you can do")
    for index, section in enumerate(sections, 1):
        table.add_row(str(index), section.title, section.summary)
    console.print(table)


def render_section(console: Console, section: MenuSection) -> None:
    """Render the actions inside one section."""
    table = Table(title=section.title, border_style="blue")
    table.add_column("#", style="cyan", justify="right", width=3)
    table.add_column("Action", style="bold")
    table.add_column("Description")
    table.add_column("Status")
    for index, item in enumerate(section.items, 1):
        status = "[green]available[/green]"
        if not item.available:
            status = "[yellow]not available[/yellow]"
        label = item.label
        if not item.available:
            label = f"[dim]{label}[/dim]"
        table.add_row(str(index), label, item.description, status)
    console.print(table)


def render_scenarios(console: Console, scenarios) -> None:
    """Render the scenario inventory."""
    if not scenarios:
        console.print("[yellow]No scenarios found.[/yellow]")
        return
    table = Table(title=f"Available Scenarios ({len(scenarios)})", border_style="blue")
    table.add_column("ID", style="cyan")
    table.add_column("Name")
    table.add_column("Technique")
    table.add_column("Risk")
    table.add_column("Review")
    table.add_column("OS")
    for sc in scenarios:
        risk_color = {"low": "green", "medium": "yellow", "high": "red"}.get(
            sc.risk_level.value, "white"
        )
        review_color = "green" if sc.review_status.value == "reviewed" else "yellow"
        table.add_row(
            escape(sc.id),
            escape(sc.name),
            escape(sc.attack_mapping.technique_id),
            f"[{risk_color}]{escape(sc.risk_level.value)}[/{risk_color}]",
            f"[{review_color}]{escape(sc.review_status.value)}[/{review_color}]",
            escape(sc.os),
        )
    console.print(table)


def render_scenario(console: Console, scenario) -> None:
    """Render one scenario definition."""
    table = Table(title=f"Scenario: {escape(scenario.id)}", border_style="blue")
    table.add_column("Property", style="cyan", width=24)
    table.add_column("Value")
    table.add_row("ID", escape(scenario.id))
    table.add_row("Name", escape(scenario.name))
    table.add_row("Description", escape(scenario.description))
    table.add_row("OS", escape(scenario.os))
    table.add_row("Tactic", escape(scenario.attack_mapping.tactic))
    table.add_row("Technique", escape(scenario.attack_mapping.technique_id))
    table.add_row("Technique name", escape(scenario.attack_mapping.technique_name))
    table.add_row("Simulation method", escape(scenario.simulation_method.value))
    table.add_row("Risk level", escape(scenario.risk_level.value))
    table.add_row("Review status", escape(scenario.review_status.value))
    table.add_row("Timeout", f"{scenario.timeout_seconds}s")
    if scenario.prerequisites:
        table.add_row("Prerequisites", "\n".join(escape(p) for p in scenario.prerequisites))
    if scenario.commands:
        table.add_row(
            "Commands",
            "\n".join(escape(f"{c.command} {' '.join(c.args)}".strip()) for c in scenario.commands),
        )
    if scenario.expected_telemetry.event_ids:
        table.add_row("Expected event IDs", escape(str(scenario.expected_telemetry.event_ids)))
    if scenario.expected_telemetry.process_names:
        table.add_row(
            "Expected processes",
            escape(", ".join(scenario.expected_telemetry.process_names)),
        )
    if scenario.detection_criteria.siem_rule_ids:
        table.add_row("SIEM rule IDs", escape(", ".join(scenario.detection_criteria.siem_rule_ids)))
    if scenario.detection_criteria.alert_keywords:
        table.add_row(
            "Alert keywords", escape(", ".join(scenario.detection_criteria.alert_keywords))
        )
    if scenario.cleanup:
        table.add_row("Cleanup", "\n".join(escape(c) for c in scenario.cleanup))
    if scenario.references:
        table.add_row("References", "\n".join(escape(r) for r in scenario.references))
    console.print(table)


def render_scenario_validation(console: Console, results: dict[str, list[str]]) -> bool:
    """Render scenario validation results; return True when all are valid."""
    if not results:
        console.print("[yellow]No scenarios found to validate.[/yellow]")
        return True
    table = Table(title="Scenario Validation", border_style="blue")
    table.add_column("Scenario", style="cyan")
    table.add_column("Status")
    table.add_column("Issues")
    all_valid = True
    for scenario_id, issues in results.items():
        if issues:
            all_valid = False
            table.add_row(
                escape(scenario_id),
                "[red]INVALID[/red]",
                "\n".join(escape(issue) for issue in issues),
            )
        else:
            table.add_row(escape(scenario_id), "[green]VALID[/green]", "-")
    console.print(table)
    if all_valid:
        console.print("[green]All scenarios are valid.[/green]")
    return all_valid


def render_runs(console: Console, overviews: list[RunOverview]) -> None:
    """Render runs and their classifications."""
    if not overviews:
        console.print("[yellow]No runs found. Run a simulation or the demo first.[/yellow]")
        return
    table = Table(title="Simulation Runs & Results", border_style="blue")
    table.add_column("Run ID", style="cyan", no_wrap=True)
    table.add_column("Scenario")
    table.add_column("Status")
    table.add_column("Class")
    table.add_column("Dry")
    table.add_column("Start")
    for overview in overviews:
        run = overview.run
        classification = "-"
        if overview.result:
            color = CLASSIFICATION_COLORS.get(overview.result.classification.value, "white")
            classification = f"[{color}]{escape(overview.result.classification.value)}[/{color}]"
        status_color = STATUS_COLORS.get(run.status.value, "white")
        table.add_row(
            escape(run.run_id),
            escape(run.scenario_id),
            f"[{status_color}]{escape(run.status.value)}[/{status_color}]",
            classification,
            "yes" if run.dry_run else "no",
            escape(str(run.start_time)[:19] if run.start_time else "-"),
        )
    console.print(table)


def render_run_details(console: Console, details: RunDetails) -> None:
    """Render a run, its validation result, evidence, and events."""
    run = details.run
    console.print(
        Panel(
            f"Scenario: {escape(run.scenario_id)} — {escape(run.scenario_name)}\n"
            f"Status: {escape(run.status.value)}  |  Dry run: {run.dry_run}\n"
            f"Hostname: {escape(run.hostname or '-')}  |  Agent: {escape(run.agent_id or '-')}\n"
            f"Start: {escape(str(run.start_time or '-'))}\n"
            f"End: {escape(str(run.end_time or '-'))}"
            + (f"\nError: {escape(run.error)}" if run.error else ""),
            title=f"Run: {escape(run.run_id)}",
            border_style="blue",
        )
    )
    if run.command_results:
        table = Table(title="Command Results", border_style="blue")
        table.add_column("#", justify="right")
        table.add_column("Command")
        table.add_column("Exit")
        table.add_column("Stdout (first 5 lines)")
        for index, result in enumerate(run.command_results, 1):
            output = "\n".join(result.stdout.strip().splitlines()[:5]) if result.stdout else ""
            table.add_row(
                str(index),
                escape(f"{result.command} {' '.join(result.args)}".strip()),
                escape(str(result.exit_code) if result.exit_code is not None else "-"),
                escape(output),
            )
        console.print(table)

    result = details.result
    if not result:
        console.print("[yellow]No validation result yet. Use Detection Validation first.[/yellow]")
    else:
        render_validation(console, result, title="Validation Result")

    if details.events:
        table = Table(title=f"Associated Events ({len(details.events)})", border_style="blue")
        table.add_column("Source")
        table.add_column("Timestamp")
        table.add_column("Rule/Event")
        table.add_column("Process")
        table.add_column("Command line")
        for event in details.events[:25]:
            table.add_row(
                escape(event.source.value),
                escape(event.timestamp.isoformat()[:19] if event.timestamp else "-"),
                escape(event.rule_id or event.event_type or "-"),
                escape(event.process_name or "-"),
                escape((event.command_line or "-")[:80]),
            )
        console.print(table)
        if len(details.events) > 25:
            console.print(f"[dim]... and {len(details.events) - 25} more[/dim]")


def render_validation(
    console: Console, result: ValidationResult, *, title: str = "Detection Validation"
) -> None:
    """Render a validation result."""
    color = CLASSIFICATION_COLORS.get(result.classification.value, "white")
    latency = (
        f"{result.detection_latency_seconds:.2f}s"
        if result.detection_latency_seconds is not None
        else "N/A"
    )
    console.print(
        Panel(
            f"[{color}]{escape(result.classification.value)}[/{color}]\n\n"
            f"Explanation: {escape(result.explanation)}\n"
            f"Events collected: {result.events_collected}  |  "
            f"Alerts observed: {result.alerts_observed}\n"
            f"Matching alerts: {len(result.matching_alert_ids)}  |  "
            f"Duplicates filtered: {result.duplicate_alerts_filtered}\n"
            f"Matched criteria: {escape(', '.join(result.matched_criteria) or 'none')}\n"
            f"Unmatched criteria: {escape(', '.join(result.unmatched_criteria) or 'none')}\n"
            f"Latency: {latency}\n"
            f"Monitoring: {escape(result.monitoring_health.value)}"
            + (f" ({escape(result.monitoring_detail)})" if result.monitoring_detail else "")
            + (
                f"\nEvidence SHA-256: {escape(result.evidence_sha256)}"
                if result.evidence_sha256
                else ""
            ),
            title=f"{title} — {escape(result.scenario_id)}",
            border_style=color,
        )
    )
    if result.inconclusive_reasons:
        console.print("[yellow]Inconclusive reasons:[/yellow]")
        for reason in result.inconclusive_reasons:
            console.print(f"  - {escape(reason)}")
    if result.recommendations:
        console.print("[cyan]Recommendations:[/cyan]")
        for recommendation in result.recommendations:
            console.print(f"  - {escape(recommendation)}")


def render_system_snapshot(console: Console, snapshot: SystemSnapshot) -> None:
    """Render host metadata and readiness checks."""
    info_table = Table(title="System Information", border_style="blue")
    info_table.add_column("Property", style="cyan")
    info_table.add_column("Value")
    for key, value in snapshot.info.items():
        info_table.add_row(escape(str(key)), escape(str(value)))
    console.print(info_table)

    check_table = Table(title="Readiness Checks", border_style="blue")
    check_table.add_column("Check", style="cyan")
    check_table.add_column("Status")
    check_table.add_column("Detail")
    for name, passed, detail in snapshot.checks:
        status = "[green]PASS[/green]" if passed else "[red]FAIL[/red]"
        check_table.add_row(escape(name), status, escape(str(detail)))
    console.print(check_table)


def render_config(console: Console, rows: list[tuple[str, str, str]]) -> None:
    """Render the effective configuration with secrets already redacted."""
    table = Table(title="Effective Configuration", border_style="blue")
    table.add_column("Scope", style="cyan")
    table.add_column("Setting")
    table.add_column("Value")
    for scope, key, value in rows:
        table.add_row(escape(scope), escape(key), escape(value))
    console.print(table)
    console.print(
        "[dim]Precedence: configs/default.yaml, then .env, then process environment. "
        "Passwords are never displayed.[/dim]"
    )


def render_database(console: Console, diagnostics: DatabaseDiagnostics) -> None:
    """Render SQLite diagnostics."""
    console.print(
        Panel(
            f"Path: {escape(diagnostics.db_path)}\n"
            f"Schema version: {diagnostics.schema_version}\n"
            f"Integrity: {escape(diagnostics.integrity)}\n\n"
            f"Runs: {diagnostics.runs}\n"
            f"Events: {diagnostics.events}\n"
            f"Validation results: {diagnostics.results}\n"
            f"Monitoring health records: {diagnostics.health_records}",
            title="Database Diagnostics",
            border_style="blue",
        )
    )


def render_init(console: Console, summary: InitSummary) -> None:
    """Render project initialization results."""
    console.print(
        Panel(
            f"Project root: {escape(str(summary.root))}\n"
            f"Database: {escape(summary.db_path)}\n"
            f"Scenarios: {escape(summary.scenarios_dir)}\n"
            f"Reports: {escape(summary.reports_dir)}\n"
            f"Templates: {escape(summary.templates_dir)}",
            title="SentinelForge project initialized",
            border_style="green",
        )
    )


def render_simulation(console: Console, scenario, run: SimulationRun) -> None:
    """Render a simulation outcome."""
    status_color = STATUS_COLORS.get(run.status.value, "white")
    console.print(
        Panel(
            f"[{status_color}]Status: {escape(run.status.value.upper())}[/{status_color}]\n\n"
            f"Scenario: {escape(scenario.id)} — {escape(scenario.name)}\n"
            f"Run ID: {escape(run.run_id)}\n"
            f"Hostname: {escape(run.hostname or '-')}\n"
            f"Start: {escape(str(run.start_time or '-'))}\n"
            f"End: {escape(str(run.end_time or '-'))}"
            + (f"\nError: {escape(run.error)}" if run.error else ""),
            title="Simulation Result",
            border_style=status_color,
        )
    )
    if run.command_results:
        table = Table(title="Command Results", border_style="blue")
        table.add_column("#", justify="right")
        table.add_column("Command")
        table.add_column("Exit")
        table.add_column("Stdout (first 5 lines)")
        for index, result in enumerate(run.command_results, 1):
            output = "\n".join(result.stdout.strip().splitlines()[:5]) if result.stdout else ""
            table.add_row(
                str(index),
                escape(f"{result.command} {' '.join(result.args)}".strip()),
                escape(str(result.exit_code) if result.exit_code is not None else "-"),
                escape(output),
            )
        console.print(table)


def render_telemetry_import(console: Console, summary) -> None:
    """Render a telemetry import summary."""
    console.print(
        f"[green]Imported {summary.count} {escape(summary.source)} event(s) "
        f"for run {escape(summary.run_id)}[/green]"
    )
    for warning in summary.warnings:
        console.print(f"[yellow]Warning: {escape(warning)}[/yellow]")


def render_collected_alerts(console: Console, collected) -> None:
    """Render live alert collection results."""
    console.print(
        f"[green]Collected and stored {collected.saved} unique Wazuh alert(s) "
        f"for run {escape(collected.run.run_id)}[/green]"
    )


def render_reports(console: Console, files: list[Path]) -> None:
    """Render generated report files."""
    if not files:
        console.print("[yellow]No generated reports found.[/yellow]")
        return
    table = Table(title=f"Generated Reports ({len(files)})", border_style="blue")
    table.add_column("File", style="cyan")
    table.add_column("Size (bytes)", justify="right")
    table.add_column("Modified")
    for path in files:
        stat = path.stat()
        table.add_row(
            escape(str(path)),
            str(stat.st_size),
            escape(str(datetime.fromtimestamp(stat.st_mtime))[:19]),
        )
    console.print(table)


def render_wazuh_diagnostics(console: Console, diagnostics, verify_tls: bool) -> None:
    """Render layered Wazuh connection diagnostics."""
    table = Table(title="Wazuh Connection Diagnostics", border_style="blue")
    table.add_column("Check", style="cyan")
    table.add_column("Status")
    table.add_column("Detail")

    def add(label: str, ok: bool, detail: str) -> None:
        status = "[green]PASS[/green]" if ok else "[red]FAIL[/red]"
        table.add_row(escape(label), status, escape(detail))

    add("DNS resolution", diagnostics.dns_resolved, diagnostics.resolved_ip or diagnostics.host)
    add("TCP reachable", diagnostics.tcp_reachable, f"{diagnostics.host}:{diagnostics.port}")
    add(
        "HTTPS reachable",
        diagnostics.https_reachable,
        f"https://{diagnostics.host}:{diagnostics.port}",
    )
    add(
        "TLS verification",
        diagnostics.tls_verified or not verify_tls,
        "Verified" if diagnostics.tls_verified else "Disabled or failed",
    )
    add(
        "API authentication",
        diagnostics.authenticated,
        "JWT acquired" if diagnostics.authenticated else "Failed",
    )
    add(
        "Manager API health",
        diagnostics.api_healthy,
        diagnostics.manager_info.version if diagnostics.manager_info else "Unavailable",
    )
    console.print(table)
    for warning in diagnostics.warnings:
        console.print(f"[yellow]Warning: {escape(warning)}[/yellow]")
    for error in diagnostics.errors:
        console.print(f"[red]Error: {escape(error)}[/red]")
    if diagnostics.authenticated and diagnostics.api_healthy:
        console.print(
            f"[green]Wazuh Manager connection verified in "
            f"{diagnostics.latency_ms or 0:.1f} ms[/green]"
        )


def render_wazuh_status(console: Console, assessment) -> None:
    """Render Wazuh monitoring health."""
    color = HEALTH_COLORS.get(assessment.overall_health, "white")
    agent_line = ""
    if assessment.agent_id or assessment.agent_name:
        agent_line = (
            f"Agent: {escape(assessment.agent_id)} ({escape(assessment.agent_name)}) — "
            f"{escape(assessment.agent_status)}\n"
        )
    console.print(
        Panel(
            f"[{color}]Overall health: "
            f"{escape(assessment.overall_health.value.upper())}[/{color}]\n\n"
            f"Monitoring state: {escape(assessment.status.value)}\n"
            f"Manager reachable: {assessment.manager_reachable}\n"
            f"API healthy: {assessment.api_healthy}\n"
            f"{agent_line}"
            f"Detail: {escape(assessment.detail)}",
            title="Wazuh Monitoring Status",
            border_style=color,
        )
    )


def render_agents(console: Console, agents) -> None:
    """Render Wazuh agents."""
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
    for agent in agents:
        status_color = {
            "active": "green",
            "disconnected": "red",
            "never_connected": "yellow",
        }.get(agent.status, "dim")
        os_str = (
            " ".join(part for part in (agent.os_name, agent.os_version) if part)
            or agent.os_platform
            or "-"
        )
        table.add_row(
            escape(agent.id),
            escape(agent.name or "-"),
            escape(agent.ip or "-"),
            f"[{status_color}]{escape(agent.status)}[/{status_color}]",
            escape(os_str),
            escape(agent.version or "-"),
        )
    console.print(table)


def render_alerts(console: Console, events) -> None:
    """Render Wazuh alert previews."""
    if not events:
        console.print("[yellow]No matching Wazuh alerts found.[/yellow]")
        return
    table = Table(title=f"Wazuh Alerts ({len(events)})", border_style="blue")
    table.add_column("Timestamp", style="cyan")
    table.add_column("Agent")
    table.add_column("Rule")
    table.add_column("Level")
    table.add_column("Description")
    for event in events[:100]:
        table.add_row(
            escape(event.timestamp.isoformat()[:19] if event.timestamp else "-"),
            escape(
                f"{event.agent_id}:{event.hostname}" if event.agent_id else (event.hostname or "-")
            ),
            escape(event.rule_id or "-"),
            escape(str(event.rule_level) if event.rule_level is not None else "-"),
            escape((event.rule_description or "-")[:80]),
        )
    console.print(table)
    if len(events) > 100:
        console.print(f"[dim]Showing 100 of {len(events)} alerts.[/dim]")


def render_demo(console: Console, outcome: DemoOutcome | None) -> None:
    """Render the synthetic demo outcome."""
    if outcome is None:
        console.print("[red]No scenarios found. Run initialization first.[/red]")
        return
    for step in outcome.steps:
        console.print(f"\n[cyan]=== {escape(step.label)} ===[/cyan]")
        render_validation(console, step.result, title="Demo Result")
    console.print("\n[cyan]=== Generated Reports ===[/cyan]")
    for path in outcome.individual_html:
        console.print(f"  [green]Individual report: {escape(str(path))}[/green]")
    if outcome.campaign_html:
        console.print(f"  [green]Campaign HTML: {escape(str(outcome.campaign_html))}[/green]")
    if outcome.campaign_json:
        console.print(f"  [green]Campaign JSON: {escape(str(outcome.campaign_json))}[/green]")
    counts = {classification: 0 for classification in DetectionClassification}
    for step in outcome.steps:
        counts[step.result.classification] += 1
    console.print(
        Panel(
            "[bold]Demo Complete![/bold]\n\n"
            f"Scenarios tested: {len(outcome.steps)}\n"
            f"DETECTED: {counts[DetectionClassification.DETECTED]}\n"
            f"NOT_DETECTED: {counts[DetectionClassification.NOT_DETECTED]}\n"
            f"INCONCLUSIVE: {counts[DetectionClassification.INCONCLUSIVE]}\n\n"
            "[yellow]All data is SYNTHETIC — for demonstration only[/yellow]",
            title="Demo Summary",
            border_style="green",
        )
    )


def render_dashboard(
    console: Console,
    *,
    config: AppConfig,
    project_root: Path,
    overviews: list[RunOverview],
    snapshot: SystemSnapshot,
) -> None:
    """Render the interactive dashboard."""
    results = [overview.result for overview in overviews if overview.result]
    counts = {classification: 0 for classification in DetectionClassification}
    for result in results:
        counts[result.classification] += 1
    failed_checks = [name for name, passed, _ in snapshot.checks if not passed]
    readiness = (
        "[green]ready[/green]"
        if not failed_checks
        else f"[yellow]{len(failed_checks)} check(s) need attention[/yellow]"
    )
    wazuh_state = (
        "[green]configured[/green]"
        if config.wazuh.is_configured
        else "[yellow]not configured[/yellow]"
    )
    console.print(
        Panel(
            f"Project root: {escape(str(project_root))}\n"
            f"Database: {escape(config.db_path)}\n"
            f"Readiness: {readiness}  |  Wazuh: {wazuh_state}\n\n"
            f"Runs: {len(overviews)}  |  Validated: {len(results)}\n"
            f"Detected: {counts[DetectionClassification.DETECTED]}  |  "
            f"Not detected: {counts[DetectionClassification.NOT_DETECTED]}  |  "
            f"Inconclusive: {counts[DetectionClassification.INCONCLUSIVE]}",
            title="Campaign Dashboard",
            border_style="blue",
        )
    )
    if overviews:
        render_runs(console, overviews[:5])
    else:
        console.print("[dim]No runs yet. Try Attack Simulation or the Synthetic Demo.[/dim]")
    if failed_checks:
        console.print("\n[yellow]Readiness attention:[/yellow]")
        for name in failed_checks:
            console.print(f"  - {escape(name)}")


def render_workflow(console: Console, outcome) -> None:
    """Render an automated workflow outcome."""
    result = outcome.result
    color = CLASSIFICATION_COLORS.get(result.classification.value, "white")
    console.print(
        Panel(
            f"Run ID: {escape(outcome.run.run_id)}\n"
            f"Scenario: {escape(outcome.run.scenario_id)}\n"
            f"Classification: [{color}]{escape(result.classification.value)}[/{color}]\n"
            f"Monitoring: {escape(result.monitoring_health.value)} "
            f"({escape(result.monitoring_detail)})\n"
            f"Events saved: {outcome.events_saved}  |  "
            f"Matching alerts: {len(result.matching_alert_ids)}\n"
            f"Explanation: {escape(result.explanation)}",
            title="Automated Validation Workflow",
            border_style=color,
        )
    )
    for warning in outcome.warnings:
        console.print(f"[yellow]Warning: {escape(warning)}[/yellow]")
    if outcome.html_report_path:
        console.print(f"[green]HTML report: {escape(str(outcome.html_report_path))}[/green]")
    if outcome.json_report_path:
        console.print(f"[green]JSON report: {escape(str(outcome.json_report_path))}[/green]")


def render_menu_map(console: Console, sections: tuple[MenuSection, ...]) -> None:
    """Render the complete menu-to-CLI parity map."""
    table = Table(title="Menu and CLI Equivalents", border_style="blue")
    table.add_column("Category", style="cyan")
    table.add_column("Action")
    table.add_column("Non-interactive equivalent")
    table.add_column("Status")
    for section in sections:
        for item in section.items:
            status = "available" if item.available else "not available"
            table.add_row(
                escape(section.title),
                escape(item.label),
                escape(item.cli_equivalent or "-"),
                status,
            )
    console.print(table)


def render_docs(console: Console, project_root: Path) -> None:
    """Render the documentation index."""
    entries = [
        ("README.md", "Overview, quick start, and menu navigation"),
        ("docs/interactive-menu.md", "Interactive menu tree, workflows, and parity matrix"),
        ("docs/installation.md", "Installation and verification"),
        ("docs/usage.md", "CLI and interactive usage, examples"),
        ("docs/architecture.md", "Component and data-flow design"),
        ("docs/scenarios.md", "Scenario authoring and safety model"),
        ("docs/siem-integration.md", "Wazuh and telemetry integration"),
        ("docs/telemetry-auditd.md", "Linux auditd parsing details"),
        ("docs/detection-engine.md", "Correlation, latency, and explainability"),
        ("docs/evidence-integrity.md", "SHA-256 evidence bundles"),
        ("docs/safety.md", "Safety controls and authorization"),
        ("docs/limitations.md", "Operating boundaries"),
        ("docs/troubleshooting.md", "Common failures and fixes"),
        ("docs/roadmap.md", "Completed and future work"),
        ("CHANGELOG.md", "Release history"),
    ]
    table = Table(title="Documentation", border_style="blue")
    table.add_column("File", style="cyan")
    table.add_column("Topic")
    table.add_column("Present")
    for filename, topic in entries:
        path = project_root / filename
        table.add_row(escape(filename), escape(topic), "yes" if path.exists() else "no")
    console.print(table)


def render_limits(console: Console) -> None:
    """Render the operating boundaries and unavailable capabilities."""
    console.print(
        Panel(
            "[bold]Safety boundaries[/bold]\n"
            "- Live execution requires explicit confirmation in this menu and the "
            "underlying lab acknowledgement check.\n"
            "- Commands are allowlisted and run without a shell.\n"
            "- Dry-run is the default and never executes commands.\n"
            "- Credentials are redacted from every menu view.\n\n"
            "[bold]Environment boundaries[/bold]\n"
            "- Live Wazuh Manager/Indexer connectivity is not verified by this "
            "installation; only mock/unit paths are exercised.\n"
            "- Linux auditd ingestion is file-based; live tailing and eBPF are "
            "not implemented.\n"
            "- Commands execute on the local host only; multi-host orchestration "
            "is not implemented.\n"
            "- There is no GUI dashboard; reports are static HTML and JSON.",
            title="Operating Limits",
            border_style="yellow",
        )
    )
