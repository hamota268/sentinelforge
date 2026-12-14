"""Report generation services."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from sentinelforge.models import AppConfig, SimulationRun, ValidationResult
from sentinelforge.services.errors import ServiceError
from sentinelforge.storage import Database


@dataclass
class IndividualReport:
    """Generated individual report."""

    run: SimulationRun
    result: ValidationResult
    path: Path


@dataclass
class CampaignReport:
    """Generated campaign HTML and JSON reports."""

    html_path: Path
    json_path: Path


def generate_individual_report(
    config: AppConfig,
    db: Database,
    run_id: str,
    report_format: str = "html",
) -> IndividualReport:
    """Generate an individual HTML or JSON report for a validated run."""
    from sentinelforge.reporting import ReportGenerator
    from sentinelforge.scenarios import get_scenario_by_id

    sim_run = db.get_run(run_id)
    if not sim_run:
        raise ServiceError(f"Run not found: {run_id}")

    result = db.get_result_for_run(sim_run.run_id)
    if not result:
        raise ServiceError(f"No validation result for run {run_id}. Run 'validate' first.")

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
    if report_format.lower() == "json":
        path = reporter.generate_individual_json(sim_run, result, attack_technique)
    else:
        path = reporter.generate_individual_html(sim_run, result, attack_technique)
    return IndividualReport(run=sim_run, result=result, path=path)


def generate_campaign_report(config: AppConfig, db: Database) -> CampaignReport | None:
    """Generate campaign HTML and JSON reports, or None when no results exist."""
    from sentinelforge.reporting import ReportGenerator
    from sentinelforge.scenarios import load_all_scenarios

    runs = db.get_all_runs()
    results = db.get_all_results()
    if not results:
        return None

    scenarios = load_all_scenarios(Path(config.scenarios_dir))
    scenario_map = {s.id: s for s in scenarios}
    reporter = ReportGenerator(
        templates_dir=Path(config.templates_dir),
        reports_dir=Path(config.reports_dir),
    )
    html_path = reporter.generate_campaign_html(runs, results, scenario_map)
    json_path = reporter.generate_campaign_json(runs, results, scenario_map)
    return CampaignReport(html_path=html_path, json_path=json_path)


def list_generated_reports(config: AppConfig) -> list[Path]:
    """Return generated report files, newest first."""
    reports_dir = Path(config.reports_dir)
    if not reports_dir.exists():
        return []
    files = [p for p in reports_dir.iterdir() if p.is_file() and p.suffix in (".html", ".json")]
    return sorted(files, key=lambda p: p.stat().st_mtime, reverse=True)
