"""Self-contained synthetic demonstration service."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sentinelforge.models import (
    AppConfig,
    ExecutionStatus,
    MonitoringHealth,
    NormalizedEvent,
    SimulationRun,
    TelemetrySource,
    ValidationResult,
)
from sentinelforge.storage import Database


@dataclass
class DemoStep:
    """One synthetic demonstration scenario and its result."""

    label: str
    run: SimulationRun
    result: ValidationResult


@dataclass
class DemoOutcome:
    """Generated demo data and report paths."""

    steps: list[DemoStep] = field(default_factory=list)
    individual_html: list[Path] = field(default_factory=list)
    campaign_html: Path | None = None
    campaign_json: Path | None = None


def run_demo(config: AppConfig, db: Database) -> DemoOutcome | None:
    """Create synthetic runs, results, and reports without external services."""
    from sentinelforge.detection import correlate_events
    from sentinelforge.reporting import ReportGenerator
    from sentinelforge.scenarios import load_all_scenarios

    scenarios = load_all_scenarios(Path(config.scenarios_dir))
    if not scenarios:
        return None

    scenario_map = {s.id: s for s in scenarios}
    all_runs: list[SimulationRun] = []
    all_results: list[ValidationResult] = []
    steps: list[DemoStep] = []

    # --- Demo 1: DETECTED scenario (SF-WIN-001) ---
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
    steps.append(DemoStep("Demo 1: Simulating DETECTED scenario", run1, result1))

    # --- Demo 2: NOT_DETECTED scenario (SF-WIN-002) ---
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
    steps.append(DemoStep("Demo 2: Simulating NOT_DETECTED scenario", run2, result2))

    # --- Demo 3: INCONCLUSIVE scenario (SF-WIN-003) ---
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
    steps.append(DemoStep("Demo 3: Simulating INCONCLUSIVE scenario", run3, result3))

    reporter = ReportGenerator(
        templates_dir=Path(config.templates_dir),
        reports_dir=Path(config.reports_dir),
    )

    individual_html: list[Path] = []
    for run_item, result_item in zip(all_runs, all_results, strict=True):
        sc = scenario_map.get(run_item.scenario_id)
        attack_tech = ""
        if sc:
            attack_tech = f"{sc.attack_mapping.technique_id} — {sc.attack_mapping.technique_name}"
        individual_html.append(
            reporter.generate_individual_html(run_item, result_item, attack_tech, synthetic=True)
        )

    campaign_html = reporter.generate_campaign_html(
        all_runs, all_results, scenario_map, synthetic=True
    )
    campaign_json = reporter.generate_campaign_json(
        all_runs, all_results, scenario_map, synthetic=True
    )

    return DemoOutcome(
        steps=steps,
        individual_html=individual_html,
        campaign_html=campaign_html,
        campaign_json=campaign_json,
    )
