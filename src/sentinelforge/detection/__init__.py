"""Detection correlation and validation engine."""

from __future__ import annotations

import logging
from datetime import timedelta

from sentinelforge.models import (
    DetectionClassification,
    ExecutionStatus,
    MatchEvidence,
    MonitoringHealth,
    NormalizedEvent,
    Scenario,
    SimulationRun,
    TelemetrySource,
    ValidationResult,
)

logger = logging.getLogger(__name__)


def correlate_events(
    run: SimulationRun,
    scenario: Scenario,
    events: list[NormalizedEvent],
    monitoring_health: MonitoringHealth = MonitoringHealth.UNKNOWN,
    detection_window_seconds: int = 300,
    grace_period_seconds: int = 60,
) -> ValidationResult:
    """
    Correlate simulation execution with collected events/alerts
    to determine detection classification.
    """
    result = ValidationResult(
        run_id=run.run_id,
        scenario_id=scenario.id,
        classification=DetectionClassification.INCONCLUSIVE,
        monitoring_health=monitoring_health,
    )

    # --- Handle non-executed scenarios ---
    if run.status == ExecutionStatus.DRY_RUN:
        result.classification = DetectionClassification.SKIPPED
        result.explanation = "Scenario was executed in dry-run mode; no real execution occurred."
        return result

    if run.status == ExecutionStatus.SKIPPED:
        result.classification = DetectionClassification.SKIPPED
        result.explanation = f"Scenario was skipped: {run.error or 'unknown reason'}"
        return result

    if run.status in (ExecutionStatus.ERROR, ExecutionStatus.FAILED):
        result.classification = DetectionClassification.ERROR
        result.explanation = (
            f"Simulation execution failed: {run.error or 'unknown error'}. "
            "Cannot validate detection."
        )
        return result

    # --- Filter events within the detection window ---
    if run.start_time is None:
        result.classification = DetectionClassification.INCONCLUSIVE
        result.explanation = "Missing simulation start time; cannot establish detection window."
        return result

    window_start = run.start_time - timedelta(seconds=grace_period_seconds)
    window_end = (run.end_time or run.start_time) + timedelta(
        seconds=detection_window_seconds + grace_period_seconds
    )

    # Separate telemetry events from SIEM alerts
    telemetry_events = []
    siem_alerts = []

    for event in events:
        # Filter by run_id if set
        if event.run_id and event.run_id != run.run_id:
            continue

        # Filter by time window if timestamp available
        if event.timestamp:
            if event.timestamp < window_start or event.timestamp > window_end:
                continue

        if event.source == TelemetrySource.WAZUH:
            siem_alerts.append(event)
        else:
            telemetry_events.append(event)

    result.events_collected = len(telemetry_events)
    result.alerts_observed = len(siem_alerts)

    # --- Match alerts against detection criteria ---
    matching_alerts: list[NormalizedEvent] = []
    evidence: list[MatchEvidence] = []

    criteria = scenario.detection_criteria

    for alert in siem_alerts:
        matched = False

        # Match by rule ID
        if criteria.siem_rule_ids and alert.rule_id:
            if alert.rule_id in criteria.siem_rule_ids:
                matched = True
                evidence.append(
                    MatchEvidence(
                        matched_field="rule_id",
                        expected_value=", ".join(criteria.siem_rule_ids),
                        actual_value=alert.rule_id,
                        matched_event_id=alert.event_id,
                    )
                )

        # Match by keywords in rule description
        if criteria.alert_keywords and alert.rule_description:
            desc_lower = alert.rule_description.lower()
            for keyword in criteria.alert_keywords:
                if keyword.lower() in desc_lower:
                    matched = True
                    evidence.append(
                        MatchEvidence(
                            matched_field="alert_keyword",
                            expected_value=keyword,
                            actual_value=alert.rule_description,
                            matched_event_id=alert.event_id,
                        )
                    )

        # Match by rule level
        if criteria.min_rule_level and alert.rule_level is not None:
            if alert.rule_level >= criteria.min_rule_level:
                # This alone doesn't confirm a match; it's supporting evidence
                if matched:
                    evidence.append(
                        MatchEvidence(
                            matched_field="rule_level",
                            expected_value=f">= {criteria.min_rule_level}",
                            actual_value=str(alert.rule_level),
                            matched_event_id=alert.event_id,
                        )
                    )

        # Match by process name from expected telemetry
        expected_procs = [p.lower() for p in scenario.expected_telemetry.process_names]
        if expected_procs and alert.process_name:
            proc_lower = alert.process_name.lower()
            for exp_proc in expected_procs:
                if exp_proc in proc_lower or proc_lower in exp_proc:
                    if not matched:
                        matched = True
                    evidence.append(
                        MatchEvidence(
                            matched_field="process_name",
                            expected_value=exp_proc,
                            actual_value=alert.process_name,
                            matched_event_id=alert.event_id,
                        )
                    )

        # Match by command line content
        if alert.command_line and scenario.commands:
            cmd_lower = alert.command_line.lower()
            for cmd in scenario.commands:
                if cmd.command.lower() in cmd_lower:
                    if not matched:
                        matched = True
                    evidence.append(
                        MatchEvidence(
                            matched_field="command_line",
                            expected_value=cmd.command,
                            actual_value=alert.command_line,
                            matched_event_id=alert.event_id,
                        )
                    )

        if matched:
            matching_alerts.append(alert)

    result.matching_alert_ids = [a.event_id for a in matching_alerts]
    result.evidence = evidence

    # --- Classify result ---
    if matching_alerts:
        result.classification = DetectionClassification.DETECTED
        result.explanation = (
            f"Found {len(matching_alerts)} matching alert(s) for scenario {scenario.id}. "
            f"Detection criteria satisfied."
        )
        result.recommendations = [
            "Detection is working. Consider tuning alert fidelity and response procedures.",
        ]

        # Calculate detection latency
        alert_timestamps = [a.timestamp for a in matching_alerts if a.timestamp]
        if alert_timestamps and run.start_time:
            first_alert = min(alert_timestamps)
            latency = (first_alert - run.start_time).total_seconds()
            if latency >= 0:
                result.detection_latency_seconds = latency
            else:
                # Alert before simulation - could be pre-existing, don't calculate
                result.detection_latency_seconds = None

    elif monitoring_health == MonitoringHealth.HEALTHY:
        # SIEM is confirmed healthy but no matching alerts found
        if telemetry_events or siem_alerts:
            # We have some events but none match
            result.classification = DetectionClassification.NOT_DETECTED
            result.explanation = (
                f"Simulation executed successfully. Monitoring confirmed healthy. "
                f"Collected {len(telemetry_events)} telemetry event(s) and "
                f"{len(siem_alerts)} SIEM alert(s), but none matched detection criteria "
                f"for scenario {scenario.id}."
            )
            result.recommendations = [
                f"Create or tune detection rules for {scenario.attack_mapping.technique_id} "
                f"({scenario.attack_mapping.technique_name}).",
                "Review Sysmon configuration to ensure relevant events are being captured.",
                "Consider creating a Sigma rule for this technique.",
            ]
        else:
            # No events at all even though health is confirmed
            result.classification = DetectionClassification.NOT_DETECTED
            result.explanation = (
                f"Simulation executed successfully. Monitoring confirmed healthy. "
                f"No events or alerts were collected for scenario {scenario.id}. "
                f"The technique appears undetected."
            )
            result.recommendations = [
                f"Implement detection for {scenario.attack_mapping.technique_id}.",
                "Verify endpoint telemetry collection is configured for this event type.",
            ]
    else:
        # Monitoring health not confirmed
        result.classification = DetectionClassification.INCONCLUSIVE
        if monitoring_health == MonitoringHealth.UNKNOWN:
            result.explanation = (
                f"Monitoring health was not confirmed. Cannot determine whether "
                f"the absence of alerts indicates a detection gap or a monitoring failure "
                f"for scenario {scenario.id}. "
                f"Use --monitoring-health healthy to confirm SIEM status."
            )
        else:
            result.explanation = (
                f"Monitoring health reported as unhealthy. Alert absence may be due to "
                f"monitoring failure rather than a detection gap for scenario {scenario.id}."
            )
        result.recommendations = [
            "Verify SIEM/Wazuh agent connectivity and health.",
            "Re-run validation with --monitoring-health healthy once SIEM status is confirmed.",
        ]

    return result
