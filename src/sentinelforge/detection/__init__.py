"""Detection correlation and validation engine."""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime, timedelta

from sentinelforge.core.evidence import build_evidence_bundle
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


def _ensure_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _deduplicate_alerts(alerts: list[NormalizedEvent]) -> tuple[list[NormalizedEvent], int]:
    """Prevent duplicate SIEM alerts from inflating detection metrics."""
    seen: set[str] = set()
    unique: list[NormalizedEvent] = []
    duplicates = 0

    for alert in alerts:
        key = alert.alert_uid
        if not key:
            key = (
                f"{alert.source.value}|{alert.timestamp}|{alert.hostname.lower()}|"
                f"{alert.agent_id}|{alert.rule_id}|{alert.process_id}|"
                f"{alert.process_name.lower()}|{alert.command_line.lower()}"
            )
        if key in seen:
            duplicates += 1
            continue
        seen.add(key)
        unique.append(alert)

    return unique, duplicates


def _matches_host_or_agent(
    event: NormalizedEvent,
    run: SimulationRun,
    target_agent_id: str = "",
) -> bool:
    """Check whether an untagged event matches the run's agent ID or hostname."""
    expected_agent = target_agent_id or run.agent_id
    if expected_agent and event.agent_id:
        return event.agent_id == expected_agent

    if run.hostname and event.hostname:
        return event.hostname.lower() == run.hostname.lower()

    # If neither event nor run carries host/agent metadata, do not discard solely on host
    return True


def _correlate_endpoint_telemetry(
    telemetry_events: list[NormalizedEvent],
    scenario: Scenario,
) -> tuple[list[NormalizedEvent], set[int], set[str], set[str], list[MatchEvidence]]:
    """
    Correlate endpoint telemetry events (e.g. Sysmon) against scenario expectations
    and extract process IDs, GUIDs, and parent processes for SIEM cross-correlation.
    """
    expected_event_ids = {str(eid) for eid in scenario.expected_telemetry.event_ids}
    expected_procs = [p.lower() for p in scenario.expected_telemetry.process_names]
    cmd_names = [c.command.lower() for c in scenario.commands]

    matched_telemetry: list[NormalizedEvent] = []
    observed_pids: set[int] = set()
    observed_guids: set[str] = set()
    observed_parents: set[str] = set()
    evidence: list[MatchEvidence] = []

    for ev in telemetry_events:
        ev_matched = False

        if expected_event_ids and ev.event_type and ev.event_type in expected_event_ids:
            ev_matched = True
            evidence.append(
                MatchEvidence(
                    matched_field="telemetry_event_id",
                    expected_value=", ".join(sorted(expected_event_ids)),
                    actual_value=ev.event_type,
                    matched_event_id=ev.event_id,
                )
            )

        proc_lower = ev.process_name.lower()
        if expected_procs and proc_lower:
            for exp in expected_procs:
                if exp in proc_lower or proc_lower in exp:
                    ev_matched = True
                    evidence.append(
                        MatchEvidence(
                            matched_field="telemetry_process_name",
                            expected_value=exp,
                            actual_value=ev.process_name,
                            matched_event_id=ev.event_id,
                        )
                    )

        cmd_lower = ev.command_line.lower()
        if cmd_names and cmd_lower:
            for cname in cmd_names:
                if cname in cmd_lower:
                    ev_matched = True

        if ev_matched:
            matched_telemetry.append(ev)
            if ev.process_id is not None:
                observed_pids.add(ev.process_id)
            if ev.process_guid:
                observed_guids.add(ev.process_guid.lower())
            if ev.parent_process:
                observed_parents.add(ev.parent_process.lower())

    return matched_telemetry, observed_pids, observed_guids, observed_parents, evidence


def correlate_events(
    run: SimulationRun,
    scenario: Scenario,
    events: list[NormalizedEvent],
    monitoring_health: MonitoringHealth = MonitoringHealth.UNKNOWN,
    detection_window_seconds: int = 300,
    grace_period_seconds: int = 60,
    clock_skew_seconds: float = 0.0,
    agent_id: str = "",
    monitoring_detail: str = "",
) -> ValidationResult:
    """
    Correlate simulation execution with collected telemetry events and SIEM alerts
    to produce an explainable detection classification.
    """
    result = ValidationResult(
        run_id=run.run_id,
        scenario_id=scenario.id,
        classification=DetectionClassification.INCONCLUSIVE,
        monitoring_health=monitoring_health,
        monitoring_detail=monitoring_detail or monitoring_health.value,
        clock_skew_seconds=clock_skew_seconds,
    )

    # --- Handle non-executed scenarios ---
    if run.status == ExecutionStatus.DRY_RUN:
        result.classification = DetectionClassification.SKIPPED
        result.explanation = "Scenario was executed in dry-run mode; no real execution occurred."
        bundle, bundle_sha = build_evidence_bundle(run, scenario, [], [], result)
        result.evidence_bundle = bundle
        result.evidence_sha256 = bundle_sha
        return result

    if run.status == ExecutionStatus.SKIPPED:
        result.classification = DetectionClassification.SKIPPED
        result.explanation = f"Scenario was skipped: {run.error or 'unknown reason'}"
        bundle, bundle_sha = build_evidence_bundle(run, scenario, [], [], result)
        result.evidence_bundle = bundle
        result.evidence_sha256 = bundle_sha
        return result

    if run.status in (ExecutionStatus.ERROR, ExecutionStatus.FAILED):
        result.classification = DetectionClassification.ERROR
        result.explanation = (
            f"Simulation execution failed: {run.error or 'unknown error'}. "
            "Cannot validate detection."
        )
        bundle, bundle_sha = build_evidence_bundle(run, scenario, [], [], result)
        result.evidence_bundle = bundle
        result.evidence_sha256 = bundle_sha
        return result

    # --- Establish temporal correlation window ---
    run_start = _ensure_utc(run.start_time)
    run_end = _ensure_utc(run.end_time) or run_start
    if run_start is None:
        result.classification = DetectionClassification.INCONCLUSIVE
        result.inconclusive_reasons.append("Simulation run is missing start_time.")
        result.explanation = "Missing simulation start time; cannot establish detection window."
        bundle, bundle_sha = build_evidence_bundle(run, scenario, [], [], result)
        result.evidence_bundle = bundle
        result.evidence_sha256 = bundle_sha
        return result

    window_start = run_start - timedelta(seconds=grace_period_seconds)
    window_end = run_end + timedelta(seconds=detection_window_seconds + grace_period_seconds)

    telemetry_events: list[NormalizedEvent] = []
    raw_siem_alerts: list[NormalizedEvent] = []

    for event in events:
        if event.run_id:
            if event.run_id != run.run_id:
                continue
        elif not _matches_host_or_agent(event, run, target_agent_id=agent_id):
            continue

        ev_ts = _ensure_utc(event.timestamp)
        if ev_ts is not None:
            # Adjust SIEM/remote timestamps for known clock skew if configured
            adjusted_ts = (
                ev_ts - timedelta(seconds=clock_skew_seconds)
                if event.source == TelemetrySource.WAZUH and clock_skew_seconds
                else ev_ts
            )
            if adjusted_ts < window_start or adjusted_ts > window_end:
                continue

        if event.source == TelemetrySource.WAZUH:
            raw_siem_alerts.append(event)
        else:
            telemetry_events.append(event)

    siem_alerts, dup_count = _deduplicate_alerts(raw_siem_alerts)

    result.events_collected = len(telemetry_events)
    result.events_considered = len(telemetry_events)
    result.alerts_observed = len(siem_alerts)
    result.alerts_considered = len(siem_alerts)
    result.duplicate_alerts_filtered = dup_count

    # --- Correlate endpoint telemetry first to enrich process lineage ---
    (
        matched_telemetry,
        observed_pids,
        observed_guids,
        observed_parents,
        telemetry_evidence,
    ) = _correlate_endpoint_telemetry(telemetry_events, scenario)

    # --- Match SIEM alerts against detection criteria and correlated telemetry ---
    matching_alerts: list[NormalizedEvent] = []
    evidence: list[MatchEvidence] = list(telemetry_evidence)
    matched_criteria_set: set[str] = set()

    criteria = scenario.detection_criteria
    expected_procs = [p.lower() for p in scenario.expected_telemetry.process_names]
    expected_technique = scenario.attack_mapping.technique_id.lower()

    for alert in siem_alerts:
        matched = False

        # 1. Rule ID
        if criteria.siem_rule_ids and alert.rule_id:
            if alert.rule_id in criteria.siem_rule_ids:
                matched = True
                matched_criteria_set.add("rule_id")
                evidence.append(
                    MatchEvidence(
                        matched_field="rule_id",
                        expected_value=", ".join(criteria.siem_rule_ids),
                        actual_value=alert.rule_id,
                        matched_event_id=alert.event_id,
                    )
                )

        # 2. Alert keywords (rule description or serialized raw payload)
        if criteria.alert_keywords:
            searchable = alert.rule_description.lower()
            if not searchable and alert.raw_data:
                searchable = json.dumps(alert.raw_data, default=str).lower()
            for keyword in criteria.alert_keywords:
                if keyword.lower() in searchable:
                    matched = True
                    matched_criteria_set.add("alert_keyword")
                    evidence.append(
                        MatchEvidence(
                            matched_field="alert_keyword",
                            expected_value=keyword,
                            actual_value=alert.rule_description or keyword,
                            matched_event_id=alert.event_id,
                        )
                    )

        # 3. ATT&CK technique ID
        if expected_technique and alert.attack_technique:
            if expected_technique in alert.attack_technique.lower():
                matched = True
                matched_criteria_set.add("attack_technique")
                evidence.append(
                    MatchEvidence(
                        matched_field="attack_technique",
                        expected_value=scenario.attack_mapping.technique_id,
                        actual_value=alert.attack_technique,
                        matched_event_id=alert.event_id,
                    )
                )

        # 4. Process name
        if expected_procs and alert.process_name:
            proc_lower = alert.process_name.lower()
            for exp_proc in expected_procs:
                if exp_proc in proc_lower or proc_lower in exp_proc:
                    matched = True
                    matched_criteria_set.add("process_name")
                    evidence.append(
                        MatchEvidence(
                            matched_field="process_name",
                            expected_value=exp_proc,
                            actual_value=alert.process_name,
                            matched_event_id=alert.event_id,
                        )
                    )

        # 5. Process ID / Process GUID / Parent Process correlated from telemetry
        if alert.process_id is not None and alert.process_id in observed_pids:
            matched = True
            matched_criteria_set.add("process_id")
            evidence.append(
                MatchEvidence(
                    matched_field="process_id",
                    expected_value=str(alert.process_id),
                    actual_value=str(alert.process_id),
                    matched_event_id=alert.event_id,
                )
            )

        if alert.process_guid and alert.process_guid.lower() in observed_guids:
            matched = True
            matched_criteria_set.add("process_guid")
            evidence.append(
                MatchEvidence(
                    matched_field="process_guid",
                    expected_value=alert.process_guid,
                    actual_value=alert.process_guid,
                    matched_event_id=alert.event_id,
                )
            )

        if alert.parent_process and alert.parent_process.lower() in observed_parents:
            matched_criteria_set.add("parent_process")
            evidence.append(
                MatchEvidence(
                    matched_field="parent_process",
                    expected_value=alert.parent_process,
                    actual_value=alert.parent_process,
                    matched_event_id=alert.event_id,
                )
            )

        # 6. Command line
        if alert.command_line and scenario.commands:
            cmd_lower = alert.command_line.lower()
            for cmd in scenario.commands:
                if cmd.command.lower() in cmd_lower:
                    matched = True
                    matched_criteria_set.add("command_line")
                    evidence.append(
                        MatchEvidence(
                            matched_field="command_line",
                            expected_value=cmd.command,
                            actual_value=alert.command_line,
                            matched_event_id=alert.event_id,
                        )
                    )

        # 7. Minimum rule level (supporting criterion once matched)
        if criteria.min_rule_level and alert.rule_level is not None:
            if alert.rule_level >= criteria.min_rule_level and matched:
                matched_criteria_set.add("min_rule_level")
                evidence.append(
                    MatchEvidence(
                        matched_field="rule_level",
                        expected_value=f">= {criteria.min_rule_level}",
                        actual_value=str(alert.rule_level),
                        matched_event_id=alert.event_id,
                    )
                )

        if matched:
            matching_alerts.append(alert)

    # Build expected criteria inventory for explainability
    expected_criteria: list[str] = []
    if criteria.siem_rule_ids:
        expected_criteria.append("rule_id")
    if criteria.alert_keywords:
        expected_criteria.append("alert_keyword")
    if criteria.min_rule_level:
        expected_criteria.append("min_rule_level")
    if scenario.attack_mapping.technique_id:
        expected_criteria.append("attack_technique")
    if expected_procs:
        expected_criteria.append("process_name")
    if scenario.commands:
        expected_criteria.append("command_line")

    result.matched_criteria = sorted(matched_criteria_set)
    result.unmatched_criteria = [c for c in expected_criteria if c not in matched_criteria_set]
    result.matching_alert_ids = [a.event_id for a in matching_alerts]
    result.evidence = evidence

    # --- Classify result ---
    if matching_alerts:
        result.classification = DetectionClassification.DETECTED
        result.explanation = (
            f"Found {len(matching_alerts)} matching alert(s) for scenario {scenario.id} "
            f"(considered {len(telemetry_events)} telemetry event(s) and {len(siem_alerts)} unique alert(s)"
            + (f", filtered {dup_count} duplicate(s)" if dup_count else "")
            + f"). Matched criteria: {', '.join(result.matched_criteria)}."
        )
        result.recommendations = [
            "Detection is working. Consider tuning alert fidelity and response procedures.",
        ]

        # Calculate detection latency (accounting for optional clock skew)
        alert_timestamps: list[datetime] = []
        for a in matching_alerts:
            ts = _ensure_utc(a.timestamp)
            if ts is not None:
                if clock_skew_seconds:
                    ts = ts - timedelta(seconds=clock_skew_seconds)
                alert_timestamps.append(ts)

        if alert_timestamps:
            first_alert = min(alert_timestamps)
            latency = (first_alert - run_start).total_seconds()
            if latency >= 0:
                result.detection_latency_seconds = latency
            else:
                result.detection_latency_seconds = None

    elif monitoring_health == MonitoringHealth.HEALTHY:
        result.classification = DetectionClassification.NOT_DETECTED
        if telemetry_events or siem_alerts:
            result.explanation = (
                f"Simulation executed successfully. Monitoring confirmed healthy ({result.monitoring_detail}). "
                f"Collected {len(telemetry_events)} telemetry event(s) ({len(matched_telemetry)} matched scenario) "
                f"and {len(siem_alerts)} unique SIEM alert(s), but none matched detection criteria "
                f"for scenario {scenario.id}."
            )
            result.recommendations = [
                f"Create or tune detection rules for {scenario.attack_mapping.technique_id} "
                f"({scenario.attack_mapping.technique_name}).",
                "Review endpoint telemetry configuration to ensure relevant events are captured.",
                "Consider creating a Sigma rule for this technique.",
            ]
        else:
            result.explanation = (
                f"Simulation executed successfully. Monitoring confirmed healthy ({result.monitoring_detail}). "
                f"No events or alerts were collected for scenario {scenario.id}. "
                f"The technique appears undetected."
            )
            result.recommendations = [
                f"Implement detection for {scenario.attack_mapping.technique_id}.",
                "Verify endpoint telemetry collection is configured for this event type.",
            ]
    else:
        result.classification = DetectionClassification.INCONCLUSIVE
        if monitoring_health == MonitoringHealth.UNKNOWN:
            reason = f"Monitoring health was not confirmed ({result.monitoring_detail})."
            result.inconclusive_reasons.append(reason)
            result.explanation = (
                f"Monitoring health was not confirmed. Cannot determine whether "
                f"the absence of alerts indicates a detection gap or a monitoring failure "
                f"for scenario {scenario.id}. "
                f"Use --monitoring-health healthy or verify Wazuh connectivity."
            )
        else:
            reason = f"Monitoring health reported as unhealthy ({result.monitoring_detail})."
            result.inconclusive_reasons.append(reason)
            result.explanation = (
                f"Monitoring health reported as unhealthy ({result.monitoring_detail}). "
                f"Alert absence may be due to monitoring failure rather than a detection gap "
                f"for scenario {scenario.id}."
            )
        result.recommendations = [
            "Verify SIEM/Wazuh manager and agent connectivity and health.",
            "Re-run validation once SIEM monitoring health is confirmed.",
        ]

    relevant_events = matched_telemetry if matched_telemetry else telemetry_events
    bundle, bundle_sha = build_evidence_bundle(
        run=run,
        scenario=scenario,
        telemetry_events=relevant_events,
        matching_alerts=matching_alerts,
        result=result,
    )
    result.evidence_bundle = bundle
    result.evidence_sha256 = bundle_sha
    return result
