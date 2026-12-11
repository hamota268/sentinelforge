"""Evidence intelligence bundle and SHA-256 artifact integrity hashing."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from sentinelforge.models import (
    NormalizedEvent,
    Scenario,
    SimulationRun,
    ValidationResult,
)

INTEGRITY_NOTE = (
    "SHA-256 verifies evidence artifact integrity after collection; "
    "it does not prove upstream log or event authenticity."
)


def canonical_json_bytes(payload: Any) -> bytes:
    """Serialize payload deterministically to UTF-8 JSON bytes for hashing."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def sha256_digest(payload: Any) -> str:
    """Compute hex SHA-256 digest of a JSON-serializable payload."""
    return hashlib.sha256(canonical_json_bytes(payload)).hexdigest()


def _summarize_telemetry_event(ev: NormalizedEvent) -> dict[str, Any]:
    return {
        "event_id": ev.event_id,
        "source": ev.source.value,
        "platform": ev.platform,
        "timestamp": ev.timestamp.isoformat() if ev.timestamp else None,
        "hostname": ev.hostname,
        "source_event_id": ev.source_event_id,
        "event_type": ev.event_type,
        "process_name": ev.process_name,
        "process_id": ev.process_id,
        "parent_process_id": ev.parent_process_id,
        "executable_path": ev.executable_path,
        "command_line": ev.command_line,
        "user": ev.user,
    }


def _summarize_alert(ev: NormalizedEvent) -> dict[str, Any]:
    return {
        "event_id": ev.event_id,
        "alert_uid": ev.alert_uid,
        "source": ev.source.value,
        "platform": ev.platform,
        "timestamp": ev.timestamp.isoformat() if ev.timestamp else None,
        "hostname": ev.hostname,
        "agent_id": ev.agent_id,
        "rule_id": ev.rule_id,
        "rule_description": ev.rule_description,
        "rule_level": ev.rule_level,
        "attack_technique": ev.attack_technique,
        "process_name": ev.process_name,
        "process_id": ev.process_id,
        "command_line": ev.command_line,
    }


def build_evidence_bundle(
    run: SimulationRun,
    scenario: Scenario,
    telemetry_events: list[NormalizedEvent],
    matching_alerts: list[NormalizedEvent],
    result: ValidationResult,
) -> tuple[dict[str, Any], str]:
    """
    Assemble a structured, secret-safe evidence bundle for a validation run
    and return (bundle_dict, bundle_sha256).
    """
    relevant_events = [_summarize_telemetry_event(ev) for ev in telemetry_events]
    alert_summaries = [_summarize_alert(al) for al in matching_alerts]

    telemetry_sources = sorted(
        {ev.source.value for ev in [*telemetry_events, *matching_alerts]}
        | ({scenario.expected_telemetry.source} if scenario.expected_telemetry.source else set())
    )
    platform_name = (
        run.os_type.lower()
        if run.os_type
        else next(
            (ev.platform for ev in [*telemetry_events, *matching_alerts] if ev.platform),
            scenario.os.lower(),
        )
    )

    events_sha256 = sha256_digest(relevant_events)
    alerts_sha256 = sha256_digest(alert_summaries)

    core_bundle: dict[str, Any] = {
        "run_id": run.run_id,
        "scenario_id": scenario.id,
        "scenario_name": scenario.name,
        "attack_technique": (
            f"{scenario.attack_mapping.technique_id} - {scenario.attack_mapping.technique_name}"
        ),
        "start_timestamp": run.start_time.isoformat() if run.start_time else None,
        "end_timestamp": run.end_time.isoformat() if run.end_time else None,
        "platform": platform_name,
        "host_identity": {
            "hostname": run.hostname,
            "agent_id": run.agent_id,
        },
        "telemetry_sources": telemetry_sources,
        "relevant_events": relevant_events,
        "matching_alerts": alert_summaries,
        "correlation_criteria": {
            "expected_siem_rule_ids": list(scenario.detection_criteria.siem_rule_ids),
            "expected_alert_keywords": list(scenario.detection_criteria.alert_keywords),
            "min_rule_level": scenario.detection_criteria.min_rule_level,
            "matched_criteria": list(result.matched_criteria),
            "unmatched_criteria": list(result.unmatched_criteria),
        },
        "correlation_explanation": result.explanation,
        "monitoring_health": {
            "status": result.monitoring_health.value,
            "detail": result.monitoring_detail,
        },
        "detection_latency_seconds": result.detection_latency_seconds,
        "final_classification": result.classification.value,
        "artifact_hashes": {
            "events_sha256": events_sha256,
            "alerts_sha256": alerts_sha256,
        },
        "integrity_note": INTEGRITY_NOTE,
    }

    bundle_sha256 = sha256_digest(core_bundle)
    core_bundle["evidence_sha256"] = bundle_sha256
    return core_bundle, bundle_sha256


def verify_evidence_bundle(bundle: dict[str, Any], expected_sha256: str) -> bool:
    """Verify that a stored evidence bundle matches its recorded SHA-256 digest."""
    if not bundle or not expected_sha256:
        return False
    check_copy = {k: v for k, v in bundle.items() if k != "evidence_sha256"}
    return sha256_digest(check_copy) == expected_sha256
