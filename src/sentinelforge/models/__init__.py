"""Pydantic data models for SentinelForge."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field

# --- Enums ---


class RiskLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class SimulationMethod(str, Enum):
    BUILTIN = "builtin"
    ATOMIC_RED_TEAM = "atomic_red_team"
    MANUAL = "manual"


class ReviewStatus(str, Enum):
    REVIEWED = "reviewed"
    UNREVIEWED = "unreviewed"
    DEPRECATED = "deprecated"


class ExecutionStatus(str, Enum):
    SUCCESS = "success"
    FAILED = "failed"
    TIMEOUT = "timeout"
    DRY_RUN = "dry_run"
    SKIPPED = "skipped"
    ERROR = "error"


class DetectionClassification(str, Enum):
    DETECTED = "DETECTED"
    NOT_DETECTED = "NOT_DETECTED"
    INCONCLUSIVE = "INCONCLUSIVE"
    ERROR = "ERROR"
    SKIPPED = "SKIPPED"


class MonitoringHealth(str, Enum):
    HEALTHY = "healthy"
    UNHEALTHY = "unhealthy"
    UNKNOWN = "unknown"


class TelemetrySource(str, Enum):
    SYSMON = "sysmon"
    WAZUH = "wazuh"


# --- Scenario Models ---


class AttackMapping(BaseModel):
    tactic: str = Field(..., description="MITRE ATT&CK tactic name")
    technique_id: str = Field(..., description="MITRE ATT&CK technique ID (e.g. T1082)")
    technique_name: str = Field(..., description="MITRE ATT&CK technique name")


class ExpectedTelemetry(BaseModel):
    source: str = Field(default="sysmon", description="Expected telemetry source")
    event_ids: list[int] = Field(default_factory=list, description="Expected Sysmon event IDs")
    process_names: list[str] = Field(default_factory=list, description="Expected process names")


class DetectionCriteria(BaseModel):
    siem_rule_ids: list[str] = Field(default_factory=list, description="Expected SIEM rule IDs")
    alert_keywords: list[str] = Field(
        default_factory=list, description="Keywords expected in alerts"
    )
    min_rule_level: int = Field(default=0, description="Minimum SIEM rule level for match")


class SimulationCommand(BaseModel):
    command: str = Field(..., description="Executable name")
    args: list[str] = Field(default_factory=list, description="Command arguments")
    description: str = Field(default="", description="What this command does")


class Scenario(BaseModel):
    id: str = Field(..., description="Unique scenario ID (e.g. SF-WIN-001)")
    name: str = Field(..., description="Human-readable scenario name")
    description: str = Field(..., description="Detailed description")
    os: str = Field(default="windows", description="Target operating system")
    attack_mapping: AttackMapping
    simulation_method: SimulationMethod = SimulationMethod.BUILTIN
    risk_level: RiskLevel = RiskLevel.LOW
    prerequisites: list[str] = Field(default_factory=list)
    commands: list[SimulationCommand] = Field(default_factory=list)
    expected_telemetry: ExpectedTelemetry = Field(default_factory=ExpectedTelemetry)
    detection_criteria: DetectionCriteria = Field(default_factory=DetectionCriteria)
    timeout_seconds: int = Field(default=30)
    cleanup: list[str] = Field(default_factory=list)
    review_status: ReviewStatus = ReviewStatus.UNREVIEWED
    version: str = Field(default="1.0")
    references: list[str] = Field(default_factory=list)


# --- Execution Models ---


class CommandResult(BaseModel):
    command: str
    args: list[str] = Field(default_factory=list)
    exit_code: int | None = None
    stdout: str = ""
    stderr: str = ""
    start_time: datetime | None = None
    end_time: datetime | None = None
    error: str | None = None


class SimulationRun(BaseModel):
    run_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    scenario_id: str
    scenario_name: str = ""
    hostname: str = ""
    os_type: str = ""
    status: ExecutionStatus = ExecutionStatus.DRY_RUN
    dry_run: bool = True
    start_time: datetime = Field(default_factory=lambda: datetime.now(UTC))
    end_time: datetime | None = None
    command_results: list[CommandResult] = Field(default_factory=list)
    error: str | None = None


# --- Telemetry Models ---


class NormalizedEvent(BaseModel):
    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    source: TelemetrySource
    timestamp: datetime | None = None
    hostname: str = ""
    event_type: str = ""
    process_name: str = ""
    process_id: int | None = None
    parent_process: str = ""
    command_line: str = ""
    user: str = ""
    rule_id: str = ""
    rule_description: str = ""
    rule_level: int | None = None
    attack_tactic: str = ""
    attack_technique: str = ""
    raw_data: dict[str, Any] = Field(default_factory=dict)
    run_id: str = ""
    import_time: datetime = Field(default_factory=lambda: datetime.now(UTC))


# --- Detection Models ---


class MatchEvidence(BaseModel):
    matched_field: str = ""
    expected_value: str = ""
    actual_value: str = ""
    matched_event_id: str = ""


class ValidationResult(BaseModel):
    result_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    run_id: str
    scenario_id: str
    classification: DetectionClassification
    detection_latency_seconds: float | None = None
    matching_alert_ids: list[str] = Field(default_factory=list)
    evidence: list[MatchEvidence] = Field(default_factory=list)
    events_collected: int = 0
    alerts_observed: int = 0
    monitoring_health: MonitoringHealth = MonitoringHealth.UNKNOWN
    explanation: str = ""
    recommendations: list[str] = Field(default_factory=list)
    validated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


# --- Configuration ---


class AppConfig(BaseModel):
    db_path: str = Field(default="data/sentinelforge.db")
    scenarios_dir: str = Field(default="scenarios")
    reports_dir: str = Field(default="reports")
    templates_dir: str = Field(default="templates")
    default_timeout: int = Field(default=30)
    detection_window_seconds: int = Field(default=300)
    grace_period_seconds: int = Field(default=60)
    log_level: str = Field(default="INFO")
