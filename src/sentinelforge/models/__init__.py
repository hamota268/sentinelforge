"""Pydantic data models for SentinelForge."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field, SecretStr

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
    AUDITD = "auditd"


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
    agent_id: str = ""
    wazuh_status: str = ""
    status: ExecutionStatus = ExecutionStatus.DRY_RUN
    dry_run: bool = True
    start_time: datetime | None = Field(default_factory=lambda: datetime.now(UTC))
    end_time: datetime | None = None
    command_results: list[CommandResult] = Field(default_factory=list)
    error: str | None = None


# --- Telemetry Models ---


class NormalizedEvent(BaseModel):
    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    source: TelemetrySource
    platform: str = ""
    timestamp: datetime | None = None
    hostname: str = ""
    agent_id: str = ""
    source_event_id: str = ""
    event_type: str = ""
    process_name: str = ""
    process_id: int | None = None
    parent_process_id: int | None = None
    process_guid: str = ""
    parent_process: str = ""
    executable_path: str = ""
    command_line: str = ""
    user: str = ""
    rule_id: str = ""
    rule_description: str = ""
    rule_level: int | None = None
    attack_tactic: str = ""
    attack_technique: str = ""
    alert_uid: str = ""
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
    events_considered: int = 0
    alerts_considered: int = 0
    duplicate_alerts_filtered: int = 0
    matched_criteria: list[str] = Field(default_factory=list)
    unmatched_criteria: list[str] = Field(default_factory=list)
    monitoring_health: MonitoringHealth = MonitoringHealth.UNKNOWN
    monitoring_detail: str = ""
    inconclusive_reasons: list[str] = Field(default_factory=list)
    clock_skew_seconds: float = 0.0
    evidence_sha256: str = ""
    evidence_bundle: dict[str, Any] = Field(default_factory=dict)
    explanation: str = ""
    recommendations: list[str] = Field(default_factory=list)
    validated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


# --- Configuration ---


class WazuhConfig(BaseModel):
    """Wazuh Manager and Indexer API configuration."""

    host: str = Field(default="")
    port: int = Field(default=55000, ge=1, le=65535)
    username: str = Field(default="")
    password: SecretStr = Field(default=SecretStr(""))
    verify_tls: bool = Field(default=True)
    ca_cert: str = Field(default="")
    timeout: int = Field(default=10, ge=1, le=300)
    max_retries: int = Field(default=3, ge=0, le=10)
    indexer_host: str = Field(default="")
    indexer_port: int = Field(default=9200, ge=1, le=65535)
    indexer_username: str = Field(default="")
    indexer_password: SecretStr = Field(default=SecretStr(""))

    @property
    def is_configured(self) -> bool:
        """Return True when minimum manager connection fields are populated."""
        return bool(
            self.host.strip() and self.username.strip() and self.password.get_secret_value()
        )

    def effective_indexer_host(self) -> str:
        """Return configured indexer host, or fall back to manager host."""
        return self.indexer_host.strip() or self.host.strip()

    def effective_indexer_username(self) -> str:
        """Return configured indexer username, or fall back to manager username."""
        return self.indexer_username.strip() or self.username.strip()

    def effective_indexer_password(self) -> str:
        """Return configured indexer password, or fall back to manager password."""
        idx_pw = self.indexer_password.get_secret_value()
        return idx_pw if idx_pw else self.password.get_secret_value()

    def validate_settings(self) -> list[str]:
        """Validate Wazuh configuration settings without revealing secrets."""
        issues: list[str] = []
        if not self.host.strip():
            issues.append("WAZUH_HOST is not configured.")
        if not self.username.strip():
            issues.append("WAZUH_USERNAME is not configured.")
        if not self.password.get_secret_value():
            issues.append("WAZUH_PASSWORD is not configured.")
        if self.ca_cert.strip():
            from pathlib import Path

            ca_path = Path(self.ca_cert.strip())
            if not ca_path.exists() or not ca_path.is_file():
                issues.append(f"WAZUH_CA_CERT file not found: {self.ca_cert}")
        return issues


class AppConfig(BaseModel):
    db_path: str = Field(default="data/sentinelforge.db")
    scenarios_dir: str = Field(default="scenarios")
    reports_dir: str = Field(default="reports")
    templates_dir: str = Field(default="templates")
    default_timeout: int = Field(default=30)
    detection_window_seconds: int = Field(default=300)
    grace_period_seconds: int = Field(default=60)
    clock_skew_seconds: float = Field(default=0.0)
    log_level: str = Field(default="INFO")
    wazuh: WazuhConfig = Field(default_factory=WazuhConfig)
