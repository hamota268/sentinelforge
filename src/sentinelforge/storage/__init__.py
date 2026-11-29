"""SQLite storage layer for SentinelForge."""

from __future__ import annotations

import json
import logging
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

from sentinelforge.models import (
    DetectionClassification,
    ExecutionStatus,
    MonitoringHealth,
    NormalizedEvent,
    SimulationRun,
    TelemetrySource,
    ValidationResult,
)

logger = logging.getLogger(__name__)

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS simulation_runs (
    run_id TEXT PRIMARY KEY,
    scenario_id TEXT NOT NULL,
    scenario_name TEXT DEFAULT '',
    hostname TEXT DEFAULT '',
    os_type TEXT DEFAULT '',
    status TEXT NOT NULL,
    dry_run INTEGER DEFAULT 1,
    start_time TEXT,
    end_time TEXT,
    command_results TEXT DEFAULT '[]',
    error TEXT,
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS normalized_events (
    event_id TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    timestamp TEXT,
    hostname TEXT DEFAULT '',
    event_type TEXT DEFAULT '',
    process_name TEXT DEFAULT '',
    process_id INTEGER,
    parent_process TEXT DEFAULT '',
    command_line TEXT DEFAULT '',
    user_name TEXT DEFAULT '',
    rule_id TEXT DEFAULT '',
    rule_description TEXT DEFAULT '',
    rule_level INTEGER,
    attack_tactic TEXT DEFAULT '',
    attack_technique TEXT DEFAULT '',
    raw_data TEXT DEFAULT '{}',
    run_id TEXT DEFAULT '',
    import_time TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS validation_results (
    result_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    scenario_id TEXT NOT NULL,
    classification TEXT NOT NULL,
    detection_latency_seconds REAL,
    matching_alert_ids TEXT DEFAULT '[]',
    evidence TEXT DEFAULT '[]',
    events_collected INTEGER DEFAULT 0,
    alerts_observed INTEGER DEFAULT 0,
    monitoring_health TEXT DEFAULT 'unknown',
    explanation TEXT DEFAULT '',
    recommendations TEXT DEFAULT '[]',
    validated_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS monitoring_health_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    health_status TEXT NOT NULL,
    source TEXT DEFAULT '',
    notes TEXT DEFAULT '',
    recorded_at TEXT DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_events_run_id ON normalized_events(run_id);
CREATE INDEX IF NOT EXISTS idx_events_source ON normalized_events(source);
CREATE INDEX IF NOT EXISTS idx_results_run_id ON validation_results(run_id);
CREATE INDEX IF NOT EXISTS idx_runs_scenario ON simulation_runs(scenario_id);
"""


class Database:
    """SQLite database interface for SentinelForge."""

    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn: sqlite3.Connection | None = None

    def connect(self) -> sqlite3.Connection:
        """Get or create a database connection."""
        if self._conn is None:
            self._conn = sqlite3.connect(str(self.db_path))
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA foreign_keys=ON")
        return self._conn

    def initialize(self) -> None:
        """Create database tables."""
        conn = self.connect()
        conn.executescript(SCHEMA_SQL)
        conn.commit()
        logger.info("Database initialized at %s", self.db_path)

    def close(self) -> None:
        """Close the database connection."""
        if self._conn:
            self._conn.close()
            self._conn = None

    # --- Simulation Runs ---

    def save_run(self, run: SimulationRun) -> None:
        """Save a simulation run record."""
        conn = self.connect()
        conn.execute(
            """INSERT OR REPLACE INTO simulation_runs
            (run_id, scenario_id, scenario_name, hostname, os_type, status,
             dry_run, start_time, end_time, command_results, error)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                run.run_id,
                run.scenario_id,
                run.scenario_name,
                run.hostname,
                run.os_type,
                run.status.value,
                1 if run.dry_run else 0,
                run.start_time.isoformat() if run.start_time else None,
                run.end_time.isoformat() if run.end_time else None,
                json.dumps([r.model_dump(mode="json") for r in run.command_results]),
                run.error,
            ),
        )
        conn.commit()

    def get_run(self, run_id: str) -> SimulationRun | None:
        """Retrieve a simulation run by ID or unique prefix."""
        conn = self.connect()
        row = conn.execute("SELECT * FROM simulation_runs WHERE run_id = ?", (run_id,)).fetchone()
        if not row and len(run_id) >= 6:
            rows = conn.execute(
                "SELECT * FROM simulation_runs WHERE run_id LIKE ?", (f"{run_id}%",)
            ).fetchall()
            if len(rows) == 1:
                row = rows[0]
        if not row:
            return None
        return self._row_to_run(row)

    def get_all_runs(self) -> list[SimulationRun]:
        """Retrieve all simulation runs."""
        conn = self.connect()
        rows = conn.execute("SELECT * FROM simulation_runs ORDER BY start_time DESC").fetchall()
        return [self._row_to_run(r) for r in rows]

    def _row_to_run(self, row: sqlite3.Row) -> SimulationRun:
        from sentinelforge.models import CommandResult

        cmd_results = json.loads(row["command_results"] or "[]")
        return SimulationRun(
            run_id=row["run_id"],
            scenario_id=row["scenario_id"],
            scenario_name=row["scenario_name"] or "",
            hostname=row["hostname"] or "",
            os_type=row["os_type"] or "",
            status=ExecutionStatus(row["status"]),
            dry_run=bool(row["dry_run"]),
            start_time=datetime.fromisoformat(row["start_time"]) if row["start_time"] else None,
            end_time=datetime.fromisoformat(row["end_time"]) if row["end_time"] else None,
            command_results=[CommandResult(**c) for c in cmd_results],
            error=row["error"],
        )

    # --- Events ---

    def save_events(self, events: list[NormalizedEvent]) -> int:
        """Save normalized events. Returns count saved."""
        conn = self.connect()
        count = 0
        for event in events:
            try:
                conn.execute(
                    """INSERT OR REPLACE INTO normalized_events
                    (event_id, source, timestamp, hostname, event_type,
                     process_name, process_id, parent_process, command_line,
                     user_name, rule_id, rule_description, rule_level,
                     attack_tactic, attack_technique, raw_data, run_id, import_time)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        event.event_id,
                        event.source.value,
                        event.timestamp.isoformat() if event.timestamp else None,
                        event.hostname,
                        event.event_type,
                        event.process_name,
                        event.process_id,
                        event.parent_process,
                        event.command_line,
                        event.user,
                        event.rule_id,
                        event.rule_description,
                        event.rule_level,
                        event.attack_tactic,
                        event.attack_technique,
                        json.dumps(event.raw_data),
                        event.run_id,
                        event.import_time.isoformat(),
                    ),
                )
                count += 1
            except sqlite3.Error as e:
                logger.warning("Failed to save event %s: %s", event.event_id, e)
        conn.commit()
        return count

    def get_events_for_run(self, run_id: str) -> list[NormalizedEvent]:
        """Retrieve all events associated with a run ID."""
        conn = self.connect()
        rows = conn.execute(
            "SELECT * FROM normalized_events WHERE run_id = ? ORDER BY timestamp",
            (run_id,),
        ).fetchall()
        return [self._row_to_event(r) for r in rows]

    def _row_to_event(self, row: sqlite3.Row) -> NormalizedEvent:
        return NormalizedEvent(
            event_id=row["event_id"],
            source=TelemetrySource(row["source"]),
            timestamp=datetime.fromisoformat(row["timestamp"]) if row["timestamp"] else None,
            hostname=row["hostname"] or "",
            event_type=row["event_type"] or "",
            process_name=row["process_name"] or "",
            process_id=row["process_id"],
            parent_process=row["parent_process"] or "",
            command_line=row["command_line"] or "",
            user=row["user_name"] or "",
            rule_id=row["rule_id"] or "",
            rule_description=row["rule_description"] or "",
            rule_level=row["rule_level"],
            attack_tactic=row["attack_tactic"] or "",
            attack_technique=row["attack_technique"] or "",
            raw_data=json.loads(row["raw_data"] or "{}"),
            run_id=row["run_id"] or "",
            import_time=datetime.fromisoformat(row["import_time"])
            if row["import_time"]
            else datetime.now(UTC),
        )

    # --- Validation Results ---

    def save_result(self, result: ValidationResult) -> None:
        """Save a validation result."""
        conn = self.connect()
        conn.execute(
            """INSERT OR REPLACE INTO validation_results
            (result_id, run_id, scenario_id, classification,
             detection_latency_seconds, matching_alert_ids, evidence,
             events_collected, alerts_observed, monitoring_health,
             explanation, recommendations, validated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                result.result_id,
                result.run_id,
                result.scenario_id,
                result.classification.value,
                result.detection_latency_seconds,
                json.dumps(result.matching_alert_ids),
                json.dumps([e.model_dump(mode="json") for e in result.evidence]),
                result.events_collected,
                result.alerts_observed,
                result.monitoring_health.value,
                result.explanation,
                json.dumps(result.recommendations),
                result.validated_at.isoformat(),
            ),
        )
        conn.commit()

    def get_result_for_run(self, run_id: str) -> ValidationResult | None:
        """Get the validation result for a run."""
        conn = self.connect()
        row = conn.execute(
            "SELECT * FROM validation_results WHERE run_id = ? ORDER BY validated_at DESC LIMIT 1",
            (run_id,),
        ).fetchone()
        if not row:
            return None
        return self._row_to_result(row)

    def get_all_results(self) -> list[ValidationResult]:
        """Get all validation results."""
        conn = self.connect()
        rows = conn.execute(
            "SELECT * FROM validation_results ORDER BY validated_at DESC"
        ).fetchall()
        return [self._row_to_result(r) for r in rows]

    def _row_to_result(self, row: sqlite3.Row) -> ValidationResult:
        from sentinelforge.models import MatchEvidence

        evidence_data = json.loads(row["evidence"] or "[]")
        return ValidationResult(
            result_id=row["result_id"],
            run_id=row["run_id"],
            scenario_id=row["scenario_id"],
            classification=DetectionClassification(row["classification"]),
            detection_latency_seconds=row["detection_latency_seconds"],
            matching_alert_ids=json.loads(row["matching_alert_ids"] or "[]"),
            evidence=[MatchEvidence(**e) for e in evidence_data],
            events_collected=row["events_collected"],
            alerts_observed=row["alerts_observed"],
            monitoring_health=MonitoringHealth(row["monitoring_health"]),
            explanation=row["explanation"] or "",
            recommendations=json.loads(row["recommendations"] or "[]"),
            validated_at=datetime.fromisoformat(row["validated_at"])
            if row["validated_at"]
            else datetime.now(UTC),
        )

    # --- Monitoring Health ---

    def save_monitoring_health(
        self, run_id: str, health: MonitoringHealth, source: str = "", notes: str = ""
    ) -> None:
        """Record monitoring health status for a run."""
        conn = self.connect()
        conn.execute(
            """INSERT INTO monitoring_health_records
            (run_id, health_status, source, notes) VALUES (?, ?, ?, ?)""",
            (run_id, health.value, source, notes),
        )
        conn.commit()
