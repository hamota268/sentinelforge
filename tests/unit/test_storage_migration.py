"""Unit tests for v0.1.0 -> v0.2.0 SQLite schema migration."""

from __future__ import annotations

import json
import sqlite3

from sentinelforge.models import DetectionClassification, MonitoringHealth
from sentinelforge.storage import CURRENT_SCHEMA_VERSION, Database

V010_SCHEMA_SQL = """
CREATE TABLE simulation_runs (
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
CREATE TABLE normalized_events (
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
CREATE TABLE validation_results (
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
CREATE TABLE monitoring_health_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    health_status TEXT NOT NULL,
    source TEXT DEFAULT '',
    notes TEXT DEFAULT '',
    recorded_at TEXT DEFAULT (datetime('now'))
);
"""


def test_migrate_v010_database_preserves_existing_data(tmp_path):
    db_path = tmp_path / "legacy_v010.db"
    conn = sqlite3.connect(str(db_path))
    conn.executescript(V010_SCHEMA_SQL)
    conn.execute(
        """INSERT INTO simulation_runs
        (run_id, scenario_id, scenario_name, hostname, os_type, status, dry_run, start_time)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            "legacy-run-1",
            "SF-WIN-001",
            "SysInfo",
            "OLDPC",
            "Windows",
            "success",
            0,
            "2026-11-29T10:00:00+00:00",
        ),
    )
    conn.execute(
        """INSERT INTO normalized_events
        (event_id, source, timestamp, hostname, rule_id, run_id)
        VALUES (?, ?, ?, ?, ?, ?)""",
        ("legacy-evt-1", "wazuh", "2026-11-29T10:00:05+00:00", "oldpc", "92001", "legacy-run-1"),
    )
    conn.execute(
        """INSERT INTO validation_results
        (result_id, run_id, scenario_id, classification, monitoring_health, explanation, recommendations)
        VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (
            "legacy-res-1",
            "legacy-run-1",
            "SF-WIN-001",
            "DETECTED",
            "healthy",
            "Legacy explanation",
            json.dumps(["Keep tuning"]),
        ),
    )
    conn.commit()
    conn.close()

    db = Database(db_path)
    assert db.get_schema_version() == 1
    db.initialize()
    assert db.get_schema_version() == CURRENT_SCHEMA_VERSION

    # Idempotent re-run
    assert db.migrate() == CURRENT_SCHEMA_VERSION

    run = db.get_run("legacy-run-1")
    assert run is not None
    assert run.hostname == "OLDPC"

    events = db.get_events_for_run("legacy-run-1")
    assert len(events) == 1
    assert events[0].rule_id == "92001"

    result = db.get_result_for_run("legacy-run-1")
    assert result is not None
    assert result.classification == DetectionClassification.DETECTED
    assert result.monitoring_health == MonitoringHealth.HEALTHY
    assert result.matched_criteria == []
    db.close()


def test_fresh_database_initializes_at_current_version(tmp_path):
    db = Database(tmp_path / "fresh.db")
    db.initialize()
    assert db.get_schema_version() == CURRENT_SCHEMA_VERSION
    db.close()
