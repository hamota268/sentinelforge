"""Unit tests for Sysmon and Wazuh telemetry ingestion."""

from pathlib import Path

import pytest

from sentinelforge.models import TelemetrySource
from sentinelforge.telemetry import (
    TelemetryError,
    ingest_sysmon,
    ingest_wazuh,
    parse_timestamp,
)


@pytest.fixture
def fixtures_dir():
    return Path(__file__).parents[1] / "fixtures"


def test_parse_timestamp():
    dt1 = parse_timestamp("2026-11-29T10:00:01.000Z")
    assert dt1 is not None
    assert dt1.year == 2026
    assert dt1.hour == 10

    dt2 = parse_timestamp("2026-11-29 14:30:00")
    assert dt2 is not None
    assert dt2.minute == 30

    assert parse_timestamp(None) is None
    assert parse_timestamp("invalid-date-format") is None


def test_ingest_sysmon_jsonl(fixtures_dir):
    events = ingest_sysmon(fixtures_dir / "sysmon_events.jsonl", run_id="run-001")
    assert len(events) == 2
    assert all(e.source == TelemetrySource.SYSMON for e in events)
    assert all(e.run_id == "run-001" for e in events)

    # First event: hostname.exe
    ev1 = events[0]
    assert ev1.process_name == "hostname.exe"
    assert ev1.process_id == 4321
    assert ev1.event_type == "1"
    assert ev1.user == "LAB\\analyst"


def test_ingest_wazuh_jsonl(fixtures_dir):
    events = ingest_wazuh(fixtures_dir / "wazuh_alerts.jsonl", run_id="run-002")
    assert len(events) == 2
    assert all(e.source == TelemetrySource.WAZUH for e in events)
    assert all(e.run_id == "run-002" for e in events)

    ev1 = events[0]
    assert ev1.rule_id == "92001"
    assert ev1.rule_level == 5
    assert ev1.attack_technique == "T1082"
    assert "hostname.exe" in ev1.process_name or "hostname.exe" in ev1.rule_description


def test_ingest_wazuh_minimal_jsonl(fixtures_dir):
    events = ingest_wazuh(fixtures_dir / "wazuh_minimal.jsonl")
    assert len(events) == 1
    assert events[0].rule_id == "92001"
    assert events[0].hostname == "YOURPC"


def test_ingest_malformed_jsonl(fixtures_dir):
    with pytest.raises(TelemetryError):
        ingest_sysmon(fixtures_dir / "malformed.jsonl")


def test_ingest_nonexistent_file():
    with pytest.raises(TelemetryError):
        ingest_sysmon(Path("nonexistent/telemetry.jsonl"))
