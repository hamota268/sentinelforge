# SIEM and Telemetry Integration

## 1. Supported Telemetry Sources

### A. Windows Sysmon

SentinelForge ingests exported Sysmon records in either JSON array or JSON Lines (JSONL) formats.

**Extracted Fields:**
- `UtcTime` / `SystemTime`: Normalized to UTC datetime
- `Computer` / `hostname`: Endpoint identifier
- `EventID`: Sysmon event type (e.g., Event ID 1: Process Creation)
- `Image`: Executable path and normalized process name
- `ProcessId`: PID integer
- `ParentImage`: Parent process binary
- `CommandLine`: Full invocation arguments
- `User`: Contextual user account

---

### B. Wazuh SIEM

SentinelForge ingests exported Wazuh alerts (from `/var/ossec/logs/alerts/alerts.json` or Wazuh dashboard exports).

**Extracted Fields:**
- `timestamp`: UTC alert generation timestamp
- `agent.name`: Monitored endpoint hostname
- `rule.id`: Unique Wazuh rule identifier
- `rule.description`: Human-readable alert summary
- `rule.level`: Alert severity level (integer)
- `rule.mitre.id` / `rule.mitre.tactic`: ATT&CK mapping
- `data.win.eventdata`: Embedded Windows Event and Sysmon payload

---

## 2. Ingestion Resilience

The parser handles:
- UTF-8 with and without BOM (`utf-8-sig`).
- Single JSON objects, multi-line JSON arrays, and newline-delimited JSON (`JSONL`).
- Missing or optional fields without raising exceptions.
- Malformed rows: logged with line numbers, valid rows parsed.
