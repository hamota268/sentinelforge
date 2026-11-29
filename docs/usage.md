# Usage Guide

## Command Reference

### Initialization & System Checks

```bash
# Initialize directories and SQLite schema
sentinelforge init

# Verify system readiness and dependencies
sentinelforge system check
```

---

### Scenario Management

```bash
# List all available scenarios
sentinelforge scenario list

# Display detailed information on a specific scenario
sentinelforge scenario show SF-WIN-001

# Validate YAML syntax, schemas, and ATT&CK mappings
sentinelforge scenario validate
```

---

### Simulation Execution

```bash
# Dry-run execution (safe preview, no commands executed)
sentinelforge run --scenario SF-WIN-001 --dry-run

# Live execution in authorized lab environment
sentinelforge run --scenario SF-WIN-001 --execute --acknowledge-lab

# Execution with custom timeout
sentinelforge run --scenario SF-WIN-001 --execute --acknowledge-lab --timeout 15
```

---

### Telemetry Ingestion

```bash
# Import Sysmon endpoint events (JSON or JSONL)
sentinelforge telemetry import --source sysmon --file events.jsonl --run-id <RUN_ID>

# Import Wazuh SIEM alerts (JSON or JSONL)
sentinelforge telemetry import --source wazuh --file alerts.jsonl --run-id <RUN_ID>
```

---

### Detection Validation

```bash
# Validate detection with confirmed healthy monitoring
sentinelforge validate --run-id <RUN_ID> --monitoring-health healthy

# Validate detection with unknown monitoring health (yields INCONCLUSIVE if no alerts match)
sentinelforge validate --run-id <RUN_ID> --monitoring-health unknown
```

---

### Results & Reporting

```bash
# List recent simulation runs and validation statuses
sentinelforge results list

# Inspect detailed run information and evidence
sentinelforge results show <RUN_ID>

# Generate individual HTML report
sentinelforge report generate --run-id <RUN_ID> --format html

# Generate individual JSON report
sentinelforge report generate --run-id <RUN_ID> --format json

# Generate aggregated campaign report (both HTML and JSON)
sentinelforge report campaign
```

---

### Autonomous Self-Contained Demo

```bash
# Execute end-to-end demonstration with synthetic data
sentinelforge demo
```
