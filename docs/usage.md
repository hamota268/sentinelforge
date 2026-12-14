# Usage Guide

## Interactive Menu (Default)

Launch SentinelForge with no arguments to open the numbered terminal menu:

```bash
sentinelforge
```

The menu provides guided access to every command in this guide:

1. Enter a category number, then an action number.
2. Enter `0` to return to the main menu or exit.
3. Invalid values are rejected and the prompt repeats.
4. `Ctrl+C` or end-of-input exits without running further actions.

Categories: Dashboard, Environment & System, Attack Scenarios, Attack
Simulation, Telemetry Collection, Detection Validation, Results & Evidence,
Reports & Exports, Wazuh SIEM, Synthetic Demo, Help & Documentation, and a
Roadmap section whose unimplemented entries are explicitly labeled unavailable.

Typical guided flow:

```text
Environment & System -> Initialize project
Synthetic Demo -> Run synthetic demo
Attack Scenarios -> List scenarios
Attack Simulation -> Run scenario (dry-run)
Telemetry Collection -> Import Windows Sysmon file
Detection Validation -> Validate run (manual monitoring health)
Reports & Exports -> Generate individual report
```

Live simulations and live workflows display the exact allowlisted commands and
require two confirmations: execution approval and lab authorization. Passwords
are never shown. Dry-runs never execute commands.

The menu and the CLI reuse the same engine functions, safety checks, storage, and
report formats. See the [Interactive Menu Guide](interactive-menu.md) for the
full menu tree, workflow walkthroughs, and the command-to-menu parity matrix.

**Non-interactive use:** any argument bypasses the menu and uses the commands
below. Existing scripts and exit codes are unchanged.

---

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

# Linux discovery scenarios (dry-run), e.g. T1057 Process Discovery
sentinelforge run --scenario SF-LIN-004 --dry-run

# Linux live execution in an authorized lab
sentinelforge run --scenario SF-LIN-004 --execute --acknowledge-lab
```

---

### Telemetry Ingestion

```bash
# Import Sysmon endpoint events (JSON or JSONL)
sentinelforge telemetry import --source sysmon --file events.jsonl --run-id <RUN_ID>

# Import Wazuh SIEM alerts (JSON or JSONL)
sentinelforge telemetry import --source wazuh --file alerts.jsonl --run-id <RUN_ID>

# Import exported Linux auditd logs (standard type=... msg=audit(...) format)
sentinelforge telemetry import --source auditd --file audit.log --run-id <RUN_ID>

# Optional fallback hostname when audit records omit node=
sentinelforge telemetry import --source auditd --file audit.log --run-id <RUN_ID> --hostname linux-lab
```

Malformed auditd lines are reported and skipped. If no valid records can be
parsed, the import fails instead of silently producing an empty data set. See
[Linux auditd Telemetry](telemetry-auditd.md).

---

### Detection Validation

```bash
# Validate detection with confirmed healthy monitoring
sentinelforge validate --run-id <RUN_ID> --monitoring-health healthy

# Validate detection with unknown monitoring health (yields INCONCLUSIVE if no alerts match)
sentinelforge validate --run-id <RUN_ID> --monitoring-health unknown

# Validate using live Wazuh agent health and alert collection
sentinelforge validate --run-id <RUN_ID> --use-wazuh --agent-id 001
```

---

### Wazuh Diagnostics

```bash
sentinelforge wazuh test-connection
sentinelforge wazuh status --agent-id 001
sentinelforge wazuh agents --status active
sentinelforge wazuh alerts --minutes 60
sentinelforge wazuh collect --run-id <RUN_ID>
```

Live Wazuh calls require `WAZUH_*` configuration in `.env`. Wazuh Manager and
Indexer connectivity has not been verified against a live deployment in this
release.

---

### Automated Validation Workflow

```bash
# Safe end-to-end preview
sentinelforge workflow run --scenario SF-LIN-001 --dry-run

# Authorized lab execution with local auditd telemetry
sentinelforge workflow run \
  --scenario SF-LIN-001 \
  --execute --acknowledge-lab \
  --telemetry-file audit.log \
  --telemetry-source auditd \
  --agent-id 001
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

Reports include scenario metadata, ATT&CK technique, platform, monitoring
health, detection latency, matching telemetry/alerts, correlation explanation,
SHA-256 evidence hashes, and known limitations. See
[Evidence Integrity](evidence-integrity.md).

---

### Autonomous Self-Contained Demo

```bash
# Execute end-to-end demonstration with synthetic data
sentinelforge demo
```
