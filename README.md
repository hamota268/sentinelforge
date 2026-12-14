# SentinelForge

**Automated Purple Team Validation Platform**

[![Python Version](https://img.shields.io/badge/python-3.12%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-v14-red.svg)](https://attack.mitre.org/)
[![Code Style: Ruff](https://img.shields.io/badge/code%20style-ruff-000000.svg)](https://github.com/astral-sh/ruff)

**Version:** `v0.3.1` — Interactive CLI Upgrade · **Design:** local-first, menu-first, SQLite-backed · **Live discovery platforms:** Windows and Linux

SentinelForge helps you validate whether your detection stack observes and alerts on the adversary techniques you expect it to. It runs reviewed, low-risk discovery simulations, ingests endpoint and SIEM telemetry, correlates events against detection criteria, and produces evidence-backed HTML/JSON reports.

```text
[ SIMULATE ] ───> [ COLLECT ] ───> [ CORRELATE ] ───> [ DETECT ] ───> [ VALIDATE ] ───> [ REPORT ]
```

---

## Validation Report Preview

SentinelForge generates individual-run and campaign reports with SHA-256 evidence artifact integrity hashing:

![SentinelForge Validation Report](docs/images/demo_report.png)

*Sample report showing an evidence-based `DETECTED` classification with endpoint telemetry, a matched Wazuh SIEM rule, and calculated detection latency.*

---

## Overview

SentinelForge is built for detection engineers, SOC analysts, and Purple Team practitioners working in controlled lab environments. It closes the loop between adversary emulation and detection validation:

1. **Simulate** a reviewed discovery technique with a fixed, allowlisted command.
2. **Collect** telemetry from Sysmon, Wazuh, or Linux `auditd`.
3. **Correlate** events and alerts across host, process, time, rule, and ATT&CK criteria.
4. **Validate** whether the expected detection occurred, including monitoring health and detection latency.
5. **Report** the result with an evidence bundle and SHA-256 integrity hashes.

The platform is local-first and does not require a cloud service. Wazuh integration is optional; file-based telemetry and the self-contained demo work without a live SIEM.

SentinelForge can be operated through an interactive terminal menu (opened by running `sentinelforge` with no arguments) or through the original argument-driven CLI for automation. Both interfaces reuse the same engine functions, safety checks, storage, validation logic, and report formats.

---

## Key Capabilities

- **MITRE ATT&CK discovery coverage** across Windows and Linux.
- **Safe adversary emulation** using fixed argument arrays, OS-specific command allowlists, `shell=False`, shell-metacharacter rejection, and reviewed/low-risk scenario gating.
- **Wazuh Manager REST API integration** with JWT authentication, automatic token refresh, TLS verification, custom CA support, bounded retries, and pagination.
- **Wazuh Indexer alert collection** with time-range, agent, hostname, rule ID, and severity filtering, plus duplicate-alert prevention.
- **Agent and manager health monitoring** across eight explicit monitoring states.
- **Cross-platform telemetry ingestion** for Windows Sysmon, Wazuh alerts, and Linux `auditd`.
- **Normalized event model** shared by Sysmon, Wazuh, and `auditd` sources.
- **Explainable correlation** with matched and unmatched criteria, deduplicated alert counts, monitoring detail, and detection latency.
- **SHA-256 evidence bundles** with deterministic hashing and verification.
- **SQLite persistence** with additive, transactional schema migrations from v1 or v2 to v3.
- **HTML and JSON reporting** for individual runs and campaigns, with autoescaped templates.
- **Self-contained demo mode** that uses synthetic data and requires no external SIEM.
- **Interactive terminal menu** launched with no arguments, covering every verified command with validation, review, confirmations, progress, and results while preserving the original non-interactive CLI.

---

## Supported Platforms and Requirements

| Component | Support |
|---|---|
| Live discovery simulations | Windows and Linux |
| CLI, parsing, and reporting | Windows, Linux, and macOS on Python 3.12+ |
| Wazuh integration | Wazuh Manager REST API and Wazuh Indexer over HTTPS |
| Local storage | SQLite 3 |

### Prerequisites

- **Python 3.12 or newer**
- **Git** available on `PATH`
- **pip** (bundled with Python)
- **For live discovery execution:** the host OS must match the selected scenario (Windows or Linux)
- **For live Wazuh integration:** a reachable Wazuh Manager (`:55000`) and, optionally, a Wazuh Indexer (`:9200`)
- **Authorization:** only run simulations in an environment where you have explicit permission

---

## Installation

### Windows (PowerShell)

```powershell
git clone https://github.com/hamota268/sentinelforge.git
cd sentinelforge
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e .
sentinelforge --version
sentinelforge system check
sentinelforge init
sentinelforge
```

### Linux or macOS (Bash)

```bash
git clone https://github.com/hamota268/sentinelforge.git
cd sentinelforge
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
sentinelforge --version
sentinelforge system check
sentinelforge init
sentinelforge
```

For contributors who want to run the test suite and linters, install the optional tooling:

```bash
pip install -e ".[dev]"
```

`sentinelforge init` creates the local data, report, configuration, and scenario directories and initializes the SQLite database. Run `sentinelforge` with no arguments to open the interactive menu; any command or option uses the classic CLI.

### Upgrading from v0.2.0

1. Pull the latest changes and reinstall the package:
   ```bash
   pip install -e .
   ```
2. No database migration or configuration change is required. Existing schema v3 databases remain compatible.
3. Running `sentinelforge` with no arguments now opens the interactive menu. Scripts should continue to pass explicit commands.

### Upgrading from v0.1.0

1. Pull the latest changes and reinstall the package:
   ```bash
   pip install -e .
   ```
2. Copy `.env.example` to `.env` and configure your Wazuh connection. Never commit `.env`.
3. Existing v0.1.0 databases are migrated in place from schema v1 to v3 on first use. Existing records are preserved; the database is never silently recreated.

---

## Configuration

Create a local environment file from the template:

```bash
cp .env.example .env
```

`.env` is gitignored. Credentials are wrapped in Pydantic `SecretStr` and redacted from logs and error messages.

```dotenv
# General
# SENTINELFORGE_DB_PATH=data/sentinelforge.db
# SENTINELFORGE_LOG_LEVEL=INFO

# Wazuh Manager REST API
WAZUH_HOST=wazuh.example.internal
WAZUH_PORT=55000
WAZUH_USERNAME=your-api-user
WAZUH_PASSWORD=your-api-password
WAZUH_VERIFY_TLS=true
WAZUH_CA_CERT=/path/to/root-ca.pem
WAZUH_TIMEOUT=10

# Optional Wazuh Indexer overrides
# Host, username, and password default to the Manager values if omitted.
# WAZUH_INDEXER_HOST=wazuh.example.internal
# WAZUH_INDEXER_PORT=9200
# WAZUH_INDEXER_USERNAME=your-indexer-user
# WAZUH_INDEXER_PASSWORD=your-indexer-password
```

Key settings:

- `WAZUH_VERIFY_TLS=true` is the secure default. `WAZUH_CA_CERT` accepts a custom CA bundle path for private or self-signed deployments.
- `WAZUH_INDEXER_*` settings are optional. The Indexer host and credentials fall back to the Manager values when omitted.
- `SENTINELFORGE_DB_PATH` overrides the SQLite database location.
- `SENTINELFORGE_LOG_LEVEL` controls local logging.

Configuration precedence is YAML defaults (`configs/default.yaml`) → `.env` → process environment variables. Do not place credentials in YAML files, scripts, or source control.

---

## Quick Start

```bash
# Launch the interactive menu (default when no arguments are given)
sentinelforge

# Initialize the local project and database
sentinelforge init

# Inspect and validate the available scenarios
sentinelforge scenario list
sentinelforge scenario validate

# Run the self-contained demo (no SIEM required)
sentinelforge demo

# Preview a Linux discovery simulation without executing it
sentinelforge run --scenario SF-LIN-004 --dry-run
```

The interactive menu is recommended for guided work. Every command shown below
remains available for scripts and automation.

A simulation or workflow prints a **Run ID**. Use that ID when importing telemetry, collecting alerts, validating detections, and generating reports.

For a full validation, continue with [Wazuh integration](#wazuh-integration), [telemetry ingestion](#telemetry-ingestion), and the [automated validation workflow](#automated-validation-workflow).

---

## Interactive Menu

Launching SentinelForge with **no arguments** opens a numbered terminal menu:

```bash
sentinelforge
```

```text
1  Dashboard                 Campaign counts, readiness, recent runs
2  Environment & System      Init, readiness, configuration, database diagnostics
3  Attack Scenarios          List, inspect, validate scenario definitions
4  Attack Simulation         Dry-run, confirmed live runs, automated workflow
5  Telemetry Collection      Sysmon, Wazuh, auditd imports and live alert collection
6  Detection Validation      Manual or Wazuh-health-based correlation
7  Results & Evidence        Runs, classifications, criteria, SHA-256 evidence
8  Reports & Exports         Individual and campaign HTML/JSON reports
9  Wazuh SIEM                Connection test, status, agents, alert preview
10 Synthetic Demo            Self-contained demonstration
11 Help & Documentation      Menu/CLI map, docs index, operating limits
12 Roadmap — Not Available   Explicitly unavailable future capabilities
0  Exit
```

Key behavior:

- Enter a category number, then an action number. Enter `0` to go back or exit.
- Invalid input is rejected and the prompt repeats; `Ctrl+C` exits safely.
- Actions show review details first, then confirmation where relevant, progress
  messages, and formatted results.
- **Dry-run is the safe default.** Live simulations and live workflows require
  two confirmations: one for the displayed commands, one for lab authorization.
- Passwords are never displayed. Configuration views report `configured` or
  `not set`, and error output is scrubbed of known secrets.
- Roadmap entries are labeled **not available** with an explanation; they never
  run a placeholder action.

Every verified CLI capability has an equivalent menu workflow. See the
[Interactive Menu Guide](docs/interactive-menu.md) for the full menu tree,
workflow walkthroughs, and the complete command-to-menu parity matrix.

Non-interactive usage is unchanged:

```bash
sentinelforge --help
sentinelforge workflow run --scenario SF-WIN-001 --dry-run
sentinelforge report campaign
```

Any argument bypasses the menu and uses the classic Typer CLI, so existing
scripts, exit codes, and automation remain compatible.

---

## Project Architecture

SentinelForge separates interface, orchestration, and engine responsibilities:

- `sentinelforge.cli` — Typer command routing and the no-argument menu entry point.
- `sentinelforge.interactive` — menu controller, declarative category tree, validated prompts, Rich rendering, and action handlers.
- `sentinelforge.services` — presentation-free adapters over engine operations used by the interactive menu and the CLI demo command.
- `sentinelforge.runtime` — shared project-root, configuration, database, and Wazuh adapter helpers.
- Engine packages — scenarios, safety, execution, telemetry, normalization, detection, evidence, storage, and reporting.

The interactive menu and CLI reuse the same engine functions, so safety checks, persistence, validation logic, and report formats stay consistent. See [Architecture & Data Flow](docs/architecture.md) for the full component map.

---

## Scenario Management

SentinelForge ships with reviewed, low-risk discovery scenarios. Each scenario defines its commands, expected telemetry, detection criteria, timeout, and MITRE ATT&CK mapping.

### Included Scenarios

| ID | OS | ATT&CK Technique | Command(s) |
|---|---|---|---|
| `SF-WIN-001` | Windows | T1082 System Information Discovery | `hostname.exe` |
| `SF-WIN-002` | Windows | T1033 System Owner/User Discovery | `whoami.exe`, `whoami.exe /all` |
| `SF-WIN-003` | Windows | T1016 System Network Configuration Discovery | `ipconfig.exe`, `ipconfig.exe /all` |
| `SF-WIN-004` | Windows | T1057 Process Discovery | `tasklist.exe` |
| `SF-WIN-005` | Windows | T1049 System Network Connections Discovery | `netstat.exe -ano` |
| `SF-LIN-001` | Linux | T1082 System Information Discovery | `uname -a`, `hostname` |
| `SF-LIN-002` | Linux | T1033 System Owner/User Discovery | `id`, `whoami` |
| `SF-LIN-003` | Linux | T1016 System Network Configuration Discovery | `ip addr` |
| `SF-LIN-004` | Linux | T1057 Process Discovery | `ps -ef` |

Scenario definitions live under `scenarios/windows/` and `scenarios/linux/`.

### Scenario Commands

```bash
# List all scenarios
sentinelforge scenario list

# Show the full definition for one scenario
sentinelforge scenario show SF-WIN-004
sentinelforge scenario show SF-LIN-001

# Validate all scenario definitions
sentinelforge scenario validate
```

### Running a Scenario

```bash
# Safe preview: validates the scenario and shows what would run
sentinelforge run --scenario SF-WIN-001 --dry-run
sentinelforge run --scenario SF-LIN-004 --dry-run

# Live execution in an authorized lab only
sentinelforge run --scenario SF-WIN-001 --execute --acknowledge-lab
sentinelforge run --scenario SF-LIN-004 --execute --acknowledge-lab --timeout 15
```

A scenario does not execute unless you explicitly choose `--execute`. Live execution additionally requires `--acknowledge-lab`. Scenarios whose OS does not match the current host are skipped rather than executed.

---

## Wazuh Integration

SentinelForge can query a Wazuh Manager REST API for authentication and manager/agent health, and query the Wazuh Indexer for alert collection.

```bash
# Verify connectivity and configuration
sentinelforge wazuh test-connection

# Check manager and optional agent health
sentinelforge wazuh status --agent-id 001

# List agents, optionally filtered by status
sentinelforge wazuh agents --status active

# Retrieve recent alerts
sentinelforge wazuh alerts --minutes 60 --min-level 3

# Persist alerts for a specific simulation run
sentinelforge wazuh collect --run-id <RUN_ID> --agent-id 001
```

`wazuh alerts` supports `--agent-id`, `--hostname`, repeatable `--rule-id`, `--min-level`, `--limit`, and `--file` for exported alerts. `wazuh collect` supports `--agent-id`, repeatable `--rule-id`, `--min-level`, `--limit`, and `--file`, and stores the collected alerts against the run.

These commands require configured `WAZUH_*` settings, except for file-based alert parsing with `wazuh alerts --file`, which can run without a live Indexer query.

Integration behavior includes:

- JWT authentication with refresh before expiry and a single retry after a `401`.
- TLS verification by default, with optional custom CA support.
- Bounded retries with backoff for transient connection and server errors.
- Offset/limit pagination for Manager queries and `search_after` pagination for Indexer queries.
- Wazuh Indexer alert search across the `wazuh-alerts-*` index pattern.
- Time-range, agent, hostname, rule, and severity filtering.
- Duplicate-alert detection and deduplication.
- Eight explicit health states: `manager_reachable`, `manager_unavailable`, `authentication_failed`, `api_unhealthy`, `agent_active`, `agent_disconnected`, `agent_never_connected`, and `agent_status_unknown`.

> **Verification status:** the Wazuh integration is covered by mock/unit tests. Live connectivity against a Wazuh Manager or Indexer deployment is not verified in this release.

---

## Telemetry Ingestion

Telemetry can be imported from local files, attached to a simulation run, and normalized into a common event model.

```bash
# Windows Sysmon JSON/JSONL
sentinelforge telemetry import --source sysmon --file examples/sample_sysmon.jsonl --run-id <RUN_ID>

# Wazuh exported alerts JSON/JSONL
sentinelforge telemetry import --source wazuh --file examples/sample_wazuh.jsonl --run-id <RUN_ID>

# Linux auditd text log (file-based)
sentinelforge telemetry import --source auditd --file examples/sample_auditd.log --run-id <RUN_ID>

# Fallback hostname for auditd records without node=
sentinelforge telemetry import --source auditd --file audit.log --run-id <RUN_ID> --hostname linux-lab
```

### Linux auditd Ingestion

The `auditd` adapter parses exported text logs and:

- Groups related records by `(node, audit(epoch:serial))`.
- Normalizes audit timestamps to UTC.
- Decodes hexadecimal `PROCTITLE` and `EXECVE` arguments.
- Supports `SYSCALL`, `EXECVE`, `PATH`, `CWD`, `PROCTITLE`, `USER_AUTH`, `USER_LOGIN`, `USER_CMD`, `USER_START`, and `CRED_ACQ` records.
- Uses a guarded `PATH` (`nametype=NORMAL`) executable fallback only for process events when `exe=` is absent.
- Reports malformed or incomplete records without fabricating missing fields.
- Fails the import when parsing produces only errors, rather than silently returning an empty result.

This is **file-based ingestion only**. SentinelForge does not tail live logs, read the audit dispatcher socket, install `auditd`, or require root. See [Linux auditd Telemetry](docs/telemetry-auditd.md) for format details and limitations.

### Normalized Events

Sysmon, Wazuh, and `auditd` events are normalized into a shared `NormalizedEvent` model covering platform, host identity, timestamp, source, event type, process and parent-process identifiers, executable and command line, user, event/rule identifiers, agent ID, and raw source data. Missing fields remain empty rather than being invented.

---

## Automated Validation Workflow

The workflow command runs the complete lifecycle: safety preflight, simulation (or dry-run), telemetry/alert collection, correlation, validation, persistence, and report generation.

```bash
# End-to-end dry run
sentinelforge workflow run --scenario SF-WIN-001 --dry-run

# Authorized live workflow with local Linux auditd telemetry
sentinelforge workflow run \
  --scenario SF-LIN-001 \
  --execute --acknowledge-lab \
  --telemetry-file examples/sample_auditd.log \
  --telemetry-source auditd \
  --agent-id 001 \
  --wait 10
```

Workflow options include:

| Option | Purpose |
|---|---|
| `--scenario` | Scenario ID to validate (required) |
| `--dry-run` / `--execute` | Choose safe preview or live execution |
| `--acknowledge-lab` | Required for live execution |
| `--agent-id` | Target Wazuh agent ID |
| `--telemetry-file` | Local Sysmon or `auditd` telemetry file |
| `--telemetry-source` | `sysmon` or `auditd` (default: `sysmon`) |
| `--alerts-file` | Exported Wazuh alerts JSON/JSONL file |
| `--wait` | Seconds to wait for alert indexing (0–300) |
| `--timeout` | Per-command timeout in seconds |
| `--no-report` | Skip HTML/JSON report generation |

The workflow prints the Run ID, classification, monitoring health, event and alert counts, and any generated report paths.

---

## Detection Classification

### Validating a Run

After a run and its telemetry are available, validate detection behavior:

```bash
# Supply monitoring health manually
sentinelforge validate --run-id <RUN_ID> --monitoring-health healthy
sentinelforge validate --run-id <RUN_ID> --monitoring-health unhealthy
sentinelforge validate --run-id <RUN_ID> --monitoring-health unknown

# Or assess manager and agent health through Wazuh
sentinelforge validate --run-id <RUN_ID> --use-wazuh --agent-id 001
```

Manual health values are `healthy`, `unhealthy`, and `unknown`. `--use-wazuh` replaces the manual value with the manager/agent assessment; run `sentinelforge wazuh collect` first if you also want live Wazuh alerts attached to the run. Use `--clock-skew` when the host and SIEM clocks differ.

### Classification Model

| Status | Condition |
|---|---|
| **`DETECTED`** | The simulation executed and at least one deduplicated SIEM alert satisfied the detection and correlation criteria within the configured window. |
| **`NOT_DETECTED`** | The simulation executed, monitoring health was confirmed **`healthy`**, and no matching alerts were produced. This represents a confirmed detection gap. |
| **`INCONCLUSIVE`** | Monitoring health was **`unknown`** or **`unhealthy`** (for example, the manager was unreachable, authentication failed, or the agent was disconnected or never connected). Monitoring failures are never reported as `NOT_DETECTED`. |
| **`ERROR`** | An operational or safety failure prevented simulation execution or validation from completing. |
| **`SKIPPED`** | The simulation ran in dry-run mode or was skipped because the scenario OS did not match the host. |

### Correlation and Explainability

Correlation considers run identity, hostname, agent ID, a UTC time window with configurable clock skew, process and parent-process identifiers, process GUID, rule ID, ATT&CK technique, alert keywords, and command line. Validation results report:

- Matched and unmatched criteria.
- Matching alert IDs and deduplicated alert counts.
- Monitoring health and the underlying monitoring detail.
- Inconclusive reasons and recommendations, when applicable.
- Detection latency, calculated from the simulation start to the first matching alert when a match exists.

Use `sentinelforge validate --clock-skew <seconds>` to adjust for known time differences between the host and the SIEM. The default correlation window and grace period are defined in `configs/default.yaml`; clock skew defaults to `0.0` seconds and can be overridden per validation.

---

## Reports and Evidence Integrity

### Results and Reports

```bash
# List runs and validation results
sentinelforge results list

# Show a detailed result, including the stored evidence SHA-256
sentinelforge results show <RUN_ID>

# Generate an individual report
sentinelforge report generate --run-id <RUN_ID> --format html
sentinelforge report generate --run-id <RUN_ID> --format json

# Generate campaign HTML and JSON reports
sentinelforge report campaign
```

Reports include scenario and ATT&CK metadata, platform, monitoring health, detection status and latency, matching telemetry and alerts, correlation explanation, evidence hashes, and known limitations. Templates are autoescaped to prevent injected HTML from being rendered as markup.

### Evidence Bundles

Each validated run stores an evidence bundle containing the run and scenario metadata, host identity, telemetry sources, relevant events, matching alerts, correlation criteria and explanation, monitoring health, latency, and classification.

The bundle includes three deterministic SHA-256 hashes:

- `events_sha256` — normalized telemetry events.
- `alerts_sha256` — matching alerts.
- `evidence_sha256` — the complete canonical bundle.

The stored hash can be verified through the Python API:

```python
from sentinelforge.core.evidence import verify_evidence_bundle
from sentinelforge.storage import Database

db = Database("data/sentinelforge.db")
result = db.get_result_for_run("<RUN_ID>")
db.close()

if result is None:
    raise SystemExit("No validation result for that run")

print("verified:", verify_evidence_bundle(result.evidence_bundle, result.evidence_sha256))
```

Adjust the database path if you configured `SENTINELFORGE_DB_PATH`. A `True` result means the stored bundle still matches its recorded hash. It confirms **artifact integrity**; it does not prove the authenticity of the original event or establish chain of custody. See [Evidence Integrity & SHA-256](docs/evidence-integrity.md).

### SQLite Persistence

SentinelForge stores runs, normalized events, validation results, monitoring health records, and evidence metadata in SQLite. Schema migrations are additive and transactional. Databases at schema v1 or v2 are migrated to schema v3 without recreating tables or discarding records.

---

## Security Architecture

SentinelForge is designed for controlled, low-risk validation work:

- **Allowlisted commands only.** Live commands must exist in `WINDOWS_ALLOWLIST` or `LINUX_ALLOWLIST`.
- **No arbitrary command execution.** Commands use fixed argument arrays with `subprocess.run(..., shell=False)`, and shell metacharacters are rejected in commands and arguments.
- **Review and risk gating.** Only scenarios marked `review_status: reviewed` with `risk_level: low` can execute.
- **Explicit execution.** No live command executes unless `--execute` is supplied, and live execution requires `--acknowledge-lab`.
- **No dangerous capabilities.** SentinelForge does not provide persistence, lateral movement, privilege escalation, credential access, destructive operations, EDR evasion, remote execution, automatic service installation, or firewall modification.
- **File-based Linux telemetry.** `auditd` parsing requires no root privileges and does not read live system logs.
- **Credential protection.** Secrets are stored only in a local, gitignored `.env`, wrapped in `SecretStr`, and scrubbed from logs and exceptions. TLS verification is enabled by default; disabling it is not recommended outside an isolated lab.
- **Integrity versus authenticity.** SHA-256 hashes prove post-collection artifact integrity, not the trustworthiness of the upstream log source.

See [Safety Boundaries & Threat Model](docs/safety.md) for the full security model.

---

## Known Limitations

- **Discovery-only scope.** SentinelForge validates discovery techniques; it does not perform post-exploitation actions such as payload execution, persistence, privilege escalation, lateral movement, or evasion.
- **File-based `auditd` only.** There is no live log tailing, dispatcher-socket integration, or eBPF collector.
- **Wazuh verification is not live.** The integration is mock/unit tested; live Manager and Indexer connectivity is not verified in this release.
- **Single-host emulation.** There is no distributed orchestration for multi-host campaigns.
- **Time correlation depends on configuration.** Host/SIEM clock differences must be accommodated through the configured clock-skew tolerance.
- **`NOT_DETECTED` requires healthy monitoring.** If monitoring health cannot be confirmed, the result is `INCONCLUSIVE` rather than a confirmed detection gap.
- **No graphical GUI.** SentinelForge is operated through an interactive terminal menu or the CLI and produces HTML/JSON reports; there is no web dashboard or mouse UI.

See [Known Limitations](docs/limitations.md) for additional details.

---

## Testing and Verification

Install the development tooling and run the suite from the repository root:

```bash
pip install -e ".[dev]"
pytest -p no:cacheprovider -q
ruff check src tests
ruff format --check src tests
```

The suite covers unit and integration paths for scenario validation, simulation safety, telemetry normalization, detection correlation, evidence hashing, persistence, reporting, Wazuh adapter behavior, and the interactive menu. Wazuh and Linux `auditd` integrations are exercised with mocks and fixtures; live connectivity and live Linux execution are not verified in this release.

---

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, coding guidelines, and scenario review requirements. Report security issues according to [SECURITY.md](SECURITY.md).

---

## Documentation

- [Architecture & Data Flow](docs/architecture.md)
- [Installation Guide](docs/installation.md)
- [Interactive Menu Guide](docs/interactive-menu.md)
- [Command Usage Guide](docs/usage.md)
- [Discovery Scenarios](docs/scenarios.md)
- [Linux auditd Telemetry](docs/telemetry-auditd.md)
- [Evidence Integrity & SHA-256](docs/evidence-integrity.md)
- [Detection Engine & Latency Metrics](docs/detection-engine.md)
- [SIEM & Telemetry Integration](docs/siem-integration.md)
- [Safety Boundaries & Threat Model](docs/safety.md)
- [Known Limitations](docs/limitations.md)
- [Troubleshooting](docs/troubleshooting.md)
- [Product Roadmap](docs/roadmap.md)
- [Changelog](CHANGELOG.md)

---

## License

MIT License. See [LICENSE](LICENSE) for details.
