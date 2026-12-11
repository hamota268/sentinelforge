# SentinelForge 🛡️

**Automated Purple Team Validation Platform**

[![Python Version](https://img.shields.io/badge/python-3.12%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-v14-red.svg)](https://attack.mitre.org/)
[![Code Style: Ruff](https://img.shields.io/badge/code%20style-ruff-000000.svg)](https://github.com/astral-sh/ruff)

**Current version:** `v0.2.0` · **Platforms:** Windows and Linux for live discovery scenarios; CLI, parsing, and reporting on any supported Python platform · **Design:** local-first, CLI-first, SQLite-backed.

SentinelForge is a modular Purple Team validation platform that bridges red team adversary emulation and blue team detection engineering:

```text
[ SIMULATE ] ───> [ COLLECT ] ───> [ CORRELATE ] ───> [ DETECT ] ───> [ VALIDATE ] ───> [ REPORT ]
```

It executes reviewed, low-risk discovery techniques, ingests endpoint and SIEM telemetry, correlates events against expected detection criteria, and produces evidence-based validation results with HTML/JSON reports.

---

## 📊 Validation Report Preview

SentinelForge generates evidence-based individual-run and campaign HTML/JSON reports with SHA-256 evidence artifact integrity hashing:

![SentinelForge Validation Report](docs/images/demo_report.png)

*Sample report illustrating an evidence-based `DETECTED` classification with endpoint telemetry, matched Wazuh SIEM rule ID, and calculated detection latency.*

---

## 🚀 Key Features

- **MITRE ATT&CK Discovery Coverage (Windows & Linux)**:
  - **Windows**: `SF-WIN-001` (T1082), `SF-WIN-002` (T1033), `SF-WIN-003` (T1016), `SF-WIN-004` (T1057), `SF-WIN-005` (T1049).
  - **Linux**: `SF-LIN-001` (T1082), `SF-LIN-002` (T1033), `SF-LIN-003` (T1016), `SF-LIN-004` (T1057).
  - See [Discovery Scenarios](docs/scenarios.md) for exact commands and detection criteria.
- **Safe Adversary Emulation**:
  - Fixed argument arrays with `subprocess.run(..., shell=False)`.
  - Strict OS-specific command allowlisting (`WINDOWS_ALLOWLIST`, `LINUX_ALLOWLIST`).
  - Shell-metacharacter rejection, timeout safeguards, and `reviewed` + `low`-risk gating.
  - Dry-run by default; live execution requires `--execute --acknowledge-lab`.
- **Wazuh Manager REST API & Indexer Integration**:
  - Wazuh Manager API (`:55000`) JWT authentication with automatic token-expiry refresh.
  - TLS verification, custom CA support (`WAZUH_CA_CERT`), timeouts, retries, and pagination.
  - Manager and agent health monitoring across 8 explicit monitoring states (`agent_active`, `agent_disconnected`, `agent_never_connected`, `manager_unavailable`, etc.).
  - Wazuh Indexer (`:9200`) alert search (`/wazuh-alerts-*/_search`) with time-range, agent, rule ID, severity filtering, `search_after` pagination, and duplicate-alert prevention.
- **Automated Validation Workflow**:
  - `sentinelforge workflow run` executes an end-to-end simulate → collect → correlate → validate → report lifecycle.
  - Supports local Sysmon/auditd telemetry files, exported Wazuh alerts, live Wazuh agent IDs, configurable alert-indexing wait, and report suppression.
- **Cross-Platform Telemetry Ingestion**:
  - File-based **Windows Sysmon** JSON/JSONL parsing.
  - File-based **Wazuh alerts** JSON/JSONL parsing.
  - File-based **Linux auditd** parsing with `(node, audit(epoch:serial))` multi-record grouping, UTC normalization, hex `PROCTITLE`/`EXECVE` decoding, and resilient malformed-record reporting.
  - `SYSCALL`, `EXECVE`, `PATH`, `CWD`, `PROCTITLE`, `USER_AUTH`, `USER_LOGIN`, `USER_CMD`, `USER_START`, and `CRED_ACQ` record support.
  - Guarded `PATH` executable fallback only for `SYSCALL` process events when `exe=` is absent.
  - Cross-platform `NormalizedEvent` model shared by Sysmon, Wazuh, and auditd without fabricating missing fields.
- **Advanced Correlation & Explainable Detection**:
  - Multi-signal correlation across `run_id`, hostname, agent ID, UTC time window with `clock_skew_seconds`, `process_id`, `process_guid`, `parent_process`, `rule_id`, `attack_technique`, `alert_keywords`, and `command_line`.
  - Reports matched/unmatched criteria, deduplicated alert counts, monitoring detail, and detection latency ($T_{\text{alert}} - T_{\text{start}}$).
- **Evidence Intelligence & SQLite Persistence**:
  - Structured evidence bundles preserving run/scenario metadata, host identity, telemetry sources, relevant events, matching alerts, correlation criteria/explanation, monitoring health, latency, and classification.
  - Deterministic SHA-256 hashing for `events_sha256`, `alerts_sha256`, and the full `evidence_sha256` bundle.
  - Idempotent additive SQLite migrations (v1 → v2 → v3) preserving existing v0.1.0 data.
- **Reporting**:
  - Autoescaped Jinja2 HTML and JSON reports for individual runs and campaigns.
  - Includes ATT&CK mapping, platform, monitoring health, detection status/latency, matching telemetry/alerts, evidence hashes, and known limitations.
- **Autonomous Demo Mode**:
  - Self-contained synthetic demonstration requiring no external SIEM infrastructure.

---

## ✅ Verification Status (v0.2.0)

| Check | Result |
|---|---|
| Automated tests | 76 collected. Final QA run: **76 passed**. A repeated run: 75 passed, 1 intermittent environment-limited `WinError 50` in the sandboxed live `hostname.exe` subprocess test. |
| Ruff lint | `ruff check` — **clean** |
| Ruff formatting | 45 files already formatted |
| SQLite | `PRAGMA integrity_check = ok`; schema version **3**; existing data preserved |
| Existing database | Read-only verification; 52 runs, 58 events, 40 results, 1 health record preserved |
| Wazuh integration | **Mock/unit tested only — live connectivity not verified** |
| Linux auditd | **File fixtures tested only — live system-log collection not verified** |

No live Wazuh Manager/Indexer connection or live auditd log collection was performed during this release validation.

---

## 📦 Installation

### Prerequisites

- **Python 3.12+**
- **Git** on `PATH`
- `pip` (bundled with Python)
- **Optional for live Wazuh integration:** a reachable Wazuh Manager (`:55000`) and Indexer (`:9200`)
- **For live discovery execution:** the target OS must support the selected scenario (Windows or Linux)

### Fresh Installation (Windows PowerShell)

```powershell
git clone https://github.com/hamota268/sentinelforge.git
cd sentinelforge
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
sentinelforge --version
sentinelforge system check
sentinelforge init
```

### Fresh Installation (Linux / macOS Bash)

```bash
git clone https://github.com/hamota268/sentinelforge.git
cd sentinelforge
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
sentinelforge --version
sentinelforge system check
sentinelforge init
```

`sentinelforge init` creates the local directories and initializes the SQLite database. On Linux/macOS, Windows scenarios can still be inspected and dry-run previewed; live execution of Windows scenarios requires Windows.

### Upgrading from v0.1.0 to v0.2.0

1. Pull the latest changes and reinstall dependencies:
   ```bash
   pip install -e ".[dev]"
   ```
2. Copy `.env.example` to `.env` and configure Wazuh locally. Never commit `.env`.
3. Existing v0.1.0 SQLite databases are migrated in place (v1 → v3) on first CLI invocation. Existing records are preserved; the database is never silently recreated.

---

## ⚙️ Configuration

Copy the template and edit it locally:

```bash
cp .env.example .env
```

`.env` is gitignored. Secrets are wrapped in Pydantic `SecretStr` and redacted from logs/exceptions.

```dotenv
# General
# SENTINELFORGE_DB_PATH=data/sentinelforge.db
# SENTINELFORGE_LOG_LEVEL=INFO

# Wazuh Manager REST API
WAZUH_HOST=
WAZUH_PORT=55000
WAZUH_USERNAME=
WAZUH_PASSWORD=
WAZUH_VERIFY_TLS=true
WAZUH_CA_CERT=
WAZUH_TIMEOUT=10

# Optional Wazuh Indexer overrides (defaults to Manager values)
# WAZUH_INDEXER_HOST=
# WAZUH_INDEXER_PORT=9200
# WAZUH_INDEXER_USERNAME=
# WAZUH_INDEXER_PASSWORD=
```

Configuration precedence is YAML defaults (`configs/default.yaml`) → `.env` → process environment variables where applicable.

---

## 🛠️ Running SentinelForge

### 1. System Check, Initialization, and Demo

```bash
sentinelforge system check
sentinelforge init
sentinelforge --version
sentinelforge demo
```

### 2. Scenario Management

```bash
sentinelforge scenario list
sentinelforge scenario show SF-WIN-004
sentinelforge scenario show SF-LIN-001
sentinelforge scenario validate
```

### 3. Wazuh SIEM Diagnostics & Collection

```bash
sentinelforge wazuh test-connection
sentinelforge wazuh status --agent-id 001
sentinelforge wazuh agents --status active
sentinelforge wazuh alerts --minutes 60
sentinelforge wazuh collect --run-id <RUN_ID>
```

These commands require configured `WAZUH_*` settings. Live connectivity has not been verified in this release.

### 4. Simulation

```bash
# Safe dry-run preview (no commands executed)
sentinelforge run --scenario SF-WIN-001 --dry-run
sentinelforge run --scenario SF-LIN-004 --dry-run

# Live execution in an authorized lab only
sentinelforge run --scenario SF-WIN-001 --execute --acknowledge-lab
sentinelforge run --scenario SF-LIN-004 --execute --acknowledge-lab --timeout 15
```

### 5. Automated Validation Workflow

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

Available workflow options include `--telemetry-file`, `--telemetry-source` (`sysmon`/`auditd`), `--alerts-file`, `--wait` (0–300 seconds), `--timeout`, and `--no-report`.

### 6. Telemetry Ingestion

```bash
# Windows Sysmon JSON/JSONL
sentinelforge telemetry import --source sysmon --file examples/sample_sysmon.jsonl --run-id <RUN_ID>

# Wazuh exported alerts JSON/JSONL
sentinelforge telemetry import --source wazuh --file examples/sample_wazuh.jsonl --run-id <RUN_ID>

# Linux auditd logs (file-based)
sentinelforge telemetry import --source auditd --file examples/sample_auditd.log --run-id <RUN_ID>

# Optional fallback hostname for auditd records without node=
sentinelforge telemetry import --source auditd --file audit.log --run-id <RUN_ID> --hostname linux-lab
```

Malformed auditd lines are reported and skipped; if no valid records can be parsed, the import fails rather than silently producing an empty result. See [Linux auditd Telemetry](docs/telemetry-auditd.md).

### 7. Detection Validation

```bash
# Manual monitoring health
sentinelforge validate --run-id <RUN_ID> --monitoring-health healthy
sentinelforge validate --run-id <RUN_ID> --monitoring-health unknown

# Automated Wazuh health and alert collection
sentinelforge validate --run-id <RUN_ID> --use-wazuh --agent-id 001
```

### 8. Results, Reports, and Evidence Verification

```bash
sentinelforge results list
sentinelforge results show <RUN_ID>
sentinelforge report generate --run-id <RUN_ID> --format html
sentinelforge report generate --run-id <RUN_ID> --format json
sentinelforge report campaign
```

`results show` displays the stored evidence SHA-256. Hash verification is currently exposed through the Python API; reports display the hashes and integrity disclaimer:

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

A `True` result means the stored bundle still matches its recorded hash. It does **not** prove the authenticity of the original event. See [Evidence Integrity](docs/evidence-integrity.md).

---

## 🎯 Detection Classification Model

| Status | Condition |
|---|---|
| **`DETECTED`** | Simulation executed and at least one deduplicated SIEM alert satisfies detection/correlation criteria within the window. |
| **`NOT_DETECTED`** | Simulation executed, monitoring health confirmed **`healthy`**, and zero matching alerts were produced (confirmed detection gap). |
| **`INCONCLUSIVE`** | Monitoring health is **`unknown`** or **`unhealthy`** (e.g., manager unreachable, auth failed, agent disconnected/never_connected). Monitoring failures never become `NOT_DETECTED`. |
| **`ERROR`** | Operational or safety failure prevented simulation execution or validation completion. |
| **`SKIPPED`** | Simulation ran in dry-run mode or was skipped due to OS mismatch. |

---

## 🧭 Discovery Scenarios

| ID | OS | ATT&CK | Command(s) |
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

All scenarios are reviewed, low-risk, and validated by `sentinelforge scenario validate`.

---

## 🔒 Safety Architecture

- **Allowlisted Commands Only**: Fixed discovery executables from `WINDOWS_ALLOWLIST` and `LINUX_ALLOWLIST`.
- **No Arbitrary Commands**: Subprocess calls use fixed argument lists with `shell=False` and reject shell metacharacters.
- **Review & Risk Gating**: Only `review_status: reviewed` and `risk_level: low` scenarios can execute.
- **Dry-Run Default & Explicit Acknowledgment**: Live runs strictly require `--execute --acknowledge-lab`.
- **No Dangerous Capabilities**: No persistence, lateral movement, privilege escalation, credential access, destructive operations, EDR evasion, remote execution, automatic service installation, or firewall modification.
- **File-Based Linux Telemetry**: auditd parsing requires no root, no auditd installation, and no live system-log access.
- **Credential Protection**: Secrets live only in local `.env` (gitignored), wrapped in `SecretStr`, and scrubbed from logs/exceptions.
- **Evidence Integrity vs Authenticity**: SHA-256 proves post-collection artifact integrity, not upstream log authenticity or chain of custody.

---

## ⚠️ Known Limitations

- Discovery-only scope; no execution, persistence, privilege escalation, lateral movement, or evasion.
- auditd ingestion is file-based only; no live tailing, dispatcher socket, or eBPF.
- Wazuh integration is mock/unit tested; live deployment connectivity is not verified.
- Single-host emulation; no distributed orchestration.
- Temporal correlation depends on configured clock-skew tolerance.
- `NOT_DETECTED` requires confirmed healthy monitoring; otherwise the result is `INCONCLUSIVE`.
- No GUI or dashboard.

See [Known Limitations](docs/limitations.md) for details.

---

## 🧪 Testing

```bash
pytest -p no:cacheprovider -q
ruff check src tests
ruff format --check src tests
```

Current suite: **76 tests**. Final QA run: **76 passed**. A repeated run produced 75 passed plus one intermittent sandbox-specific `WinError 50` failure in the live `hostname.exe` subprocess test. Ruff lint is clean; 45 files are formatted.

---

## 📚 Documentation

- [Architecture & Data Flow](docs/architecture.md)
- [Installation Guide](docs/installation.md)
- [Command Usage Guide](docs/usage.md)
- [Discovery Scenarios](docs/scenarios.md)
- [Linux auditd Telemetry](docs/telemetry-auditd.md)
- [Evidence Integrity & SHA-256](docs/evidence-integrity.md)
- [Detection Engine & Latency Metrics](docs/detection-engine.md)
- [SIEM & Telemetry Integration](docs/siem-integration.md)
- [Safety Boundaries & Threat Model](docs/safety.md)
- [Known Limitations](docs/limitations.md)
- [Product Roadmap](docs/roadmap.md)
- [Changelog](CHANGELOG.md)
- [Development Log](DEVELOPMENT_LOG.md)
- [v0.2.0 Day 2 Report](docs/development/v0.2.0-day2-report.md)

---

## 📄 License

MIT License. See [LICENSE](LICENSE) for details.
