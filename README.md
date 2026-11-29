# SentinelForge 🛡️

**Automated Purple Team Validation Platform**

[![Python Version](https://img.shields.io/badge/python-3.12%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-v14-red.svg)](https://attack.mitre.org/)
[![Code Style: Ruff](https://img.shields.io/badge/code%20style-ruff-000000.svg)](https://github.com/astral-sh/ruff)

SentinelForge is an automated Purple Team validation platform engineered to bridge the gap between red team emulation and blue team detection engineering. It automates the end-to-end defensive validation lifecycle:

```text
[ SIMULATE ] ───> [ COLLECT ] ───> [ CORRELATE ] ───> [ DETECT ] ───> [ VALIDATE ] ───> [ REPORT ]
```

---

## 📊 Validation Report Preview

SentinelForge generates high-fidelity, evidence-based individual run and aggregated campaign HTML/JSON reports:

![SentinelForge Validation Report](docs/images/demo_report.png)

*Sample report illustrating an evidence-based `DETECTED` classification with endpoint telemetry, matched Wazuh SIEM rule ID, and calculated detection latency.*

---

## 🚀 Key Features

- **MITRE ATT&CK Mapping**: Vetted scenarios mapped to official MITRE techniques (Discovery: T1082, T1033, T1016).
- **Safe Adversary Emulation**: Subprocess execution using strict argument arrays (`shell=False`), timeout safeguards, execution allowlists, and mandatory lab acknowledgment (`--acknowledge-lab`).
- **Dry-Run by Default**: Safe preview mode that validates command syntax and parameters without executing processes on the host.
- **Multi-Source Ingestion**: Resilient JSON and JSONL parsers for endpoint telemetry (Windows Sysmon Event ID 1) and SIEM alerts (Wazuh).
- **Event Normalization & SQLite Persistence**: Canonical data model with UTC timestamps, process lineage tracking, and ACID-compliant SQLite storage.
- **Correlation & Detection Latency**: Temporal window correlation, explicit monitoring health confirmation, latency measurement ($T_{\text{alert}} - T_{\text{start}}$), and 5-tier classification (`DETECTED`, `NOT_DETECTED`, `INCONCLUSIVE`, `ERROR`, `SKIPPED`).
- **Autonomous Demo Mode**: Instant, self-contained demonstration with synthetic data requiring zero external SIEM or lab infrastructure.

---

## 📦 Installation

### Windows (PowerShell)

```powershell
# 1. Clone repository
git clone https://github.com/hamota268/sentinelforge.git
cd sentinelforge

# 2. Create and activate virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 3. Install SentinelForge in editable mode with development dependencies
pip install -e ".[dev]"

# 4. Verify installation
sentinelforge --version
sentinelforge system check
```

> **Note on PowerShell Execution Policy**: If script activation is blocked, run:
> `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`

### Linux / macOS (Bash)

```bash
# 1. Clone repository
git clone https://github.com/hamota268/sentinelforge.git
cd sentinelforge

# 2. Create and activate virtual environment
python3 -m venv .venv
source .venv/bin/activate

# 3. Install SentinelForge in editable mode with development dependencies
pip install -e ".[dev]"

# 4. Verify installation
sentinelforge --version
sentinelforge system check
```

---

## 🛠️ Running SentinelForge

### 1. Autonomous Self-Contained Demo
Runs the complete purple team pipeline with synthetic telemetry and generates all HTML/JSON reports:

**Windows (PowerShell):**
```powershell
sentinelforge demo
```

**Linux (Bash):**
```bash
sentinelforge demo
```

---

### 2. Scenario Management
Explore and validate pre-configured ATT&CK scenarios:

```bash
# List all available scenarios
sentinelforge scenario list

# Inspect detailed scenario metadata and detection criteria
sentinelforge scenario show SF-WIN-001

# Validate scenario YAML definitions against schema
sentinelforge scenario validate
```

---

### 3. Simulation Execution

#### Safe Dry-Run (All Platforms)
```bash
sentinelforge run --scenario SF-WIN-001 --dry-run
```

#### Live Execution (Authorized Lab Environment)
Executes allowlisted, read-only discovery commands on the target host:

**Windows (PowerShell):**
```powershell
sentinelforge run --scenario SF-WIN-001 --execute --acknowledge-lab
```

**Linux (Bash):**
```bash
# Windows scenarios can be previewed via --dry-run or validated using demo fixtures
sentinelforge run --scenario SF-WIN-001 --dry-run
```

---

### 4. Telemetry Ingestion & Validation

```bash
# Import Sysmon endpoint events for a specific simulation run ID
sentinelforge telemetry import --source sysmon --file examples/sample_sysmon.jsonl --run-id <RUN_ID>

# Import Wazuh SIEM alerts
sentinelforge telemetry import --source wazuh --file examples/sample_wazuh.jsonl --run-id <RUN_ID>

# Validate detection results (requires confirmed healthy monitoring)
sentinelforge validate --run-id <RUN_ID> --monitoring-health healthy
```

---

### 5. Inspect Results & View Reports

```bash
# View summary table of recent runs and detection statuses
sentinelforge results list

# Inspect detailed results and evidence for a specific run
sentinelforge results show <RUN_ID>

# Generate individual HTML/JSON report
sentinelforge report generate --run-id <RUN_ID> --format html
sentinelforge report generate --run-id <RUN_ID> --format json

# Generate aggregated campaign report
sentinelforge report campaign
```

#### Opening Reports in Browser

**Windows (PowerShell):**
```powershell
# Open the latest campaign report in default browser
Start-Process (Get-ChildItem reports\campaign_report_*.html | Sort-Object LastWriteTime -Descending | Select-Object -First 1).FullName
```

**Linux (Bash):**
```bash
# Open in default browser (GNOME / Ubuntu / Debian)
xdg-open reports/campaign_report_*.html
```

---

## 🎯 Detection Classification Model

SentinelForge follows strict purple team verification principles:

| Status | Condition |
|---|---|
| **`DETECTED`** | Simulation executed, expected telemetry observed, and matching SIEM alert satisfies rule ID / keyword / level criteria. |
| **`NOT_DETECTED`** | Simulation executed, monitoring health confirmed **`healthy`**, but zero matching alerts were produced (confirmed detection gap). |
| **`INCONCLUSIVE`** | Monitoring health is **`unknown`** or incomplete. Absence of evidence is never assumed to be evidence of absence. |
| **`ERROR`** | Operational or system failure prevented simulation execution or validation completion. |
| **`SKIPPED`** | Simulation was dry-run only or skipped due to OS mismatch. |

---

## 🔒 Safety Architecture

- **Allowlisted Commands Only**: Fixed set of discovery utilities (`hostname.exe`, `whoami.exe`, `ipconfig.exe`, `netstat.exe`).
- **No Arbitrary Commands**: Subprocess calls use fixed parameter lists with `shell=False`.
- **Review Gating**: Unreviewed scenarios (`review_status: unreviewed`) cannot be executed.
- **Explicit Acknowledgment**: Live runs strictly require `--acknowledge-lab`.
- **Zero Offensive Payloads**: No credential dumping, persistence, lateral movement, or defense evasion techniques are implemented.

---

## 🧪 Testing

Run the full automated test suite and linter:

```bash
# Run 44 unit and integration tests
pytest -v

# Run Ruff linter and formatting checks
ruff check src/ tests/
ruff format --check src/ tests/
```

---

## 📚 Documentation

Detailed technical documentation is available in the [`docs/`](docs/) directory:
- [Architecture & Data Flow](docs/architecture.md)
- [Installation Guide](docs/installation.md)
- [Command Usage Guide](docs/usage.md)
- [Detection Engine & Latency Metrics](docs/detection-engine.md)
- [SIEM & Telemetry Integration](docs/siem-integration.md)
- [Safety Boundaries & Threat Model](docs/safety.md)
- [Known Limitations](docs/limitations.md)
- [Product Roadmap](docs/roadmap.md)

---

## 📄 License

MIT License. See [LICENSE](LICENSE) for details.
