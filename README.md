# SentinelForge 🛡️

**Automated Purple Team Validation Platform**

SentinelForge is a modular Python-based Purple Team automation platform designed to validate defensive security controls by safely simulating adversary techniques (mapped to MITRE ATT&CK), capturing endpoint telemetry (Sysmon), correlating SIEM alerts (Wazuh), assessing detection coverage, and generating actionable, evidence-based reports.

---

## 🚀 Key Features

- **MITRE ATT&CK Mapping**: Pre-mapped, reviewed adversary emulation scenarios (Discovery techniques T1082, T1033, T1016).
- **Safe Simulation Execution**: Strict allowlist execution controls, subprocess isolation (`shell=False`), execution timeouts, and default dry-run mode.
- **Multi-Source Telemetry Ingestion**: Robust JSON/JSONL parsers for Sysmon events and Wazuh SIEM alerts.
- **Event Normalization & SQLite Persistence**: Canonical schema mapping UTC timestamps, endpoint identities, process execution trees, and rule levels.
- **Detection Validation Engine**: Time-window correlation, explicit monitoring health confirmation, detection latency measurement, and classification (`DETECTED`, `NOT_DETECTED`, `INCONCLUSIVE`, `ERROR`, `SKIPPED`).
- **Evidence-Based Reporting**: Generates interactive HTML and machine-readable JSON reports for individual simulation runs and aggregated campaign assessments.
- **Autonomous Demo Mode**: Fully functional self-contained synthetic demonstration with no third-party infrastructure required.

---

## 📦 Installation

```bash
git clone https://github.com/your-org/sentinelforge.git
cd sentinelforge
python -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

---

## 🛠️ Quick Start

```bash
# Initialize database and directories
sentinelforge init

# Verify system readiness
sentinelforge system check

# List available scenarios
sentinelforge scenario list

# Run a safe dry-run simulation
sentinelforge run --scenario SF-WIN-001 --dry-run

# Run full self-contained demonstration
sentinelforge demo
```
