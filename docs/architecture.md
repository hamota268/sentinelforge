# SentinelForge Architecture

## 1. Overview

SentinelForge is built around a closed-loop purple team validation lifecycle:

```text
  [ SIMULATE ] ───────> [ COLLECT ] ───────> [ CORRELATE ]
       │                      │                     │
       ▼                      ▼                     ▼
Controlled Execution     Sysmon Telemetry    Time Window & Identity
  & Dry-Run Modes        & Wazuh Alerts           Alignment
                                                    │
                                                    ▼
  [ REPORT ] <─────── [ VALIDATE ] <───────── [ DETECT ]
       │                      │                     │
       ▼                      ▼                     ▼
Interactive HTML        Evidence-Based        Classification:
  & JSON Reports       Recommendations    DETECTED / NOT_DETECTED
                                          INCONCLUSIVE / ERROR / SKIPPED
```

## 2. Core Modules

| Module | Location | Primary Responsibility |
|---|---|---|
| **CLI** | `sentinelforge.cli` | Terminal interface, Typer command routing, Rich console formatting |
| **Core** | `sentinelforge.core` | Configuration loading, project root resolution, path management |
| **Models** | `sentinelforge.models` | Pydantic v2 domain models, schemas, and enumeration types |
| **Scenarios** | `sentinelforge.scenarios` | YAML scenario definitions, MITRE ATT&CK schema validation, registry |
| **Safety** | `sentinelforge.safety` | Execution allowlisting, risk boundary enforcement, lab acknowledgment checks |
| **Execution** | `sentinelforge.execution` | Subprocess isolation (`shell=False`), timeout management, dry-run simulation |
| **Telemetry** | `sentinelforge.telemetry` | Sysmon JSON/JSONL and Wazuh alert parsing, error resilience |
| **Normalization** | `sentinelforge.normalization` | Canonical event modeling with UTC timestamps and standard identity fields |
| **Detection** | `sentinelforge.detection` | Correlation engine, health-aware classification, detection latency measurement |
| **Storage** | `sentinelforge.storage` | SQLite persistence layer with parameterized queries and WAL mode |
| **Reporting** | `sentinelforge.reporting` | Jinja2 HTML rendering and machine-readable JSON report generation |
| **Utils** | `sentinelforge.utils` | System diagnostic checks, readiness evaluation, cross-platform metadata |

## 3. Data Flow

1. **Scenario Definition**: Scenarios are defined in YAML with strict MITRE ATT&CK mappings, execution commands, expected telemetry, and SIEM rule IDs.
2. **Simulation**: The user triggers dry-run or live execution with safety checks. Each execution produces a `SimulationRun` with a unique UUID.
3. **Telemetry Ingestion**: Sysmon endpoint telemetry (JSON/JSONL) and Wazuh SIEM alerts are ingested, normalized into `NormalizedEvent` objects, and stored in SQLite.
4. **Correlation & Validation**: The detection engine correlates events against the simulation run window, matches detection criteria, evaluates monitoring health, and calculates detection latency.
5. **Reporting**: Results are summarized in interactive HTML and JSON reports for both individual runs and aggregated campaigns.
