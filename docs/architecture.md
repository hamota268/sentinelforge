# SentinelForge Architecture

## 1. Overview

SentinelForge is built around a modular, local-first purple team validation lifecycle. It is operated through an interactive terminal menu by default, with the original argument-driven CLI preserved for automation:

```text
  [ SIMULATE ] ───────> [ COLLECT ] ───────> [ CORRELATE ]
       │                      │                     │
       ▼                      ▼                     ▼
Controlled Execution    Sysmon / auditd      Multi-Signal &
  & Dry-Run Modes      & Wazuh API/Files    Time-Window Matching
                                                    │
                                                    ▼
  [ REPORT ] <─────── [ VALIDATE ] <───────── [ DETECT ]
       │                      │                     │
       ▼                      ▼                     ▼
HTML & JSON Reports   SHA-256 Evidence       Classification:
with Integrity Hash    & Explanations     DETECTED / NOT_DETECTED
                                          INCONCLUSIVE / ERROR / SKIPPED
```

## 2. Core Modules

| Module | Location | Primary Responsibility |
|---|---|---|
| **CLI** | `sentinelforge.cli` | Typer command routing (`init`, `system`, `scenario`, `run`, `telemetry`, `wazuh`, `workflow`, `validate`, `results`, `report`, `demo`) and the no-argument menu entry point |
| **Interactive** | `sentinelforge.interactive` | Menu controller, declarative category tree, validated prompts, Rich rendering, and action handlers |
| **Services** | `sentinelforge.services` | Presentation-free adapters over engine functions used by interactive actions and the CLI demo command (system, simulation, telemetry, validation, reporting, Wazuh, workflow, demo) |
| **Runtime** | `sentinelforge.runtime` | Shared project-root, configuration, database, adapter, and redacted-config helpers |
| **Core** | `sentinelforge.core` | YAML/`.env` config loading, secret redaction (`env.py`), SHA-256 evidence bundles (`evidence.py`), 13-step workflow (`workflow.py`) |
| **Models** | `sentinelforge.models` | Pydantic v2 domain models, `WazuhConfig` (`SecretStr`), `NormalizedEvent`, `ValidationResult`, enums |
| **Scenarios** | `sentinelforge.scenarios` | YAML scenario loader, ATT&CK mapping & OS-allowlist validation |
| **Safety** | `sentinelforge.safety` | `WINDOWS_ALLOWLIST`, `LINUX_ALLOWLIST`, shell-metacharacter rejection, review/risk gating, `--acknowledge-lab` enforcement |
| **Execution** | `sentinelforge.execution` | Subprocess isolation (`shell=False`), timeout enforcement, dry-run preview |
| **Integrations** | `sentinelforge.integrations` | `SiemAdapter` abstraction + `wazuh` package (JWT auth, TLS/CA HTTP client, 8-state agent monitor, Indexer & file alert collector) |
| **Telemetry** | `sentinelforge.telemetry` | Windows Sysmon JSON/JSONL, Wazuh alert JSON/JSONL, and Linux `auditd` (`telemetry.linux`) parsers |
| **Normalization** | `sentinelforge.normalization` | Canonical cross-platform event normalization (UTC timestamps, lowercase host/process fields, optional fields preserved) |
| **Detection** | `sentinelforge.detection` | Alert deduplication, multi-signal correlation, clock-skew handling, health-aware classification, latency, explainability |
| **Storage** | `sentinelforge.storage` | SQLite WAL-mode persistence with transactional v1 → v3 additive schema migrations |
| **Reporting** | `sentinelforge.reporting` | Autoescaped Jinja2 HTML and JSON reports with evidence hashes and known limitations |
| **Utils** | `sentinelforge.utils` | Host metadata and system readiness checks |

## 3. Architectural Boundaries

- **Adapter Isolation:** The detection engine (`sentinelforge.detection`) depends only on canonical `NormalizedEvent` and `MonitoringHealth` types, never on raw Wazuh HTTP payloads.
- **Canonical Telemetry:** Windows Sysmon, Linux `auditd`, and Wazuh alerts all normalize into `NormalizedEvent` without fabricating missing fields.
- **Shared Engine:** The Typer CLI and interactive menu reuse the same configuration, safety, execution, detection, storage, and reporting functions. Interactive actions route through `sentinelforge.services` to avoid duplicating orchestration in the menu modules.
- **Presentation Separation:** Interactive prompts and Rich rendering live only in `sentinelforge.interactive`; services contain no prompt or console logic.
- **Safety First:** Execution requires `reviewed` status, `low` risk level, allowlisted command names, argument validation, `shell=False`, and explicit `--acknowledge-lab`. The interactive interface additionally requires two explicit confirmations for live runs.
