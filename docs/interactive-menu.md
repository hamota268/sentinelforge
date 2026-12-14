# Interactive Menu Guide

SentinelForge opens an interactive terminal menu when it is launched with no
arguments:

```bash
sentinelforge
```

The menu is the default experience. Supplying any command or option keeps the
original argument-driven CLI exactly as documented in
[Command Usage Guide](usage.md):

```bash
sentinelforge --help
sentinelforge scenario list
sentinelforge run --scenario SF-WIN-001 --dry-run
```

Both interfaces reuse the same engine functions, safety checks, storage, and
report formats, so results cannot drift between them.

---

## 1. Navigation

- Enter the number of a category to open it.
- Enter the number of an action to run it.
- Enter `0` to go back to the main menu, or to exit from the main menu.
- `Ctrl+C` or end-of-input exits cleanly without executing anything further.
- Invalid numbers and non-numeric values are rejected and the prompt repeats.
- Every action returns to its category after completion (press Enter when
  prompted), so results stay readable.

The header shows the version and detected project root. The main menu always
lists the available categories and marks roadmap items as **not available**
instead of offering dead actions.

---

## 2. Menu Tree

```text
SentinelForge
├── 1. Dashboard
│   └── Campaign overview
├── 2. Environment & System
│   ├── Initialize project
│   ├── System readiness check
│   ├── Show effective configuration
│   └── Database diagnostics
├── 3. Attack Scenarios
│   ├── List scenarios
│   ├── Show scenario details
│   └── Validate scenario files
├── 4. Attack Simulation
│   ├── Run scenario (dry-run)
│   ├── Run scenario (live)
│   ├── Automated workflow (dry-run)
│   └── Automated workflow (live)
├── 5. Telemetry Collection
│   ├── Import Windows Sysmon file
│   ├── Import Wazuh alerts file
│   ├── Import Linux auditd file
│   └── Collect live Wazuh alerts
├── 6. Detection Validation
│   ├── Validate run (manual monitoring health)
│   └── Validate run (query Wazuh health)
├── 7. Results & Evidence
│   ├── List runs and results
│   └── Show run details
├── 8. Reports & Exports
│   ├── Generate individual report
│   ├── Generate campaign report
│   └── List generated reports
├── 9. Wazuh SIEM
│   ├── Test connection
│   ├── Monitoring status
│   ├── List agents
│   └── Preview alerts
├── 10. Synthetic Demo
│   └── Run synthetic demo
├── 11. Help & Documentation
│   ├── Menu and CLI map
│   ├── Documentation index
│   └── Operating limits
└── 12. Roadmap — Not Available
    ├── MITRE ATT&CK coverage matrix
    ├── Detection gap analysis
    ├── Automated retesting
    ├── Evidence export / management
    ├── Endpoint management
    └── Live auditd tailing / eBPF
```

Roadmap entries display an explanation of why they are unavailable. They do
not execute a placeholder action.

---

## 3. Common Interactive Workflows

### First run

1. Launch `sentinelforge`.
2. Open **Environment & System → Initialize project** and accept the current
   directory, or enter another path.
3. Open **Environment & System → System readiness check**.
4. Open **Synthetic Demo → Run synthetic demo** to verify reports without a
   SIEM.

### Preview a scenario safely

1. Open **Attack Scenarios → List scenarios** to choose an ID.
2. Open **Attack Simulation → Run scenario (dry-run)**.
3. Select the scenario by number.
4. Review the resolved command preview and the resulting **Run ID**.

Dry-runs never execute commands. Linux scenarios can be previewed on Windows and
vice versa; live execution still enforces OS compatibility.

### Live lab simulation

1. Open **Attack Simulation → Run scenario (live)**.
2. Select the scenario after confirming its OS matches the host.
3. Review every command that will run.
4. Answer **yes** to execute and **yes** again to confirm the authorized lab.
5. Enter a timeout (1–600 seconds) or accept the scenario timeout.

If either confirmation is declined, nothing executes and no run is recorded.

### Import telemetry and validate

1. Open **Telemetry Collection** and choose the matching source: Sysmon, Wazuh,
   or auditd.
2. Enter an existing file path and the **Run ID** printed by the simulation.
3. For auditd, optionally enter a fallback hostname when records lack `node=`.
4. Open **Detection Validation → Validate run (manual monitoring health)**,
   select the run, and choose healthy, unhealthy, or unknown monitoring.
5. Review the classification, criteria, latency, and evidence SHA-256.

Use **Validate run (query Wazuh health)** instead when a configured Wazuh
Manager should determine monitoring health.

### Collect live alerts

1. Open **Telemetry Collection → Collect live Wazuh alerts**.
2. Select the run; the collection window is derived from its start/end times,
   detection window, and grace period.
3. Choose the live Indexer or an exported alerts file.
4. Optionally filter by rule IDs, minimum rule level, or limit.

### Generate reports

1. Validate at least one run first.
2. Open **Reports & Exports → Generate individual report** and choose HTML or
   JSON.
3. Use **Generate campaign report** for aggregate HTML and JSON files.
4. Use **List generated reports** to confirm output paths.

### Full automated workflow

**Attack Simulation → Automated workflow** combines simulation, telemetry
import, SIEM health verification, alert collection, correlation, evidence
preservation, and report generation. The menu prompts for optional telemetry
and alerts files, an agent ID, an indexing wait, and a timeout. Live workflow
mode requires the same two confirmations as a live simulation.

---

## 4. Command → Menu Parity Matrix

| Verified CLI capability | Interactive location |
|---|---|
| `sentinelforge init [PATH]` | Environment & System → Initialize project |
| `sentinelforge system check` | Environment & System → System readiness check |
| Configuration and `.env` inspection | Environment & System → Show effective configuration |
| SQLite schema and integrity inspection | Environment & System → Database diagnostics |
| `sentinelforge scenario list` | Attack Scenarios → List scenarios |
| `sentinelforge scenario show <ID>` | Attack Scenarios → Show scenario details |
| `sentinelforge scenario validate` | Attack Scenarios → Validate scenario files |
| `sentinelforge run --scenario <ID> --dry-run` | Attack Simulation → Run scenario (dry-run) |
| `sentinelforge run --scenario <ID> --execute --acknowledge-lab` | Attack Simulation → Run scenario (live) |
| `sentinelforge workflow run --scenario <ID> --dry-run` | Attack Simulation → Automated workflow (dry-run) |
| `sentinelforge workflow run --scenario <ID> --execute --acknowledge-lab` | Attack Simulation → Automated workflow (live) |
| `sentinelforge telemetry import --source sysmon ...` | Telemetry Collection → Import Windows Sysmon file |
| `sentinelforge telemetry import --source wazuh ...` | Telemetry Collection → Import Wazuh alerts file |
| `sentinelforge telemetry import --source auditd ...` | Telemetry Collection → Import Linux auditd file |
| `sentinelforge wazuh collect --run-id <ID>` | Telemetry Collection → Collect live Wazuh alerts |
| `sentinelforge validate --run-id <ID> --monitoring-health ...` | Detection Validation → Validate run (manual) |
| `sentinelforge validate --run-id <ID> --use-wazuh` | Detection Validation → Validate run (Wazuh) |
| `sentinelforge results list` | Results & Evidence → List runs and results |
| `sentinelforge results show <ID>` | Results & Evidence → Show run details |
| `sentinelforge report generate --run-id <ID>` | Reports & Exports → Generate individual report |
| `sentinelforge report campaign` | Reports & Exports → Generate campaign report |
| Report file inventory | Reports & Exports → List generated reports |
| `sentinelforge wazuh test-connection` | Wazuh SIEM → Test connection |
| `sentinelforge wazuh status` | Wazuh SIEM → Monitoring status |
| `sentinelforge wazuh agents` | Wazuh SIEM → List agents |
| `sentinelforge wazuh alerts` | Wazuh SIEM → Preview alerts |
| `sentinelforge demo` | Synthetic Demo → Run synthetic demo |

The in-app **Help & Documentation → Menu and CLI map** renders the same matrix.

---

## 5. Safety and Privacy in the Menu

- Live execution is never the default. The menu always starts with a dry-run
  option and explains the difference.
- Live simulations and live workflows require two explicit confirmations: one
  to execute the displayed commands, one to acknowledge lab authorization.
- Commands and arguments are shown before execution and remain subject to the
  existing allowlist, OS compatibility, review-status, risk-level, and
  `shell=False` checks.
- Passwords are never printed. Configuration views show `configured` or
  `not set`, and error messages are scrubbed of known secrets.
- Wazuh file-based options do not require a live SIEM. Live API actions fail
  with a configuration checklist when `WAZUH_*` values are missing.
- Unavailable roadmap features are explicitly labeled and cannot be executed.

---

## 6. Non-Interactive Usage

Automation, CI, and scripts should continue to use the argument-driven CLI.
The menu never changes command behavior, exit codes, or file formats. Examples:

```bash
sentinelforge workflow run --scenario SF-WIN-001 --dry-run
sentinelforge telemetry import --source sysmon --file events.jsonl --run-id <ID>
sentinelforge validate --run-id <ID> --monitoring-health healthy
sentinelforge report campaign
```

Run `sentinelforge --help` or `sentinelforge <group> --help` for the complete
non-interactive reference. An interactive session can be exited with `0`.

---

## 7. Configuration

The menu uses the same configuration precedence as the CLI:

1. `configs/default.yaml`
2. `.env` in the project root (gitignored)
3. Process environment variables

See the main README and [Installation Guide](installation.md) for the variables.
The menu reads configuration lazily and caches it for the session; restart it
after editing `.env`.

---

## 8. Known Interactive Limitations

- There is no graphical GUI, mouse support, or web dashboard.
- The menu drives only the capabilities that exist in v0.3.1. MITRE coverage
  matrices, gap analysis, retesting, evidence export, endpoint management, and
  live auditd streaming are not implemented.
- Live Wazuh Manager/Indexer connectivity has not been verified in this release.
- Live Linux execution and live auditd collection have not been verified in
  this release.
- Very narrow terminals can wrap tables; widen the terminal for best results.
