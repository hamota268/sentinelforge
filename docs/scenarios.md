# Discovery Scenarios

SentinelForge ships reviewed, low-risk discovery scenarios for Windows and
Linux. All scenarios use fixed argument arrays, `shell=False`, and the strict
allowlists in `sentinelforge.safety`.

## 1. Scenario Inventory

| ID | OS | ATT&CK | Name | Command (fixed arguments) | Expected telemetry |
|---|---|---|---|---|---|
| `SF-WIN-001` | Windows | T1082 | System Information Discovery | `hostname.exe` | Sysmon Event ID 1 |
| `SF-WIN-002` | Windows | T1033 | System Owner/User Discovery | `whoami.exe`, `whoami.exe /all` | Sysmon Event ID 1 |
| `SF-WIN-003` | Windows | T1016 | System Network Configuration Discovery | `ipconfig.exe`, `ipconfig.exe /all` | Sysmon Event ID 1 |
| `SF-WIN-004` | Windows | T1057 | Process Discovery | `tasklist.exe` | Sysmon Event ID 1 |
| `SF-WIN-005` | Windows | T1049 | System Network Connections Discovery | `netstat.exe -ano` | Sysmon Event ID 1 |
| `SF-LIN-001` | Linux | T1082 | Linux System Information Discovery | `uname -a`, `hostname` | auditd |
| `SF-LIN-002` | Linux | T1033 | Linux System Owner/User Discovery | `id`, `whoami` | auditd |
| `SF-LIN-003` | Linux | T1016 | Linux System Network Configuration Discovery | `ip addr` | auditd |
| `SF-LIN-004` | Linux | T1057 | Linux Process Discovery | `ps -ef` | auditd |

All listed scenarios are `review_status: reviewed` and `risk_level: low`.

## 2. Execution

```bash
# Safe preview: prints the fixed command without executing it.
sentinelforge run --scenario SF-LIN-004 --dry-run

# Live execution in an authorized lab only.
sentinelforge run --scenario SF-LIN-004 --execute --acknowledge-lab

# Validate every scenario file against the schema and allowlists.
sentinelforge scenario validate

# Inspect a scenario's full definition.
sentinelforge scenario show SF-WIN-005
```

Dry-run is the default behavior. Live execution requires both `--execute` and
`--acknowledge-lab`.

## 3. Validation Rules

`sentinelforge scenario validate` and the execution engine reject scenarios that:

- use an executable outside the OS-specific allowlist,
- contain shell metacharacters in the command or arguments,
- are not `review_status: reviewed`,
- are not `risk_level: low`,
- lack an ATT&CK technique ID or use an invalid ID format,
- define no commands for a built-in simulation,
- use a non-positive timeout.

## 4. Adding a Scenario

1. Create a YAML file under `scenarios/windows/` or `scenarios/linux/`.
2. Use an existing scenario as the schema template.
3. Map the technique to MITRE ATT&CK and declare expected telemetry.
4. Use only an allowlisted executable with fixed arguments.
5. Mark the scenario `reviewed` only after human review.
6. Run `sentinelforge scenario validate`.
7. Add or update tests if the allowlist or validation rules change.

Scenario YAML cannot supply arbitrary shell commands: arguments are passed as a
list directly to `subprocess.run(..., shell=False)`.
