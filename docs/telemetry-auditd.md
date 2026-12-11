# Linux auditd Telemetry Ingestion

SentinelForge v0.2.0 supports **file-based** ingestion of standard Linux `auditd`
logs. No auditd installation, configuration, root access, or live system log
access is required to parse exported log files.

## 1. Scope

- **Supported:** exported `auditd` log files using the standard
  `type=... msg=audit(epoch:serial): ...` format.
- **Not supported in v0.2.0:** live log tailing, the audit dispatcher socket,
  eBPF collection, kernel module management, and automatic auditd
  installation/configuration. These require separate authorization and are
  explicitly out of scope.

## 2. Usage

```bash
# Import auditd records for a run.
sentinelforge telemetry import \
  --source auditd \
  --file examples/sample_auditd.log \
  --run-id <RUN_ID>

# Optional fallback hostname for records that do not contain node=.
sentinelforge telemetry import \
  --source auditd \
  --file audit.log \
  --run-id <RUN_ID> \
  --hostname linux-lab

# Local telemetry can also be attached to the automated workflow.
sentinelforge workflow run \
  --scenario SF-LIN-001 \
  --execute --acknowledge-lab \
  --telemetry-file audit.log \
  --telemetry-source auditd \
  --agent-id 001
```

## 3. Parsing and Grouping

Each line is parsed into a structured `AuditdRecord`. Related records are then
grouped by the pair **`(node, audit(epoch:serial))`**, so identical event IDs
from different hosts in a merged log do not collapse into one event.

- Timestamps are converted from the audit epoch to timezone-aware UTC.
- Hex-encoded `PROCTITLE` values and hex `EXECVE` arguments are decoded.
- `EXECVE` arguments are ordered numerically (`a0`, `a1`, ...) to reconstruct
  the command line.
- Malformed lines produce structured parse errors (line number, reason, and a
  truncated raw line) and are skipped; they do not abort the whole import unless
  **no** valid records could be parsed.
- Original raw lines and per-record fields are preserved in `raw_data`.

### Record types used

| Record type | Data extracted |
|---|---|
| `SYSCALL` | `pid`, `ppid`, `uid`, `auid`, `euid`, `comm`, `exe`, `syscall`, `key` |
| `EXECVE` | `argc`, `a0..aN`, reconstructed command line |
| `PROCTITLE` | Hex-decoded command line (only when no `EXECVE` command line exists) |
| `PATH` | First `nametype=NORMAL` path, used only as an executable fallback |
| `CWD` | Working directory |
| `USER_AUTH` | `pid`, `uid`, `auid`, `acct`, `exe`, optional `cmd` |
| `USER_LOGIN` | `pid`, `uid`, `auid`, `acct`, `exe` |
| `USER_CMD` / `USER_START` / `CRED_ACQ` | `pid`, `uid`, `auid`, `acct`, `exe`, optional `cmd` |

### Executable fallback rule

`PATH` entries are **not** automatically treated as process executions. A
`PATH` `nametype=NORMAL` name is used as `executable_path` only when:

1. the group contains a `SYSCALL` record,
2. `SYSCALL` did not provide `exe=`, and
3. no earlier `PATH` candidate was recorded.

This avoids labeling file-only audit records as processes while still recovering
the executable when `SYSCALL` omits it.

## 4. Canonical Mapping

| `NormalizedEvent` field | Source |
|---|---|
| `source` | `auditd` |
| `platform` | `linux` |
| `timestamp` | UTC-normalized audit epoch |
| `hostname` | `node=` (lowercased), else the `--hostname` fallback |
| `source_event_id` | `epoch:serial` audit ID |
| `event_type` | `SYSCALL:<syscall>` when available, else the first record type |
| `process_name` | Basename of `exe`, else `comm` |
| `process_id` | `pid` |
| `parent_process_id` | `ppid` |
| `executable_path` | `exe`, or the guarded `PATH` fallback |
| `command_line` | Reconstructed `EXECVE`, else decoded `PROCTITLE` |
| `user` | `acct`, else `uid:<uid>`, else `auid:<auid>` |
| `rule_id` | `key` |
| `raw_data` | Audit ID, record types, syscall, cwd, IDs, records, raw lines |

Missing values remain empty or `None`. SentinelForge does not invent usernames,
PIDs, paths, or command lines that are absent from the source record.

## 5. Limitations

- Numeric UIDs are preserved as `uid:<number>` rather than resolved through the
  local `/etc/passwd`. Name resolution would make results host-dependent.
- `auditd` log rotation, compression, and multi-file consolidation are the
  operator's responsibility.
- A SHA-256 evidence hash proves artifact integrity after collection; it does
  not prove the authenticity of the original audit record.
