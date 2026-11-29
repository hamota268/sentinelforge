# Safety Boundaries & Threat Model

## 1. Principles of Safe Adversary Emulation

SentinelForge is strictly engineered for defensive control validation. It adheres to these strict non-negotiable boundaries:

1. **No Destructive Operations**: No data deletion, filesystem wiping, registry manipulation, or shadow copy destruction.
2. **No Arbitrary Commands**: Users cannot pass arbitrary shell strings to the execution engine.
3. **No Shell Invocations**: All subprocess executions use `subprocess.run(args, shell=False)`.
4. **Strict Allowlisting**: Only vetted discovery executables (`hostname.exe`, `whoami.exe`, `ipconfig.exe`, `systeminfo.exe`, `netstat.exe`) can be executed.
5. **No Persistence or Lateral Movement**: SentinelForge contains no capabilities for scheduled tasks, registry Run keys, service creation, pass-the-hash, or remote execution.
6. **No Credential Access**: No LSASS dumping, SAM extraction, or token impersonation.
7. **No EDR Evasion**: No unhooking, direct syscalls, process injection, or AMSI patching.
8. **Explicit Review Requirement**: Unreviewed scenarios (`review_status: unreviewed`) cannot be executed.
9. **Dry-Run by Default**: Safe command preview without execution.
10. **Mandatory Lab Acknowledgment**: Live execution requires `--acknowledge-lab`.
