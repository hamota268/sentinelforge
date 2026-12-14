# Safety Boundaries & Threat Model

## 1. Principles of Safe Adversary Emulation

SentinelForge is strictly engineered for defensive control validation. It adheres to these strict non-negotiable boundaries:

1. **No Destructive Operations**: No data deletion, filesystem wiping, registry manipulation, or shadow copy destruction.
2. **No Arbitrary Commands**: Users cannot pass arbitrary shell strings to the execution engine.
3. **No Shell Invocations**: All subprocess executions use `subprocess.run(args, shell=False)`.
4. **Strict Allowlisting**: Only vetted discovery executables in the OS-specific `WINDOWS_ALLOWLIST` or `LINUX_ALLOWLIST` can be executed. Linux scenarios may use `hostname`, `whoami`, `ifconfig`, `ip`, `uname`, `id`, `cat`, `netstat`, `ss`, and `ps`.
5. **No Persistence or Lateral Movement**: SentinelForge contains no capabilities for scheduled tasks, registry Run keys, service creation, pass-the-hash, or remote execution.
6. **No Credential Access**: No LSASS dumping, SAM extraction, or token impersonation.
7. **No EDR Evasion**: No unhooking, direct syscalls, process injection, or AMSI patching.
8. **Explicit Review Requirement**: Unreviewed scenarios (`review_status: unreviewed`) cannot be executed.
9. **Dry-Run by Default**: Safe command preview without execution.
10. **Mandatory Lab Acknowledgment**: Live execution requires `--acknowledge-lab`. In the interactive menu, live simulations and live workflows require two explicit confirmations: one for the displayed commands and one for lab authorization.
11. **File-Based Linux Telemetry Only**: SentinelForge parses exported `auditd` files. It does not install, configure, restart, or read live auditd state, and does not require root.
12. **No Wide Live Log Access**: Reading system log paths requires separate explicit authorization; tests and demos use synthetic fixtures only.
13. **Evidence Is Not Proof of Authenticity**: SHA-256 hashes detect post-collection modification. They do not authenticate the upstream log source, establish chain of custody, or replace digital signatures.
14. **Sensitive Data Minimization**: Evidence bundles contain summarized fields, not full raw telemetry payloads, and never include passwords, tokens, or API keys.
