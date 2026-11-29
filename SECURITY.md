# Security Policy

## Scope

SentinelForge is a **security validation tool** designed for use in **authorized, controlled lab environments only**.

## Safety Boundaries

- SentinelForge only executes **allowlisted, read-only discovery commands** (e.g., `hostname.exe`, `whoami.exe`, `ipconfig.exe`).
- **No arbitrary command execution** is permitted.
- **No destructive actions**, persistence mechanisms, credential dumping, lateral movement, or EDR evasion techniques are implemented or supported.
- All simulation commands use `subprocess` with `shell=False` and argument arrays.
- Unreviewed scenarios cannot be executed.
- Dry-run mode is the default.
- Explicit lab acknowledgment (`--acknowledge-lab`) is required for live execution.

## Reporting a Vulnerability

If you discover a security issue in SentinelForge, please report it responsibly by opening a private issue or contacting the maintainers directly.

## Disclaimer

SentinelForge is a **portfolio/educational project**. It is not intended for use in production environments without thorough review and authorization. Always obtain written permission before running any security testing tools.
