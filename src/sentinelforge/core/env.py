"""Environment file loading and secret redaction utilities."""

from __future__ import annotations

import os
from collections.abc import Iterable
from pathlib import Path


def parse_dotenv_line(line: str) -> tuple[str, str] | None:
    """Parse a single .env line into (key, value), or None if blank/comment."""
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None

    if stripped.startswith("export "):
        stripped = stripped[7:].strip()

    if "=" not in stripped:
        return None

    key, raw_val = stripped.split("=", 1)
    key = key.strip()
    if not key:
        return None

    val = raw_val.strip()
    if len(val) >= 2 and ((val[0] == '"' and val[-1] == '"') or (val[0] == "'" and val[-1] == "'")):
        val = val[1:-1]
    elif " #" in val:
        # Strip inline comment for unquoted values
        val = val.split(" #", 1)[0].rstrip()

    return key, val


def load_dotenv(env_path: Path, override: bool = False) -> list[str]:
    """
    Load environment variables from a .env file into os.environ.

    Returns the list of variable names set (never returns or logs secret values).
    """
    if not env_path.exists() or not env_path.is_file():
        return []

    loaded_keys: list[str] = []
    for line in env_path.read_text(encoding="utf-8-sig").splitlines():
        parsed = parse_dotenv_line(line)
        if parsed is None:
            continue
        key, value = parsed
        if override or key not in os.environ:
            os.environ[key] = value
            loaded_keys.append(key)

    return loaded_keys


def parse_bool_env(value: str | None, default: bool = True) -> bool:
    """Parse a boolean environment variable safely."""
    if value is None or value == "":
        return default
    normalized = value.strip().lower()
    if normalized in ("1", "true", "yes", "on"):
        return True
    if normalized in ("0", "false", "no", "off"):
        return False
    return default


def redact_secrets(text: str, secrets: Iterable[str | None]) -> str:
    """Replace any non-empty secret strings in text with '***REDACTED***'."""
    if not text:
        return text
    redacted = text
    for secret in secrets:
        if secret and len(secret) >= 2:
            redacted = redacted.replace(secret, "***REDACTED***")
    return redacted
