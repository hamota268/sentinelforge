"""Enable ``python -m sentinelforge`` with the same entry point as the script."""

from __future__ import annotations

from sentinelforge.cli import app_entry

if __name__ == "__main__":
    app_entry()
