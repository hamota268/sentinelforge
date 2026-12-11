"""Shared pytest configuration and test-isolation fixtures."""

from __future__ import annotations

from collections.abc import Iterator

import pytest


@pytest.fixture(autouse=True)
def isolate_default_database(tmp_path_factory, monkeypatch) -> Iterator[None]:
    """
    Redirect the default application database to a temporary path.

    CLI tests that resolve configuration through ``_get_config`` must never write
    to the operator's real ``data/sentinelforge.db``. Tests that exercise the
    storage layer directly already use ``tmp_path`` and are unaffected.
    """
    db_path = tmp_path_factory.mktemp("sentinelforge-db") / "sentinelforge.db"
    monkeypatch.setenv("SENTINELFORGE_DB_PATH", str(db_path))
    yield
