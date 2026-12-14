"""Interactive menu controller.

The controller owns navigation, error presentation, and resource factories. It
contains no engine logic: actions call the shared service layer, which wraps the
same functions used by the argument-driven CLI.
"""

from __future__ import annotations

import logging
import sqlite3
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel

from sentinelforge.core.env import redact_secrets
from sentinelforge.interactive import display, handlers
from sentinelforge.interactive.menu import SECTIONS, MenuItem, MenuSection
from sentinelforge.interactive.prompts import InteractiveAbortError, Prompter
from sentinelforge.models import AppConfig
from sentinelforge.runtime import get_project_root, load_app_config, open_database
from sentinelforge.services.errors import ServiceError

logger = logging.getLogger(__name__)


class InteractiveController:
    """Run the SentinelForge menu until the user exits."""

    def __init__(
        self,
        *,
        console: Console | None = None,
        input_func: Callable[[str], str] | None = None,
        config: AppConfig | None = None,
        project_root: Path | None = None,
        db_factory: Callable[[AppConfig], Any] | None = None,
        adapter_factory: Callable[[AppConfig], Any] | None = None,
        pause_after_actions: bool = True,
    ) -> None:
        self.console = console or Console()
        self.prompter = Prompter(self.console, input_func)
        self._config = config
        self._project_root = project_root
        self._db_factory = db_factory
        self._adapter_factory = adapter_factory
        self.pause_after_actions = pause_after_actions

    @property
    def project_root(self) -> Path:
        """Project root, detected lazily unless supplied."""
        if self._project_root is None:
            self._project_root = get_project_root()
        return self._project_root

    @property
    def config(self) -> AppConfig:
        """Effective configuration, loaded lazily and cached for the session."""
        if self._config is None:
            self._config = load_app_config(self.project_root)
        return self._config

    @contextmanager
    def database(self) -> Iterator[Any]:
        """Open and always close a database connection for one action."""
        factory = self._db_factory or open_database
        db = factory(self.config)
        try:
            yield db
        finally:
            db.close()

    def build_adapter(self):
        """Build a Wazuh adapter through the shared runtime helper."""
        factory = self._adapter_factory
        if factory is None:
            from sentinelforge.runtime import build_wazuh_adapter

            factory = build_wazuh_adapter
        return factory(self.config)

    def run(self) -> int:
        """Run the menu loop and return a process exit code."""
        display.banner(self.console, self.project_root)
        try:
            while True:
                display.render_sections(self.console, SECTIONS)
                choice = self.prompter.choice(
                    "Select a category",
                    [section.title for section in SECTIONS],
                    back_label="Exit SentinelForge",
                )
                if choice == 0:
                    self.console.print("[blue]Goodbye.[/blue]")
                    return 0
                self._run_section(SECTIONS[choice - 1])
        except InteractiveAbortError:
            self.console.print("\n[yellow]Input closed; exiting SentinelForge.[/yellow]")
            return 0
        except Exception:  # pragma: no cover - defensive top-level guard
            logger.exception("Unexpected interactive menu failure")
            self.console.print("[red]Unexpected menu failure. See the log for details.[/red]")
            return 1

    def _run_section(self, section: MenuSection) -> None:
        """Run one section until the user goes back."""
        while True:
            display.render_section(self.console, section)
            choice = self.prompter.choice(
                f"Select an action in {section.title}",
                [item.label for item in section.items],
                back_label="Back to main menu",
            )
            if choice == 0:
                return
            item = section.items[choice - 1]
            if not item.available:
                self._render_unavailable(section, item)
            else:
                self.execute(item.action)
            if self.pause_after_actions:
                self.prompter.pause()

    def _render_unavailable(self, section: MenuSection, item: MenuItem) -> None:
        """Explain why a roadmap entry cannot be executed."""
        self.console.print(
            Panel(
                f"[yellow]{escape(item.label)} is not available in this release.[/yellow]\n\n"
                f"{escape(item.unavailable_reason)}\n\n"
                f"Section: {escape(section.title)}\n"
                f"Documentation: {escape(item.cli_equivalent or 'docs/roadmap.md')}",
                title="Not Available",
                border_style="yellow",
            )
        )

    def execute(self, action: str) -> None:
        """Execute one action with safe, non-leaking error handling."""
        try:
            handlers.dispatch(self, action)
        except InteractiveAbortError:
            raise
        except ServiceError as exc:
            self._render_error(exc.message, details=exc.details)
        except KeyboardInterrupt as exc:
            raise InteractiveAbortError from exc
        except sqlite3.Error as exc:
            self._render_error(f"Database error: {exc}")
        except (ValueError, OSError, PermissionError) as exc:
            self._render_error(str(exc))
        except Exception as exc:
            from sentinelforge.integrations.wazuh import WazuhError

            if isinstance(exc, WazuhError):
                self._render_error(str(exc))
                return
            logger.exception("Interactive action failed: %s", action)
            self._render_error(f"{type(exc).__name__}: {exc}")

    def _render_error(self, message: str, *, details: list[str] | None = None) -> None:
        """Render an error message with any known secrets removed."""
        secrets = [""]
        if self._config is not None:
            secrets = [
                self._config.wazuh.password.get_secret_value(),
                self._config.wazuh.indexer_password.get_secret_value(),
            ]
        safe = redact_secrets(message, secrets)
        self.console.print(f"[red]Operation failed:[/red] {escape(safe)}")
        for detail in details or []:
            self.console.print(f"  - {escape(redact_secrets(detail, secrets))}")


def run_interactive(**kwargs: Any) -> int:
    """Create a controller and run the interactive interface."""
    return InteractiveController(**kwargs).run()
