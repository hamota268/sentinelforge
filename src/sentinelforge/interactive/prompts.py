"""Input prompting with validation for the interactive interface."""

from __future__ import annotations

from collections.abc import Callable

from rich.console import Console
from rich.markup import escape


class InteractiveAbortError(Exception):
    """Raised when the user cancels input (Ctrl+C / EOF)."""


class Prompter:
    """Prompt for validated values.

    ``input_func`` is injectable so the menu can be driven by automated tests
    without a TTY.
    """

    def __init__(self, console: Console, input_func: Callable[[str], str] | None = None):
        self.console = console
        self._input = input_func or input

    def _read(self, prompt: str) -> str:
        try:
            return self._input(prompt)
        except (EOFError, KeyboardInterrupt, StopIteration) as exc:
            raise InteractiveAbortError from exc

    def text(
        self,
        prompt: str,
        *,
        default: str | None = None,
        required: bool = True,
        validator: Callable[[str], str | None] | None = None,
    ) -> str:
        """Read a string, optionally validated, with an optional default."""
        suffix = f" [{escape(default)}]" if default else ""
        while True:
            raw = self._read(f"{prompt}{suffix}: ")
            value = raw.strip()
            if not value and default is not None:
                value = default
            if not value:
                if not required:
                    return ""
                self.console.print("[yellow]A value is required.[/yellow]")
                continue
            if validator:
                problem = validator(value)
                if problem:
                    self.console.print(f"[yellow]{escape(problem)}[/yellow]")
                    continue
            return value

    def integer(
        self,
        prompt: str,
        *,
        default: int | None = None,
        minimum: int | None = None,
        maximum: int | None = None,
    ) -> int:
        """Read an integer within optional bounds."""
        suffix = f" [{default}]" if default is not None else ""
        while True:
            raw = self._read(f"{prompt}{suffix}: ").strip()
            if not raw and default is not None:
                return default
            try:
                value = int(raw)
            except ValueError:
                self.console.print("[yellow]Enter a whole number.[/yellow]")
                continue
            if minimum is not None and value < minimum:
                self.console.print(f"[yellow]Must be at least {minimum}.[/yellow]")
                continue
            if maximum is not None and value > maximum:
                self.console.print(f"[yellow]Must be at most {maximum}.[/yellow]")
                continue
            return value

    def floating(
        self,
        prompt: str,
        *,
        default: float | None = None,
        minimum: float | None = None,
    ) -> float:
        """Read a floating-point number."""
        suffix = f" [{default}]" if default is not None else ""
        while True:
            raw = self._read(f"{prompt}{suffix}: ").strip()
            if not raw and default is not None:
                return default
            try:
                value = float(raw)
            except ValueError:
                self.console.print("[yellow]Enter a number.[/yellow]")
                continue
            if minimum is not None and value < minimum:
                self.console.print(f"[yellow]Must be at least {minimum}.[/yellow]")
                continue
            return value

    def confirm(self, prompt: str, *, default: bool = False) -> bool:
        """Read a yes/no answer."""
        hint = "Y/n" if default else "y/N"
        while True:
            raw = self._read(f"{prompt} [{hint}]: ").strip().lower()
            if not raw:
                return default
            if raw in ("y", "yes"):
                return True
            if raw in ("n", "no"):
                return False
            self.console.print("[yellow]Answer yes or no.[/yellow]")

    def choice(
        self,
        prompt: str,
        options: list[str],
        *,
        back_label: str = "Back",
    ) -> int:
        """Select a 1-based option; 0 selects the back/exit entry."""
        self.console.print(f"[dim]0  {escape(back_label)}[/dim]")
        return self.integer(prompt, default=None, minimum=0, maximum=len(options))

    def pause(self, message: str = "Press Enter to return to the menu") -> None:
        """Wait for the user to acknowledge a result."""
        self._read(f"{message}... ")
