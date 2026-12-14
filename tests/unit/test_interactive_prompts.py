"""Unit tests for interactive prompt validation."""

from __future__ import annotations

from io import StringIO

import pytest
from rich.console import Console

from sentinelforge.interactive.prompts import InteractiveAbortError, Prompter


def _prompter(values: list[str]) -> tuple[Prompter, StringIO]:
    stream = StringIO()
    console = Console(file=stream, width=100, force_terminal=False)
    iterator = iter(values)
    return Prompter(console, lambda prompt: next(iterator)), stream


def test_text_requires_value_then_uses_default():
    prompter, stream = _prompter(["", "value"])
    assert prompter.text("Name") == "value"
    assert "A value is required." in stream.getvalue()


def test_text_uses_default_and_optional_blank():
    prompter, _ = _prompter(["", ""])
    assert prompter.text("Name", default="desk") == "desk"
    assert prompter.text("Optional", required=False) == ""


def test_text_validator_reprompts():
    prompter, stream = _prompter(["missing", "present"])

    def validator(value: str) -> str | None:
        return None if value == "present" else "not present"

    assert prompter.text("Value", validator=validator) == "present"
    assert "not present" in stream.getvalue()


def test_integer_bounds_and_retry():
    prompter, stream = _prompter(["2", "not-a-number", "50", "10"])
    assert prompter.integer("Count", minimum=5, maximum=20) == 10
    assert "at least 5" in stream.getvalue()
    assert "whole number" in stream.getvalue()
    assert "at most 20" in stream.getvalue()


def test_integer_uses_default_on_blank():
    prompter, _ = _prompter([""])
    assert prompter.integer("Count", default=7, minimum=1, maximum=10) == 7


def test_floating_and_confirm():
    prompter, stream = _prompter(["abc", "-1", "2.5", "", "yes", "n", "maybe", "Y"])
    assert prompter.floating("Skew", minimum=0) == 2.5
    assert prompter.confirm("Proceed") is False  # blank uses the default
    assert prompter.confirm("Proceed") is True
    assert prompter.confirm("Proceed") is False
    assert prompter.confirm("Proceed") is True
    assert "Answer yes or no." in stream.getvalue()


def test_choice_accepts_zero_for_back():
    prompter, _ = _prompter(["0"])
    assert prompter.choice("Select", ["one", "two"]) == 0


def test_eof_raises_abort():
    prompter, _ = _prompter([])
    with pytest.raises(InteractiveAbortError):
        prompter.text("Name")
