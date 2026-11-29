# Contributing to SentinelForge

Thank you for your interest in contributing to SentinelForge!

## Development Setup

1. Clone the repository.
2. Create a virtual environment: `python -m venv .venv`
3. Activate it and install dev dependencies: `pip install -e ".[dev]"`
4. Run tests: `pytest`
5. Run linter: `ruff check src/ tests/`

## Guidelines

- Follow PEP 8 and use type hints.
- Write tests for new features.
- Keep dependencies minimal.
- Never add destructive or offensive capabilities.
- All new scenarios must be reviewed before merging.

## Scenario Contributions

New scenarios must:
- Target only read-only, non-destructive operations.
- Include accurate MITRE ATT&CK mappings.
- Be marked as `review_status: unreviewed` until reviewed by a maintainer.
- Include references to official documentation.
