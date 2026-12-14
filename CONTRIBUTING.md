# Contributing to SentinelForge

Thank you for your interest in contributing to SentinelForge!

## Development Setup

1. Clone the repository.
2. Create a virtual environment: `python -m venv .venv`
3. Activate it and install dev dependencies: `pip install -e ".[dev]"`
4. Run tests: `pytest -p no:cacheprovider -q`
5. Run lint and format checks: `ruff check src tests` and `ruff format --check src tests`
6. Sanity-check the interactive menu with `sentinelforge` before submitting interface changes.

## Guidelines

- Follow PEP 8 and use type hints.
- Write tests for new features, including interactive menu flows where applicable.
- Keep dependencies minimal.
- Never add destructive or offensive capabilities.
- Never commit credentials, `.env` files, or machine-specific configuration.
- All new scenarios must be reviewed before merging.

## Scenario Contributions

New scenarios must:
- Target only read-only, non-destructive operations.
- Include accurate MITRE ATT&CK mappings.
- Be marked as `review_status: unreviewed` until reviewed by a maintainer.
- Include references to official documentation.
