# Installation Guide

## Prerequisites

- **Python**: Version 3.12 or higher
- **Git**: Installed and available on system PATH
- **Operating System**: Windows and Linux for live discovery scenarios; macOS supported for CLI, parsing, and reporting
- **Optional (live Wazuh only)**: reachable Wazuh Manager (`:55000`) and Indexer (`:9200`)

## Step-by-Step Installation

### 1. Clone the Repository

```bash
git clone https://github.com/hamota268/sentinelforge.git
cd sentinelforge
```

### 2. Set Up a Virtual Environment

```bash
# Windows
python -m venv .venv
.venv\Scripts\activate

# Linux / macOS
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install SentinelForge in Editable Mode

```bash
# Standard installation
pip install -e .

# Development installation (with test and lint dependencies)
pip install -e ".[dev]"
```

### 4. Verify System Readiness

```bash
sentinelforge system check
```

Output will verify Python version, OS compatibility, and Git availability.

### 5. Initialize the Platform

```bash
sentinelforge init
```

This creates the required directories (`data/`, `reports/`, `configs/`, `scenarios/`) and initializes the local SQLite database.

### 6. Launch the Interactive Menu

```bash
sentinelforge
```

With no arguments, SentinelForge opens the interactive menu. Select
**Environment & System → System readiness check** before running simulations.
Any argument keeps the classic CLI behavior, for example:

```bash
sentinelforge --help
sentinelforge system check
sentinelforge demo
```

See the [Interactive Menu Guide](interactive-menu.md) for navigation and
workflow details.
