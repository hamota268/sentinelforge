# Installation Guide

## Prerequisites

- **Python**: Version 3.12 or higher (Python 3.12, 3.13, 3.15+ supported)
- **Git**: Installed and available on system PATH
- **Operating System**: Windows (primary target for Windows discovery simulations), Linux, or macOS

## Step-by-Step Installation

### 1. Clone the Repository

```bash
git clone https://github.com/your-org/sentinelforge.git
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
