# Contributing to CloudSentinel

## Setup

```bash
uv sync --extra dev
uv run pre-commit install
```

## Requirements

- Python `>= 3.11` (3.12 recommended)
- Terraform `>= 1.5.0` (required for native `import {}` blocks)
- Docker Desktop for LocalStack Community integration tests

## Quality Checks

```bash
uv run ruff check src tests scripts
uv run mypy src
uv run pytest
```
