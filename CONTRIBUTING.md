# Contributing to CloudSentinel

Welcome! We appreciate bug reports, documentation improvements, and new checks or remediations.

## First-Time Contributor Guide

1. Look for open issues labeled `good first issue` or `help wanted`.
2. Fork the repository and create a short-lived feature branch from `main` (for example, `feat/k8s-008-readonly-rootfs`).
3. Set up your local environment:

```bash
uv sync --extra dev
uv run pre-commit install
```

### Requirements
- Python `>= 3.11` (`3.12` recommended)
- Terraform `>= 1.5.0` (required for native `import {}` blocks)
- Docker Desktop (only needed for LocalStack Community integration tests)

4. Run the local quality checks before opening a PR:

```bash
uv run ruff check src tests scripts lab examples
uv run ruff format --check src tests scripts lab examples
uv run mypy src
uv run pytest -m "not integration"
```

5. Open a Pull Request targeting `main` using the PR template and link the issue (`Closes #<id>`).
   - External fork PR workflows require maintainer approval before CI runs (`pull_request` trigger with least-privilege `contents: read` permissions; we never use `pull_request_target`).

## Developer Certificate of Origin (DCO) Sign-Off

All commits must include a `Signed-off-by` trailer (`git commit -s`) certifying that you have the right to submit the work under CloudSentinel's MIT License:

```bash
git commit -s -m "feat(k8s): add CS-K8S-008 check"
```
