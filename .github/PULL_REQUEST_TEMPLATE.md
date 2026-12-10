## Summary

<!-- Short description of the change and which milestone/issue it addresses -->
Closes #

## What Changed

-

## Why

<!-- Explain the design motivation, false-positive or safety rationale, and tradeoffs -->

## How to Test

```bash
uv run ruff check src tests scripts
uv run mypy src
uv run pytest
```

## Risks / Blast Radius

-

## CLI Output / Screenshots

```text
```

## Checklist

- [ ] Tests added/updated (unit + false-positive/edge cases)
- [ ] Docs updated (`README.md`, `docs/SCORING.md`, `docs/PROGRESS.md` as applicable)
- [ ] `CHANGELOG.md` updated under `[Unreleased]`
- [ ] No secrets, real AWS account IDs, `.tfstate`, or real scan outputs committed
