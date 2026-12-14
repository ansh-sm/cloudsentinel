# CloudSentinel External CheckPlugin Guide

External packages can ship custom CloudSentinel security checks as standard Python packages registered via the `cloudsentinel.checks` entry-point group.

## Quickstart

1. Copy `examples/plugin-template/` or run `sentinel plugins scaffold ./my-cs-plugin`.
2. Implement the `CheckPlugin` protocol using `cloudsentinel.sdk`:
   - `metadata: CheckMetadata` (unique uppercase ID such as `ORG-AWS-S3-901`, severity, category, non-empty rationale, known false-positive scenarios, required read-only permissions).
   - `evaluate(self, resource: Resource, context: EvaluationContext) -> Finding | None` (never mutate AWS resources).
3. Register the check class or zero-arg factory function under `[project.entry-points."cloudsentinel.checks"]` in `pyproject.toml`.
4. Install into the same Python environment (`pip install -e .`) and verify with `sentinel plugins list`.

## Safety & Quality Rules

- Never override built-in check IDs (`CS-AWS-*`): `discover_entry_point_plugins` rejects duplicate check IDs as `PluginLoadIssue`.
- Keep every check read-only and pure over `Resource` + `EvaluationContext`.
- Lower `Confidence` when false-positive heuristics trigger instead of ignoring findings silently.
