"""Security check registry, evaluation context, and execution engine."""

from __future__ import annotations

from collections.abc import Sequence

from cloudsentinel.core.models import Finding, Resource


class InMemoryEvaluationContext:
    """In-memory cross-resource lookup passed to checks during evaluation."""

    def __init__(self, resources: Sequence[Resource]) -> None:
        self._by_uid: dict[str, Resource] = {r.uid: r for r in resources}
        self._by_type: dict[tuple[str, str], list[Resource]] = {}
        for res in resources:
            self._by_type.setdefault((res.service, res.resource_type), []).append(res)

    def get_resource(self, uid: str) -> Resource | None:
        """Retrieve a canonical resource by UID."""
        return self._by_uid.get(uid)

    def find_by_type(self, service: str, resource_type: str) -> Sequence[Resource]:
        """List collected resources matching service and resource_type."""
        return tuple(self._by_type.get((service, resource_type), ()))


class CheckRegistry:
    """Registry of active security check plugins."""

    def __init__(self, checks: Sequence[object] = ()) -> None:
        self._checks: dict[str, object] = {}
        for check in checks:
            self.register(check)

    def register(self, check: object) -> None:
        """Register a CheckPlugin instance by its metadata.id."""
        meta = getattr(check, "metadata", None)
        if meta is None or not hasattr(check, "evaluate"):
            raise TypeError(f"Object {check!r} does not implement CheckPlugin protocol")
        self._checks[str(meta.id)] = check

    def all_checks(self) -> tuple[object, ...]:
        """Return all registered checks in registration order."""
        return tuple(self._checks.values())

    def get(self, check_id: str) -> object | None:
        """Fetch a check by ID."""
        return self._checks.get(check_id)


def evaluate_checks(
    resources: Sequence[Resource],
    checks: Sequence[object],
) -> tuple[Finding, ...]:
    """Run all checks across collected resources and return detected findings."""
    context = InMemoryEvaluationContext(resources)
    findings: list[Finding] = []
    for check in checks:
        eval_fn = check.evaluate  # type: ignore[attr-defined]
        for resource in resources:
            finding = eval_fn(resource, context)
            if finding is not None:
                findings.append(finding)
    return tuple(findings)
