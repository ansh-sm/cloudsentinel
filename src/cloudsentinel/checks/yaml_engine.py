"""Declarative YAML rule compiler generating CheckPlugin instances safely without eval()."""

from __future__ import annotations

from collections.abc import Sequence
from importlib import resources as pkg_resources
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from cloudsentinel.core.exceptions import ConfigurationError
from cloudsentinel.core.interfaces import EvaluationContext
from cloudsentinel.core.models import (
    CheckMetadata,
    Confidence,
    Evidence,
    Finding,
    FindingStatus,
    ProviderType,
    Resource,
    Severity,
)

_ALLOWED_PREDICATE_KEYS = frozenset(
    {
        "all",
        "any",
        "not",
        "field",
        "equals",
        "not_equals",
        "in",
        "not_in",
        "contains",
        "is_null",
        "gt",
        "gte",
        "lt",
        "lte",
    }
)


class YamlFalsePositiveOverride(BaseModel):
    """Lowers finding confidence and adds rationale when a known FP signal matches."""

    model_config = ConfigDict(frozen=True)

    when: dict[str, Any]
    confidence: Confidence = Confidence.LOW
    note: str


class YamlRuleDefinition(BaseModel):
    """Schema for declarative security check rules in YAML."""

    model_config = ConfigDict(frozen=True)

    id: str
    title: str
    provider: ProviderType = ProviderType.AWS
    service: str
    resource_type: str
    category: str
    severity: Severity
    confidence: Confidence = Confidence.HIGH
    rationale: str
    finding_title: str | None = None
    source_api: str
    evidence_summary: str
    references: tuple[str, ...] = ()
    compliance: dict[str, tuple[str, ...]] = Field(default_factory=dict)
    mitre_attack: tuple[str, ...] = ()
    required_permissions: tuple[str, ...] = ()
    false_positive_scenarios: tuple[str, ...] = ()
    skip_if: dict[str, Any] | None = None
    when: dict[str, Any]
    false_positive_if: tuple[YamlFalsePositiveOverride, ...] = ()


def _resolve_field(resource: Resource, field_path: str) -> Any:
    """Resolve a dotted field path against Resource or Resource.attributes."""
    parts = field_path.split(".")
    if parts[0] == "tags":
        cur: Any = resource.tags
        parts = parts[1:]
    elif parts[0] == "context":
        cur = resource.context.model_dump()
        parts = parts[1:]
    elif parts[0] == "attributes":
        cur = resource.attributes
        parts = parts[1:]
    elif parts[0] in {"region", "name", "native_id", "resource_type", "service", "account_id"}:
        cur = getattr(resource, parts[0])
        parts = parts[1:]
    else:
        cur = resource.attributes

    for part in parts:
        if isinstance(cur, dict):
            cur = cur.get(part)
        else:
            return None
    return cur


def _eval_leaf_operator(value: Any, expr: dict[str, Any]) -> bool:
    if "is_null" in expr:
        expected_null = bool(expr["is_null"])
        return (value is None) is expected_null
    if "equals" in expr:
        return bool(value == expr["equals"])
    if "not_equals" in expr:
        return bool(value != expr["not_equals"])
    if "in" in expr:
        candidates = expr["in"]
        return isinstance(candidates, (list, tuple, set)) and value in candidates
    if "not_in" in expr:
        candidates = expr["not_in"]
        return isinstance(candidates, (list, tuple, set)) and value not in candidates
    if "contains" in expr:
        needle = expr["contains"]
        if isinstance(value, str):
            return str(needle) in value
        if isinstance(value, (list, tuple, set, dict)):
            return needle in value
        return False
    if "gt" in expr:
        return (
            isinstance(value, (int, float)) and not isinstance(value, bool) and value > expr["gt"]
        )
    if "gte" in expr:
        return (
            isinstance(value, (int, float)) and not isinstance(value, bool) and value >= expr["gte"]
        )
    if "lt" in expr:
        return (
            isinstance(value, (int, float)) and not isinstance(value, bool) and value < expr["lt"]
        )
    if "lte" in expr:
        return (
            isinstance(value, (int, float)) and not isinstance(value, bool) and value <= expr["lte"]
        )
    raise ConfigurationError(f"Unsupported YAML predicate keys: {sorted(expr.keys())}")


def evaluate_predicate(resource: Resource, expr: dict[str, Any]) -> bool:
    """Safely evaluate a YAML predicate AST against a canonical Resource."""
    unknown = set(expr.keys()) - _ALLOWED_PREDICATE_KEYS
    if unknown:
        raise ConfigurationError(f"Disallowed YAML predicate keys: {sorted(unknown)}")

    if "all" in expr:
        items = expr["all"]
        if not isinstance(items, list):
            raise ConfigurationError("'all' predicate must be a list")
        return all(evaluate_predicate(resource, sub) for sub in items)
    if "any" in expr:
        items = expr["any"]
        if not isinstance(items, list):
            raise ConfigurationError("'any' predicate must be a list")
        return any(evaluate_predicate(resource, sub) for sub in items)
    if "not" in expr:
        sub = expr["not"]
        if not isinstance(sub, dict):
            raise ConfigurationError("'not' predicate must be a mapping")
        return not evaluate_predicate(resource, sub)

    field_name = expr.get("field")
    if not isinstance(field_name, str) or not field_name.strip():
        raise ConfigurationError(f"Leaf predicate missing non-empty 'field': {expr!r}")
    value = _resolve_field(resource, field_name)
    return _eval_leaf_operator(value, expr)


class YamlCheckPlugin:
    """Compiled declarative YAML security check implementing CheckPlugin."""

    def __init__(self, rule: YamlRuleDefinition) -> None:
        self._rule = rule
        self.metadata = CheckMetadata(
            id=rule.id,
            title=rule.title,
            provider=rule.provider,
            service=rule.service,
            category=rule.category,
            default_severity=rule.severity,
            rationale=rule.rationale,
            references=rule.references,
            compliance=rule.compliance,
            mitre_attack=rule.mitre_attack,
            required_permissions=rule.required_permissions,
            false_positive_scenarios=rule.false_positive_scenarios,
        )

    def evaluate(
        self,
        resource: Resource,
        context: EvaluationContext,
    ) -> Finding | None:
        del context
        if (
            resource.provider != self._rule.provider
            or resource.resource_type != self._rule.resource_type
        ):
            return None

        if self._rule.skip_if is not None and evaluate_predicate(resource, self._rule.skip_if):
            return None

        if not evaluate_predicate(resource, self._rule.when):
            return None

        confidence = self._rule.confidence
        fp_note: str | None = None
        for override in self._rule.false_positive_if:
            if evaluate_predicate(resource, override.when):
                confidence = override.confidence
                fp_note = override.note
                break

        return Finding(
            finding_id=Finding.compute_id(self.metadata.id, resource.uid),
            check_id=self.metadata.id,
            title=self._rule.finding_title or self._rule.title,
            resource=resource.to_ref(),
            severity=self.metadata.default_severity,
            confidence=confidence,
            status=FindingStatus.OPEN,
            evidence=(
                Evidence(
                    source_api=self._rule.source_api,
                    summary=self._rule.evidence_summary,
                    raw_facts={
                        "rule_id": self._rule.id,
                        "resource_type": resource.resource_type,
                    },
                ),
            ),
            false_positive_note=fp_note,
            metadata=self.metadata,
        )


def compile_yaml_rules_from_text(source_text: str, *, origin: str = "<memory>") -> YamlCheckPlugin:
    """Parse and compile a single YAML rule document safely."""
    try:
        loaded = yaml.safe_load(source_text)
    except yaml.YAMLError as exc:
        raise ConfigurationError(f"Invalid YAML in rule {origin}: {exc}") from exc

    if not isinstance(loaded, dict):
        raise ConfigurationError(f"YAML rule {origin} must parse to a mapping")

    try:
        rule = YamlRuleDefinition.model_validate(loaded)
    except ValidationError as exc:
        raise ConfigurationError(f"YAML rule validation failed in {origin}: {exc}") from exc

    return YamlCheckPlugin(rule)


def load_yaml_rules_from_dirs(directories: Sequence[Path]) -> tuple[YamlCheckPlugin, ...]:
    """Load and compile custom org policy-as-code YAML rules from directories."""
    compiled: list[YamlCheckPlugin] = []
    for directory in directories:
        if not directory.exists() or not directory.is_dir():
            raise ConfigurationError(f"Custom rules directory does not exist: {directory}")
        for path in sorted(directory.glob("*.yaml")) + sorted(directory.glob("*.yml")):
            compiled.append(
                compile_yaml_rules_from_text(
                    path.read_text(encoding="utf-8"),
                    origin=str(path),
                )
            )
    return tuple(compiled)


def load_builtin_yaml_rules() -> tuple[YamlCheckPlugin, ...]:
    """Load bundled declarative AWS YAML rules shipped inside the package."""
    rules_pkg = pkg_resources.files("cloudsentinel.checks.aws.rules")
    yaml_files = sorted(
        (entry for entry in rules_pkg.iterdir() if entry.name.endswith((".yaml", ".yml"))),
        key=lambda e: e.name,
    )
    compiled: list[YamlCheckPlugin] = []
    for entry in yaml_files:
        compiled.append(
            compile_yaml_rules_from_text(
                entry.read_text(encoding="utf-8"),
                origin=entry.name,
            )
        )
    return tuple(compiled)
