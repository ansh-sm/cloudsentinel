"""Structural Protocol interfaces for CloudSentinel subsystems."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Protocol, runtime_checkable

from cloudsentinel.core.config import ScanScope
from cloudsentinel.core.models import (
    CheckMetadata,
    CollectionResult,
    Finding,
    PostureScore,
    ProviderType,
    RemediationFormat,
    RemediationPlan,
    Resource,
    RiskBreakdown,
    ScanResult,
    SourceLocation,
)


@runtime_checkable
class CloudCollector(Protocol):
    """Collects canonical resources for a single provider service."""

    provider: ProviderType
    service: str

    def required_permissions(self) -> tuple[str, ...]:
        """Return exact read-only permissions needed by this collector."""
        ...

    def collect(self, scope: ScanScope) -> CollectionResult:
        """Collect resources and non-fatal evaluation issues for the given scope."""
        ...


class EvaluationContext(Protocol):
    """Cross-resource lookup context passed to checks during evaluation."""

    def get_resource(self, uid: str) -> Resource | None:
        """Retrieve a resource by canonical UID."""
        ...

    def find_by_type(self, service: str, resource_type: str) -> Sequence[Resource]:
        """List collected resources matching service and resource_type."""
        ...


@runtime_checkable
class CheckPlugin(Protocol):
    """Interface implemented by both Python and YAML-compiled security checks."""

    metadata: CheckMetadata

    def evaluate(self, resource: Resource, context: EvaluationContext) -> Finding | None:
        """Evaluate a resource and return a Finding if vulnerable, else None."""
        ...


@runtime_checkable
class RiskScorer(Protocol):
    """Scores individual findings and computes overall 0-100 posture."""

    def score_finding(self, finding: Finding, resource: Resource) -> RiskBreakdown:
        """Compute bounded per-finding risk breakdown."""
        ...

    def score_posture(
        self,
        findings: Sequence[Finding],
        evaluated_check_ids: Sequence[str],
    ) -> PostureScore:
        """Compute overall 0-100 posture score, grade, breakdowns, and top-3 fixes."""
        ...


@runtime_checkable
class IaCIndex(Protocol):
    """Maps live cloud resources back to IaC source file and line numbers."""

    def locate(self, resource: Resource) -> SourceLocation | None:
        """Locate the source file and line span defining this resource."""
        ...


@runtime_checkable
class RemediationGenerator(Protocol):
    """Generates parameterized fixes with blast-radius and rollback guidance."""

    def supports(self, check_id: str, fmt: RemediationFormat) -> bool:
        """Return True if this generator can fix the given check and format."""
        ...

    def generate(
        self,
        finding: Finding,
        resource: Resource,
        fmt: RemediationFormat = RemediationFormat.TERRAFORM,
        iac_index: IaCIndex | None = None,
    ) -> RemediationPlan:
        """Produce a RemediationPlan including preflight checks."""
        ...


@runtime_checkable
class Reporter(Protocol):
    """Serializes scan results and remediations into an output artifact."""

    format_name: str

    def render(
        self,
        result: ScanResult,
        remediations: dict[str, RemediationPlan] | None = None,
    ) -> str | bytes:
        """Render the scan result into the target format."""
        ...


@runtime_checkable
class ScanRepository(Protocol):
    """Persists scan history and computes cross-scan lifecycle diffs."""

    def save_scan(self, result: ScanResult) -> None:
        """Persist a completed scan."""
        ...

    def get_latest(self) -> ScanResult | None:
        """Fetch the most recent scan, if any."""
        ...

    def load_suppressions(self, path: Path) -> dict[str, str]:
        """Load active finding suppressions from config."""
        ...
