"""Provider-agnostic core domain models for CloudSentinel."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator


class ProviderType(StrEnum):
    """Supported cloud/infrastructure providers."""

    AWS = "aws"
    AZURE = "azure"
    GCP = "gcp"
    KUBERNETES = "kubernetes"


class Severity(StrEnum):
    """Normalized finding severity."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class Confidence(StrEnum):
    """Detection confidence level; directly weights finding risk and score."""

    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class FindingStatus(StrEnum):
    """Lifecycle state of a finding across scans."""

    OPEN = "OPEN"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    SUPPRESSED = "SUPPRESSED"
    FIXED = "FIXED"
    REGRESSED = "REGRESSED"


class ExposureLevel(StrEnum):
    """Reachability tier for risk intelligence."""

    PUBLIC_INTERNET = "PUBLIC_INTERNET"
    VPC_INTERNAL = "VPC_INTERNAL"
    ISOLATED = "ISOLATED"
    UNKNOWN = "UNKNOWN"


class SensitivityLevel(StrEnum):
    """Data classification tier inferred from metadata or tags."""

    RESTRICTED = "RESTRICTED"
    CONFIDENTIAL = "CONFIDENTIAL"
    INTERNAL = "INTERNAL"
    PUBLIC = "PUBLIC"
    UNKNOWN = "UNKNOWN"


class PrivilegeLevel(StrEnum):
    """Effective privilege reachability."""

    ADMIN = "ADMIN"
    WRITE = "WRITE"
    READ = "READ"
    NONE = "NONE"


class ExploitabilityLevel(StrEnum):
    """Practical ease of exploitation."""

    TRIVIAL = "TRIVIAL"
    MODERATE = "MODERATE"
    COMPLEX = "COMPLEX"


class EvaluationReason(StrEnum):
    """Why a collector or check could not evaluate a target."""

    ACCESS_DENIED = "ACCESS_DENIED"
    THROTTLED = "THROTTLED"
    API_ERROR = "API_ERROR"
    NOT_SUPPORTED = "NOT_SUPPORTED"


class RemediationFormat(StrEnum):
    """Output formats supported by the remediation engine."""

    TERRAFORM = "terraform"
    OPENTOFU = "opentofu"
    CLOUDFORMATION = "cloudformation"
    AWSCLI = "awscli"
    KUBERNETES_YAML = "kubernetes_yaml"


class RemediationMode(StrEnum):
    """How a generated fix is intended to be applied."""

    STANDALONE_IMPORT = "standalone_import"
    IAC_PATCH = "iac_patch"
    CLI = "cli"


class PreflightStatus(StrEnum):
    """Outcome of a remediation safety preflight check."""

    PASS = "PASS"  # noqa: S105
    WARN = "WARN"
    FAIL = "FAIL"
    UNKNOWN = "UNKNOWN"


class ExposureContext(BaseModel):
    """Normalized environmental context attached to a resource."""

    model_config = ConfigDict(frozen=True)

    exposure: ExposureLevel = ExposureLevel.UNKNOWN
    data_sensitivity: SensitivityLevel = SensitivityLevel.UNKNOWN
    privilege: PrivilegeLevel = PrivilegeLevel.NONE
    internet_reachable: bool | None = None
    attached_to: tuple[str, ...] = ()
    compensating_controls: tuple[str, ...] = ()


class ResourceRef(BaseModel):
    """Lightweight reference to a canonical resource."""

    model_config = ConfigDict(frozen=True)

    uid: str
    provider: ProviderType
    account_id: str
    region: str
    service: str
    resource_type: str
    native_id: str
    name: str


class Resource(ResourceRef):
    """Canonical provider-agnostic cloud resource."""

    model_config = ConfigDict(frozen=True)

    tags: dict[str, str] = Field(default_factory=dict)
    attributes: dict[str, Any] = Field(default_factory=dict)
    context: ExposureContext = Field(default_factory=ExposureContext)

    @classmethod
    def make_uid(
        cls,
        *,
        provider: ProviderType,
        account_id: str,
        region: str,
        service: str,
        native_id: str,
    ) -> str:
        """Build a canonical resource UID."""
        return f"{provider.value}:{account_id}:{region}:{service}:{native_id}"

    def to_ref(self) -> ResourceRef:
        """Return a lightweight ResourceRef without raw attributes."""
        return ResourceRef(
            uid=self.uid,
            provider=self.provider,
            account_id=self.account_id,
            region=self.region,
            service=self.service,
            resource_type=self.resource_type,
            native_id=self.native_id,
            name=self.name,
        )


class Evidence(BaseModel):
    """Verifiable API facts supporting a finding."""

    model_config = ConfigDict(frozen=True)

    source_api: str
    summary: str
    raw_facts: dict[str, Any] = Field(default_factory=dict)
    collected_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class CheckMetadata(BaseModel):
    """Declarative metadata required for every security check plugin."""

    model_config = ConfigDict(frozen=True)

    id: str
    title: str
    provider: ProviderType
    service: str
    category: str
    default_severity: Severity
    rationale: str
    references: tuple[str, ...] = ()
    compliance: dict[str, tuple[str, ...]] = Field(default_factory=dict)
    mitre_attack: tuple[str, ...] = ()
    required_permissions: tuple[str, ...] = ()
    false_positive_scenarios: tuple[str, ...] = ()


class RiskBreakdown(BaseModel):
    """Transparent decomposition of a finding's 0-100 risk score."""

    model_config = ConfigDict(frozen=True)

    base_severity: float
    exposure_multiplier: float
    sensitivity_multiplier: float
    privilege_multiplier: float
    exploitability_multiplier: float
    confidence_factor: float
    compensating_reduction: float = Field(ge=0.0, le=0.75)
    final_risk: float = Field(ge=0.0, le=100.0)


class Finding(BaseModel):
    """Security misconfiguration detected on a canonical resource."""

    model_config = ConfigDict(frozen=True)

    finding_id: str
    check_id: str
    title: str
    resource: ResourceRef
    severity: Severity
    confidence: Confidence
    status: FindingStatus = FindingStatus.OPEN
    risk: RiskBreakdown | None = None
    evidence: tuple[Evidence, ...] = ()
    false_positive_note: str | None = None
    metadata: CheckMetadata

    @classmethod
    def compute_id(cls, check_id: str, resource_uid: str) -> str:
        """Deterministic finding identifier for cross-scan tracking."""
        digest = hashlib.sha256(f"{check_id}::{resource_uid}".encode()).hexdigest()
        return f"csf-{digest[:16]}"


class EvaluationIssue(BaseModel):
    """Non-fatal evaluation error recorded when an API/check cannot complete."""

    model_config = ConfigDict(frozen=True)

    collector: str
    reason: EvaluationReason
    message: str
    check_id: str | None = None
    resource_uid: str | None = None
    raw_error_code: str | None = None


class PreflightCheck(BaseModel):
    """Safety check performed before recommending a remediation."""

    model_config = ConfigDict(frozen=True)

    name: str
    status: PreflightStatus
    detail: str


class SourceLocation(BaseModel):
    """Exact IaC file and line span mapped to a cloud resource."""

    model_config = ConfigDict(frozen=True)

    file_path: str
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    unified_diff: str | None = None


class RemediationPlan(BaseModel):
    """Executable, preflight-checked fix generated for a finding."""

    model_config = ConfigDict(frozen=True)

    finding_id: str
    check_id: str
    format: RemediationFormat
    mode: RemediationMode
    code: str
    import_block: str | None = None
    source_location: SourceLocation | None = None
    blast_radius: str
    rollback_hint: str
    cost_note: str | None = None
    preflight_checks: tuple[PreflightCheck, ...] = ()

    @field_validator("blast_radius", "rollback_hint")
    @classmethod
    def _must_not_be_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("blast_radius and rollback_hint must be non-empty")
        return value


class MarginalFix(BaseModel):
    """Single fix ranked by expected posture score improvement."""

    model_config = ConfigDict(frozen=True)

    finding_id: str
    check_id: str
    resource_name: str
    current_risk: float
    expected_score_gain: float


class PostureScore(BaseModel):
    """Aggregated 0-100 posture score and marginal-gain recommendations."""

    model_config = ConfigDict(frozen=True)

    overall: float = Field(ge=0.0, le=100.0)
    grade: str
    evaluated_resources: int = Field(default=0, ge=0)
    unevaluated_resources: int = Field(default=0, ge=0)
    coverage_pct: float = Field(default=100.0, ge=0.0, le=100.0)
    by_service: dict[str, float] = Field(default_factory=dict)
    by_category: dict[str, float] = Field(default_factory=dict)
    top_fixes: tuple[MarginalFix, ...] = ()


class CollectionResult(BaseModel):
    """Output from a single CloudCollector invocation."""

    model_config = ConfigDict(frozen=True)

    resources: tuple[Resource, ...] = ()
    evaluation_issues: tuple[EvaluationIssue, ...] = ()


class ControlStatus(StrEnum):
    """Evaluation status of a compliance framework control."""

    PASS = "PASS"  # noqa: S105
    FAIL = "FAIL"
    SUPPRESSED = "SUPPRESSED"
    NOT_EVALUATED = "NOT_EVALUATED"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class ComplianceControlRecord(BaseModel):
    """Auditor-traceable evaluation record for one mapped framework control + check."""

    model_config = ConfigDict(frozen=True)

    framework: str
    control_id: str
    is_partial: bool
    check_id: str
    check_title: str
    service: str
    status: ControlStatus
    failed_resources: tuple[str, ...] = ()
    failed_count: int = 0
    evaluated_resource_count: int = 0
    evidence_notes: tuple[str, ...] = ()


class FrameworkScore(BaseModel):
    """Aggregated compliance score and control counts for a single framework."""

    model_config = ConfigDict(frozen=True)

    framework: str
    display_name: str
    total_mapped_controls: int
    passed_controls: int
    failed_controls: int
    suppressed_controls: int
    not_evaluated_controls: int
    not_applicable_controls: int
    partial_mapping_count: int
    compliance_pct: float | None = Field(default=None, ge=0.0, le=100.0)


class ComplianceSummary(BaseModel):
    """Full compliance posture snapshot embedded inside ScanResult."""

    model_config = ConfigDict(frozen=True)

    generated_at: datetime
    frameworks: tuple[FrameworkScore, ...] = ()
    controls: tuple[ComplianceControlRecord, ...] = ()


class AttackNode(BaseModel):
    """Vertex in the resource/identity/reachability attack graph."""

    model_config = ConfigDict(frozen=True)

    node_id: str
    node_type: str
    label: str
    resource_uid: str | None = None
    severity: Severity = Severity.INFO
    metadata: dict[str, str] = Field(default_factory=dict)


class AttackEdge(BaseModel):
    """Directed edge encoding reachability, trust, or privilege flow."""

    model_config = ConfigDict(frozen=True)

    source_id: str
    target_id: str
    relation: str
    evidence: str = ""


class AttackPath(BaseModel):
    """Exploitable multi-hop attack chain or IAM privilege-escalation path."""

    model_config = ConfigDict(frozen=True)

    path_id: str
    category: str
    title: str
    severity: Severity
    confidence: Confidence
    risk_score: float = Field(ge=0.0, le=100.0)
    nodes: tuple[AttackNode, ...] = ()
    edges: tuple[AttackEdge, ...] = ()
    mitre_attack: tuple[str, ...] = ()
    remediation_priority: str


class AttackGraphSummary(BaseModel):
    """Serialized attack graph snapshot and detected paths embedded in ScanResult."""

    model_config = ConfigDict(frozen=True)

    generated_at: datetime
    node_count: int = 0
    edge_count: int = 0
    toxic_combinations_count: int = 0
    privesc_paths_count: int = 0
    nodes: tuple[AttackNode, ...] = ()
    edges: tuple[AttackEdge, ...] = ()
    paths: tuple[AttackPath, ...] = ()


class ScanResult(BaseModel):
    """Complete output of a CloudSentinel scan with integrity hash."""

    model_config = ConfigDict(frozen=True)

    scan_id: str
    scanner_version: str
    provider: ProviderType
    target_label: str
    started_at: datetime
    completed_at: datetime
    resources_scanned: int = Field(ge=0)
    score: PostureScore
    findings: tuple[Finding, ...] = ()
    evaluation_issues: tuple[EvaluationIssue, ...] = ()
    compliance: ComplianceSummary | None = None
    attack_graph: AttackGraphSummary | None = None
    integrity_hash: str = ""

    def compute_integrity_hash(self) -> str:
        """Compute canonical SHA-256 hash over scan payload (excluding hash field)."""
        payload = self.model_dump(mode="json", exclude={"integrity_hash"})
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
