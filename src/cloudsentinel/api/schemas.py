"""Pydantic response and request schemas for the CloudSentinel /v1 REST API."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from cloudsentinel.compliance.models import ComplianceControlRecord, FrameworkScore
from cloudsentinel.core.models import (
    AttackEdge,
    AttackNode,
    AttackPath,
    Finding,
    PostureScore,
    ProviderType,
    RemediationPlan,
)
from cloudsentinel.storage.repository import ScanSummaryRecord


class HealthResponse(BaseModel):
    """Unauthenticated liveness/readiness response."""

    model_config = ConfigDict(frozen=True)

    status: Literal["ok"] = "ok"
    version: str
    database_exists: bool


class ScoreResponse(BaseModel):
    """Current security posture score and metadata."""

    model_config = ConfigDict(frozen=True)

    scan_id: str
    provider: ProviderType
    target_label: str
    completed_at: datetime
    resources_scanned: int
    score: PostureScore
    integrity_hash: str


class FindingListResponse(BaseModel):
    """Paginated findings response."""

    model_config = ConfigDict(frozen=True)

    scan_id: str
    total: int
    limit: int
    offset: int
    items: tuple[Finding, ...]


class FindingDetailResponse(BaseModel):
    """Detailed finding payload paired with generated Terraform remediation plan."""

    model_config = ConfigDict(frozen=True)

    scan_id: str
    finding: Finding
    remediation: RemediationPlan | None = None


class HistoryResponse(BaseModel):
    """Scan trend history and MTTR summary."""

    model_config = ConfigDict(frozen=True)

    scans: tuple[ScanSummaryRecord, ...]
    mttr_hours_by_severity: dict[str, float]


class TriggerScanRequest(BaseModel):
    """Request body for POST /v1/scan."""

    model_config = ConfigDict(frozen=True)

    provider: ProviderType = ProviderType.AWS
    regions: tuple[str, ...] = Field(default=("us-east-1",), min_length=1)
    services: tuple[str, ...] | None = None
    use_aws: bool = False
    endpoint_url: str | None = Field(default="http://127.0.0.1:4566")
    manifest_path: str | None = Field(default=None, max_length=512)
    cluster_name: str = Field(default="manifest-cluster", min_length=1, max_length=128)


class ScanJobResponse(BaseModel):
    """Background scan job status returned by POST /v1/scan and GET /v1/scans/{job_id}."""

    model_config = ConfigDict(frozen=True)

    job_id: str
    status: Literal["queued", "running", "completed", "failed"]
    scan_id: str | None = None
    error: str | None = None


class ComplianceResponse(BaseModel):
    """Per-framework compliance posture scores and control records."""

    model_config = ConfigDict(frozen=True)

    scan_id: str
    generated_at: datetime
    frameworks: tuple[FrameworkScore, ...]
    controls: tuple[ComplianceControlRecord, ...]


class AttackPathsResponse(BaseModel):
    """Attack-path graph nodes, edges, and prioritized toxic/privesc paths."""

    model_config = ConfigDict(frozen=True)

    scan_id: str
    generated_at: datetime
    node_count: int
    edge_count: int
    toxic_combinations_count: int
    privesc_paths_count: int
    paths: tuple[AttackPath, ...]
    nodes: tuple[AttackNode, ...]
    edges: tuple[AttackEdge, ...]
