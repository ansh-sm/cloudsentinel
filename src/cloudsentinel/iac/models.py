"""Infrastructure-as-Code indexing, file:line mapping, and drift models."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from cloudsentinel.core.models import Confidence


class DriftKind(StrEnum):
    """Classification of IaC-vs-live-cloud synchronization state."""

    ALIGNED = "ALIGNED"
    CODE_DRIFT = "CODE_DRIFT"
    UNMANAGED_LIVE = "UNMANAGED_LIVE"
    ORPHANED_CODE = "ORPHANED_CODE"


class IacBlockLocation(BaseModel):
    """Parsed HCL resource block paired with exact source file and line span."""

    model_config = ConfigDict(frozen=True)

    file_path: str
    resource_type: str
    logical_name: str
    address: str
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    attributes: dict[str, Any] = Field(default_factory=dict)
    nested_blocks: dict[str, list[dict[str, Any]]] = Field(default_factory=dict)
    resolved_id: str | None = None
    target_address: str | None = None


class IacParseIssue(BaseModel):
    """Explicit failure record emitted when an IaC or state file cannot be parsed safely."""

    model_config = ConfigDict(frozen=True)

    file_path: str
    reason: str
    error: str


class FindingCodeLocation(BaseModel):
    """Correlates a live security Finding back to the exact IaC source file and line range."""

    model_config = ConfigDict(frozen=True)

    finding_id: str
    check_id: str
    resource_uid: str
    match_confidence: Confidence
    match_reason: str
    location: IacBlockLocation


class DriftRecord(BaseModel):
    """Single resource comparison result between IaC code and live cloud reality."""

    model_config = ConfigDict(frozen=True)

    drift_kind: DriftKind
    resource_type: str
    address: str | None = None
    resource_uid: str | None = None
    file_path: str | None = None
    start_line: int | None = None
    end_line: int | None = None
    summary: str
    details: tuple[str, ...] = ()


class IacIndexResult(BaseModel):
    """Complete output of parsing a Terraform repository and optional state file."""

    model_config = ConfigDict(frozen=True)

    root_dir: str
    files_scanned: int = Field(ge=0)
    blocks: tuple[IacBlockLocation, ...] = ()
    parse_issues: tuple[IacParseIssue, ...] = ()
    state_bindings: dict[str, str] = Field(default_factory=dict)
