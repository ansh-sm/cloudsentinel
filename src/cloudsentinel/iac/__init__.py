"""Terraform/HCL2 parsing, file:line mapping, patching, and IaC drift detection."""

from cloudsentinel.iac.mapper import HclResourceMapper, RepoIaCIndex
from cloudsentinel.iac.models import (
    DriftKind,
    DriftRecord,
    FindingCodeLocation,
    IacBlockLocation,
    IacIndexResult,
    IacParseIssue,
)
from cloudsentinel.iac.parser import TerraformRepoParser
from cloudsentinel.iac.patcher import IaCPatchGenerator, IaCPatchResult
from cloudsentinel.iac.tfstate import load_terraform_state

__all__ = [
    "DriftKind",
    "DriftRecord",
    "FindingCodeLocation",
    "HclResourceMapper",
    "IaCPatchGenerator",
    "IaCPatchResult",
    "IacBlockLocation",
    "IacIndexResult",
    "IacParseIssue",
    "RepoIaCIndex",
    "TerraformRepoParser",
    "load_terraform_state",
]
