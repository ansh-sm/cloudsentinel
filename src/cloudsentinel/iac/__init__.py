"""Terraform/HCL2 parsing, file:line mapping, and IaC drift detection."""

from cloudsentinel.iac.mapper import HclResourceMapper
from cloudsentinel.iac.models import (
    DriftKind,
    DriftRecord,
    FindingCodeLocation,
    IacBlockLocation,
    IacIndexResult,
    IacParseIssue,
)
from cloudsentinel.iac.parser import TerraformRepoParser
from cloudsentinel.iac.tfstate import load_terraform_state

__all__ = [
    "DriftKind",
    "DriftRecord",
    "FindingCodeLocation",
    "HclResourceMapper",
    "IacBlockLocation",
    "IacIndexResult",
    "IacParseIssue",
    "TerraformRepoParser",
    "load_terraform_state",
]
