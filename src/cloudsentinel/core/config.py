"""Runtime configuration and scan scope models."""

from __future__ import annotations

from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from cloudsentinel.core.models import ProviderType


class ScanScope(BaseModel):
    """Target scope and operational limits for a scan run."""

    model_config = ConfigDict(frozen=True)

    provider: ProviderType = ProviderType.AWS
    regions: tuple[str, ...] = ("us-east-1",)
    services: tuple[str, ...] = ("s3", "iam", "ec2", "ebs", "kms", "cloudtrail")
    sensitive_ports: tuple[int, ...] = (22, 3389, 3306, 5432, 6379, 27017)
    max_key_age_days: int = Field(default=90, ge=1, le=3650)
    custom_rules_dirs: tuple[Path, ...] = ()
    max_workers: int = Field(default=8, ge=1, le=32)
    use_localstack: bool = True
    endpoint_url: str | None = "http://127.0.0.1:4566"


class SuppressionEntry(BaseModel):
    """Git-reviewable finding suppression rule."""

    model_config = ConfigDict(frozen=True)

    finding_id: str
    reason: str
    owner: str
    expires_on: str | None = None
