"""Runtime configuration and scan scope models."""

from __future__ import annotations

import re
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, field_validator

from cloudsentinel.core.models import ProviderType

_ACCOUNT_ID_RE = re.compile(r"^\d{12}$")

CORE_AWS_SERVICES: tuple[str, ...] = ("s3", "iam", "ec2", "ebs", "kms", "cloudtrail")
ALL_AWS_SERVICES: tuple[str, ...] = (
    "s3",
    "iam",
    "ec2",
    "ebs",
    "kms",
    "cloudtrail",
    "rds",
    "lambda",
    "secretsmanager",
    "sns",
    "sqs",
    "elbv2",
    "ecr",
    "ecs",
    "eks",
    "config",
    "guardduty",
    "dynamodb",
    "cloudfront",
    "logs",
    "apigateway",
    "wafv2",
    "route53",
    "ssm",
    "organizations",
)


class ScanScope(BaseModel):
    """Target scope and operational limits for a scan run."""

    model_config = ConfigDict(frozen=True)

    provider: ProviderType = ProviderType.AWS
    regions: tuple[str, ...] = Field(default=("us-east-1",), min_length=1)
    services: tuple[str, ...] = ALL_AWS_SERVICES
    sensitive_ports: tuple[int, ...] = (22, 3389, 3306, 5432, 6379, 27017)
    max_key_age_days: int = Field(default=90, ge=1, le=3650)
    custom_rules_dirs: tuple[Path, ...] = ()
    account_ids: tuple[str, ...] = ()
    discover_org_accounts: bool = False
    role_name: str = "CloudSentinelReadOnly"
    external_id: str | None = None
    max_account_workers: int = Field(default=4, ge=1, le=16)
    checkpoint_path: Path | None = None
    max_workers: int = Field(default=8, ge=1, le=32)
    use_localstack: bool = True
    endpoint_url: str | None = "http://127.0.0.1:4566"

    @field_validator("account_ids")
    @classmethod
    def _validate_account_ids(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        cleaned: list[str] = []
        for item in value:
            norm = item.strip()
            if not _ACCOUNT_ID_RE.match(norm):
                raise ValueError(f"Invalid 12-digit AWS account ID: {item!r}")
            cleaned.append(norm)
        return tuple(dict.fromkeys(cleaned))

    @field_validator("role_name")
    @classmethod
    def _validate_role_name(cls, value: str) -> str:
        norm = value.strip()
        if not norm or ".." in norm or "/" in norm:
            raise ValueError(f"Invalid cross-account IAM role name: {value!r}")
        return norm


class SuppressionEntry(BaseModel):
    """Git-reviewable finding suppression rule."""

    model_config = ConfigDict(frozen=True)

    finding_id: str
    reason: str
    owner: str
    expires_on: str | None = None
