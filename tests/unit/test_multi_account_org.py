"""Unit tests for multi-account AWS Organizations discovery, STS AssumeRole, and checkpoints."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws
from pydantic import ValidationError

from cloudsentinel.checks.aws import S3PublicAccessCheck
from cloudsentinel.core.config import ScanScope
from cloudsentinel.core.exceptions import ProviderConnectionError
from cloudsentinel.core.models import EvaluationReason
from cloudsentinel.providers.aws.session import AWSSessionManager, discover_organization_accounts
from cloudsentinel.scan_runner import (
    ScanCheckpoint,
    _hash_account,
    _scope_fingerprint,
    run_aws_scan,
)


def test_scan_scope_validates_account_ids_and_role_name() -> None:
    valid = ScanScope(account_ids=("111122223333", "111122223333", "444455556666"))
    assert valid.account_ids == ("111122223333", "444455556666")

    with pytest.raises(ValidationError):
        ScanScope(account_ids=("not-an-account",))
    with pytest.raises(ValidationError):
        ScanScope(role_name="../evil/role")


def test_organizations_discovery_and_sts_assume_role_moto() -> None:
    with mock_aws():
        session = boto3.Session(region_name="us-east-1")
        org = session.client("organizations", region_name="us-east-1")
        org.create_organization(FeatureSet="ALL")
        member_resp = org.create_account(
            Email="member@example.com",
            AccountName="member-prod",
        )
        member_id = member_resp["CreateAccountStatus"]["AccountId"]

        iam = session.client("iam")
        trust_policy = json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
                        "Action": "sts:AssumeRole",
                        "Condition": {"StringEquals": {"sts:ExternalId": "cs-ext-123"}},
                    }
                ],
            }
        )
        iam.create_role(RoleName="CloudSentinelReadOnly", AssumeRolePolicyDocument=trust_policy)

        s3 = session.client("s3")
        s3.create_bucket(Bucket="org-shared-public-bucket")
        s3.put_bucket_acl(Bucket="org-shared-public-bucket", ACL="public-read")

        scope = ScanScope(
            regions=("us-east-1",),
            services=("s3",),
            discover_org_accounts=True,
            external_id="cs-ext-123",
            use_localstack=False,
            endpoint_url=None,
        )
        sm = AWSSessionManager(scope, session=session)
        discovered, issues = discover_organization_accounts(sm, scope)
        assert issues == ()
        assert "123456789012" in discovered
        assert member_id in discovered

        assumed_sm = sm.assume_account_session(
            member_id,
            role_name="CloudSentinelReadOnly",
            external_id="cs-ext-123",
        )
        assert assumed_sm.rate_limiter is sm.rate_limiter
        assert assumed_sm.session is not sm.session

        result, _ = run_aws_scan(
            scope,
            session_manager=sm,
            checks_override=(S3PublicAccessCheck(),),
        )
        assert result.target_label == "aws-org-2-accounts"
        assert any(f.check_id == "CS-AWS-S3-001" for f in result.findings)


def test_multi_account_fault_isolation_and_standalone_fallback() -> None:
    scope = ScanScope(
        regions=("us-east-1",),
        services=("s3",),
        account_ids=("123456789012", "999988887777"),
        use_localstack=False,
        endpoint_url=None,
    )
    mock_session = MagicMock()
    sts = MagicMock()
    sts.get_caller_identity.return_value = {"Account": "123456789012"}

    orgs = MagicMock()
    orgs.get_paginator.side_effect = ClientError(
        {"Error": {"Code": "AWSOrganizationsNotInUseException", "Message": "Standalone"}},
        "ListAccounts",
    )
    s3 = MagicMock()
    s3.list_buckets.return_value = {"Buckets": []}
    s3control = MagicMock()
    s3control.get_public_access_block.return_value = {"PublicAccessBlockConfiguration": {}}

    def _client_factory(service_name: str, **_: Any) -> Any:
        return {"sts": sts, "organizations": orgs, "s3": s3, "s3control": s3control}[service_name]

    mock_session.client.side_effect = _client_factory
    sm = AWSSessionManager(scope, session=mock_session)

    # Standalone Organizations fallback records issue loudly and returns caller account
    org_accts, org_issues = discover_organization_accounts(sm, scope)
    assert org_accts == ("123456789012",)
    assert len(org_issues) == 1
    assert org_issues[0].collector == "aws.organizations"

    def _factory(acct_id: str) -> AWSSessionManager:
        if acct_id == "999988887777":
            raise ProviderConnectionError("AccessDenied assuming role in target account")
        return sm

    result, _ = run_aws_scan(
        scope,
        session_manager=sm,
        checks_override=(S3PublicAccessCheck(),),
        account_session_factory=_factory,
    )
    assert result.score.unevaluated_resources >= 1
    assert any(
        issue.collector == "aws.sts"
        and issue.reason == EvaluationReason.ACCESS_DENIED
        and "********7777" in (issue.resource_uid or "")
        for issue in result.evaluation_issues
    )


def test_resumable_checkpoint_skips_completed_accounts_and_hashes_ids(tmp_path: Path) -> None:
    cp_file = tmp_path / "scan.checkpoint.json"
    with mock_aws():
        session = boto3.Session(region_name="us-east-1")
        s3 = session.client("s3")
        s3.create_bucket(Bucket="resume-vuln-bucket")
        s3.put_bucket_acl(Bucket="resume-vuln-bucket", ACL="public-read")

        scope = ScanScope(
            regions=("us-east-1",),
            services=("s3",),
            account_ids=("111122223333", "222233334444"),
            checkpoint_path=cp_file,
            use_localstack=False,
            endpoint_url=None,
        )
        sm = AWSSessionManager(scope, session=session, known_account_id="111122223333")

        # First account already checkpointed -> must NOT re-invoke factory for 111122223333
        cp = ScanCheckpoint(
            scope_fingerprint=_scope_fingerprint(scope),
            completed_account_hashes=(_hash_account("111122223333"),),
        )
        cp_file.write_text(cp.model_dump_json(), encoding="utf-8")

        scanned_accounts: list[str] = []

        def _factory(acct_id: str) -> AWSSessionManager:
            scanned_accounts.append(acct_id)
            return AWSSessionManager(scope, session=session, known_account_id=acct_id)

        result, _ = run_aws_scan(
            scope,
            session_manager=sm,
            checks_override=(S3PublicAccessCheck(),),
            account_session_factory=_factory,
        )
        assert scanned_accounts == ["222233334444"]
        assert any(f.check_id == "CS-AWS-S3-001" for f in result.findings)

        saved_text = cp_file.read_text(encoding="utf-8")
        saved = ScanCheckpoint.model_validate_json(saved_text)
        assert set(saved.completed_account_hashes) == {
            _hash_account("111122223333"),
            _hash_account("222233334444"),
        }
        assert "111122223333" not in json.dumps(list(saved.completed_account_hashes))
