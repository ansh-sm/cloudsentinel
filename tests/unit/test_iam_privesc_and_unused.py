"""Unit tests for IAM privilege escalation (PassRole, attach, versions) & unused privileges."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import boto3
from moto import mock_aws

from cloudsentinel.checks.aws import IAMPrivilegeEscalationCheck, IAMUnusedPrivilegeCheck
from cloudsentinel.checks.registry import InMemoryEvaluationContext
from cloudsentinel.core.config import ScanScope
from cloudsentinel.core.models import Confidence, ProviderType, Resource, Severity
from cloudsentinel.graph import (
    AttackGraphBuilder,
    analyze_identity_privesc,
    analyze_unused_privileges,
)
from cloudsentinel.providers.aws.session import AWSSessionManager
from cloudsentinel.scan_runner import run_aws_scan


def _iam_user(
    name: str,
    *,
    inline_docs: list[dict[str, object]] | None = None,
    attached_docs: list[dict[str, object]] | None = None,
    create_date: str | None = None,
    password_last_used: str | None = None,
    access_keys: list[dict[str, object]] | None = None,
) -> Resource:
    return Resource(
        uid=Resource.make_uid(
            provider=ProviderType.AWS,
            account_id="123456789012",
            region="global",
            service="iam",
            native_id=name,
        ),
        provider=ProviderType.AWS,
        account_id="123456789012",
        region="global",
        service="iam",
        resource_type="aws_iam_user",
        native_id=name,
        name=name,
        attributes={
            "user_name": name,
            "create_date": create_date,
            "password_last_used": password_last_used,
            "access_keys": access_keys or [],
            "inline_policies": [
                {"policy_name": f"inline-{i}", "document": doc}
                for i, doc in enumerate(inline_docs or [])
            ],
            "attached_policies": [
                {"policy_name": f"att-{i}", "policy_arn": f"arn:p:{i}", "document": doc}
                for i, doc in enumerate(attached_docs or [])
            ],
        },
    )


def test_privesc_detects_passrole_attach_version_and_respects_deny_and_condition() -> None:
    # 1. PassRole + RunInstances
    passrole_user = _iam_user(
        "dev-deployer",
        inline_docs=[
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["iam:PassRole", "ec2:RunInstances"],
                        "Resource": "*",
                    }
                ],
            }
        ],
    )
    vecs = analyze_identity_privesc(passrole_user)
    assert [v.vector_id for v in vecs] == ["PASSROLE_COMPUTE"]
    assert vecs[0].confidence == Confidence.HIGH

    # 2. Condition lowers confidence to MEDIUM instead of noisy HIGH
    cond_user = _iam_user(
        "scoped-deployer",
        inline_docs=[
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["iam:PassRole", "lambda:CreateFunction"],
                        "Resource": "*",
                        "Condition": {
                            "StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}
                        },
                    }
                ],
            }
        ],
    )
    cond_vecs = analyze_identity_privesc(cond_user)
    assert cond_vecs[0].confidence == Confidence.MEDIUM

    # 3. Explicit Deny cancels escalation pattern
    denied_user = _iam_user(
        "denied-user",
        inline_docs=[
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "iam:AttachUserPolicy", "Resource": "*"},
                    {"Effect": "Deny", "Action": "iam:AttachUserPolicy", "Resource": "*"},
                ],
            }
        ],
    )
    assert analyze_identity_privesc(denied_user) == ()

    # 4. CreatePolicyVersion + UpdateAssumeRolePolicy + AttachUserPolicy all detected
    super_user = _iam_user(
        "mega-user",
        attached_docs=[
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": [
                            "iam:AttachUserPolicy",
                            "iam:CreatePolicyVersion",
                            "iam:UpdateAssumeRolePolicy",
                            "iam:CreateAccessKey",
                        ],
                        "Resource": "*",
                    }
                ],
            }
        ],
    )
    ids = {v.vector_id for v in analyze_identity_privesc(super_user)}
    assert {
        "ATTACH_POLICY_ABUSE",
        "CREATE_POLICY_VERSION",
        "UPDATE_ASSUME_ROLE_POLICY",
        "CREDENTIAL_TAKEOVER",
    } <= ids

    finding = IAMPrivilegeEscalationCheck().evaluate(super_user, InMemoryEvaluationContext(()))
    assert finding is not None
    assert finding.severity == Severity.CRITICAL


def test_unused_privileges_skips_new_or_active_and_flags_dormant() -> None:
    now = datetime(2026, 12, 14, 12, 0, tzinfo=UTC)
    old_created = (now - timedelta(days=180)).isoformat()
    recent_created = (now - timedelta(days=5)).isoformat()
    recent_used = (now - timedelta(days=10)).isoformat()
    stale_used = (now - timedelta(days=120)).isoformat()

    admin_doc = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}],
    }

    # Newly created (5d) -> quiet
    assert (
        analyze_unused_privileges(
            _iam_user("brand-new", inline_docs=[admin_doc], create_date=recent_created),
            now=now,
        )
        is None
    )

    # Active recently (10d ago) -> quiet
    assert (
        analyze_unused_privileges(
            _iam_user(
                "active-user",
                inline_docs=[admin_doc],
                create_date=old_created,
                access_keys=[{"status": "Active", "last_used_date": recent_used}],
            ),
            now=now,
        )
        is None
    )

    # Dormant (last used 120d ago) -> flagged at MEDIUM confidence
    dormant = _iam_user(
        "dormant-admin",
        inline_docs=[admin_doc],
        create_date=old_created,
        password_last_used=stale_used,
    )
    assessment = analyze_unused_privileges(dormant, now=now)
    assert assessment is not None
    assert assessment.days_since_last_used == 120
    assert assessment.confidence == Confidence.MEDIUM

    chk_finding = IAMUnusedPrivilegeCheck().evaluate(dormant, InMemoryEvaluationContext(()))
    assert chk_finding is not None
    assert chk_finding.confidence == Confidence.MEDIUM


def test_attack_graph_passrole_and_assume_role_end_to_end_moto() -> None:
    """Detect User -> CAN_PASS_ROLE / CAN_ASSUME_ROLE -> Privileged Role -> S3 Bucket in Moto."""
    with mock_aws():
        session = boto3.Session(region_name="us-east-1")
        s3 = session.client("s3")
        s3.create_bucket(Bucket="privesc-target-vault")

        iam = session.client("iam")
        iam.create_user(UserName="ci-escalator")
        iam.put_user_policy(
            UserName="ci-escalator",
            PolicyName="passrole-ec2",
            PolicyDocument=json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": ["iam:PassRole", "ec2:RunInstances", "sts:AssumeRole"],
                            "Resource": "*",
                        }
                    ],
                }
            ),
        )
        iam.create_role(
            RoleName="vault-admin-role",
            AssumeRolePolicyDocument=json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
                            "Action": "sts:AssumeRole",
                        }
                    ],
                }
            ),
        )
        iam.put_role_policy(
            RoleName="vault-admin-role",
            PolicyName="s3-vault",
            PolicyDocument=json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}],
                }
            ),
        )

        scope = ScanScope(
            regions=("us-east-1",),
            services=("s3", "iam"),
            use_localstack=False,
            endpoint_url=None,
        )
        result, _ = run_aws_scan(scope, session_manager=AWSSessionManager(scope, session=session))
        assert any(f.check_id == "CS-AWS-IAM-006" for f in result.findings)
        assert result.attack_graph is not None
        assert result.attack_graph.privesc_paths_count >= 2
        assert any(p.category == "iam_privesc" for p in result.attack_graph.paths)
        assert any(e.relation == "CAN_PASS_ROLE" for e in result.attack_graph.edges)
        assert any(e.relation == "CAN_ASSUME_ROLE" for e in result.attack_graph.edges)
        assert AttackGraphBuilder().build(resources=(), findings=()).privesc_paths_count == 0
