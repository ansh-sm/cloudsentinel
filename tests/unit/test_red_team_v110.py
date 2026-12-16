"""Adversarial red-team regression suite for CloudSentinel v1.1.0."""

from __future__ import annotations

import time
from datetime import UTC, datetime
from unittest.mock import MagicMock

import botocore.exceptions
import hcl2

from cloudsentinel.checks.aws import load_all_aws_checks
from cloudsentinel.checks.registry import evaluate_checks
from cloudsentinel.core.config import ScanScope
from cloudsentinel.core.models import (
    EvaluationReason,
    ProviderType,
    RemediationFormat,
    Resource,
    ScanResult,
)
from cloudsentinel.core.sanitizers import redact_sensitive_text
from cloudsentinel.graph import AttackGraphBuilder
from cloudsentinel.providers.aws.collectors import (
    ConfigCollector,
    ECRCollector,
    ELBv2Collector,
    GuardDutyCollector,
    LambdaCollector,
    RDSCollector,
    SecretsManagerCollector,
    SNSCollector,
    SQSCollector,
)
from cloudsentinel.providers.aws.policy_analyzer import analyze_bucket_policy
from cloudsentinel.remediation import TerraformRemediationGenerator
from cloudsentinel.reporting import (
    AttackGraphReporter,
    DashboardReporter,
    HtmlReporter,
    MarkdownReporter,
    SarifReporter,
)
from cloudsentinel.scoring import RiskEngine


def _make_res(
    service: str,
    resource_type: str,
    native_id: str,
    name: str,
    attributes: dict[str, object],
    tags: dict[str, str] | None = None,
) -> Resource:
    return Resource(
        uid=Resource.make_uid(
            provider=ProviderType.AWS,
            account_id="123456789012",
            region="us-east-1",
            service=service,
            native_id=native_id,
        ),
        provider=ProviderType.AWS,
        account_id="123456789012",
        region="us-east-1",
        service=service,
        resource_type=resource_type,
        native_id=native_id,
        name=name,
        tags=tags or {},
        attributes=attributes,
    )


def test_red_team_hostile_names_and_tags_neutralized_across_all_outputs() -> None:
    """Hostile XSS, Cypher, HCL, ANSI, Markdown-fence, and secret strings must be neutralized."""
    fake_key = "AKIA" + "1234567890ABCDEF"
    hostile_name = (
        "```hcl\n<script>alert(1)</script>\x1b[31m'; MATCH (n) DETACH DELETE n; // "
        "${aws_caller_identity.current.arn} " + fake_key
    )
    bucket = _make_res(
        "s3",
        "aws_s3_bucket",
        "hostile-bucket-123456789012",
        hostile_name,
        {
            "bucket_name": hostile_name,
            "public_acl": True,
            "policy_evaluated": True,
            "policy_analysis": {"is_public": True, "confidence": "HIGH", "reason": "Star"},
            "bucket_pab_evaluated": True,
            "bucket_public_access_block": None,
            "account_public_access_block": None,
        },
        tags={"Owner": "<img src=x onerror=alert(1)> | ```"},
    )
    rds = _make_res(
        "rds",
        "aws_db_instance",
        "db-123456789012",
        hostile_name,
        {
            "db_instance_identifier": "db-hostile",
            "engine": "postgres",
            "port": 5432,
            "publicly_accessible": True,
            "storage_encrypted": False,
            "backup_retention_period": 0,
            "deletion_protection": False,
            "vpc_security_group_ids": None,  # Null tolerance test
        },
    )
    nacl = _make_res(
        "ec2",
        "aws_network_acl",
        "acl-null-rule",
        "acl-null-rule",
        {
            "network_acl_id": "acl-null-rule",
            "vpc_id": "vpc-1",
            "subnet_associations": None,
            "entries": [{"RuleNumber": None, "Protocol": "6", "RuleAction": "allow"}],
        },
    )

    checks = load_all_aws_checks(include_plugins=False)
    findings = evaluate_checks((bucket, rds, nacl), checks)
    assert findings

    scored = RiskEngine().score_findings(findings, (bucket, rds, nacl))
    posture = RiskEngine().score_posture(scored, resources=(bucket, rds, nacl))
    graph = AttackGraphBuilder().build(resources=(bucket, rds, nacl), findings=scored)
    now = datetime.now(UTC)
    result = ScanResult(
        scan_id="scan-cs0123456789",
        scanner_version="1.1.0",
        provider=ProviderType.AWS,
        target_label="aws:123456789012",
        started_at=now,
        completed_at=now,
        resources_scanned=3,
        score=posture,
        findings=scored,
        attack_graph=graph,
    )

    gen = TerraformRemediationGenerator()
    by_uid = {bucket.uid: bucket, rds.uid: rds, nacl.uid: nacl}
    rems = {}
    for f in scored:
        if gen.supports(f.check_id, RemediationFormat.TERRAFORM):
            plan = gen.generate(f, by_uid[f.resource.uid])
            rems[f.finding_id] = plan
            assert "provisioner" not in hcl2.loads(plan.code)

    html_out = HtmlReporter().render(result, remediations=rems)
    dash_out = DashboardReporter().render(result, remediations=rems)
    md_out = MarkdownReporter().render(result, remediations=rems)
    sarif_out = SarifReporter().render(result, remediations=rems)
    cypher_out = AttackGraphReporter().render_cypher(result)

    for doc in (html_out, dash_out, md_out, sarif_out, cypher_out):
        assert "123456789012" not in doc
        assert fake_key not in doc

    for web_doc in (html_out, dash_out, md_out.split("````hcl")[0]):
        assert "<script>alert(1)</script>" not in web_doc

    # Ensure MarkdownReporter uses >=4 backticks when plan code contains triple backticks
    assert "````hcl" in md_out
    assert "\\';" in cypher_out
    assert redact_sensitive_text("scan-cs7976730649") == "scan-cs7976730649"


def test_red_team_huge_account_1500_resources_stays_bounded_and_fast() -> None:
    """1,500 resources evaluate, score, and build bounded attack graphs quickly without errors."""
    resources: list[Resource] = []
    for i in range(500):
        resources.append(
            _make_res(
                "s3",
                "aws_s3_bucket",
                f"bucket-{i:04d}",
                f"bucket-{i:04d}",
                {
                    "bucket_name": f"bucket-{i:04d}",
                    "public_acl": (i % 50 == 0),
                    "policy_evaluated": True,
                    "policy_analysis": {"is_public": False},
                    "bucket_pab_evaluated": True,
                    "bucket_public_access_block": {
                        "BlockPublicAcls": True,
                        "BlockPublicPolicy": True,
                        "IgnorePublicAcls": True,
                        "RestrictPublicBuckets": True,
                    }
                    if i % 50 != 0
                    else None,
                    "account_public_access_block": None,
                    "encryption_evaluated": True,
                    "encryption_algorithm": "AES256",
                    "versioning_evaluated": True,
                    "versioning_status": "Enabled",
                    "enforces_tls": True,
                    "logging_evaluated": True,
                    "logging_enabled": True,
                },
            )
        )
        resources.append(
            _make_res(
                "ec2",
                "aws_security_group",
                f"sg-{i:04d}",
                f"sg-{i:04d}",
                {
                    "group_id": f"sg-{i:04d}",
                    "ip_permissions": [
                        {
                            "IpProtocol": "tcp",
                            "FromPort": 22 if i % 100 == 0 else 443,
                            "ToPort": 22 if i % 100 == 0 else 443,
                            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                        }
                    ],
                },
            )
        )
        resources.append(
            _make_res(
                "rds",
                "aws_db_instance",
                f"db-{i:04d}",
                f"db-{i:04d}",
                {
                    "db_instance_identifier": f"db-{i:04d}",
                    "engine": "postgres",
                    "port": 5432,
                    "publicly_accessible": (i % 250 == 0),
                    "storage_encrypted": True,
                    "backup_retention_period": 7,
                    "deletion_protection": True,
                    "vpc_security_group_ids": [f"sg-{i:04d}"],
                },
            )
        )

    t0 = time.perf_counter()
    checks = load_all_aws_checks(include_plugins=False)
    findings = evaluate_checks(resources, checks)
    engine = RiskEngine()
    scored = engine.score_findings(findings, resources)
    posture = engine.score_posture(scored, resources=resources)
    graph = AttackGraphBuilder().build(resources=resources, findings=scored)
    elapsed = time.perf_counter() - t0

    assert len(resources) == 1500
    assert 0.0 <= posture.overall <= 100.0
    assert graph.node_count >= 1500
    assert elapsed < 15.0, f"1,500-resource evaluation took too long: {elapsed:.2f}s"


def test_red_team_denied_permissions_across_all_m8_collectors_fail_loud() -> None:
    """AccessDenied on every M8 collector emits structured EvaluationIssue instead of crashing."""
    scope = ScanScope(regions=("us-east-1",), use_localstack=False, endpoint_url=None)
    sm = MagicMock()
    sm.scope = scope
    sm.get_account_id.return_value = "123456789012"
    sm.call.side_effect = lambda fn, *a, **kw: fn(*a, **kw)

    denied = botocore.exceptions.ClientError(
        {"Error": {"Code": "AccessDeniedException", "Message": "User is not authorized"}},
        "ListResources",
    )
    failing_client = MagicMock()
    failing_client.get_paginator.side_effect = denied
    for method in (
        "describe_db_instances",
        "list_functions",
        "list_secrets",
        "list_topics",
        "list_queues",
        "describe_load_balancers",
        "describe_repositories",
        "describe_configuration_recorders",
        "list_detectors",
    ):
        getattr(failing_client, method).side_effect = denied
    sm.client.return_value = failing_client

    for collector in (
        RDSCollector(sm),
        LambdaCollector(sm),
        SecretsManagerCollector(sm),
        SNSCollector(sm),
        SQSCollector(sm),
        ELBv2Collector(sm),
        ECRCollector(sm),
        ConfigCollector(sm),
        GuardDutyCollector(sm),
    ):
        collection = collector.collect(scope)
        assert collection.resources == ()
        assert len(collection.evaluation_issues) >= 1
        assert all(
            issue.reason == EvaluationReason.ACCESS_DENIED for issue in collection.evaluation_issues
        )


def test_red_team_odd_and_adversarial_s3_policies() -> None:
    """Verify edge-case IAM/S3 policy constructs never silently pass or crash."""
    # Single-dict Statement + NotIpAddress Allow -> HIGH confidence public
    not_ip = analyze_bucket_policy(
        {
            "Version": "2012-10-17",
            "Statement": {
                "Effect": "Allow",
                "Principal": "*",
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::bkt/*",
                "Condition": {"NotIpAddress": {"aws:SourceIp": ["10.0.0.0/8"]}},
            },
        }
    )
    assert not_ip.is_public is True

    # Mixed Principal list containing both account ARN and '*' -> public
    mixed_principal = analyze_bucket_policy(
        {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": ["arn:aws:iam::111122223333:root", "*"]},
                    "Action": "s3:GetObject",
                    "Resource": "*",
                }
            ]
        }
    )
    assert mixed_principal.is_public is True

    # Service wildcard Principal -> public
    svc_star = analyze_bucket_policy(
        {"Statement": [{"Effect": "Allow", "Principal": {"Service": "*"}, "Action": "s3:*"}]}
    )
    assert svc_star.is_public is True

    # Empty Condition {} -> public HIGH
    empty_cond = analyze_bucket_policy(
        {
            "Statement": [
                {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Condition": {}}
            ]
        }
    )
    assert empty_cond.is_public is True

    # Malformed root list JSON -> parse_error recorded safely
    root_list = analyze_bucket_policy('[{"Effect":"Allow"}]')
    assert root_list.is_public is False
    assert root_list.parse_error

    # NotPrincipal + Allow -> reduced-confidence warning check (flagged conservatively)
    not_principal = analyze_bucket_policy(
        {
            "Statement": [
                {
                    "Effect": "Allow",
                    "NotPrincipal": {"AWS": "arn:aws:iam::111122223333:root"},
                    "Action": "s3:GetObject",
                }
            ]
        }
    )
    assert not_principal.is_public is True
    assert not_principal.confidence.value in {"MEDIUM", "LOW", "HIGH"}
