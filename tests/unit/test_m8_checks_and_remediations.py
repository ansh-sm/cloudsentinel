"""Comprehensive tests for M8 18 new AWS checks, remediations, and IaC AST patches."""

from __future__ import annotations

from pathlib import Path

import hcl2

from cloudsentinel.checks.aws import load_all_aws_checks
from cloudsentinel.checks.registry import InMemoryEvaluationContext, evaluate_checks
from cloudsentinel.compliance import ComplianceEngine
from cloudsentinel.core.models import (
    Confidence,
    ExposureContext,
    ExposureLevel,
    ProviderType,
    RemediationFormat,
    Resource,
)
from cloudsentinel.iac.parser import TerraformRepoParser
from cloudsentinel.iac.patcher import IaCPatchGenerator
from cloudsentinel.remediation import TerraformRemediationGenerator
from cloudsentinel.scoring import RiskEngine


def _res(
    service: str,
    resource_type: str,
    native_id: str,
    attributes: dict[str, object],
    *,
    tags: dict[str, str] | None = None,
    region: str = "us-east-1",
) -> Resource:
    return Resource(
        uid=Resource.make_uid(
            provider=ProviderType.AWS,
            account_id="123456789012",
            region=region,
            service=service,
            native_id=native_id,
        ),
        provider=ProviderType.AWS,
        account_id="123456789012",
        region=region,
        service=service,
        resource_type=resource_type,
        native_id=native_id,
        name=native_id,
        tags=tags or {},
        attributes=attributes,
        context=ExposureContext(exposure=ExposureLevel.PUBLIC_INTERNET),
    )


def _checks_by_id() -> dict[str, object]:
    checks = load_all_aws_checks(include_plugins=False)
    return {c.metadata.id: c for c in checks}  # type: ignore[attr-defined]


def test_total_builtin_checks_is_50_and_all_have_terraform_templates() -> None:
    checks = load_all_aws_checks(include_plugins=False)
    ids = [c.metadata.id for c in checks]  # type: ignore[attr-defined]
    assert len(ids) == 50
    assert len(set(ids)) == 50

    gen = TerraformRemediationGenerator()
    for cid in ids:
        assert gen.supports(cid, RemediationFormat.TERRAFORM), f"Missing TF template for {cid}"
        assert gen.supports(cid, RemediationFormat.OPENTOFU), f"Missing OpenTofu for {cid}"


def test_s3_access_logging_vuln_compliant_fp_and_unevaluated() -> None:
    chk = _checks_by_id()["CS-AWS-S3-005"]
    ctx = InMemoryEvaluationContext(())

    vuln = _res(
        "s3",
        "aws_s3_bucket",
        "vuln-bucket",
        {"bucket_name": "vuln-bucket", "logging_evaluated": True, "logging_enabled": False},
    )
    fp = _res(
        "s3",
        "aws_s3_bucket",
        "logs-sink",
        {"bucket_name": "logs-sink", "logging_evaluated": True, "logging_enabled": False},
        tags={"Role": "log-delivery"},
    )
    compliant = _res(
        "s3",
        "aws_s3_bucket",
        "good-bucket",
        {"bucket_name": "good-bucket", "logging_evaluated": True, "logging_enabled": True},
    )
    unevaluated = _res(
        "s3",
        "aws_s3_bucket",
        "denied-bucket",
        {"bucket_name": "denied-bucket", "logging_evaluated": False, "logging_enabled": None},
    )

    f_vuln = chk.evaluate(vuln, ctx)  # type: ignore[attr-defined]
    assert f_vuln is not None and f_vuln.confidence == Confidence.HIGH
    f_fp = chk.evaluate(fp, ctx)  # type: ignore[attr-defined]
    assert f_fp is not None and f_fp.confidence == Confidence.LOW
    assert chk.evaluate(compliant, ctx) is None  # type: ignore[attr-defined]
    assert chk.evaluate(unevaluated, ctx) is None  # type: ignore[attr-defined]


def test_rds_checks_vuln_compliant_and_fp_cross_references() -> None:
    by_id = _checks_by_id()
    open_sg = _res(
        "ec2",
        "aws_security_group",
        "sg-open-db",
        {
            "group_id": "sg-open-db",
            "ip_permissions": [
                {
                    "IpProtocol": "tcp",
                    "FromPort": 5432,
                    "ToPort": 5432,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                }
            ],
        },
    )
    closed_sg = _res(
        "ec2",
        "aws_security_group",
        "sg-closed-db",
        {
            "group_id": "sg-closed-db",
            "ip_permissions": [
                {
                    "IpProtocol": "tcp",
                    "FromPort": 5432,
                    "ToPort": 5432,
                    "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
                }
            ],
        },
    )
    ctx = InMemoryEvaluationContext((open_sg, closed_sg))

    vuln_db = _res(
        "rds",
        "aws_db_instance",
        "prod-db-vuln",
        {
            "db_instance_identifier": "prod-db-vuln",
            "engine": "postgres",
            "port": 5432,
            "publicly_accessible": True,
            "storage_encrypted": False,
            "backup_retention_period": 0,
            "deletion_protection": False,
            "vpc_security_group_ids": ["sg-open-db"],
        },
    )
    fp_db = _res(
        "rds",
        "aws_db_instance",
        "sandbox-db",
        {
            "db_instance_identifier": "sandbox-db",
            "engine": "postgres",
            "port": 5432,
            "publicly_accessible": True,
            "storage_encrypted": False,
            "backup_retention_period": 0,
            "deletion_protection": False,
            "vpc_security_group_ids": ["sg-closed-db"],
        },
        tags={"Environment": "sandbox"},
    )
    good_db = _res(
        "rds",
        "aws_db_instance",
        "prod-db-ok",
        {
            "db_instance_identifier": "prod-db-ok",
            "engine": "postgres",
            "port": 5432,
            "publicly_accessible": False,
            "storage_encrypted": True,
            "backup_retention_period": 7,
            "deletion_protection": True,
            "vpc_security_group_ids": ["sg-closed-db"],
        },
    )

    for cid in ("CS-AWS-RDS-001", "CS-AWS-RDS-002", "CS-AWS-RDS-003", "CS-AWS-RDS-004"):
        chk = by_id[cid]
        fv = chk.evaluate(vuln_db, ctx)  # type: ignore[attr-defined]
        assert fv is not None and fv.confidence == Confidence.HIGH
        ffp = chk.evaluate(fp_db, ctx)  # type: ignore[attr-defined]
        assert ffp is not None and ffp.confidence in {Confidence.LOW, Confidence.MEDIUM}
        assert chk.evaluate(good_db, ctx) is None  # type: ignore[attr-defined]


def test_lambda_public_url_and_admin_role_checks() -> None:
    by_id = _checks_by_id()
    admin_role = _res(
        "iam",
        "aws_iam_role",
        "lambda-admin-role",
        {
            "role_name": "lambda-admin-role",
            "arn": "arn:aws:iam::123456789012:role/lambda-admin-role",
            "attached_policies": [
                {
                    "policy_name": "AdministratorAccess",
                    "arn": "arn:aws:iam::aws:policy/AdministratorAccess",
                }
            ],
            "inline_policies": [],
        },
    )
    least_role = _res(
        "iam",
        "aws_iam_role",
        "lambda-ok-role",
        {
            "role_name": "lambda-ok-role",
            "arn": "arn:aws:iam::123456789012:role/lambda-ok-role",
            "attached_policies": [],
            "inline_policies": [],
        },
    )
    ctx = InMemoryEvaluationContext((admin_role, least_role))

    vuln_fn = _res(
        "lambda",
        "aws_lambda_function",
        "api-handler",
        {
            "function_name": "api-handler",
            "role_arn": "arn:aws:iam::123456789012:role/lambda-admin-role",
            "url_evaluated": True,
            "function_url": "https://abc.lambda-url.us-east-1.on.aws/",
            "auth_type": "NONE",
        },
    )
    webhook_fn = _res(
        "lambda",
        "aws_lambda_function",
        "stripe-webhook",
        {
            "function_name": "stripe-webhook",
            "role_arn": "arn:aws:iam::123456789012:role/lambda-ok-role",
            "url_evaluated": True,
            "function_url": "https://wh.lambda-url.us-east-1.on.aws/",
            "auth_type": "NONE",
        },
        tags={"WebhookReceiver": "true"},
    )
    ok_fn = _res(
        "lambda",
        "aws_lambda_function",
        "internal-worker",
        {
            "function_name": "internal-worker",
            "role_arn": "arn:aws:iam::123456789012:role/lambda-ok-role",
            "url_evaluated": True,
            "function_url": "https://int.lambda-url.us-east-1.on.aws/",
            "auth_type": "AWS_IAM",
        },
    )

    f1 = by_id["CS-AWS-LAMBDA-001"].evaluate(vuln_fn, ctx)  # type: ignore[attr-defined]
    assert f1 is not None and f1.confidence == Confidence.HIGH
    f_wh = by_id["CS-AWS-LAMBDA-001"].evaluate(webhook_fn, ctx)  # type: ignore[attr-defined]
    assert f_wh is not None and f_wh.confidence == Confidence.MEDIUM
    assert by_id["CS-AWS-LAMBDA-001"].evaluate(ok_fn, ctx) is None  # type: ignore[attr-defined]

    f2 = by_id["CS-AWS-LAMBDA-002"].evaluate(vuln_fn, ctx)  # type: ignore[attr-defined]
    assert f2 is not None and f2.confidence == Confidence.HIGH
    assert by_id["CS-AWS-LAMBDA-002"].evaluate(ok_fn, ctx) is None  # type: ignore[attr-defined]


def test_secrets_sns_sqs_ecr_elb_nacl_ec2_config_guardduty_checks() -> None:
    by_id = _checks_by_id()
    open_sg = _res(
        "ec2",
        "aws_security_group",
        "sg-open",
        {
            "group_id": "sg-open",
            "ip_permissions": [
                {
                    "IpProtocol": "tcp",
                    "FromPort": 22,
                    "ToPort": 22,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                }
            ],
        },
    )
    http_sg = _res(
        "ec2",
        "aws_security_group",
        "sg-web",
        {
            "group_id": "sg-web",
            "ip_permissions": [
                {
                    "IpProtocol": "tcp",
                    "FromPort": 443,
                    "ToPort": 443,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                }
            ],
        },
    )

    resources = (
        open_sg,
        http_sg,
        _res(
            "secretsmanager",
            "aws_secretsmanager_secret",
            "sec-bad",
            {
                "secret_name": "sec-bad",
                "arn": "arn:aws:secretsmanager:us-east-1:123456789012:secret:sec-bad",
                "rotation_enabled": False,
            },
        ),
        _res(
            "secretsmanager",
            "aws_secretsmanager_secret",
            "sec-ok",
            {"secret_name": "sec-ok", "rotation_enabled": True},
        ),
        _res(
            "sns",
            "aws_sns_topic",
            "sns-bad",
            {
                "topic_name": "sns-bad",
                "topic_arn": "arn:aws:sns:us-east-1:123456789012:sns-bad",
                "policy_evaluated": True,
                "policy_analysis": {"is_public": True, "confidence": "HIGH"},
            },
        ),
        _res(
            "sns",
            "aws_sns_topic",
            "sns-ok",
            {
                "topic_name": "sns-ok",
                "policy_evaluated": True,
                "policy_analysis": {"is_public": False, "confidence": "HIGH"},
            },
        ),
        _res(
            "sqs",
            "aws_sqs_queue",
            "sqs-bad",
            {
                "queue_url": "https://sqs.us-east-1.amazonaws.com/123456789012/sqs-bad",
                "policy_evaluated": True,
                "policy_analysis": {"is_public": True, "confidence": "MEDIUM"},
            },
        ),
        _res(
            "ecr",
            "aws_ecr_repository",
            "ecr-bad",
            {
                "repository_name": "ecr-bad",
                "image_tag_mutability": "MUTABLE",
                "scan_on_push": False,
                "policy_evaluated": True,
                "policy_analysis": {"is_public": True, "confidence": "HIGH"},
            },
        ),
        _res(
            "ecr",
            "aws_ecr_repository",
            "ecr-ok",
            {
                "repository_name": "ecr-ok",
                "image_tag_mutability": "IMMUTABLE",
                "scan_on_push": True,
                "policy_evaluated": True,
                "policy_analysis": {"is_public": False, "confidence": "HIGH"},
            },
        ),
        _res(
            "elbv2",
            "aws_lb",
            "alb-bad",
            {
                "lb_name": "alb-bad",
                "arn": "arn:lb:bad",
                "lb_type": "application",
                "scheme": "internet-facing",
                "listeners_evaluated": True,
                "listeners": [
                    {"port": 80, "protocol": "HTTP", "has_https_redirect": False},
                    {"port": 443, "protocol": "HTTPS", "ssl_policy": "ELBSecurityPolicy-2016-08"},
                ],
            },
        ),
        _res(
            "elbv2",
            "aws_lb",
            "alb-ok",
            {
                "lb_name": "alb-ok",
                "arn": "arn:lb:ok",
                "lb_type": "application",
                "scheme": "internet-facing",
                "listeners_evaluated": True,
                "listeners": [
                    {"port": 80, "protocol": "HTTP", "has_https_redirect": True},
                    {
                        "port": 443,
                        "protocol": "HTTPS",
                        "ssl_policy": "ELBSecurityPolicy-TLS13-1-2-2021-06",
                    },
                ],
            },
        ),
        _res(
            "ec2",
            "aws_network_acl",
            "nacl-bad",
            {
                "network_acl_id": "acl-bad",
                "vpc_id": "vpc-1",
                "is_default": False,
                "subnet_associations": ["subnet-1"],
                "entries": [
                    {
                        "RuleNumber": 100,
                        "Protocol": "-1",
                        "RuleAction": "allow",
                        "Egress": False,
                        "CidrBlock": "0.0.0.0/0",
                    }
                ],
            },
        ),
        _res(
            "ec2",
            "aws_network_acl",
            "nacl-denied",
            {
                "network_acl_id": "acl-denied",
                "vpc_id": "vpc-1",
                "is_default": False,
                "subnet_associations": ["subnet-1"],
                "entries": [
                    {
                        "RuleNumber": 50,
                        "Protocol": "-1",
                        "RuleAction": "deny",
                        "Egress": False,
                        "CidrBlock": "0.0.0.0/0",
                    },
                    {
                        "RuleNumber": 100,
                        "Protocol": "-1",
                        "RuleAction": "allow",
                        "Egress": False,
                        "CidrBlock": "0.0.0.0/0",
                    },
                ],
            },
        ),
        _res(
            "ec2",
            "aws_ec2_instance",
            "i-pub-bad",
            {
                "instance_id": "i-pub-bad",
                "state": "running",
                "public_ip": "198.51.100.5",
                "security_group_ids": ["sg-open"],
                "http_tokens": "required",
            },
        ),
        _res(
            "ec2",
            "aws_ec2_instance",
            "i-web-ok",
            {
                "instance_id": "i-web-ok",
                "state": "running",
                "public_ip": "198.51.100.6",
                "security_group_ids": ["sg-web"],
                "http_tokens": "required",
            },
        ),
        _res(
            "config",
            "aws_config_configuration_recorder",
            "no-config-recorder",
            {"recorder_count": 0, "recording": False, "status_evaluated": True},
        ),
        _res(
            "guardduty",
            "aws_guardduty_detector",
            "no-guardduty-detector",
            {"detector_count": 0, "enabled": False},
        ),
    )

    m8_checks = [
        by_id[k]
        for k in (
            "CS-AWS-SECRETS-001",
            "CS-AWS-SNS-001",
            "CS-AWS-SQS-001",
            "CS-AWS-ECR-001",
            "CS-AWS-ECR-002",
            "CS-AWS-ELB-001",
            "CS-AWS-ELB-002",
            "CS-AWS-VPC-001",
            "CS-AWS-EC2-004",
            "CS-AWS-CONFIG-001",
            "CS-AWS-GUARDDUTY-001",
        )
    ]
    findings = evaluate_checks(resources, m8_checks)
    hit_pairs = {(f.check_id, f.resource.native_id) for f in findings}
    expected_hits = {
        ("CS-AWS-SECRETS-001", "sec-bad"),
        ("CS-AWS-SNS-001", "sns-bad"),
        ("CS-AWS-SQS-001", "sqs-bad"),
        ("CS-AWS-ECR-001", "ecr-bad"),
        ("CS-AWS-ECR-002", "ecr-bad"),
        ("CS-AWS-ELB-001", "alb-bad"),
        ("CS-AWS-ELB-002", "alb-bad"),
        ("CS-AWS-VPC-001", "nacl-bad"),
        ("CS-AWS-EC2-004", "i-pub-bad"),
        ("CS-AWS-CONFIG-001", "no-config-recorder"),
        ("CS-AWS-GUARDDUTY-001", "no-guardduty-detector"),
    }
    assert hit_pairs == expected_hits
    sqs_hit = next(f for f in findings if f.check_id == "CS-AWS-SQS-001")
    assert sqs_hit.confidence == Confidence.MEDIUM

    engine = RiskEngine()
    scored = engine.score_findings(findings, resources)
    posture = engine.score_posture(scored, resources=resources)
    assert 0.0 <= posture.overall <= 100.0
    assert len(posture.top_fixes) == 3
    gen = TerraformRemediationGenerator()
    by_uid = {r.uid: r for r in resources}
    for f in findings:
        plan = gen.generate(f, by_uid[f.resource.uid])
        assert plan.blast_radius and plan.rollback_hint
        hcl2.loads(plan.code)

    comp = ComplianceEngine().evaluate(
        checks=m8_checks,
        findings=findings,
        resources=resources,
        evaluation_issues=(),
    )
    assert comp.frameworks


def test_m8_iac_ast_patching_and_remediation_hcl_parse(tmp_path: Path) -> None:
    tf_file = tmp_path / "infra.tf"
    tf_file.write_text(
        "\n".join(
            [
                'resource "aws_db_instance" "db" {',
                '  identifier              = "app-db"',
                "  publicly_accessible     = true",
                "  backup_retention_period = 0",
                "  deletion_protection     = false",
                "}",
                "",
                'resource "aws_ecr_repository" "repo" {',
                '  name                 = "app-repo"',
                '  image_tag_mutability = "MUTABLE"',
                "}",
                "",
                'resource "aws_lambda_function" "fn" {',
                '  function_name = "api-fn"',
                "}",
                "",
                'resource "aws_lambda_function_url" "fn_url" {',
                "  function_name      = aws_lambda_function.fn.function_name",
                '  authorization_type = "NONE"',
                "}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    index = TerraformRepoParser().parse_repo(tmp_path)
    by_id = _checks_by_id()
    db_res = _res(
        "rds",
        "aws_db_instance",
        "app-db",
        {
            "db_instance_identifier": "app-db",
            "publicly_accessible": True,
            "backup_retention_period": 0,
            "deletion_protection": False,
        },
    )
    ecr_res = _res(
        "ecr",
        "aws_ecr_repository",
        "app-repo",
        {"repository_name": "app-repo", "image_tag_mutability": "MUTABLE", "scan_on_push": False},
    )
    fn_res = _res(
        "lambda",
        "aws_lambda_function",
        "api-fn",
        {
            "function_name": "api-fn",
            "url_evaluated": True,
            "function_url": "https://x.lambda-url.us-east-1.on.aws/",
            "auth_type": "NONE",
        },
    )
    patcher = IaCPatchGenerator()
    for cid, r in (
        ("CS-AWS-RDS-001", db_res),
        ("CS-AWS-RDS-003", db_res),
        ("CS-AWS-RDS-004", db_res),
        ("CS-AWS-ECR-001", ecr_res),
        ("CS-AWS-LAMBDA-001", fn_res),
    ):
        f = by_id[cid].evaluate(r, InMemoryEvaluationContext(()))  # type: ignore[attr-defined]
        assert f is not None
        res_patch = patcher.patch_finding(index, f, r)
        assert res_patch is not None
        assert res_patch.source_location.unified_diff
        hcl2.loads(res_patch.patched_code)

    # Standalone template checks produce valid HCL with non-empty blast radius & rollback
    gen = TerraformRemediationGenerator()
    for cid, r in (
        ("CS-AWS-RDS-001", db_res),
        (
            "CS-AWS-RDS-002",
            _res(
                "rds",
                "aws_db_instance",
                "app-db-mysql",
                {
                    "db_instance_identifier": "app-db-mysql",
                    "engine": "mysql",
                    "storage_encrypted": False,
                },
            ),
        ),
        ("CS-AWS-RDS-003", db_res),
        ("CS-AWS-RDS-004", db_res),
        ("CS-AWS-ECR-001", ecr_res),
        ("CS-AWS-LAMBDA-001", fn_res),
        (
            "CS-AWS-S3-005",
            _res(
                "s3",
                "aws_s3_bucket",
                "log-bucket",
                {"bucket_name": "log-bucket", "logging_evaluated": True, "logging_enabled": False},
            ),
        ),
    ):
        f = by_id[cid].evaluate(r, InMemoryEvaluationContext(()))  # type: ignore[attr-defined]
        assert f is not None
        plan = gen.generate(f, r)
        assert plan.blast_radius and plan.rollback_hint
        hcl2.loads(plan.code)
