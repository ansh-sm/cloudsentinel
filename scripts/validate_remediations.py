"""Render all 41 CloudSentinel built-in AWS Terraform remediation templates for CI validation."""

from __future__ import annotations

import sys
from pathlib import Path

from cloudsentinel.checks.aws import (
    EBSEncryptionCheck,
    IAMAccessKeyAgeCheck,
    IAMConsoleUserMFACheck,
    IAMPrivilegeEscalationCheck,
    IAMUnusedPrivilegeCheck,
    IAMWildcardAdminPolicyCheck,
    S3PublicAccessCheck,
    SecurityGroupOpenSensitivePortsCheck,
    load_all_aws_checks,
)
from cloudsentinel.checks.registry import InMemoryEvaluationContext
from cloudsentinel.core.models import ExposureContext, ExposureLevel, ProviderType, Resource
from cloudsentinel.remediation import TerraformRemediationGenerator


def _res(
    service: str, resource_type: str, native_id: str, attributes: dict[str, object]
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
        name=native_id,
        attributes=attributes,
        context=ExposureContext(exposure=ExposureLevel.PUBLIC_INTERNET),
    )


def main() -> int:
    out_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(".tmp-tf-validate")
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "providers.tf").write_text(
        'terraform {\n  required_version = ">= 1.5.0"\n\n  required_providers {\n'
        '    aws = {\n      source  = "hashicorp/aws"\n      version = "~> 5.70"\n'
        '    }\n  }\n}\n\nprovider "aws" {\n  region = "us-east-1"\n}\n',
        encoding="utf-8",
    )

    by_id = {c.metadata.id: c for c in load_all_aws_checks()}  # type: ignore[attr-defined]
    gen = TerraformRemediationGenerator()

    cases = [
        (
            S3PublicAccessCheck(),
            _res(
                "s3",
                "aws_s3_bucket",
                "demo-public-bucket",
                {
                    "bucket_name": "demo-public-bucket",
                    "public_acl": True,
                    "policy_evaluated": True,
                    "policy_analysis": {"is_public": True, "confidence": "HIGH", "reason": "Star"},
                    "bucket_pab_evaluated": True,
                    "bucket_public_access_block": {"BlockPublicAcls": False},
                    "account_public_access_block": None,
                    "website_enabled": False,
                },
            ),
        ),
        (
            by_id["CS-AWS-S3-002"],
            _res(
                "s3",
                "aws_s3_bucket",
                "demo-unencrypted-bucket",
                {
                    "bucket_name": "demo-unencrypted-bucket",
                    "encryption_evaluated": True,
                    "encryption_algorithm": None,
                    "website_enabled": False,
                },
            ),
        ),
        (
            by_id["CS-AWS-S3-003"],
            _res(
                "s3",
                "aws_s3_bucket",
                "demo-unversioned-bucket",
                {
                    "bucket_name": "demo-unversioned-bucket",
                    "versioning_evaluated": True,
                    "versioning_status": "Disabled",
                },
            ),
        ),
        (
            by_id["CS-AWS-S3-004"],
            _res(
                "s3",
                "aws_s3_bucket",
                "demo-notls-bucket",
                {
                    "bucket_name": "demo-notls-bucket",
                    "policy_evaluated": True,
                    "enforces_tls": False,
                    "oac_restricted": False,
                    "website_enabled": False,
                },
            ),
        ),
        (
            IAMConsoleUserMFACheck(),
            _res(
                "iam",
                "aws_iam_user",
                "demo-alice",
                {"user_name": "demo-alice", "has_console_access": True, "mfa_enabled": False},
            ),
        ),
        (
            by_id["CS-AWS-IAM-002"],
            _res(
                "iam",
                "aws_iam_account",
                "root-mfa-account",
                {
                    "account_summary_evaluated": True,
                    "account_mfa_enabled": False,
                    "use_localstack": False,
                },
            ),
        ),
        (
            by_id["CS-AWS-IAM-003"],
            _res(
                "iam",
                "aws_iam_account",
                "root-keys-account",
                {"account_summary_evaluated": True, "account_access_keys_present": 1},
            ),
        ),
        (
            IAMAccessKeyAgeCheck(),
            _res(
                "iam",
                "aws_iam_user",
                "demo-stale-key-user",
                {
                    "user_name": "demo-stale-key-user",
                    "has_console_access": True,
                    "access_keys_evaluated": True,
                    "access_keys": [
                        {
                            "access_key_id_masked": "****ABCD",
                            "status": "Active",
                            "age_days": 140,
                        }
                    ],
                },
            ),
        ),
        (
            IAMWildcardAdminPolicyCheck(),
            _res(
                "iam",
                "aws_iam_policy",
                "demo-wildcard-policy",
                {
                    "policy_name": "demo-wildcard-policy",
                    "attachment_count": 1,
                    "policy_evaluated": True,
                    "document": {
                        "Version": "2012-10-17",
                        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
                    },
                },
            ),
        ),
        (
            SecurityGroupOpenSensitivePortsCheck(),
            _res(
                "ec2",
                "aws_security_group",
                "sg-0123456789abcdef0",
                {
                    "group_id": "sg-0123456789abcdef0",
                    "group_name": "demo-open-sg",
                    "ip_permissions": [
                        {
                            "IpProtocol": "tcp",
                            "FromPort": 22,
                            "ToPort": 22,
                            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                        }
                    ],
                },
            ),
        ),
        (
            by_id["CS-AWS-EC2-002"],
            _res(
                "ec2",
                "aws_ec2_instance",
                "i-0123456789abcdef0",
                {
                    "instance_id": "i-0123456789abcdef0",
                    "state": "running",
                    "http_tokens": "optional",
                    "http_endpoint": "enabled",
                },
            ),
        ),
        (
            by_id["CS-AWS-EC2-003"],
            _res(
                "ec2",
                "aws_vpc",
                "vpc-0123456789abcdef0",
                {
                    "vpc_id": "vpc-0123456789abcdef0",
                    "flow_logs_evaluated": True,
                    "flow_logs_enabled": False,
                    "is_default": False,
                    "attached_enis": 2,
                },
            ),
        ),
        (
            EBSEncryptionCheck(),
            _res(
                "ebs",
                "aws_ebs_volume",
                "vol-0123456789abcdef0",
                {"encrypted": False, "availability_zone": "us-east-1a", "size_gib": 10},
            ),
        ),
        (
            EBSEncryptionCheck(),
            _res(
                "ebs",
                "aws_ebs_snapshot",
                "snap-0123456789abcdef0",
                {"encrypted": False, "description": "demo"},
            ),
        ),
        (
            by_id["CS-AWS-KMS-001"],
            _res(
                "kms",
                "aws_kms_key",
                "00000000-0000-0000-0000-000000000001",
                {
                    "key_id": "00000000-0000-0000-0000-000000000001",
                    "key_manager": "CUSTOMER",
                    "key_state": "Enabled",
                    "key_spec": "SYMMETRIC_DEFAULT",
                    "rotation_evaluated": True,
                    "key_rotation_enabled": False,
                },
            ),
        ),
        (
            by_id["CS-AWS-CLOUDTRAIL-001"],
            _res(
                "cloudtrail",
                "aws_cloudtrail",
                "no-trail-configured",
                {
                    "trail_name": "cloudtrail-us-east-1",
                    "trail_count": 0,
                    "is_logging": False,
                    "is_multi_region_trail": False,
                    "log_file_validation_enabled": False,
                    "status_evaluated": True,
                },
            ),
        ),
        (
            IAMPrivilegeEscalationCheck(),
            _res(
                "iam",
                "aws_iam_user",
                "demo-privesc-user",
                {
                    "user_name": "demo-privesc-user",
                    "attached_policies": [
                        {
                            "policy_name": "passrole-ec2",
                            "document": {
                                "Version": "2012-10-17",
                                "Statement": [
                                    {
                                        "Effect": "Allow",
                                        "Action": ["iam:PassRole", "ec2:RunInstances"],
                                        "Resource": "*",
                                    }
                                ],
                            },
                        }
                    ],
                },
            ),
        ),
        (
            IAMUnusedPrivilegeCheck(),
            _res(
                "iam",
                "aws_iam_role",
                "demo-dormant-role",
                {
                    "role_name": "demo-dormant-role",
                    "create_date": "2020-01-01T00:00:00+00:00",
                    "role_last_used_date": None,
                    "inline_policies": [
                        {
                            "policy_name": "old-s3-admin",
                            "document": {
                                "Version": "2012-10-17",
                                "Statement": [
                                    {"Effect": "Allow", "Action": "s3:*", "Resource": "*"}
                                ],
                            },
                        }
                    ],
                },
            ),
        ),
        (
            by_id["CS-AWS-S3-005"],
            _res(
                "s3",
                "aws_s3_bucket",
                "demo-nolog-bucket",
                {
                    "bucket_name": "demo-nolog-bucket",
                    "logging_evaluated": True,
                    "logging_enabled": False,
                    "website_enabled": False,
                },
            ),
        ),
        (
            by_id["CS-AWS-RDS-001"],
            _res(
                "rds",
                "aws_db_instance",
                "demo-pub-rds",
                {
                    "db_instance_identifier": "demo-pub-rds",
                    "engine": "postgres",
                    "port": 5432,
                    "publicly_accessible": True,
                    "vpc_security_group_ids": [],
                },
            ),
        ),
        (
            by_id["CS-AWS-RDS-002"],
            _res(
                "rds",
                "aws_db_instance",
                "demo-unenc-rds",
                {
                    "db_instance_identifier": "demo-unenc-rds",
                    "engine": "mysql",
                    "storage_encrypted": False,
                },
            ),
        ),
        (
            by_id["CS-AWS-RDS-003"],
            _res(
                "rds",
                "aws_db_instance",
                "demo-nobak-rds",
                {
                    "db_instance_identifier": "demo-nobak-rds",
                    "engine": "postgres",
                    "backup_retention_period": 0,
                },
            ),
        ),
        (
            by_id["CS-AWS-RDS-004"],
            _res(
                "rds",
                "aws_db_instance",
                "demo-nodel-rds",
                {
                    "db_instance_identifier": "demo-nodel-rds",
                    "engine": "postgres",
                    "deletion_protection": False,
                },
            ),
        ),
        (
            by_id["CS-AWS-LAMBDA-001"],
            _res(
                "lambda",
                "aws_lambda_function",
                "demo-public-lambda",
                {
                    "function_name": "demo-public-lambda",
                    "url_evaluated": True,
                    "function_url": "https://demo.lambda-url.us-east-1.on.aws/",
                    "auth_type": "NONE",
                    "role_arn": "arn:aws:iam::123456789012:role/demo-lambda-role",
                },
            ),
        ),
        (
            by_id["CS-AWS-LAMBDA-002"],
            _res(
                "lambda",
                "aws_lambda_function",
                "demo-admin-lambda",
                {
                    "function_name": "demo-admin-lambda",
                    "role_arn": "arn:aws:iam::123456789012:role/demo-admin-lambda-role",
                },
            ),
        ),
        (
            by_id["CS-AWS-SECRETS-001"],
            _res(
                "secretsmanager",
                "aws_secretsmanager_secret",
                "arn:aws:secretsmanager:us-east-1:123456789012:secret:demo-sec",
                {
                    "secret_name": "demo-sec",
                    "arn": "arn:aws:secretsmanager:us-east-1:123456789012:secret:demo-sec",
                    "rotation_enabled": False,
                },
            ),
        ),
        (
            by_id["CS-AWS-SNS-001"],
            _res(
                "sns",
                "aws_sns_topic",
                "arn:aws:sns:us-east-1:123456789012:demo-topic",
                {
                    "topic_name": "demo-topic",
                    "topic_arn": "arn:aws:sns:us-east-1:123456789012:demo-topic",
                    "policy_evaluated": True,
                    "policy_analysis": {"is_public": True, "confidence": "HIGH", "reason": "*"},
                },
            ),
        ),
        (
            by_id["CS-AWS-SQS-001"],
            _res(
                "sqs",
                "aws_sqs_queue",
                "https://sqs.us-east-1.amazonaws.com/123456789012/demo-queue",
                {
                    "queue_url": "https://sqs.us-east-1.amazonaws.com/123456789012/demo-queue",
                    "queue_arn": "arn:aws:sqs:us-east-1:123456789012:demo-queue",
                    "policy_evaluated": True,
                    "policy_analysis": {"is_public": True, "confidence": "HIGH", "reason": "*"},
                },
            ),
        ),
        (
            by_id["CS-AWS-ELB-001"],
            _res(
                "elbv2",
                "aws_lb",
                "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/demo-alb/1",
                {
                    "arn": (
                        "arn:aws:elasticloadbalancing:us-east-1:123456789012:"
                        "loadbalancer/app/demo-alb/1"
                    ),
                    "lb_name": "demo-alb",
                    "lb_type": "application",
                    "scheme": "internet-facing",
                    "listeners_evaluated": True,
                    "listeners": [{"port": 80, "protocol": "HTTP", "has_https_redirect": False}],
                },
            ),
        ),
        (
            by_id["CS-AWS-ELB-002"],
            _res(
                "elbv2",
                "aws_lb",
                (
                    "arn:aws:elasticloadbalancing:us-east-1:123456789012:"
                    "loadbalancer/app/demo-tls-alb/2"
                ),
                {
                    "arn": (
                        "arn:aws:elasticloadbalancing:us-east-1:123456789012:"
                        "loadbalancer/app/demo-tls-alb/2"
                    ),
                    "lb_name": "demo-tls-alb",
                    "lb_type": "application",
                    "scheme": "internet-facing",
                    "listeners_evaluated": True,
                    "listeners": [
                        {
                            "port": 443,
                            "protocol": "HTTPS",
                            "ssl_policy": "ELBSecurityPolicy-2016-08",
                        }
                    ],
                },
            ),
        ),
        (
            by_id["CS-AWS-ECR-001"],
            _res(
                "ecr",
                "aws_ecr_repository",
                "demo-mutable-repo",
                {
                    "repository_name": "demo-mutable-repo",
                    "image_tag_mutability": "MUTABLE",
                    "scan_on_push": False,
                },
            ),
        ),
        (
            by_id["CS-AWS-ECR-002"],
            _res(
                "ecr",
                "aws_ecr_repository",
                "demo-public-ecr",
                {
                    "repository_name": "demo-public-ecr",
                    "policy_evaluated": True,
                    "policy_analysis": {"is_public": True, "confidence": "HIGH", "reason": "*"},
                },
            ),
        ),
        (
            by_id["CS-AWS-VPC-001"],
            _res(
                "ec2",
                "aws_network_acl",
                "acl-0123456789abcdef0",
                {
                    "network_acl_id": "acl-0123456789abcdef0",
                    "vpc_id": "vpc-0123456789abcdef0",
                    "is_default": False,
                    "subnet_associations": ["subnet-1"],
                    "entries": [
                        {
                            "RuleNumber": 100,
                            "Protocol": "6",
                            "RuleAction": "allow",
                            "Egress": False,
                            "CidrBlock": "0.0.0.0/0",
                            "PortRange": {"From": 22, "To": 22},
                        }
                    ],
                },
            ),
        ),
        (
            by_id["CS-AWS-EC2-004"],
            _res(
                "ec2",
                "aws_ec2_instance",
                "i-0123456789abcdef1",
                {
                    "instance_id": "i-0123456789abcdef1",
                    "state": "running",
                    "public_ip": "198.51.100.10",
                    "security_group_ids": ["sg-0123456789abcdef0"],
                },
            ),
        ),
        (
            by_id["CS-AWS-CONFIG-001"],
            _res(
                "config",
                "aws_config_configuration_recorder",
                "no-config-recorder",
                {"recorder_count": 0, "recording": False, "status_evaluated": True},
            ),
        ),
        (
            by_id["CS-AWS-GUARDDUTY-001"],
            _res(
                "guardduty",
                "aws_guardduty_detector",
                "no-guardduty-detector",
                {"detector_count": 0, "enabled": False},
            ),
        ),
        (
            by_id["CS-AWS-DYNAMODB-001"],
            _res(
                "dynamodb",
                "aws_dynamodb_table",
                "demo-ddb-no-pitr",
                {
                    "table_name": "demo-ddb-no-pitr",
                    "table_status": "ACTIVE",
                    "pitr_evaluated": True,
                    "pitr_status": "DISABLED",
                },
            ),
        ),
        (
            by_id["CS-AWS-DYNAMODB-002"],
            _res(
                "dynamodb",
                "aws_dynamodb_table",
                "demo-ddb-default-sse",
                {
                    "table_name": "demo-ddb-default-sse",
                    "table_status": "ACTIVE",
                    "sse_evaluated": True,
                    "sse_type": "DEFAULT",
                    "sse_kms_master_key_arn": None,
                },
            ),
        ),
        (
            by_id["CS-AWS-CLOUDFRONT-001"],
            _res(
                "cloudfront",
                "aws_cloudfront_distribution",
                "E123456HTTP",
                {
                    "distribution_id": "E123456HTTP",
                    "enabled": True,
                    "allows_http": True,
                    "weak_tls": False,
                },
            ),
        ),
        (
            by_id["CS-AWS-CLOUDFRONT-002"],
            _res(
                "cloudfront",
                "aws_cloudfront_distribution",
                "E123456TLS",
                {
                    "distribution_id": "E123456TLS",
                    "enabled": True,
                    "allows_http": False,
                    "weak_tls": True,
                    "cloudfront_default_certificate": False,
                },
            ),
        ),
        (
            by_id["CS-AWS-LOGS-001"],
            _res(
                "logs",
                "aws_cloudwatch_log_group",
                "/aws/demo/unbounded-logs",
                {
                    "log_group_name": "/aws/demo/unbounded-logs",
                    "retention_in_days": None,
                    "kms_key_id": "arn:aws:kms:us-east-1:123456789012:key/1",
                },
            ),
        ),
        (
            by_id["CS-AWS-LOGS-002"],
            _res(
                "logs",
                "aws_cloudwatch_log_group",
                "/aws/demo/unencrypted-logs",
                {
                    "log_group_name": "/aws/demo/unencrypted-logs",
                    "retention_in_days": 365,
                    "kms_key_id": None,
                },
            ),
        ),
        (
            by_id["CS-AWS-ECS-001"],
            _res(
                "ecs",
                "aws_ecs_task_definition",
                "demo-priv-task:1",
                {
                    "task_definition_arn": (
                        "arn:aws:ecs:us-east-1:123456789012:task-definition/demo-priv-task:1"
                    ),
                    "family": "demo-priv-task",
                    "revision": 1,
                    "container_names": ["api"],
                    "has_privileged_container": True,
                    "has_plaintext_secrets": False,
                },
            ),
        ),
        (
            by_id["CS-AWS-ECS-002"],
            _res(
                "ecs",
                "aws_ecs_task_definition",
                "demo-secret-task:1",
                {
                    "task_definition_arn": (
                        "arn:aws:ecs:us-east-1:123456789012:task-definition/demo-secret-task:1"
                    ),
                    "family": "demo-secret-task",
                    "revision": 1,
                    "container_names": ["worker"],
                    "has_privileged_container": False,
                    "has_plaintext_secrets": True,
                },
            ),
        ),
        (
            by_id["CS-AWS-EKS-001"],
            _res(
                "eks",
                "aws_eks_cluster",
                "demo-public-eks",
                {
                    "cluster_name": "demo-public-eks",
                    "endpoint_public_access": True,
                    "open_public_access": True,
                    "audit_and_auth_logging_enabled": True,
                },
            ),
        ),
        (
            by_id["CS-AWS-EKS-002"],
            _res(
                "eks",
                "aws_eks_cluster",
                "demo-unlogged-eks",
                {
                    "cluster_name": "demo-unlogged-eks",
                    "endpoint_public_access": False,
                    "open_public_access": False,
                    "audit_and_auth_logging_enabled": False,
                },
            ),
        ),
        (
            by_id["CS-AWS-APIGW-001"],
            _res(
                "apigateway",
                "aws_api_gateway_stage",
                "abc123/prod",
                {
                    "api_id": "abc123",
                    "api_name": "demo-api",
                    "stage_name": "prod",
                    "is_public": True,
                    "has_waf": False,
                    "access_logging_enabled": False,
                },
            ),
        ),
        (
            by_id["CS-AWS-WAF-001"],
            _res(
                "wafv2",
                "aws_wafv2_web_acl",
                "waf-123",
                {
                    "web_acl_id": "waf-123",
                    "web_acl_name": "demo-waf",
                    "rules_count": 0,
                    "has_associations": False,
                },
            ),
        ),
        (
            by_id["CS-AWS-ROUTE53-001"],
            _res(
                "route53",
                "aws_route53_record",
                "Z123/app.example.com/CNAME",
                {
                    "zone_id": "Z123",
                    "record_name": "app.example.com",
                    "potential_dangling_target": True,
                },
            ),
        ),
        (
            by_id["CS-AWS-SSM-001"],
            _res(
                "ssm",
                "aws_ssm_parameter",
                "/prod/db/password",
                {
                    "parameter_name": "/prod/db/password",
                    "parameter_type": "String",
                    "plaintext_secret_string": True,
                },
            ),
        ),
        (
            by_id["CS-AWS-ORG-001"],
            _res(
                "organizations",
                "aws_organizations_scp_posture",
                "org-scp-posture",
                {
                    "scp_evaluated": True,
                    "has_unconditional_deny_guardrails": False,
                },
            ),
        ),
    ]

    lambda_admin_role = _res(
        "iam",
        "aws_iam_role",
        "demo-admin-lambda-role",
        {
            "role_name": "demo-admin-lambda-role",
            "arn": "arn:aws:iam::123456789012:role/demo-admin-lambda-role",
            "attached_policies": [
                {
                    "policy_name": "AdministratorAccess",
                    "arn": "arn:aws:iam::aws:policy/AdministratorAccess",
                }
            ],
            "inline_policies": [],
        },
    )
    open_sg = _res(
        "ec2",
        "aws_security_group",
        "sg-0123456789abcdef0",
        {
            "group_id": "sg-0123456789abcdef0",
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
    ctx_with_refs = InMemoryEvaluationContext((lambda_admin_role, open_sg))

    for idx, (check, res) in enumerate(cases):
        finding = check.evaluate(res, ctx_with_refs)  # type: ignore[attr-defined]
        if finding is None:
            raise RuntimeError(f"Expected finding for {res.native_id}")
        plan = gen.generate(finding, res)
        (out_dir / f"fix_{idx}.tf").write_text(plan.code, encoding="utf-8")

    print(f"Rendered {len(cases)} Terraform remediation files into {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
