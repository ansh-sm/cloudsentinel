"""Unit tests for offline `terraform show -json` shift-left plan collector and scan runner."""

from __future__ import annotations

import json
from pathlib import Path

from cloudsentinel.core.models import EvaluationReason
from cloudsentinel.providers.tfplan import TerraformPlanCollector
from cloudsentinel.scan_runner import run_tfplan_scan


def _write_json(path: Path, data: object) -> Path:
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return path


def test_tfplan_vulnerable_vs_hardened_and_after_unknown(tmp_path: Path) -> None:
    vuln_plan = _write_json(
        tmp_path / "vuln-plan.json",
        {
            "format_version": "1.2",
            "variables": {"aws_region": {"value": "us-east-1"}},
            "resource_changes": [
                {
                    "address": "aws_ebs_volume.unk",
                    "change": {"actions": ["create"], "after_unknown": {"encrypted": True}},
                },
                {
                    "address": "aws_s3_bucket.deleted_old",
                    "change": {"actions": ["delete"]},
                },
            ],
            "planned_values": {
                "root_module": {
                    "resources": [
                        {
                            "address": "aws_s3_bucket.public_data",
                            "type": "aws_s3_bucket",
                            "name": "public_data",
                            "values": {
                                "bucket": "tfplan-vuln-public-bucket",
                                "acl": "public-read",
                                "tags": {"Sensitivity": "Restricted"},
                            },
                        },
                        {
                            "address": "aws_s3_bucket.deleted_old",
                            "type": "aws_s3_bucket",
                            "name": "deleted_old",
                            "values": {"bucket": "old-bucket", "acl": "public-read"},
                        },
                        {
                            "address": "aws_security_group.ssh_world",
                            "type": "aws_security_group",
                            "name": "ssh_world",
                            "values": {
                                "id": "sg-plan-1",
                                "name": "plan-open-ssh",
                                "ingress": [
                                    {
                                        "from_port": 22,
                                        "to_port": 22,
                                        "protocol": "tcp",
                                        "cidr_blocks": ["0.0.0.0/0"],
                                    }
                                ],
                            },
                        },
                        {
                            "address": "aws_instance.web",
                            "type": "aws_instance",
                            "name": "web",
                            "values": {
                                "associate_public_ip_address": True,
                                "vpc_security_group_ids": ["sg-plan-1"],
                                "metadata_options": [
                                    {"http_endpoint": "enabled", "http_tokens": "optional"}
                                ],
                                "tags": {"Name": "plan-web"},
                            },
                        },
                        {
                            "address": "aws_ebs_volume.unk",
                            "type": "aws_ebs_volume",
                            "name": "unk",
                            "values": {"size": 20},
                        },
                    ],
                    "child_modules": [
                        {
                            "address": "module.db",
                            "resources": [
                                {
                                    "address": "module.db.aws_db_instance.main",
                                    "type": "aws_db_instance",
                                    "name": "main",
                                    "values": {
                                        "identifier": "plan-db",
                                        "engine": "postgres",
                                        "publicly_accessible": True,
                                        "storage_encrypted": False,
                                        "backup_retention_period": 0,
                                        "deletion_protection": False,
                                    },
                                }
                            ],
                        }
                    ],
                }
            },
        },
    )

    result, _ = run_tfplan_scan(vuln_plan)
    found_checks = {f.check_id for f in result.findings}
    assert {"CS-AWS-S3-001", "CS-AWS-EC2-001", "CS-AWS-EC2-002", "CS-AWS-RDS-001"} <= found_checks
    # Deleted bucket must not be scanned
    assert not any(f.resource.name == "old-bucket" for f in result.findings)
    # Unknown attribute known after apply must lower coverage and emit EvaluationIssue
    assert result.evaluation_issues
    assert result.score.unevaluated_resources == 1
    assert result.score.coverage_pct < 100.0
    assert result.score.overall < 70.0

    # Hardened compliant plan -> 100% coverage & 0 findings (for evaluated services)
    hard_plan = _write_json(
        tmp_path / "hard-plan.json",
        {
            "format_version": "1.2",
            "planned_values": {
                "root_module": {
                    "resources": [
                        {
                            "address": "aws_s3_bucket.safe",
                            "type": "aws_s3_bucket",
                            "name": "safe",
                            "values": {"bucket": "tfplan-safe-bucket"},
                        },
                        {
                            "address": "aws_s3_bucket_public_access_block.safe",
                            "type": "aws_s3_bucket_public_access_block",
                            "name": "safe",
                            "values": {
                                "bucket": "tfplan-safe-bucket",
                                "block_public_acls": True,
                                "block_public_policy": True,
                                "ignore_public_acls": True,
                                "restrict_public_buckets": True,
                            },
                        },
                        {
                            "address": "aws_s3_bucket_server_side_encryption_configuration.safe",
                            "type": "aws_s3_bucket_server_side_encryption_configuration",
                            "name": "safe",
                            "values": {
                                "bucket": "tfplan-safe-bucket",
                                "rule": [
                                    {
                                        "apply_server_side_encryption_by_default": {
                                            "sse_algorithm": "aws:kms"
                                        }
                                    }
                                ],
                            },
                        },
                        {
                            "address": "aws_s3_bucket_versioning.safe",
                            "type": "aws_s3_bucket_versioning",
                            "name": "safe",
                            "values": {
                                "bucket": "tfplan-safe-bucket",
                                "versioning_configuration": [{"status": "Enabled"}],
                            },
                        },
                        {
                            "address": "aws_s3_bucket_logging.safe",
                            "type": "aws_s3_bucket_logging",
                            "name": "safe",
                            "values": {
                                "bucket": "tfplan-safe-bucket",
                                "target_bucket": "audit-logs",
                            },
                        },
                        {
                            "address": "aws_s3_bucket_policy.safe",
                            "type": "aws_s3_bucket_policy",
                            "name": "safe",
                            "values": {
                                "bucket": "tfplan-safe-bucket",
                                "policy": json.dumps(
                                    {
                                        "Version": "2012-10-17",
                                        "Statement": [
                                            {
                                                "Effect": "Deny",
                                                "Principal": "*",
                                                "Action": "s3:*",
                                                "Resource": "arn:aws:s3:::tfplan-safe-bucket/*",
                                                "Condition": {
                                                    "Bool": {"aws:SecureTransport": "false"}
                                                },
                                            }
                                        ],
                                    }
                                ),
                            },
                        },
                        {
                            "address": "aws_ebs_volume.safe",
                            "type": "aws_ebs_volume",
                            "name": "safe",
                            "values": {"encrypted": True},
                        },
                    ]
                }
            },
        },
    )
    ok_res, _ = run_tfplan_scan(hard_plan)
    assert ok_res.findings == ()
    assert ok_res.evaluation_issues == ()
    assert ok_res.score.coverage_pct == 100.0
    assert ok_res.score.overall == 100.0


def test_tfplan_error_and_cross_layer_correlation(tmp_path: Path) -> None:
    missing = TerraformPlanCollector(tmp_path / "missing.json").collect()
    assert missing.evaluation_issues[0].reason == EvaluationReason.NOT_SUPPORTED

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not-json", encoding="utf-8")
    bad = TerraformPlanCollector(bad_json).collect()
    assert bad.evaluation_issues[0].reason == EvaluationReason.API_ERROR

    # Cross-layer plan (IAM IRSA role + S3 bucket) + K8s manifest
    irsa_plan = _write_json(
        tmp_path / "irsa-plan.json",
        {
            "format_version": "1.2",
            "planned_values": {
                "root_module": {
                    "resources": [
                        {
                            "address": "aws_iam_role.irsa",
                            "type": "aws_iam_role",
                            "name": "irsa",
                            "values": {
                                "name": "plan-irsa-role",
                                "arn": "arn:aws:iam::123456789012:role/plan-irsa-role",
                                "assume_role_policy": json.dumps(
                                    {
                                        "Statement": [
                                            {
                                                "Effect": "Allow",
                                                "Principal": {
                                                    "Federated": (
                                                        "arn:aws:iam::123456789012:oidc-provider/"
                                                        "oidc.eks.us-east-1.amazonaws.com/id/ABC"
                                                    )
                                                },
                                                "Action": "sts:AssumeRoleWithWebIdentity",
                                                "Condition": {
                                                    "StringEquals": {
                                                        "oidc.eks.us-east-1.amazonaws.com"
                                                        "/id/ABC:sub": (
                                                            "system:serviceaccount:app:web-sa"
                                                        )
                                                    }
                                                },
                                            }
                                        ]
                                    }
                                ),
                                "inline_policy": [
                                    {
                                        "name": "S3All",
                                        "policy": json.dumps(
                                            {
                                                "Statement": [
                                                    {
                                                        "Effect": "Allow",
                                                        "Action": "s3:*",
                                                        "Resource": "*",
                                                    }
                                                ]
                                            }
                                        ),
                                    }
                                ],
                            },
                        },
                        {
                            "address": "aws_s3_bucket.pii",
                            "type": "aws_s3_bucket",
                            "name": "pii",
                            "values": {
                                "bucket": "plan-pii-bucket",
                                "tags": {"Sensitivity": "Restricted"},
                            },
                        },
                    ]
                }
            },
        },
    )
    k8s_yaml = tmp_path / "k8s.yaml"
    k8s_yaml.write_text(
        """apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: web-ing
  namespace: app
spec:
  rules:
    - host: web.example.com
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: web-sa
  namespace: app
  annotations:
    eks.amazonaws.com/role-arn: arn:aws:iam::123456789012:role/plan-irsa-role
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web-api
  namespace: app
spec:
  template:
    spec:
      serviceAccountName: web-sa
      containers:
        - name: web
          image: ghcr.io/acme/web:1.0.0
          securityContext:
            runAsUser: 0
""",
        encoding="utf-8",
    )
    cross_res, _ = run_tfplan_scan(irsa_plan, manifest_path=k8s_yaml, cluster_name="pr-preview")
    assert cross_res.attack_graph is not None
    assert any(p.category == "cross_layer_k8s_aws" for p in cross_res.attack_graph.paths)
