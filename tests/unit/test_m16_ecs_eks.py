"""Unit tests for read-only ECS & EKS collectors, YAML checks, remediations, and IaC patches."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import boto3
import hcl2
import yaml
from botocore.exceptions import ClientError
from moto import mock_aws

from cloudsentinel.checks.aws import load_all_aws_checks
from cloudsentinel.checks.registry import evaluate_checks
from cloudsentinel.core.config import ScanScope
from cloudsentinel.core.models import (
    Confidence,
    EvaluationReason,
    RemediationFormat,
)
from cloudsentinel.iac.parser import TerraformRepoParser
from cloudsentinel.iac.patcher import IaCPatchGenerator
from cloudsentinel.providers.aws.collectors import ECSCollector, EKSCollector
from cloudsentinel.providers.aws.session import AWSSessionManager
from cloudsentinel.remediation import TerraformRemediationGenerator


def _scope(services: tuple[str, ...]) -> ScanScope:
    return ScanScope(
        regions=("us-east-1",),
        services=services,
        use_localstack=False,
        endpoint_url=None,
    )


def _ecs_eks_checks() -> tuple[object, ...]:
    target_ids = {
        "CS-AWS-ECS-001",
        "CS-AWS-ECS-002",
        "CS-AWS-EKS-001",
        "CS-AWS-EKS-002",
    }
    return tuple(
        c
        for c in load_all_aws_checks(include_plugins=False)
        if c.metadata.id in target_ids  # type: ignore[attr-defined]
    )


def test_ecs_collector_moto_read_only_secret_key_redaction_and_checks(monkeypatch: Any) -> None:
    called_ops: list[str] = []

    with mock_aws():
        session = boto3.Session(region_name="us-east-1")
        ecs = session.client("ecs")

        # Vulnerable task definition: privileged=True AND plaintext DB_PASSWORD env key
        ecs.register_task_definition(
            family="vuln-api",
            networkMode="awsvpc",
            containerDefinitions=[
                {
                    "name": "web",
                    "image": "nginx:1.25",
                    "memory": 256,
                    "privileged": True,
                    "environment": [
                        {"name": "DB_PASSWORD", "value": "SUPER_SECRET_RAW_VALUE_999"},
                        {"name": "LOG_LEVEL", "value": "info"},
                    ],
                }
            ],
        )
        # Compliant task definition: privileged=False and no secret env keys
        ecs.register_task_definition(
            family="hardened-worker",
            networkMode="awsvpc",
            containerDefinitions=[
                {
                    "name": "worker",
                    "image": "alpine:3.20",
                    "memory": 256,
                    "privileged": False,
                    "environment": [{"name": "APP_ENV", "value": "prod"}],
                }
            ],
        )

        # Spy on botocore _make_api_call to prove collector is strictly read-only.
        import botocore.client

        orig = botocore.client.BaseClient._make_api_call

        def spy(self: Any, operation_name: str, api_params: dict[str, Any]) -> Any:
            called_ops.append(operation_name)
            return orig(self, operation_name, api_params)

        monkeypatch.setattr(botocore.client.BaseClient, "_make_api_call", spy)

        sm = AWSSessionManager(scope=_scope(("ecs",)), session=session)
        col = ECSCollector(sm)
        result = col.collect(_scope(("ecs",)))

        assert not result.evaluation_issues
        assert len(result.resources) == 2

        # Never leak plaintext secret value anywhere in serialized Resource!
        serialized = json.dumps([r.model_dump() for r in result.resources])
        assert "SUPER_SECRET_RAW_VALUE_999" not in serialized

        assert called_ops
        for op in called_ops:
            assert op.startswith(("List", "Describe", "Get")), f"Mutating op detected: {op}"

        findings = evaluate_checks(result.resources, _ecs_eks_checks())
        by_cid = {f.check_id for f in findings}
        assert by_cid == {"CS-AWS-ECS-001", "CS-AWS-ECS-002"}

        # Ensure compliant resource emitted zero findings
        for f in findings:
            assert "vuln-api" in f.resource.native_id
            assert f.confidence == Confidence.HIGH


def test_ecs_collector_access_denied_fails_loud() -> None:
    session = MagicMock()
    ecs_client = MagicMock()
    paginator = MagicMock()
    paginator.paginate.side_effect = ClientError(
        {"Error": {"Code": "AccessDeniedException", "Message": "Denied"}},
        "ListTaskDefinitions",
    )
    ecs_client.get_paginator.return_value = paginator
    sts_client = MagicMock()
    sts_client.get_caller_identity.return_value = {"Account": "123456789012"}

    session.client.side_effect = lambda svc, **kw: sts_client if svc == "sts" else ecs_client
    col = ECSCollector(AWSSessionManager(scope=_scope(("ecs",)), session=session))
    res = col.collect(_scope(("ecs",)))

    assert len(res.resources) == 0
    assert len(res.evaluation_issues) == 1
    assert res.evaluation_issues[0].reason == EvaluationReason.ACCESS_DENIED


def test_eks_collector_vuln_compliant_fp_and_access_denied() -> None:
    session = MagicMock()
    eks_client = MagicMock()
    paginator = MagicMock()
    paginator.paginate.return_value = [
        {"clusters": ["vuln-eks", "fp-dev-eks", "compliant-eks", "denied-eks"]}
    ]
    eks_client.get_paginator.return_value = paginator

    def describe_side_effect(*, name: str) -> dict[str, Any]:
        if name == "denied-eks":
            raise ClientError(
                {"Error": {"Code": "AccessDeniedException", "Message": "No describe access"}},
                "DescribeCluster",
            )
        if name == "vuln-eks":
            return {
                "cluster": {
                    "name": name,
                    "arn": f"arn:aws:eks:us-east-1:123456789012:cluster/{name}",
                    "version": "1.30",
                    "status": "ACTIVE",
                    "resourcesVpcConfig": {
                        "endpointPublicAccess": True,
                        "endpointPrivateAccess": False,
                        "publicAccessCidrs": [],
                    },
                    "logging": {"clusterLogging": [{"types": ["api"], "enabled": True}]},
                    "tags": {"Environment": "prod"},
                }
            }
        if name == "fp-dev-eks":
            return {
                "cluster": {
                    "name": name,
                    "arn": f"arn:aws:eks:us-east-1:123456789012:cluster/{name}",
                    "resourcesVpcConfig": {
                        "endpointPublicAccess": True,
                        "endpointPrivateAccess": True,
                        "publicAccessCidrs": ["0.0.0.0/0"],
                    },
                    "logging": {"clusterLogging": []},
                    "tags": {"Environment": "dev", "PublicEndpointAllowed": "true"},
                }
            }
        return {
            "cluster": {
                "name": name,
                "arn": f"arn:aws:eks:us-east-1:123456789012:cluster/{name}",
                "resourcesVpcConfig": {
                    "endpointPublicAccess": True,
                    "endpointPrivateAccess": True,
                    "publicAccessCidrs": ["203.0.113.10/32"],
                },
                "logging": {
                    "clusterLogging": [
                        {"types": ["api", "audit", "authenticator"], "enabled": True}
                    ]
                },
                "encryptionConfig": [{"resources": ["secrets"]}],
                "tags": {"Environment": "prod"},
            }
        }

    eks_client.describe_cluster.side_effect = describe_side_effect
    sts_client = MagicMock()
    sts_client.get_caller_identity.return_value = {"Account": "123456789012"}
    session.client.side_effect = lambda svc, **kw: sts_client if svc == "sts" else eks_client

    col = EKSCollector(AWSSessionManager(scope=_scope(("eks",)), session=session))
    res = col.collect(_scope(("eks",)))

    # denied-eks produces EvaluationIssue (never silent compliant!)
    assert len(res.evaluation_issues) == 1
    assert res.evaluation_issues[0].reason == EvaluationReason.ACCESS_DENIED
    assert "denied-eks" in (res.evaluation_issues[0].resource_uid or "")
    assert len(res.resources) == 3

    findings = evaluate_checks(res.resources, _ecs_eks_checks())
    assert len(findings) == 4  # vuln-eks (2) + fp-dev-eks (2), compliant-eks (0)
    vuln_findings = [f for f in findings if f.resource.native_id == "vuln-eks"]
    fp_pub = next(
        f
        for f in findings
        if f.resource.native_id == "fp-dev-eks" and f.check_id == "CS-AWS-EKS-001"
    )
    fp_log = next(
        f
        for f in findings
        if f.resource.native_id == "fp-dev-eks" and f.check_id == "CS-AWS-EKS-002"
    )
    assert all(f.confidence == Confidence.HIGH for f in vuln_findings)
    assert fp_pub.confidence == Confidence.LOW
    assert fp_log.confidence == Confidence.MEDIUM

    # Remediation + formats (Terraform, CloudFormation, AWS CLI)
    gen = TerraformRemediationGenerator()
    for f in vuln_findings:
        res_obj = next(r for r in res.resources if r.uid == f.resource.uid)
        tf_plan = gen.generate(f, res_obj, fmt=RemediationFormat.TERRAFORM)
        hcl2.loads(tf_plan.code)
        assert "import {" in tf_plan.code
        assert tf_plan.blast_radius
        assert tf_plan.rollback_hint

        cfn_plan = gen.generate(f, res_obj, fmt=RemediationFormat.CLOUDFORMATION)
        cfn_doc = yaml.safe_load(cfn_plan.code)
        assert cfn_doc["AWSTemplateFormatVersion"] == "2010-09-09"

        cli_plan = gen.generate(f, res_obj, fmt=RemediationFormat.AWSCLI)
        assert "DRY-RUN PREVIEW ONLY" in cli_plan.code


def test_eks_iac_ast_patch_generates_valid_unified_diff(tmp_path: Path) -> None:
    tf_file = tmp_path / "eks.tf"
    tf_file.write_text(
        'resource "aws_eks_cluster" "prod" {\n'
        '  name     = "prod-cluster"\n'
        '  role_arn = "arn:aws:iam::123456789012:role/eks"\n'
        "  vpc_config {\n"
        '    subnet_ids             = ["subnet-1", "subnet-2"]\n'
        "    endpoint_public_access = true\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )

    col_res_list = []
    from cloudsentinel.core.models import ExposureContext, ExposureLevel, ProviderType, Resource

    eks_res = Resource(
        uid=Resource.make_uid(
            provider=ProviderType.AWS,
            account_id="123456789012",
            region="us-east-1",
            service="eks",
            native_id="prod-cluster",
        ),
        provider=ProviderType.AWS,
        account_id="123456789012",
        region="us-east-1",
        service="eks",
        resource_type="aws_eks_cluster",
        native_id="prod-cluster",
        name="prod-cluster",
        attributes={
            "cluster_name": "prod-cluster",
            "open_public_access": True,
            "audit_and_auth_logging_enabled": False,
        },
        context=ExposureContext(exposure=ExposureLevel.PUBLIC_INTERNET),
    )
    col_res_list.append(eks_res)
    findings = evaluate_checks(col_res_list, _ecs_eks_checks())
    pub_finding = next(f for f in findings if f.check_id == "CS-AWS-EKS-001")
    log_finding = next(f for f in findings if f.check_id == "CS-AWS-EKS-002")

    idx = TerraformRepoParser().parse_repo(tmp_path)
    patcher = IaCPatchGenerator()
    p1 = patcher.patch_finding(idx, pub_finding, eks_res)
    p2 = patcher.patch_finding(idx, log_finding, eks_res)
    assert p1 is not None and p1.source_location.unified_diff
    assert "endpoint_public_access = false" in p1.patched_code
    assert p2 is not None and p2.source_location.unified_diff
    assert "enabled_cluster_log_types" in p2.patched_code
