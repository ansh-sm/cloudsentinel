"""Unit tests for v1.10 AWS perimeter (APIGW, WAFv2, Route53), SSM metadata, and honest SCP."""

from __future__ import annotations

import json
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
from cloudsentinel.core.models import Confidence, EvaluationReason, RemediationFormat
from cloudsentinel.graph import AttackGraphBuilder
from cloudsentinel.providers.aws.collectors import (
    APIGatewayCollector,
    OrganizationsSCPCollector,
    Route53Collector,
    SSMCollector,
    WAFv2Collector,
)
from cloudsentinel.providers.aws.session import AWSSessionManager
from cloudsentinel.remediation import TerraformRemediationGenerator


def _scope(services: tuple[str, ...]) -> ScanScope:
    return ScanScope(
        regions=("us-east-1",),
        services=services,
        use_localstack=False,
        endpoint_url=None,
    )


def _v110_checks() -> tuple[object, ...]:
    target = {
        "CS-AWS-APIGW-001",
        "CS-AWS-WAF-001",
        "CS-AWS-ROUTE53-001",
        "CS-AWS-SSM-001",
        "CS-AWS-ORG-001",
    }
    return tuple(
        c
        for c in load_all_aws_checks(include_plugins=False)
        if c.metadata.id in target  # type: ignore[attr-defined]
    )


def test_ssm_collector_moto_metadata_only_never_reads_values(monkeypatch: Any) -> None:
    called_ops: list[str] = []

    with mock_aws():
        session = boto3.Session(region_name="us-east-1")
        ssm = session.client("ssm")
        ssm.put_parameter(
            Name="/prod/db/password",
            Value="RAW_SSM_SECRET_NEVER_FETCH",
            Type="String",
        )
        ssm.put_parameter(
            Name="/prod/db/encrypted_password",
            Value="RAW_SSM_ENC_NEVER_FETCH",
            Type="SecureString",
        )
        ssm.put_parameter(
            Name="/prod/app/log_level",
            Value="INFO",
            Type="String",
        )

        import botocore.client

        orig = botocore.client.BaseClient._make_api_call

        def spy(self: Any, operation_name: str, api_params: dict[str, Any]) -> Any:
            called_ops.append(operation_name)
            return orig(self, operation_name, api_params)

        monkeypatch.setattr(botocore.client.BaseClient, "_make_api_call", spy)

        col = SSMCollector(AWSSessionManager(scope=_scope(("ssm",)), session=session)).collect(
            _scope(("ssm",))
        )
        assert not col.evaluation_issues
        assert len(col.resources) == 3

        # Metadata-only guarantee: GetParameter/GetParameters must NEVER be called
        assert "DescribeParameters" in called_ops
        assert not any(op.startswith("GetParameter") for op in called_ops)

        dumped = json.dumps([r.model_dump() for r in col.resources])
        assert "RAW_SSM_SECRET_NEVER_FETCH" not in dumped
        assert "RAW_SSM_ENC_NEVER_FETCH" not in dumped

        findings = evaluate_checks(col.resources, _v110_checks())
        assert len(findings) == 1
        assert findings[0].check_id == "CS-AWS-SSM-001"
        assert findings[0].resource.native_id == "/prod/db/password"


def test_apigw_wafv2_route53_collectors_and_perimeter_attack_paths() -> None:
    sts = MagicMock()
    sts.get_caller_identity.return_value = {"Account": "123456789012"}

    apigw = MagicMock()
    apigw_pag = MagicMock()
    apigw_pag.paginate.return_value = [
        {
            "items": [
                {
                    "id": "api123",
                    "name": "public-orders",
                    "endpointConfiguration": {"types": ["EDGE"]},
                }
            ]
        }
    ]
    apigw.get_paginator.return_value = apigw_pag
    apigw.get_stages.return_value = {
        "item": [
            {
                "stageName": "prod",
                "tracingEnabled": False,
                "tags": {"Environment": "prod"},
            }
        ]
    }

    waf = MagicMock()
    waf.list_web_acls.return_value = {
        "WebACLs": [
            {
                "Name": "empty-waf",
                "Id": "w1",
                "ARN": "arn:aws:wafv2:us-east-1:123456789012:regional/webacl/empty-waf/w1",
            }
        ]
    }
    waf.get_web_acl.return_value = {
        "WebACL": {
            "ARN": "arn:aws:wafv2:us-east-1:123456789012:regional/webacl/empty-waf/w1",
            "Rules": [],
        }
    }
    waf.list_resources_for_web_acl.return_value = {"ResourceArns": []}

    r53 = MagicMock()
    hz_pag = MagicMock()
    hz_pag.paginate.return_value = [
        {
            "HostedZones": [
                {"Id": "/hostedzone/Z123", "Name": "example.com.", "Config": {"PrivateZone": False}}
            ]
        }
    ]
    rec_pag = MagicMock()
    rec_pag.paginate.return_value = [
        {
            "ResourceRecordSets": [
                {
                    "Name": "api.example.com.",
                    "Type": "CNAME",
                    "ResourceRecords": [{"Value": "api123.execute-api.us-east-1.amazonaws.com"}],
                },
                {
                    "Name": "legacy.example.com.",
                    "Type": "CNAME",
                    "ResourceRecords": [{"Value": "old-app.herokuapp.com"}],
                },
            ]
        }
    ]
    r53.get_paginator.side_effect = lambda op: hz_pag if op == "list_hosted_zones" else rec_pag

    session = MagicMock()
    session.client.side_effect = lambda svc, **kw: (
        sts if svc == "sts" else apigw if svc == "apigateway" else waf if svc == "wafv2" else r53
    )
    sm = AWSSessionManager(scope=_scope(("apigateway", "wafv2", "route53")), session=session)

    res_apigw = APIGatewayCollector(sm).collect(_scope(("apigateway",)))
    res_waf = WAFv2Collector(sm).collect(_scope(("wafv2",)))
    res_r53 = Route53Collector(sm).collect(_scope(("route53",)))

    all_res = (*res_apigw.resources, *res_waf.resources, *res_r53.resources)
    findings = evaluate_checks(all_res, _v110_checks())
    by_cid = {f.check_id for f in findings}
    assert by_cid == {"CS-AWS-APIGW-001", "CS-AWS-WAF-001", "CS-AWS-ROUTE53-001"}
    r53_finding = next(f for f in findings if f.check_id == "CS-AWS-ROUTE53-001")
    assert r53_finding.confidence == Confidence.MEDIUM

    graph = AttackGraphBuilder().build(resources=all_res, findings=findings)
    relations = {e.relation for e in graph.edges}
    assert "EXPOSES_API_GATEWAY" in relations
    assert "EXPOSES_DNS_RECORD" in relations
    assert "ROUTES_TO_API_GATEWAY" in relations


def test_organizations_scp_honest_fail_loud_and_conditional_scps() -> None:
    sts = MagicMock()
    sts.get_caller_identity.return_value = {"Account": "123456789012"}

    # 1. Standalone account -> NOT_SUPPORTED EvaluationIssue, never guesses SCP
    org_none = MagicMock()
    pag_none = MagicMock()
    pag_none.paginate.side_effect = ClientError(
        {"Error": {"Code": "AWSOrganizationsNotInUseException", "Message": "Not in org"}},
        "ListPolicies",
    )
    org_none.get_paginator.return_value = pag_none
    s1 = MagicMock()
    s1.client.side_effect = lambda svc, **kw: sts if svc == "sts" else org_none
    c1 = OrganizationsSCPCollector(
        AWSSessionManager(scope=_scope(("organizations",)), session=s1)
    ).collect(_scope(("organizations",)))
    assert len(c1.resources) == 0
    assert c1.evaluation_issues[0].reason == EvaluationReason.NOT_SUPPORTED

    # 2. Conditional SCP -> reports could not evaluate conditional SCP + CS-AWS-ORG-001
    org_cond = MagicMock()
    pag_cond = MagicMock()
    pag_cond.paginate.return_value = [
        {"Policies": [{"Id": "p-1", "Name": "RegionLock", "AwsManaged": False}]}
    ]
    org_cond.get_paginator.return_value = pag_cond
    org_cond.describe_policy.return_value = {
        "Policy": {
            "Content": json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Deny",
                            "Action": "*",
                            "Resource": "*",
                            "Condition": {
                                "StringNotEquals": {"aws:RequestedRegion": ["us-east-1"]}
                            },
                        }
                    ],
                }
            )
        }
    }
    s2 = MagicMock()
    s2.client.side_effect = lambda svc, **kw: sts if svc == "sts" else org_cond
    c2 = OrganizationsSCPCollector(
        AWSSessionManager(scope=_scope(("organizations",)), session=s2)
    ).collect(_scope(("organizations",)))
    assert len(c2.evaluation_issues) == 1
    assert "conditional SCP" in c2.evaluation_issues[0].message
    findings = evaluate_checks(c2.resources, _v110_checks())
    assert {f.check_id for f in findings} == {"CS-AWS-ORG-001"}


def test_v110_remediations_parse_hcl_cfn_and_cli() -> None:
    from cloudsentinel.core.models import ExposureContext, ExposureLevel, ProviderType, Resource

    gen = TerraformRemediationGenerator()
    samples = [
        (
            "CS-AWS-APIGW-001",
            "apigateway",
            "aws_api_gateway_stage",
            "api123/prod",
            {
                "api_id": "api123",
                "api_name": "orders",
                "stage_name": "prod",
                "is_public": True,
                "has_waf": False,
                "access_logging_enabled": False,
            },
        ),
        (
            "CS-AWS-WAF-001",
            "wafv2",
            "aws_wafv2_web_acl",
            "waf-1",
            {"web_acl_name": "orders-waf", "rules_count": 0, "has_associations": False},
        ),
        (
            "CS-AWS-ROUTE53-001",
            "route53",
            "aws_route53_record",
            "Z1/api.example.com/CNAME",
            {"zone_id": "Z1", "record_name": "api.example.com", "potential_dangling_target": True},
        ),
        (
            "CS-AWS-SSM-001",
            "ssm",
            "aws_ssm_parameter",
            "/prod/db/password",
            {"parameter_name": "/prod/db/password", "plaintext_secret_string": True},
        ),
        (
            "CS-AWS-ORG-001",
            "organizations",
            "aws_organizations_scp_posture",
            "org-scp-posture",
            {"scp_evaluated": True, "has_unconditional_deny_guardrails": False},
        ),
    ]
    checks_by_id = {c.metadata.id: c for c in _v110_checks()}  # type: ignore[attr-defined]
    from cloudsentinel.checks.registry import InMemoryEvaluationContext

    for cid, svc, rtype, nid, attrs in samples:
        res = Resource(
            uid=Resource.make_uid(
                provider=ProviderType.AWS,
                account_id="123456789012",
                region="us-east-1",
                service=svc,
                native_id=nid,
            ),
            provider=ProviderType.AWS,
            account_id="123456789012",
            region="us-east-1",
            service=svc,
            resource_type=rtype,
            native_id=nid,
            name=nid,
            attributes=attrs,
            context=ExposureContext(exposure=ExposureLevel.PUBLIC_INTERNET),
        )
        finding = checks_by_id[cid].evaluate(res, InMemoryEvaluationContext(()))  # type: ignore[attr-defined]
        assert finding is not None
        tf_plan = gen.generate(finding, res, fmt=RemediationFormat.TERRAFORM)
        hcl2.loads(tf_plan.code)
        assert tf_plan.blast_radius and tf_plan.rollback_hint

        cfn_plan = gen.generate(finding, res, fmt=RemediationFormat.CLOUDFORMATION)
        yaml.safe_load(cfn_plan.code)

        cli_plan = gen.generate(finding, res, fmt=RemediationFormat.AWSCLI)
        assert "DRY-RUN PREVIEW ONLY" in cli_plan.code


def test_apigw_collector_spy_never_reads_stage_vars_exports_keys_or_authorizers(
    monkeypatch: Any,
) -> None:
    import botocore.client
    from botocore.stub import Stubber

    real_session = boto3.Session(
        region_name="us-east-1",
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
    )
    sts_client = real_session.client("sts")
    apigw_client = real_session.client("apigateway")

    sts_stub = Stubber(sts_client)
    sts_stub.add_response("get_caller_identity", {"Account": "123456789012"})
    sts_stub.activate()

    apigw_stub = Stubber(apigw_client)
    apigw_stub.add_response(
        "get_rest_apis",
        {
            "items": [
                {
                    "id": "api-spy-1",
                    "name": "spy-orders-api",
                    "endpointConfiguration": {"types": ["EDGE"]},
                }
            ]
        },
        {},
    )
    apigw_stub.add_response(
        "get_stages",
        {
            "item": [
                {
                    "stageName": "prod",
                    "tracingEnabled": False,
                    "variables": {
                        "DB_PASSWORD": "RAW_STAGE_VAR_SECRET",
                        "INTERNAL_API_KEY": "RAW_STAGE_KEY_SECRET",
                    },
                }
            ]
        },
        {"restApiId": "api-spy-1"},
    )
    apigw_stub.activate()

    called_ops: list[str] = []
    orig = botocore.client.BaseClient._make_api_call

    def spy(self: Any, operation_name: str, api_params: dict[str, Any]) -> Any:
        called_ops.append(operation_name)
        return orig(self, operation_name, api_params)

    monkeypatch.setattr(botocore.client.BaseClient, "_make_api_call", spy)

    mock_session = MagicMock()
    mock_session.client.side_effect = lambda svc, **kw: sts_client if svc == "sts" else apigw_client

    col = APIGatewayCollector(
        AWSSessionManager(scope=_scope(("apigateway",)), session=mock_session)
    ).collect(_scope(("apigateway",)))

    assert not col.evaluation_issues
    assert len(col.resources) == 1

    # Scanner-enforced metadata-only boundary: only GetRestApis + GetStages allowed
    apigw_ops = [op for op in called_ops if op != "GetCallerIdentity"]
    assert apigw_ops == ["GetRestApis", "GetStages"]
    forbidden = {
        "GetExport",
        "GetApiKeys",
        "GetApiKey",
        "GetAuthorizers",
        "GetAuthorizer",
        "GetSdk",
        "TestInvokeMethod",
    }
    assert forbidden.isdisjoint(set(called_ops))

    # Stage variables in the API response must be discarded and never stored
    dumped = json.dumps([r.model_dump() for r in col.resources])
    assert "RAW_STAGE_VAR_SECRET" not in dumped
    assert "RAW_STAGE_KEY_SECRET" not in dumped
    assert "variables" not in col.resources[0].attributes

    sts_stub.assert_no_pending_responses()
    apigw_stub.assert_no_pending_responses()
