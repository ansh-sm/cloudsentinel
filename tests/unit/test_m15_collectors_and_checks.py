"""Unit tests for M15 AWS collectors & checks (DynamoDB, CloudFront, CloudWatch Logs)."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import patch

import boto3
from botocore.client import BaseClient
from botocore.exceptions import ClientError
from moto import mock_aws

from cloudsentinel.checks.aws import load_all_aws_checks
from cloudsentinel.checks.registry import InMemoryEvaluationContext
from cloudsentinel.core.config import ScanScope
from cloudsentinel.core.interfaces import CheckPlugin
from cloudsentinel.core.models import (
    Confidence,
    EvaluationReason,
    ProviderType,
    RemediationFormat,
    Resource,
)
from cloudsentinel.iac import RepoIaCIndex, TerraformRepoParser
from cloudsentinel.providers.aws.collectors import (
    CloudFrontCollector,
    CloudWatchLogsCollector,
    DynamoDBCollector,
)
from cloudsentinel.providers.aws.session import AWSSessionManager, collect_concurrently
from cloudsentinel.remediation import TerraformRemediationGenerator

_ALLOWED_READONLY_PREFIXES = ("List", "Get", "Describe")


def _checks_map() -> dict[str, CheckPlugin]:
    return {
        c.metadata.id: c
        for c in load_all_aws_checks(include_plugins=False)
        if isinstance(c, CheckPlugin)
    }


def test_dynamodb_cloudfront_logs_moto_and_readonly_spy() -> None:
    with mock_aws():
        setup = boto3.Session(region_name="us-east-1")
        ddb = setup.client("dynamodb")
        ddb.create_table(
            TableName="m15-vuln-table",
            KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        ddb.create_table(
            TableName="m15-hardened-table",
            KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
            SSESpecification={"Enabled": True, "SSEType": "KMS"},
        )
        ddb.update_continuous_backups(
            TableName="m15-hardened-table",
            PointInTimeRecoverySpecification={"PointInTimeRecoveryEnabled": True},
        )

        logs = setup.client("logs")
        logs.create_log_group(logGroupName="/aws/m15/vuln-logs")
        logs.create_log_group(
            logGroupName="/aws/m15/hardened-logs",
            kmsKeyId="arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012",
        )
        logs.put_retention_policy(logGroupName="/aws/m15/hardened-logs", retentionInDays=365)

        cf = setup.client("cloudfront")
        cf.create_distribution(
            DistributionConfig={
                "CallerReference": "m15-vuln-cf",
                "Comment": "vuln cf",
                "Enabled": True,
                "Origins": {
                    "Quantity": 1,
                    "Items": [
                        {
                            "Id": "s3-origin",
                            "DomainName": "example.s3.us-east-1.amazonaws.com",
                            "S3OriginConfig": {"OriginAccessIdentity": ""},
                        }
                    ],
                },
                "DefaultCacheBehavior": {
                    "TargetOriginId": "s3-origin",
                    "ViewerProtocolPolicy": "allow-all",
                    "ForwardedValues": {
                        "QueryString": False,
                        "Cookies": {"Forward": "none"},
                    },
                    "MinTTL": 0,
                },
            }
        )

        recorded_ops: list[tuple[str, str]] = []
        orig_call = BaseClient._make_api_call

        def spy(self: BaseClient, op: str, params: dict[str, Any]) -> Any:
            svc = self.meta.service_model.service_name
            recorded_ops.append((svc, op))
            assert op.startswith(_ALLOWED_READONLY_PREFIXES), f"Mutating call {svc}:{op}"
            return orig_call(self, op, params)

        scope = ScanScope(
            regions=("us-east-1",),
            services=("dynamodb", "cloudfront", "logs"),
            use_localstack=False,
            endpoint_url=None,
        )
        sm = AWSSessionManager(scope, session=setup)
        with patch.object(BaseClient, "_make_api_call", new=spy):
            collected = collect_concurrently(
                [DynamoDBCollector(sm), CloudFrontCollector(sm), CloudWatchLogsCollector(sm)],
                scope,
            )

        assert collected.evaluation_issues == ()
        by_name = {r.native_id: r for r in collected.resources}
        assert "m15-vuln-table" in by_name
        assert "m15-hardened-table" in by_name
        assert "/aws/m15/vuln-logs" in by_name
        assert "/aws/m15/hardened-logs" in by_name
        cf_dists = [r for r in collected.resources if r.service == "cloudfront"]
        assert len(cf_dists) == 1
        assert cf_dists[0].attributes["allows_http"] is True
        assert cf_dists[0].attributes["weak_tls"] is True


def test_dynamodb_cloudfront_logs_checks_vuln_compliant_and_fp() -> None:
    checks = _checks_map()
    ctx = InMemoryEvaluationContext(())

    def _res(
        svc: str, rtype: str, nid: str, attrs: dict[str, Any], tags: dict[str, str] | None = None
    ) -> Resource:
        return Resource(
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
            tags=tags or {},
            attributes=attrs,
        )

    # DynamoDB PITR & CMK
    ddb_vuln = _res(
        "dynamodb",
        "aws_dynamodb_table",
        "tbl-v",
        {
            "table_name": "tbl-v",
            "table_status": "ACTIVE",
            "pitr_evaluated": True,
            "pitr_status": "DISABLED",
            "sse_evaluated": True,
            "sse_type": "DEFAULT",
            "sse_kms_master_key_arn": None,
        },
        tags={"Environment": "scratch"},
    )
    ddb_ok = _res(
        "dynamodb",
        "aws_dynamodb_table",
        "tbl-ok",
        {
            "table_name": "tbl-ok",
            "table_status": "ACTIVE",
            "pitr_evaluated": True,
            "pitr_status": "ENABLED",
            "sse_evaluated": True,
            "sse_type": "KMS",
            "sse_kms_master_key_arn": "arn:aws:kms:us-east-1:123456789012:key/k1",
        },
    )
    f_pitr = checks["CS-AWS-DYNAMODB-001"].evaluate(ddb_vuln, ctx)
    assert f_pitr is not None and f_pitr.confidence == Confidence.LOW
    assert checks["CS-AWS-DYNAMODB-001"].evaluate(ddb_ok, ctx) is None
    f_sse = checks["CS-AWS-DYNAMODB-002"].evaluate(ddb_vuln, ctx)
    assert f_sse is not None and f_sse.confidence == Confidence.MEDIUM
    assert checks["CS-AWS-DYNAMODB-002"].evaluate(ddb_ok, ctx) is None

    # CloudFront HTTP & Weak TLS
    cf_vuln = _res(
        "cloudfront",
        "aws_cloudfront_distribution",
        "E1VULN",
        {
            "distribution_id": "E1VULN",
            "enabled": True,
            "allows_http": True,
            "weak_tls": True,
            "cloudfront_default_certificate": True,
        },
    )
    cf_ok = _res(
        "cloudfront",
        "aws_cloudfront_distribution",
        "E1OK",
        {
            "distribution_id": "E1OK",
            "enabled": True,
            "allows_http": False,
            "weak_tls": False,
            "cloudfront_default_certificate": False,
        },
    )
    assert checks["CS-AWS-CLOUDFRONT-001"].evaluate(cf_vuln, ctx) is not None
    assert checks["CS-AWS-CLOUDFRONT-001"].evaluate(cf_ok, ctx) is None
    f_cf_tls = checks["CS-AWS-CLOUDFRONT-002"].evaluate(cf_vuln, ctx)
    assert f_cf_tls is not None and f_cf_tls.confidence == Confidence.MEDIUM
    assert checks["CS-AWS-CLOUDFRONT-002"].evaluate(cf_ok, ctx) is None

    # CloudWatch Logs Retention & KMS
    lg_vuln = _res(
        "logs",
        "aws_cloudwatch_log_group",
        "/aws/v",
        {"log_group_name": "/aws/v", "retention_in_days": None, "kms_key_id": None},
    )
    lg_ok = _res(
        "logs",
        "aws_cloudwatch_log_group",
        "/aws/ok",
        {
            "log_group_name": "/aws/ok",
            "retention_in_days": 365,
            "kms_key_id": "arn:aws:kms:us-east-1:123456789012:key/k1",
        },
    )
    assert checks["CS-AWS-LOGS-001"].evaluate(lg_vuln, ctx) is not None
    assert checks["CS-AWS-LOGS-001"].evaluate(lg_ok, ctx) is None
    assert checks["CS-AWS-LOGS-002"].evaluate(lg_vuln, ctx) is not None
    assert checks["CS-AWS-LOGS-002"].evaluate(lg_ok, ctx) is None

    # Terraform remediation generation & IaC AST patch check
    gen = TerraformRemediationGenerator()
    for cid in (
        "CS-AWS-DYNAMODB-001",
        "CS-AWS-DYNAMODB-002",
        "CS-AWS-CLOUDFRONT-001",
        "CS-AWS-CLOUDFRONT-002",
        "CS-AWS-LOGS-001",
        "CS-AWS-LOGS-002",
    ):
        assert gen.supports(cid, RemediationFormat.TERRAFORM)


def test_m15_collectors_fail_loud_on_access_denied() -> None:
    with mock_aws():
        setup = boto3.Session(region_name="us-east-1")
        scope = ScanScope(
            regions=("us-east-1",),
            services=("dynamodb", "cloudfront", "logs"),
            use_localstack=False,
            endpoint_url=None,
        )
        sm = AWSSessionManager(scope, session=setup, known_account_id="123456789012")

        def deny_all(self: BaseClient, op: str, params: dict[str, Any]) -> Any:
            del params
            raise ClientError({"Error": {"Code": "AccessDeniedException", "Message": "denied"}}, op)

        with patch.object(BaseClient, "_make_api_call", new=deny_all):
            collected = collect_concurrently(
                [DynamoDBCollector(sm), CloudFrontCollector(sm), CloudWatchLogsCollector(sm)],
                scope,
            )

        assert collected.resources == ()
        assert len(collected.evaluation_issues) == 3
        assert all(i.reason == EvaluationReason.ACCESS_DENIED for i in collected.evaluation_issues)


def test_m15_iac_ast_patch_dynamodb_and_logs(tmp_path: Path) -> None:
    tf_file = tmp_path / "main.tf"
    tf_file.write_text(
        'resource "aws_dynamodb_table" "app" {\n'
        '  name         = "app-tbl"\n'
        '  billing_mode = "PAY_PER_REQUEST"\n'
        '  hash_key     = "id"\n'
        "}\n\n"
        'resource "aws_cloudwatch_log_group" "app_logs" {\n'
        '  name = "/aws/app/logs"\n'
        "}\n",
        encoding="utf-8",
    )
    index = TerraformRepoParser().parse_repo(tmp_path)
    iac_idx = RepoIaCIndex(index)
    gen = TerraformRemediationGenerator()
    checks = _checks_map()
    ctx = InMemoryEvaluationContext(())

    ddb_res = Resource(
        uid="aws:123456789012:us-east-1:dynamodb:app-tbl",
        provider=ProviderType.AWS,
        account_id="123456789012",
        region="us-east-1",
        service="dynamodb",
        resource_type="aws_dynamodb_table",
        native_id="app-tbl",
        name="app-tbl",
        attributes={"table_name": "app-tbl", "table_status": "ACTIVE", "pitr_evaluated": True},
    )
    ddb_f = checks["CS-AWS-DYNAMODB-001"].evaluate(ddb_res, ctx)
    assert ddb_f is not None
    plan_ddb = gen.generate(ddb_f, ddb_res, iac_index=iac_idx)
    assert plan_ddb.source_location is not None and plan_ddb.source_location.unified_diff
    assert "point_in_time_recovery" in plan_ddb.source_location.unified_diff

    lg_res = Resource(
        uid="aws:123456789012:us-east-1:logs:/aws/app/logs",
        provider=ProviderType.AWS,
        account_id="123456789012",
        region="us-east-1",
        service="logs",
        resource_type="aws_cloudwatch_log_group",
        native_id="/aws/app/logs",
        name="/aws/app/logs",
        attributes={"log_group_name": "/aws/app/logs", "retention_in_days": None},
    )
    lg_f = checks["CS-AWS-LOGS-001"].evaluate(lg_res, ctx)
    assert lg_f is not None
    plan_lg = gen.generate(lg_f, lg_res, iac_index=iac_idx)
    assert plan_lg.source_location is not None and plan_lg.source_location.unified_diff
    assert "retention_in_days = 365" in plan_lg.source_location.unified_diff
