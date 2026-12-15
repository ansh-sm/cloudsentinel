"""Tests for M8 multi-service attack paths, Neo4j Cypher export, and GitHub templates."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import yaml
from typer.testing import CliRunner

from cloudsentinel.cli.main import app
from cloudsentinel.core.models import (
    Confidence,
    EvaluationReason,
    PostureScore,
    ProviderType,
    Resource,
    ScanResult,
    Severity,
)
from cloudsentinel.graph import AttackGraphBuilder
from cloudsentinel.reporting import AttackGraphReporter


def _res(
    service: str,
    resource_type: str,
    native_id: str,
    name: str,
    attributes: dict[str, object],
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
        attributes=attributes,
    )


def test_multiservice_attack_graph_lambda_secret_alb_rds_and_cypher_injection_defense() -> None:
    role = _res(
        "iam",
        "aws_iam_role",
        "webhook-role",
        "webhook-role",
        {
            "arn": "arn:aws:iam::123456789012:role/webhook-role",
            "attached_policies": [
                {
                    "policy_name": "read-db-creds",
                    "document": {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Action": "secretsmanager:GetSecretValue",
                                "Resource": (
                                    "arn:aws:secretsmanager:us-east-1:123456789012:secret:db-pass"
                                ),
                            }
                        ],
                    },
                }
            ],
            "inline_policies": [],
        },
    )
    # Include hostile Cypher/quote characters in resource name to verify injection defense
    fn = _res(
        "lambda",
        "aws_lambda_function",
        "public-webhook'; MATCH (n) DETACH DELETE n; //",
        "public-webhook'; MATCH (n) DETACH DELETE n; //",
        {
            "function_name": "public-webhook",
            "arn": "arn:aws:lambda:us-east-1:123456789012:function:public-webhook",
            "role_arn": "arn:aws:iam::123456789012:role/webhook-role",
            "url_evaluated": True,
            "function_url": "https://wh.lambda-url.us-east-1.on.aws/",
            "auth_type": "NONE",
        },
    )
    secret = _res(
        "secretsmanager",
        "aws_secretsmanager_secret",
        "arn:aws:secretsmanager:us-east-1:123456789012:secret:db-pass",
        "db-pass",
        {
            "secret_name": "db-pass",
            "arn": "arn:aws:secretsmanager:us-east-1:123456789012:secret:db-pass",
            "rotation_enabled": False,
        },
    )
    sg = _res(
        "ec2",
        "aws_security_group",
        "sg-alb-rds",
        "sg-alb-rds",
        {
            "group_id": "sg-alb-rds",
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
    alb = _res(
        "elbv2",
        "aws_lb",
        "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/edge-alb/1",
        "edge-alb",
        {
            "lb_name": "edge-alb",
            "scheme": "internet-facing",
            "lb_type": "application",
            "security_groups": ["sg-alb-rds"],
            "listeners_evaluated": True,
            "listeners": [],
        },
    )
    rds = _res(
        "rds",
        "aws_db_instance",
        "prod-postgres",
        "prod-postgres",
        {
            "db_instance_identifier": "prod-postgres",
            "engine": "postgres",
            "publicly_accessible": True,
            "vpc_security_group_ids": ["sg-alb-rds"],
        },
    )

    graph = AttackGraphBuilder().build(resources=(role, fn, secret, sg, alb, rds), findings=())
    assert graph.node_count >= 7
    assert any(e.relation == "EXPOSES_FUNCTION_URL" for e in graph.edges)
    assert any(e.relation == "ASSUMES_EXECUTION_ROLE" for e in graph.edges)
    assert any(e.relation == "READS_SECRET" for e in graph.edges)
    assert any(e.relation == "PUBLIC_RDS_ACCESS" for e in graph.edges)
    assert graph.toxic_combinations_count >= 2

    lambda_secret_path = [
        p for p in graph.paths if "Secret:db-pass" in p.title and "Lambda:" in p.title
    ]
    assert lambda_secret_path
    assert lambda_secret_path[0].severity == Severity.CRITICAL
    assert lambda_secret_path[0].confidence == Confidence.HIGH

    now = datetime.now(UTC)
    scan = ScanResult(
        scan_id="scan-cypher-1",
        scanner_version="1.1.0",
        provider=ProviderType.AWS,
        target_label="lab-123456789012",
        started_at=now,
        completed_at=now,
        resources_scanned=6,
        score=PostureScore(overall=42.0, grade="F"),
        attack_graph=graph,
    )
    reporter = AttackGraphReporter()
    cypher = reporter.render_cypher(scan)
    assert "MERGE (" in cypher
    assert "[:EXPOSES_FUNCTION_URL" in cypher
    assert "[:READS_SECRET" in cypher
    # Account ID redacted and hostile single quotes escaped so statement breakout cannot happen
    assert "123456789012" not in cypher
    assert "\\';" in cypher

    runner = CliRunner()
    res_json_path = Path("tmp-cypher-test.json")
    try:
        res_json_path.write_text(scan.model_dump_json(), encoding="utf-8")
        cli_out = runner.invoke(
            app,
            ["attack-paths", "--format", "cypher", "--from-json", str(res_json_path)],
        )
        assert cli_out.exit_code == 0, cli_out.output
        assert "MERGE (" in cli_out.output
    finally:
        res_json_path.unlink(missing_ok=True)


def test_github_workflows_and_issue_templates_valid_yaml() -> None:
    root = Path(__file__).resolve().parents[2]
    expected_files = (
        root / ".github" / "workflows" / "codeql.yml",
        root / ".github" / "workflows" / "scorecard.yml",
        root / ".github" / "ISSUE_TEMPLATE" / "bug_report.yml",
        root / ".github" / "ISSUE_TEMPLATE" / "feature_request.yml",
        root / ".github" / "ISSUE_TEMPLATE" / "new_check.yml",
        root / ".github" / "ISSUE_TEMPLATE" / "config.yml",
    )
    for path in expected_files:
        assert path.exists(), f"Missing {path}"
        parsed = yaml.safe_load(path.read_text(encoding="utf-8"))
        assert isinstance(parsed, dict)
    assert EvaluationReason.ACCESS_DENIED.value == "ACCESS_DENIED"
