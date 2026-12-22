"""Unit tests for cross-layer runner, /lab/cross-layer demo, CLI, and HTML/JSON reporting."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import boto3
from moto import mock_aws
from typer.testing import CliRunner

from cloudsentinel.cli.main import app as cli_app
from cloudsentinel.core.config import ScanScope
from cloudsentinel.core.models import Confidence
from cloudsentinel.graph import analyze_attack_path_leverage
from cloudsentinel.providers.aws.session import AWSSessionManager
from cloudsentinel.reporting.attack_graph_reporter import AttackGraphReporter
from cloudsentinel.scan_runner import run_cross_layer_scan


def _seed_aws_cross_layer_lab(session: boto3.Session) -> None:
    iam = session.client("iam")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {
                    "Federated": (
                        "arn:aws:iam::123456789012:oidc-provider/"
                        "oidc.eks.us-east-1.amazonaws.com/id/LABEXAMPLE1234567890"
                    )
                },
                "Action": "sts:AssumeRoleWithWebIdentity",
                "Condition": {
                    "StringEquals": {
                        "oidc.eks.us-east-1.amazonaws.com/id/LABEXAMPLE1234567890:sub": (
                            "system:serviceaccount:payments:payments-irsa-sa"
                        )
                    }
                },
            }
        ],
    }
    iam.create_role(RoleName="payments-irsa-role", AssumeRolePolicyDocument=json.dumps(trust))
    iam.put_role_policy(
        RoleName="payments-irsa-role",
        PolicyName="PaymentsDataWildcard",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["s3:*", "secretsmanager:GetSecretValue"],
                        "Resource": "*",
                    }
                ],
            }
        ),
    )

    s3 = session.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="cs-cross-layer-pii-vault")
    s3.put_bucket_tagging(
        Bucket="cs-cross-layer-pii-vault",
        Tagging={"TagSet": [{"Key": "Sensitivity", "Value": "Restricted"}]},
    )

    sm = session.client("secretsmanager", region_name="us-east-1")
    sm.create_secret(Name="prod/payments/api-key", SecretString="sk-demo-not-real")


def test_cross_layer_lab_scan_chokepoint_break_and_reporters() -> None:
    vuln_manifest = Path("lab/cross-layer/manifests/irsa-vulnerable.yaml")
    hard_manifest = Path("lab/cross-layer/manifests/irsa-hardened.yaml")
    scope = ScanScope(
        services=("iam", "s3", "secretsmanager"),
        use_localstack=False,
        endpoint_url=None,
    )

    with mock_aws():
        session = boto3.Session(region_name="us-east-1")
        _seed_aws_cross_layer_lab(session)
        sm = AWSSessionManager(scope, session=session)

        before, _ = run_cross_layer_scan(
            scope,
            vuln_manifest,
            cluster_name="eks-lab",
            session_manager=sm,
        )
        assert before.attack_graph is not None
        cross_before = [p for p in before.attack_graph.paths if p.category == "cross_layer_k8s_aws"]
        assert len(cross_before) >= 2
        assert all(p.confidence == Confidence.HIGH for p in cross_before)
        leverage = analyze_attack_path_leverage(before.attack_graph)
        assert leverage and leverage[0].paths_broken >= 2

        reporter = AttackGraphReporter()
        raw_json = reporter.render_json(before)
        assert "123456789012" not in raw_json
        payload = json.loads(raw_json)
        assert payload["chokepoint_leverage"][0]["paths_broken"] >= 2

        html_out = reporter.render_html(before)
        assert "High-Leverage Chokepoints (Fix One Thing, Kill N Paths)" in html_out
        assert "123456789012" not in html_out

        mermaid_out = reporter.render_mermaid(before)
        assert "IRSA_ASSUME_ROLE" in mermaid_out

        cypher_out = reporter.render_cypher(before)
        assert "IRSA_ASSUME_ROLE" in cypher_out

        after, _ = run_cross_layer_scan(
            scope,
            hard_manifest,
            cluster_name="eks-lab",
            session_manager=sm,
        )
        assert after.attack_graph is not None
        cross_after = [p for p in after.attack_graph.paths if p.category == "cross_layer_k8s_aws"]
        assert cross_after == []
        assert after.score.overall > before.score.overall


def test_cli_scan_cross_layer_requires_manifests_and_runs() -> None:
    runner = CliRunner()
    missing = runner.invoke(cli_app, ["scan", "--provider", "cross-layer"])
    assert missing.exit_code == 2

    with patch("cloudsentinel.cli.main.run_cross_layer_scan") as mock_cross:
        scope = ScanScope(services=("s3",), use_localstack=False, endpoint_url=None)
        with mock_aws():
            session = boto3.Session(region_name="us-east-1")
            _seed_aws_cross_layer_lab(session)
            fake_result, res_map = run_cross_layer_scan(
                scope,
                Path("lab/cross-layer/manifests/irsa-vulnerable.yaml"),
                session_manager=AWSSessionManager(scope, session=session),
            )
        mock_cross.return_value = (fake_result, res_map)
        ok = runner.invoke(
            cli_app,
            [
                "scan",
                "--provider",
                "cross-layer",
                "--manifests",
                "lab/cross-layer/manifests/irsa-vulnerable.yaml",
            ],
        )
        assert ok.exit_code == 0, ok.output
        assert "Coverage:" in ok.output
