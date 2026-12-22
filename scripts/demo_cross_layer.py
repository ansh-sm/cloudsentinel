"""Zero-cost cross-layer Kubernetes IRSA -> AWS attack-path demo (`moto` + `lab/cross-layer`)."""

from __future__ import annotations

import json
from pathlib import Path

import boto3
from moto import mock_aws

from cloudsentinel.core.config import ScanScope
from cloudsentinel.graph import analyze_attack_path_leverage
from cloudsentinel.providers.aws.session import AWSSessionManager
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


def run_demo() -> None:
    lab_dir = Path("lab/cross-layer/manifests")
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
            lab_dir / "irsa-vulnerable.yaml",
            cluster_name="eks-lab",
            session_manager=sm,
        )
        print("=== BEFORE (Vulnerable Cross-Layer K8s IRSA + AWS) ===")
        print(
            f"Score: {before.score.overall:.2f}/100 (Grade {before.score.grade}) | "
            f"Coverage: {before.score.coverage_pct:.1f}% | Findings: {len(before.findings)}"
        )
        if before.attack_graph is not None:
            cross_before = [
                p for p in before.attack_graph.paths if p.category == "cross_layer_k8s_aws"
            ]
            print(f"Cross-Layer Paths Detected: {len(cross_before)}")
            for path in cross_before:
                print(f"  - [{path.severity} / {path.confidence}] {path.title}")
            leverage = analyze_attack_path_leverage(before.attack_graph)
            if leverage:
                top = leverage[0]
                print(
                    f"Highest-Leverage Chokepoint: {top.label} -> "
                    f"fixes {top.paths_broken} path(s): {top.recommended_action}"
                )

        after, _ = run_cross_layer_scan(
            scope,
            lab_dir / "irsa-hardened.yaml",
            cluster_name="eks-lab",
            session_manager=sm,
        )
        print("\n=== AFTER (Hardened Chokepoint: automountServiceAccountToken: false) ===")
        print(
            f"Score: {after.score.overall:.2f}/100 (Grade {after.score.grade}) | "
            f"Coverage: {after.score.coverage_pct:.1f}% | Findings: {len(after.findings)}"
        )
        cross_after = (
            [p for p in after.attack_graph.paths if p.category == "cross_layer_k8s_aws"]
            if after.attack_graph is not None
            else []
        )
        print(f"Cross-Layer Paths Remaining: {len(cross_after)}")


if __name__ == "__main__":
    run_demo()
