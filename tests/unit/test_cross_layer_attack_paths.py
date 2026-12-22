"""Unit tests for cross-layer Kubernetes (IRSA / EKS Pod Identity) -> AWS attack paths."""

from __future__ import annotations

from pathlib import Path

from cloudsentinel.checks.kubernetes import load_all_kubernetes_checks
from cloudsentinel.checks.registry import evaluate_checks
from cloudsentinel.core.models import (
    Confidence,
    ExposureContext,
    ProviderType,
    Resource,
    SensitivityLevel,
    Severity,
)
from cloudsentinel.graph import AttackGraphBuilder, analyze_attack_path_leverage
from cloudsentinel.providers.kubernetes import KubernetesManifestCollector

_IRSA_MANIFEST = """apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: public-api
  namespace: prod
spec:
  rules:
    - host: api.example.com
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: checkout-sa
  namespace: prod
  annotations:
    eks.amazonaws.com/role-arn: arn:aws:iam::123456789012:role/checkout-irsa-role
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: checkout-api
  namespace: prod
spec:
  template:
    spec:
      serviceAccountName: checkout-sa
      containers:
        - name: api
          image: ghcr.io/acme/checkout:1.4.2
          securityContext:
            privileged: true
            runAsUser: 0
"""


def _aws_irsa_resources() -> list[Resource]:
    role = Resource(
        uid="aws:123456789012:global:iam:role/checkout-irsa-role",
        provider=ProviderType.AWS,
        account_id="123456789012",
        region="global",
        service="iam",
        resource_type="aws_iam_role",
        native_id="checkout-irsa-role",
        name="checkout-irsa-role",
        attributes={
            "role_name": "checkout-irsa-role",
            "arn": "arn:aws:iam::123456789012:role/checkout-irsa-role",
            "assume_role_policy": {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {
                            "Federated": (
                                "arn:aws:iam::123456789012:oidc-provider/"
                                "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B716D3041E"
                            )
                        },
                        "Action": "sts:AssumeRoleWithWebIdentity",
                        "Condition": {
                            "StringEquals": {
                                "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLE:sub": (
                                    "system:serviceaccount:prod:checkout-sa"
                                )
                            }
                        },
                    }
                ],
            },
            "attached_policies": [
                {
                    "policy_name": "CheckoutWildcardAccess",
                    "policy_arn": "arn:aws:iam::123456789012:policy/CheckoutWildcardAccess",
                    "document": {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Action": ["s3:*", "secretsmanager:GetSecretValue"],
                                "Resource": "*",
                            }
                        ],
                    },
                }
            ],
            "inline_policies": [],
        },
    )
    bucket = Resource(
        uid="aws:123456789012:us-east-1:s3:prod-customer-pii",
        provider=ProviderType.AWS,
        account_id="123456789012",
        region="us-east-1",
        service="s3",
        resource_type="aws_s3_bucket",
        native_id="prod-customer-pii",
        name="prod-customer-pii",
        context=ExposureContext(data_sensitivity=SensitivityLevel.RESTRICTED),
    )
    secret = Resource(
        uid="aws:123456789012:us-east-1:secretsmanager:prod/stripe-key",
        provider=ProviderType.AWS,
        account_id="123456789012",
        region="us-east-1",
        service="secretsmanager",
        resource_type="aws_secretsmanager_secret",
        native_id="prod/stripe-key",
        name="prod/stripe-key",
        attributes={"arn": "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/stripe-key"},
        context=ExposureContext(data_sensitivity=SensitivityLevel.RESTRICTED),
    )
    return [role, bucket, secret]


def test_cross_layer_irsa_chain_evidence_redaction_and_chokepoint_leverage(
    tmp_path: Path,
) -> None:
    (tmp_path / "irsa.yaml").write_text(_IRSA_MANIFEST, encoding="utf-8")
    k8s_col = KubernetesManifestCollector(tmp_path, cluster_name="eks-prod").collect()
    assert k8s_col.evaluation_issues == ()

    k8s_findings = evaluate_checks(k8s_col.resources, load_all_kubernetes_checks())
    all_resources = [*k8s_col.resources, *_aws_irsa_resources()]

    summary = AttackGraphBuilder().build(resources=all_resources, findings=k8s_findings)
    cross_paths = [p for p in summary.paths if p.category == "cross_layer_k8s_aws"]
    assert len(cross_paths) >= 2

    target_types = {p.nodes[-1].node_type for p in cross_paths}
    assert {"storage", "secret"} <= target_types

    s3_path = next(p for p in cross_paths if p.nodes[-1].node_type == "storage")
    assert s3_path.severity == Severity.CRITICAL
    assert s3_path.confidence == Confidence.HIGH
    assert any(e.relation == "IRSA_ASSUME_ROLE" for e in s3_path.edges)
    irsa_edge = next(e for e in s3_path.edges if e.relation == "IRSA_ASSUME_ROLE")
    assert "system:serviceaccount:prod:checkout-sa" in irsa_edge.evidence
    assert "irsa.yaml:" in irsa_edge.evidence

    # Account ID must be redacted across all cross-layer graph artifacts
    for node in summary.nodes:
        assert "123456789012" not in node.label
        assert "123456789012" not in node.node_id
    for edge in summary.edges:
        assert "123456789012" not in edge.evidence
    for path in summary.paths:
        assert "123456789012" not in path.title

    # Chokepoint ranking: fixing SA / Role / Ingress / Deployment kills all cross paths
    leverage = analyze_attack_path_leverage(summary)
    assert leverage
    top_chokepoint = leverage[0]
    assert top_chokepoint.paths_broken >= 2

    # Proving the break: disabling automountServiceAccountToken eliminates all IRSA paths
    hardened_yaml = _IRSA_MANIFEST.replace(
        "      serviceAccountName: checkout-sa",
        "      serviceAccountName: checkout-sa\n      automountServiceAccountToken: false",
    )
    hardened_dir = tmp_path / "hardened"
    hardened_dir.mkdir()
    (hardened_dir / "irsa.yaml").write_text(hardened_yaml, encoding="utf-8")
    hardened_col = KubernetesManifestCollector(hardened_dir, cluster_name="eks-prod").collect()
    hardened_findings = evaluate_checks(hardened_col.resources, load_all_kubernetes_checks())
    hardened_summary = AttackGraphBuilder().build(
        resources=[*hardened_col.resources, *_aws_irsa_resources()],
        findings=hardened_findings,
    )
    assert not [p for p in hardened_summary.paths if p.category == "cross_layer_k8s_aws"]


def test_cross_layer_eks_pod_identity_and_manifest_only_fallback(tmp_path: Path) -> None:
    (tmp_path / "pod-id.yaml").write_text(
        """apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: jobs-ingress
  namespace: data
spec:
  rules:
    - host: jobs.example.com
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: etl-sa
  namespace: data
  annotations:
    eks.amazonaws.com/pod-identity-role-arn: arn:aws:iam::123456789012:role/etl-pod-id-role
---
apiVersion: batch/v1
kind: Job
metadata:
  name: nightly-etl
  namespace: data
spec:
  template:
    spec:
      serviceAccountName: etl-sa
      containers:
        - name: etl
          image: ghcr.io/acme/etl:2.0.0
          securityContext:
            runAsUser: 0
""",
        encoding="utf-8",
    )
    k8s_col = KubernetesManifestCollector(tmp_path, cluster_name="eks-data").collect()
    k8s_findings = evaluate_checks(k8s_col.resources, load_all_kubernetes_checks())

    # 1. Manifest-only (no AWS resources scanned) -> synthetic role node at MEDIUM confidence
    manifest_only = AttackGraphBuilder().build(resources=k8s_col.resources, findings=k8s_findings)
    m_paths = [p for p in manifest_only.paths if p.category == "cross_layer_k8s_aws"]
    assert len(m_paths) == 1
    assert m_paths[0].confidence == Confidence.MEDIUM
    assert any(e.relation == "EKS_POD_IDENTITY" for e in m_paths[0].edges)

    # 2. Correlated with AWS Pod Identity Role -> HIGH confidence reaching S3
    pod_id_role = Resource(
        uid="aws:123456789012:global:iam:role/etl-pod-id-role",
        provider=ProviderType.AWS,
        account_id="123456789012",
        region="global",
        service="iam",
        resource_type="aws_iam_role",
        native_id="etl-pod-id-role",
        name="etl-pod-id-role",
        attributes={
            "role_name": "etl-pod-id-role",
            "arn": "arn:aws:iam::123456789012:role/etl-pod-id-role",
            "assume_role_policy": {
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "pods.eks.amazonaws.com"},
                        "Action": ["sts:AssumeRole", "sts:TagSession"],
                    }
                ]
            },
            "attached_policies": [
                {
                    "policy_name": "EtlS3Read",
                    "document": {
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Action": "s3:GetObject",
                                "Resource": "arn:aws:s3:::raw-lake/*",
                            }
                        ]
                    },
                }
            ],
            "inline_policies": [],
        },
    )
    lake_bucket = Resource(
        uid="aws:123456789012:us-east-1:s3:raw-lake",
        provider=ProviderType.AWS,
        account_id="123456789012",
        region="us-east-1",
        service="s3",
        resource_type="aws_s3_bucket",
        native_id="raw-lake",
        name="raw-lake",
        context=ExposureContext(data_sensitivity=SensitivityLevel.CONFIDENTIAL),
    )
    full = AttackGraphBuilder().build(
        resources=[*k8s_col.resources, pod_id_role, lake_bucket],
        findings=k8s_findings,
    )
    f_paths = [p for p in full.paths if p.category == "cross_layer_k8s_aws"]
    assert len(f_paths) == 1
    assert f_paths[0].confidence == Confidence.HIGH
    assert f_paths[0].nodes[-1].label == "S3:raw-lake"
