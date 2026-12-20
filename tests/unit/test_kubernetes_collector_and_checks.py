"""Unit tests for Kubernetes manifest collector, line tracking, and CS-K8S-001..006."""

from __future__ import annotations

from pathlib import Path

from cloudsentinel.checks.kubernetes import load_all_kubernetes_checks
from cloudsentinel.checks.registry import evaluate_checks
from cloudsentinel.core.models import Confidence, EvaluationReason, ProviderType
from cloudsentinel.providers.kubernetes import KubernetesManifestCollector
from cloudsentinel.scoring import RiskEngine

_VULN_YAML = """apiVersion: apps/v1
kind: Deployment
metadata:
  name: vuln-api
  namespace: prod
spec:
  template:
    spec:
      hostNetwork: true
      volumes:
        - name: node-root
          hostPath:
            path: /var/run/docker.sock
      containers:
        - name: api
          image: myapp:latest
          securityContext:
            privileged: true
            runAsUser: 0
            capabilities:
              add: ["SYS_ADMIN"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: bad-admin-binding
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-admin
subjects:
  - kind: ServiceAccount
    name: default
    namespace: prod
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: vuln-http-ingress
  namespace: prod
spec:
  rules:
    - host: api.example.com
"""

_SHA_PIN = "0123456789abcdef" * 4

_COMPLIANT_YAML = """apiVersion: apps/v1
kind: Deployment
metadata:
  name: hardened-api
  namespace: secure-app
spec:
  template:
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
      containers:
        - name: api
          image: ghcr.io/org/api:v1.2.3@sha256:__SHA_PIN__
          securityContext:
            allowPrivilegeEscalation: false
            runAsNonRoot: true
            capabilities:
              drop: ["ALL"]
          resources:
            limits:
              cpu: "500m"
              memory: "256Mi"
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: reader-role
  namespace: secure-app
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    verbs: ["get", "list"]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny
  namespace: secure-app
spec:
  podSelector: {}
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: tls-ingress
  namespace: secure-app
spec:
  tls:
    - hosts: ["api.example.com"]
      secretName: api-tls
""".replace("__SHA_PIN__", _SHA_PIN)


def test_kubernetes_collector_and_checks_vulnerable_vs_compliant(tmp_path: Path) -> None:
    (tmp_path / "vuln.yaml").write_text(_VULN_YAML, encoding="utf-8")
    (tmp_path / "compliant.yaml").write_text(_COMPLIANT_YAML, encoding="utf-8")

    col = KubernetesManifestCollector(tmp_path, cluster_name="test-eks").collect()
    assert col.evaluation_issues == ()
    assert len(col.resources) == 7
    assert all(r.provider == ProviderType.KUBERNETES for r in col.resources)

    # Verify exact YAML line spans tracked
    vuln_deploy = next(r for r in col.resources if r.native_id == "Deployment/vuln-api")
    assert vuln_deploy.attributes["start_line"] == 1
    assert vuln_deploy.attributes["end_line"] >= 20

    findings = evaluate_checks(col.resources, load_all_kubernetes_checks())
    ids_by_res = {(f.check_id, f.resource.native_id) for f in findings}
    assert ("CS-K8S-001", "Deployment/vuln-api") in ids_by_res
    assert ("CS-K8S-002", "Deployment/vuln-api") in ids_by_res
    assert ("CS-K8S-003", "Deployment/vuln-api") in ids_by_res
    assert ("CS-K8S-004", "ClusterRoleBinding/bad-admin-binding") in ids_by_res
    assert ("CS-K8S-005", "Ingress/vuln-http-ingress") in ids_by_res
    assert ("CS-K8S-006", "Deployment/vuln-api") in ids_by_res
    assert ("CS-K8S-007", "Deployment/vuln-api") in ids_by_res

    # Compliant resources must produce zero findings
    compliant_ids = {"Deployment/hardened-api", "Role/reader-role", "Ingress/tls-ingress"}
    assert not any(f.resource.native_id in compliant_ids for f in findings)

    # Feeds seamlessly into RiskEngine (provider-agnostic proof)
    scored = RiskEngine().score_findings(findings, col.resources)
    posture = RiskEngine().score_posture(scored, resources=col.resources)
    assert 0.0 <= posture.overall < 100.0


def test_kubernetes_false_positive_confidence_and_fail_loud_issues(tmp_path: Path) -> None:
    (tmp_path / "sys.yaml").write_text(
        """apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: cni-node
  namespace: kube-system
spec:
  template:
    spec:
      hostNetwork: true
      containers:
        - name: cni
          image: cni:v1.0.0
          securityContext:
            runAsNonRoot: true
            capabilities:
              add: ["NET_ADMIN"]
          resources:
            limits:
              cpu: "100m"
              memory: "128Mi"
""",
        encoding="utf-8",
    )
    (tmp_path / "bad.yaml").write_text("::: [unclosed yaml", encoding="utf-8")

    col = KubernetesManifestCollector(tmp_path).collect()
    assert len(col.evaluation_issues) == 1
    assert col.evaluation_issues[0].reason == EvaluationReason.API_ERROR

    findings = evaluate_checks(col.resources, load_all_kubernetes_checks())
    assert findings
    assert all(f.confidence == Confidence.MEDIUM for f in findings)


def test_kubernetes_missing_path_fails_loud(tmp_path: Path) -> None:
    col = KubernetesManifestCollector(tmp_path / "does-not-exist").collect()
    assert col.resources == ()
    assert len(col.evaluation_issues) == 1
    assert col.evaluation_issues[0].reason == EvaluationReason.NOT_SUPPORTED
