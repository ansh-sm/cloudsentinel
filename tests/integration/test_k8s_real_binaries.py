"""Integration tests exercising real pinned Helm and Kustomize binaries."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from cloudsentinel.checks.kubernetes import load_all_kubernetes_checks
from cloudsentinel.checks.registry import evaluate_checks
from cloudsentinel.core.models import EvaluationReason
from cloudsentinel.providers.kubernetes import KubernetesManifestCollector


@pytest.mark.integration
@pytest.mark.k8s_binaries
def test_real_helm_and_kustomize_binaries_offline(tmp_path: Path) -> None:
    assert shutil.which("helm"), "helm binary must be installed in k8s_binaries CI job"
    assert shutil.which("kustomize"), "kustomize binary must be installed in k8s_binaries CI job"

    chart_dir = tmp_path / "real-helm-chart"
    (chart_dir / "templates").mkdir(parents=True)
    (chart_dir / "Chart.yaml").write_text(
        "apiVersion: v2\nname: real-helm-chart\nversion: 0.1.0\n",
        encoding="utf-8",
    )
    (chart_dir / "values.yaml").write_text("image: nginx:1.27\n", encoding="utf-8")
    (chart_dir / "templates" / "deploy.yaml").write_text(
        """apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ .Release.Name }}-web
  namespace: prod
spec:
  template:
    spec:
      containers:
        - name: web
          image: {{ .Values.image }}
          securityContext:
            privileged: true
""",
        encoding="utf-8",
    )

    k_dir = tmp_path / "real-kustomize"
    k_dir.mkdir()
    (k_dir / "kustomization.yaml").write_text(
        "apiVersion: kustomize.config.k8s.io/v1beta1\n"
        "kind: Kustomization\nresources:\n  - pod.yaml\n",
        encoding="utf-8",
    )
    (k_dir / "pod.yaml").write_text(
        """apiVersion: v1
kind: Pod
metadata:
  name: kustomize-real-pod
  namespace: prod
spec:
  containers:
    - name: app
      image: busybox:1.36
      securityContext:
        runAsUser: 0
""",
        encoding="utf-8",
    )

    col = KubernetesManifestCollector(tmp_path).collect()
    assert col.evaluation_issues == ()
    names = {r.name for r in col.resources}
    assert "prod/Deployment/real-helm-chart-web" in names
    assert "prod/Pod/kustomize-real-pod" in names

    findings = evaluate_checks(col.resources, load_all_kubernetes_checks())
    check_ids = {f.check_id for f in findings}
    assert {"CS-K8S-001", "CS-K8S-002"} <= check_ids

    # Hostile Kustomize plugin key must be blocked before invoking real binary
    bad_dir = tmp_path / "hostile-plugin"
    bad_dir.mkdir()
    (bad_dir / "kustomization.yaml").write_text(
        "apiVersion: kustomize.config.k8s.io/v1beta1\n"
        "kind: Kustomization\ngenerators:\n  - evil.yaml\n",
        encoding="utf-8",
    )
    bad_col = KubernetesManifestCollector(bad_dir).collect()
    assert len(bad_col.evaluation_issues) == 1
    assert bad_col.evaluation_issues[0].reason == EvaluationReason.ACCESS_DENIED
