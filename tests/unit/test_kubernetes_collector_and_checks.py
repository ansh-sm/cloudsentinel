"""Unit tests for Kubernetes manifest collector, line tracking, and CS-K8S-001..006."""

from __future__ import annotations

import subprocess
from pathlib import Path

from cloudsentinel.checks.kubernetes import load_all_kubernetes_checks
from cloudsentinel.checks.registry import evaluate_checks
from cloudsentinel.core.models import Confidence, EvaluationReason, ProviderType
from cloudsentinel.providers.kubernetes import CommandOutput, KubernetesManifestCollector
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
    assert ("CS-K8S-009", "Deployment/vuln-api") in ids_by_res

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


def test_kubernetes_helm_chart_offline_render(tmp_path: Path) -> None:
    chart_dir = tmp_path / "web-chart"
    (chart_dir / "templates").mkdir(parents=True)
    (chart_dir / "Chart.yaml").write_text(
        "apiVersion: v2\nname: web-chart\nversion: 0.1.0\n", encoding="utf-8"
    )
    # Raw Go template would fail yaml.SafeLoader if walked directly
    (chart_dir / "templates" / "deploy.yaml").write_text(
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {{ .Release.Name }}\n",
        encoding="utf-8",
    )

    seen_calls: list[tuple[list[str], Path]] = []

    def fake_runner(argv: object, cwd: Path, timeout_s: int) -> CommandOutput:
        cmd = list(argv)  # type: ignore[arg-type]
        seen_calls.append((cmd, cwd))
        return CommandOutput(
            returncode=0,
            stdout="""---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web-chart-app
  namespace: prod
spec:
  template:
    spec:
      containers:
        - name: web
          image: nginx:1.25
          securityContext:
            privileged: true
""",
        )

    col = KubernetesManifestCollector(
        tmp_path,
        command_runner=fake_runner,
        which=lambda tool: f"/usr/bin/{tool}" if tool == "helm" else None,
    ).collect()

    assert col.evaluation_issues == ()
    assert len(col.resources) == 1
    assert col.resources[0].name == "prod/Deployment/web-chart-app"
    assert seen_calls == [
        (["/usr/bin/helm", "template", "web-chart", ".", "--dry-run=client"], chart_dir)
    ]
    findings = evaluate_checks(col.resources, load_all_kubernetes_checks())
    assert any(f.check_id == "CS-K8S-001" for f in findings)


def test_kubernetes_kustomize_kubectl_fallback_and_missing_cli_fail_loud(tmp_path: Path) -> None:
    overlay_dir = tmp_path / "overlay"
    overlay_dir.mkdir()
    (overlay_dir / "kustomization.yaml").write_text(
        "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources: []\n",
        encoding="utf-8",
    )

    missing_col = KubernetesManifestCollector(
        tmp_path,
        which=lambda _tool: None,
    ).collect()
    assert missing_col.resources == ()
    assert len(missing_col.evaluation_issues) == 1
    assert missing_col.evaluation_issues[0].reason == EvaluationReason.NOT_SUPPORTED
    assert "kustomize" in missing_col.evaluation_issues[0].message

    seen_calls: list[list[str]] = []

    def fake_runner(argv: object, _cwd: Path, _timeout_s: int) -> CommandOutput:
        cmd = list(argv)  # type: ignore[arg-type]
        seen_calls.append(cmd)
        return CommandOutput(
            returncode=0,
            stdout="""apiVersion: v1
kind: Pod
metadata:
  name: kustomize-pod
  namespace: staging
spec:
  containers:
    - name: app
      image: busybox:1.36
""",
        )

    ok_col = KubernetesManifestCollector(
        tmp_path,
        command_runner=fake_runner,
        which=lambda tool: "/usr/bin/kubectl" if tool == "kubectl" else None,
    ).collect()
    assert ok_col.evaluation_issues == ()
    assert len(ok_col.resources) == 1
    assert ok_col.resources[0].name == "staging/Pod/kustomize-pod"
    assert seen_calls == [
        ["/usr/bin/kubectl", "kustomize", "--load-restrictor=LoadRestrictionsRootOnly", "."]
    ]


def test_kubernetes_renderer_error_and_timeout_fail_loud(tmp_path: Path) -> None:
    chart_dir = tmp_path / "bad-chart"
    chart_dir.mkdir()
    (chart_dir / "Chart.yaml").write_text(
        "apiVersion: v2\nname: bad-chart\nversion: 0.1.0\n", encoding="utf-8"
    )

    def fail_runner(_argv: object, _cwd: Path, _timeout_s: int) -> CommandOutput:
        return CommandOutput(returncode=1, stdout="", stderr="Error: 123456789012 template failed")

    err_col = KubernetesManifestCollector(
        tmp_path,
        command_runner=fail_runner,
        which=lambda tool: "/usr/bin/helm" if tool == "helm" else None,
    ).collect()
    assert len(err_col.evaluation_issues) == 1
    assert err_col.evaluation_issues[0].reason == EvaluationReason.API_ERROR
    assert "123456789012" not in err_col.evaluation_issues[0].message

    def timeout_runner(_argv: object, _cwd: Path, timeout_s: int) -> CommandOutput:
        raise subprocess.TimeoutExpired(cmd="helm", timeout=timeout_s)

    to_col = KubernetesManifestCollector(
        tmp_path,
        command_runner=timeout_runner,
        which=lambda tool: "/usr/bin/helm" if tool == "helm" else None,
    ).collect()
    assert len(to_col.evaluation_issues) == 1
    assert to_col.evaluation_issues[0].reason == EvaluationReason.API_ERROR
    assert "timed out" in to_col.evaluation_issues[0].message


def test_kubernetes_hostile_helm_and_kustomize_blocked(tmp_path: Path) -> None:
    # 1. Remote Helm dependency blocked before invoking binary
    remote_chart = tmp_path / "remote-chart"
    remote_chart.mkdir()
    (remote_chart / "Chart.yaml").write_text(
        """apiVersion: v2
name: remote-chart
version: 0.1.0
dependencies:
  - name: evil
    version: 1.0.0
    repository: https://evil.example.com/charts
""",
        encoding="utf-8",
    )
    called = False

    def should_not_run(_argv: object, _cwd: Path, _timeout_s: int) -> CommandOutput:
        nonlocal called
        called = True
        return CommandOutput(returncode=0, stdout="")

    remote_col = KubernetesManifestCollector(
        remote_chart,
        command_runner=should_not_run,
        which=lambda tool: f"/usr/bin/{tool}",
    ).collect()
    assert not called
    assert len(remote_col.evaluation_issues) == 1
    assert remote_col.evaluation_issues[0].reason == EvaluationReason.ACCESS_DENIED

    # 2. Kustomize exec/generators plugin, remote base, and .. escape blocked
    for name, body in (
        (
            "k-plugin",
            "apiVersion: kustomize.config.k8s.io/v1beta1\n"
            "kind: Kustomization\ngenerators:\n  - plugin.yaml\n",
        ),
        (
            "k-remote",
            "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources:\n  - https://evil.example.com/pod.yaml\n",
        ),
        (
            "k-escape",
            "apiVersion: kustomize.config.k8s.io/v1beta1\n"
            "kind: Kustomization\nresources:\n  - ../../etc/passwd\n",
        ),
    ):
        kdir = tmp_path / name
        kdir.mkdir()
        (kdir / "kustomization.yaml").write_text(body, encoding="utf-8")
        res = KubernetesManifestCollector(
            kdir,
            command_runner=should_not_run,
            which=lambda tool: f"/usr/bin/{tool}",
        ).collect()
        assert not called
        assert len(res.evaluation_issues) == 1
        assert res.evaluation_issues[0].reason == EvaluationReason.ACCESS_DENIED

    # 3. Malicious directory name cannot inject CLI flags + oversized output rejected
    evil_dir = tmp_path / "--post-renderer=evil"
    evil_dir.mkdir()
    (evil_dir / "Chart.yaml").write_text(
        "apiVersion: v2\nname: benign\nversion: 0.1.0\n", encoding="utf-8"
    )
    seen_argv: list[str] = []

    def huge_runner(argv: object, _cwd: Path, _timeout_s: int) -> CommandOutput:
        seen_argv.extend(list(argv))  # type: ignore[arg-type]
        return CommandOutput(returncode=0, stdout="a" * (4 * 1024 * 1024 + 10))

    huge_col = KubernetesManifestCollector(
        evil_dir,
        command_runner=huge_runner,
        which=lambda tool: "/usr/bin/helm" if tool == "helm" else None,
    ).collect()
    assert seen_argv == ["/usr/bin/helm", "template", "post-renderer-evil", ".", "--dry-run=client"]
    assert len(huge_col.evaluation_issues) == 1
    assert huge_col.evaluation_issues[0].reason == EvaluationReason.NOT_SUPPORTED


def test_k8s_009_drop_all_capabilities_variants(tmp_path: Path) -> None:
    (tmp_path / "caps.yaml").write_text(
        """apiVersion: apps/v1
kind: Deployment
metadata:
  name: no-caps-drop
  namespace: app
spec:
  template:
    spec:
      containers:
        - name: web
          image: nginx:1.27
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: partial-drop
  namespace: app
spec:
  template:
    spec:
      containers:
        - name: worker
          image: app:1.0.0
          securityContext:
            capabilities:
              drop: ["NET_RAW"]
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: drops-all-lower
  namespace: app
spec:
  template:
    spec:
      containers:
        - name: api
          image: app:1.0.0
          securityContext:
            capabilities:
              drop: ["all"]
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: drops-cap-all
  namespace: app
spec:
  template:
    spec:
      containers:
        - name: api
          image: app:1.0.0
          securityContext:
            capabilities:
              drop: ["CAP_ALL"]
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: drops-all-add-net-bind
  namespace: app
spec:
  template:
    spec:
      containers:
        - name: web
          image: nginx:1.27
          securityContext:
            capabilities:
              drop: ["ALL"]
              add: ["NET_BIND_SERVICE"]
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: init-missing-drop-all
  namespace: app
spec:
  template:
    spec:
      initContainers:
        - name: init-db
          image: busybox:1.36
      containers:
        - name: api
          image: app:1.0.0
          securityContext:
            capabilities:
              drop: ["ALL"]
""",
        encoding="utf-8",
    )
    col = KubernetesManifestCollector(tmp_path, cluster_name="caps-test").collect()
    assert col.evaluation_issues == ()
    findings = evaluate_checks(col.resources, load_all_kubernetes_checks())
    flagged = {f.resource.native_id for f in findings if f.check_id == "CS-K8S-009"}
    assert flagged == {
        "Deployment/no-caps-drop",
        "Deployment/partial-drop",
        "Deployment/init-missing-drop-all",
    }
    partial = next(
        f
        for f in findings
        if f.check_id == "CS-K8S-009" and f.resource.native_id == "Deployment/partial-drop"
    )
    assert partial.metadata.compliance["CIS_K8S"] == ("5.2.9",)
    assert partial.evidence[0].raw_facts["containers_missing_drop_all"] == ["worker"]
    init_finding = next(
        f
        for f in findings
        if f.check_id == "CS-K8S-009" and f.resource.native_id == "Deployment/init-missing-drop-all"
    )
    assert init_finding.evidence[0].raw_facts["containers_missing_drop_all"] == ["init-db"]
