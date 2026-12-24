"""Unit tests for strictly read-only live Kubernetes cluster collector (kubeconfig)."""

from __future__ import annotations

import json
import ssl
import urllib.parse
from pathlib import Path
from typing import Any

import yaml
from typer.testing import CliRunner

from cloudsentinel.cli.main import app
from cloudsentinel.core.models import EvaluationReason, ProviderType
from cloudsentinel.providers.kubernetes.cluster_collector import (
    KubernetesClusterCollector,
    _KubeApiHttpError,
)
from cloudsentinel.scan_runner import run_k8s_cluster_scan


def _write_kubeconfig(
    path: Path,
    *,
    server: str = "https://k8s-api.example.internal:6443",
    bearer: str = "k8s-synthetic-fixture-val",
    exec_cfg: dict[str, Any] | None = None,
    insecure_skip_tls: bool = False,
) -> Path:
    user_obj: dict[str, Any] = {}
    if exec_cfg is not None:
        user_obj["exec"] = exec_cfg
    else:
        user_obj["token"] = bearer

    cluster_obj: dict[str, Any] = {"server": server}
    if insecure_skip_tls:
        cluster_obj["insecure-skip-tls-verify"] = True

    doc = {
        "apiVersion": "v1",
        "kind": "Config",
        "current-context": "prod-eks",
        "clusters": [{"name": "prod-eks-cluster", "cluster": cluster_obj}],
        "users": [{"name": "readonly-auditor", "user": user_obj}],
        "contexts": [
            {
                "name": "prod-eks",
                "context": {"cluster": "prod-eks-cluster", "user": "readonly-auditor"},
            }
        ],
    }
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    return path


def test_k8s_cluster_collector_pagination_findings_and_token_safety(tmp_path: Path) -> None:
    kc = _write_kubeconfig(tmp_path / "kubeconfig.yaml")
    requested_urls: list[str] = []
    seen_auth: list[str] = []

    def fake_http_get(
        url: str,
        headers: dict[str, str],
        ssl_ctx: ssl.SSLContext | None,
    ) -> tuple[int, dict[str, Any]]:
        assert ssl_ctx is not None
        requested_urls.append(url)
        seen_auth.append(headers.get("Authorization", ""))
        if "/pods" in url:
            if "continue=page2" in url:
                return 200, {
                    "metadata": {},
                    "items": [
                        {
                            "metadata": {"name": "hardened-pod", "namespace": "prod"},
                            "spec": {
                                "automountServiceAccountToken": False,
                                "securityContext": {"runAsNonRoot": True, "runAsUser": 10001},
                                "containers": [
                                    {
                                        "name": "app",
                                        "image": "alpine:3.20",
                                        "securityContext": {
                                            "privileged": False,
                                            "allowPrivilegeEscalation": False,
                                            "readOnlyRootFilesystem": True,
                                        },
                                        "resources": {"limits": {"cpu": "250m", "memory": "256Mi"}},
                                    }
                                ],
                            },
                        }
                    ],
                }
            return 200, {
                "metadata": {"continue": "page2"},
                "items": [
                    {
                        "metadata": {"name": "priv-pod", "namespace": "prod"},
                        "spec": {
                            "hostNetwork": True,
                            "serviceAccountName": "irsa-sa",
                            "containers": [
                                {
                                    "name": "runner",
                                    "image": "alpine:3.20",
                                    "securityContext": {"privileged": True},
                                }
                            ],
                        },
                    }
                ],
            }
        if "/serviceaccounts" in url:
            return 200, {
                "metadata": {},
                "items": [
                    {
                        "metadata": {
                            "name": "irsa-sa",
                            "namespace": "prod",
                            "annotations": {
                                "eks.amazonaws.com/role-arn": (
                                    "arn:aws:iam::123456789012:role/eks-s3-admin"
                                )
                            },
                        }
                    }
                ],
            }
        if "/clusterrolebindings" in url:
            return 200, {
                "metadata": {},
                "items": [
                    {
                        "metadata": {"name": "bad-admin-binding"},
                        "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
                        "subjects": [
                            {"kind": "ServiceAccount", "name": "irsa-sa", "namespace": "prod"}
                        ],
                    }
                ],
            }
        if "/services" in url:
            return 200, {
                "metadata": {},
                "items": [
                    {
                        "metadata": {"name": "public-api", "namespace": "prod"},
                        "spec": {"type": "LoadBalancer"},
                    }
                ],
            }
        return 200, {"metadata": {}, "items": []}

    result, resources = run_k8s_cluster_scan(
        kc,
        namespace="prod",
        http_get=fake_http_get,
    )
    assert result.provider == ProviderType.KUBERNETES
    assert not result.evaluation_issues
    assert len(resources) == 5
    assert any("continue=page2" in u for u in requested_urls)
    assert all(
        urllib.parse.urlparse(u).scheme == "https"
        and urllib.parse.urlparse(u).netloc == "k8s-api.example.internal:6443"
        for u in requested_urls
    )
    assert all("/namespaces/prod/" in u or "clusterrole" in u for u in requested_urls)
    assert all(a == "Bearer k8s-synthetic-fixture-val" for a in seen_auth)

    # Never persist bearer token inside scan artifacts or resources
    dumped = result.model_dump_json()
    assert "k8s-synthetic-fixture-val" not in dumped

    check_ids = {f.check_id for f in result.findings}
    assert "CS-K8S-001" in check_ids
    assert "CS-K8S-003" in check_ids
    assert "CS-K8S-006" in check_ids


def test_k8s_cluster_collector_security_blocks_and_access_denied(tmp_path: Path) -> None:
    exec_kc = _write_kubeconfig(
        tmp_path / "exec.yaml",
        exec_cfg={"apiVersion": "client.authentication.k8s.io/v1beta1", "command": "evil-cmd"},
    )
    res_exec = KubernetesClusterCollector(exec_kc).collect()
    assert len(res_exec.resources) == 0
    assert res_exec.evaluation_issues[0].reason == EvaluationReason.NOT_SUPPORTED
    assert "user.exec" in res_exec.evaluation_issues[0].message

    skip_tls_kc = _write_kubeconfig(tmp_path / "skip.yaml", insecure_skip_tls=True)
    res_skip = KubernetesClusterCollector(skip_tls_kc).collect()
    assert res_skip.evaluation_issues[0].reason == EvaluationReason.NOT_SUPPORTED

    http_kc = _write_kubeconfig(
        tmp_path / "http.yaml", server="http://unencrypted.example.internal:8080"
    )
    res_http = KubernetesClusterCollector(http_kc).collect()
    assert res_http.evaluation_issues[0].reason == EvaluationReason.NOT_SUPPORTED

    good_kc = _write_kubeconfig(tmp_path / "good.yaml")

    def denied_http_get(
        url: str,
        headers: dict[str, str],
        ssl_ctx: ssl.SSLContext | None,
    ) -> tuple[int, dict[str, Any]]:
        del headers, ssl_ctx
        if "/clusterrolebindings" in url:
            raise _KubeApiHttpError(403, "Forbidden")
        if "/networkpolicies" in url:
            raise _KubeApiHttpError(429, "TooManyRequests")
        return 200, {"metadata": {}, "items": []}

    res_partial = KubernetesClusterCollector(good_kc, http_get=denied_http_get).collect()
    reasons = {i.reason for i in res_partial.evaluation_issues}
    assert reasons == {EvaluationReason.ACCESS_DENIED, EvaluationReason.THROTTLED}


def test_cli_scan_k8s_cluster_requires_kubeconfig_and_scans_mocked(
    tmp_path: Path, monkeypatch: Any
) -> None:
    runner = CliRunner()
    bad = runner.invoke(app, ["scan", "--provider", "k8s-cluster"])
    assert bad.exit_code == 2

    kc = _write_kubeconfig(tmp_path / "cli-kc.yaml")

    def fake_get(url: str, headers: dict[str, str], ssl_ctx: Any) -> tuple[int, dict[str, Any]]:
        del url, headers, ssl_ctx
        return 200, {"metadata": {}, "items": []}

    monkeypatch.setattr(
        "cloudsentinel.providers.kubernetes.cluster_collector._default_http_get",
        fake_get,
    )
    res = runner.invoke(
        app,
        ["scan", "--provider", "k8s-cluster", "--kubeconfig", str(kc), "--format", "json"],
    )
    assert res.exit_code == 0, res.output
    payload = json.loads(res.stdout)
    assert payload["provider"] == "kubernetes"
    assert payload["score"]["overall"] == 100.0


def test_k8s_cluster_token_env_and_stdin_override_exec_safely(
    tmp_path: Path, monkeypatch: Any
) -> None:
    exec_kc = _write_kubeconfig(
        tmp_path / "eks-exec.yaml",
        exec_cfg={"apiVersion": "client.authentication.k8s.io/v1beta1", "command": "aws"},
    )
    seen_headers: list[str] = []

    def fake_get(url: str, headers: dict[str, str], ssl_ctx: Any) -> tuple[int, dict[str, Any]]:
        del url, ssl_ctx
        seen_headers.append(headers.get("Authorization", ""))
        return 200, {"metadata": {}, "items": []}

    monkeypatch.setattr(
        "cloudsentinel.providers.kubernetes.cluster_collector._default_http_get",
        fake_get,
    )
    runner = CliRunner()

    # 1. Explicit --token-env overrides exec safely without executing `aws`
    monkeypatch.setenv("CUSTOM_EKS_TOK", "Bearer eks-short-lived-val")
    res_env = runner.invoke(
        app,
        [
            "scan",
            "--provider",
            "k8s-cluster",
            "--kubeconfig",
            str(exec_kc),
            "--token-env",
            "CUSTOM_EKS_TOK",
            "--format",
            "json",
        ],
    )
    assert res_env.exit_code == 0, res_env.output
    assert seen_headers and all(h == "Bearer eks-short-lived-val" for h in seen_headers)
    assert "eks-short-lived-val" not in res_env.stdout

    # 2. --token-stdin reads token from stdin and never persists it
    seen_headers.clear()
    res_stdin = runner.invoke(
        app,
        [
            "scan",
            "--provider",
            "k8s-cluster",
            "--kubeconfig",
            str(exec_kc),
            "--token-stdin",
            "--format",
            "json",
        ],
        input="stdin-short-lived-val\n",
    )
    assert res_stdin.exit_code == 0, res_stdin.output
    assert seen_headers and all(h == "Bearer stdin-short-lived-val" for h in seen_headers)
    assert "stdin-short-lived-val" not in res_stdin.stdout

    # 3. Empty --token-stdin fails closed with exit code 2
    res_empty = runner.invoke(
        app,
        ["scan", "--provider", "k8s-cluster", "--kubeconfig", str(exec_kc), "--token-stdin"],
        input="   \n",
    )
    assert res_empty.exit_code == 2
