"""Unit and TestClient tests for CloudSentinel FastAPI /v1 endpoints and auth."""

from __future__ import annotations

import secrets
from pathlib import Path
from unittest.mock import patch

import boto3
from fastapi.testclient import TestClient
from moto import mock_aws
from typer.testing import CliRunner

from cloudsentinel.api import create_app
from cloudsentinel.cli.main import app as cli_app
from cloudsentinel.core.config import ScanScope
from cloudsentinel.core.models import Resource, ScanResult
from cloudsentinel.providers.aws.session import AWSSessionManager
from cloudsentinel.scan_runner import run_aws_scan

_API_KEY = secrets.token_hex(16)


def _moto_runner(scope: ScanScope) -> tuple[ScanResult, dict[str, Resource]]:
    with mock_aws():
        session = boto3.Session(region_name="us-east-1")
        s3 = session.client("s3")
        s3.create_bucket(Bucket="api-vuln-bucket")
        s3.put_bucket_acl(Bucket="api-vuln-bucket", ACL="public-read")

        iam = session.client("iam")
        iam.create_user(UserName="api-alice")
        iam.create_login_profile(
            UserName="api-alice",
            Password="TempPassword123!",
            PasswordResetRequired=False,
        )

        moto_scope = scope.model_copy(update={"use_localstack": False, "endpoint_url": None})
        return run_aws_scan(
            moto_scope,
            session_manager=AWSSessionManager(moto_scope, session=session),
        )


def test_api_fail_closed_auth_and_health(tmp_path: Path) -> None:
    db_file = tmp_path / "unconfigured.db"
    unconfigured_app = create_app(db_path=db_file, api_key=None, allow_insecure_no_auth=False)
    unconfigured_client = TestClient(unconfigured_app)

    health = unconfigured_client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    # Unconfigured API key must fail closed with 503
    assert unconfigured_client.get("/v1/score").status_code == 503

    secured_app = create_app(db_path=db_file, api_key=_API_KEY)
    secured_client = TestClient(secured_app)
    assert secured_client.get("/v1/score").status_code == 401
    assert secured_client.get("/v1/score", headers={"X-API-Key": "wrong-key"}).status_code == 401
    # Valid key but empty DB -> 404
    assert secured_client.get("/v1/score", headers={"X-API-Key": _API_KEY}).status_code == 404


def test_api_v1_scan_score_findings_detail_and_history(tmp_path: Path) -> None:
    db_file = tmp_path / "api.db"
    api = create_app(
        db_path=db_file,
        api_key=_API_KEY,
        scan_runner=_moto_runner,
    )
    client = TestClient(api)
    headers = {"X-API-Key": _API_KEY}

    # OpenAPI schema published and non-empty
    openapi = client.get("/openapi.json")
    assert openapi.status_code == 200
    paths = openapi.json()["paths"]
    assert {
        "/health",
        "/v1/score",
        "/v1/findings",
        "/v1/findings/{finding_id}",
        "/v1/history",
        "/v1/scan",
    } <= set(paths.keys())

    # Trigger background scan via Bearer header too (OIDC-ready path)
    scan_resp = client.post(
        "/v1/scan",
        json={"regions": ["us-east-1"]},
        headers={"Authorization": f"Bearer {_API_KEY}"},
    )
    assert scan_resp.status_code == 202
    job_id = scan_resp.json()["job_id"]

    job_status = client.get(f"/v1/scans/{job_id}", headers=headers)
    assert job_status.status_code == 200
    assert job_status.json()["status"] == "completed"
    scan_id = job_status.json()["scan_id"]

    score_resp = client.get("/v1/score", headers=headers)
    assert score_resp.status_code == 200
    assert score_resp.json()["scan_id"] == scan_id
    assert 0.0 <= score_resp.json()["score"]["overall"] <= 100.0

    # Pagination & filtering
    page1 = client.get("/v1/findings?service=s3&limit=1&offset=0", headers=headers)
    assert page1.status_code == 200
    p1_data = page1.json()
    assert p1_data["total"] >= 1
    assert len(p1_data["items"]) == 1

    crit_only = client.get("/v1/findings?severity=CRITICAL&status=OPEN", headers=headers)
    assert crit_only.status_code == 200
    assert all(item["severity"] == "CRITICAL" for item in crit_only.json()["items"])

    # Detail endpoint with Terraform fix
    s3_public_id = next(
        item["finding_id"]
        for item in client.get("/v1/findings?service=s3&limit=50", headers=headers).json()["items"]
        if item["check_id"] == "CS-AWS-S3-001"
    )
    detail = client.get(f"/v1/findings/{s3_public_id}", headers=headers)
    assert detail.status_code == 200
    assert "aws_s3_bucket_public_access_block" in detail.json()["remediation"]["code"]

    assert client.get("/v1/findings/nonexistent-id", headers=headers).status_code == 404
    assert client.get("/v1/scans/nonexistent-job", headers=headers).status_code == 404

    history = client.get("/v1/history", headers=headers)
    assert history.status_code == 200
    assert len(history.json()["scans"]) == 1
    assert history.json()["scans"][0]["scan_id"] == scan_id


def test_cli_serve_command_guards_auth_and_invokes_uvicorn(tmp_path: Path) -> None:
    runner = CliRunner()
    db_file = tmp_path / "srv.db"

    refused = runner.invoke(cli_app, ["serve", "--db", str(db_file)])
    assert refused.exit_code == 2

    with patch("cloudsentinel.cli.main.uvicorn.run") as mock_run:
        ok = runner.invoke(
            cli_app,
            ["serve", "--db", str(db_file), "--api-key", _API_KEY, "--port", "9090"],
        )
        assert ok.exit_code == 0, ok.output
        assert mock_run.called
        _, kwargs = mock_run.call_args
        assert kwargs["host"] == "127.0.0.1"
        assert kwargs["port"] == 9090


def test_api_v1_kubernetes_scan_and_path_traversal_guard(tmp_path: Path) -> None:
    manifest_dir = tmp_path / "manifests"
    manifest_dir.mkdir()
    outside_file = tmp_path / "outside.yaml"
    outside_file.write_text(
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: outside\n", encoding="utf-8"
    )
    vuln_manifest = manifest_dir / "vuln-pod.yaml"
    vuln_manifest.write_text(
        """apiVersion: v1
kind: Pod
metadata:
  name: api-priv-pod
  namespace: prod
spec:
  containers:
    - name: app
      image: nginx:1.25
      securityContext:
        privileged: true
        runAsUser: 0
""",
        encoding="utf-8",
    )

    api = create_app(
        db_path=tmp_path / "k8s-api.db",
        api_key=_API_KEY,
        allowed_manifest_root=manifest_dir,
    )
    client = TestClient(api)
    headers = {"X-API-Key": _API_KEY}

    # Missing manifest_path -> 400
    assert (
        client.post("/v1/scan", json={"provider": "kubernetes"}, headers=headers).status_code == 400
    )
    # Path traversal outside allowed_manifest_root -> 400
    assert (
        client.post(
            "/v1/scan",
            json={"provider": "kubernetes", "manifest_path": "../outside.yaml"},
            headers=headers,
        ).status_code
        == 400
    )
    # Null byte -> 400
    assert (
        client.post(
            "/v1/scan",
            json={"provider": "kubernetes", "manifest_path": "vuln-pod.yaml\x00.yaml"},
            headers=headers,
        ).status_code
        == 400
    )
    # Unsupported provider -> 400
    assert client.post("/v1/scan", json={"provider": "azure"}, headers=headers).status_code == 400

    # Valid Kubernetes scan
    scan_resp = client.post(
        "/v1/scan",
        json={
            "provider": "kubernetes",
            "manifest_path": "vuln-pod.yaml",
            "cluster_name": "api-k8s-cluster",
        },
        headers=headers,
    )
    assert scan_resp.status_code == 202
    job_id = scan_resp.json()["job_id"]

    job_status = client.get(f"/v1/scans/{job_id}", headers=headers)
    assert job_status.status_code == 200
    assert job_status.json()["status"] == "completed"

    score_resp = client.get("/v1/score", headers=headers)
    assert score_resp.status_code == 200
    assert score_resp.json()["score"]["overall"] < 100.0

    paths_resp = client.get("/v1/attack-paths", headers=headers)
    assert paths_resp.status_code == 200

    findings = client.get("/v1/findings?limit=50", headers=headers).json()["items"]
    assert any(item["check_id"] == "CS-K8S-001" for item in findings)
    k8s_finding_id = next(
        item["finding_id"] for item in findings if item["check_id"] == "CS-K8S-001"
    )
    detail = client.get(f"/v1/findings/{k8s_finding_id}", headers=headers)
    assert detail.status_code == 200
    remediation = detail.json()["remediation"]
    assert remediation is not None
    assert remediation["format"] == "kubernetes_yaml"
    assert "privileged: false" in remediation["code"]
