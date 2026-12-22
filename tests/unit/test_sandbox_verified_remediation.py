"""Unit tests for isolated sandbox verified remediation (`sentinel fix --verify`)."""

from __future__ import annotations

from pathlib import Path

import boto3
import pytest
from moto import mock_aws
from typer.testing import CliRunner

from cloudsentinel.cli.main import app as cli_app
from cloudsentinel.core.config import ScanScope
from cloudsentinel.core.models import FindingStatus, RemediationPlan
from cloudsentinel.providers.aws.session import AWSSessionManager
from cloudsentinel.remediation import (
    KubernetesRemediationGenerator,
    SafetyPolicyError,
    TerraformRemediationGenerator,
    assert_sandbox_only_aws,
    assert_sandbox_only_k8s_context,
    verify_aws_remediations_in_sandbox,
    verify_k8s_remediations_in_sandbox,
)
from cloudsentinel.remediation.sandbox import SandboxCommandOutput
from cloudsentinel.scan_runner import run_aws_scan, run_kubernetes_scan


def test_sandbox_safety_rails_refuse_real_aws_and_prod_k8s() -> None:
    with pytest.raises(SafetyPolicyError):
        assert_sandbox_only_aws(ScanScope(use_localstack=False, endpoint_url=None))

    with pytest.raises(SafetyPolicyError):
        assert_sandbox_only_aws(
            ScanScope(use_localstack=True, endpoint_url="https://sts.us-east-1.amazonaws.com")
        )

    assert_sandbox_only_aws(ScanScope(use_localstack=True, endpoint_url="http://127.0.0.1:4566"))

    with pytest.raises(SafetyPolicyError):
        assert_sandbox_only_k8s_context("arn:aws:eks:us-east-1:123456789012:cluster/prod")

    assert_sandbox_only_k8s_context("kind-cloudsentinel")
    assert_sandbox_only_k8s_context("minikube")

    runner = CliRunner()
    blocked = runner.invoke(cli_app, ["fix", "--all", "--aws", "--verify"])
    assert blocked.exit_code == 2


def test_k8s_sandbox_verify_proves_closure_and_detects_regressions(tmp_path: Path) -> None:
    manifest = tmp_path / "pod.yaml"
    original_yaml = """apiVersion: v1
kind: Pod
metadata:
  name: verify-pod
  namespace: staging
spec:
  containers:
    - name: app
      image: nginx:1.27
      securityContext:
        privileged: true
"""
    manifest.write_text(original_yaml, encoding="utf-8")

    scan_res, res_map = run_kubernetes_scan(manifest, cluster_name="sandbox-k8s")
    priv_f = next(f for f in scan_res.findings if f.check_id == "CS-K8S-001")
    plan = KubernetesRemediationGenerator().generate(priv_f, res_map[priv_f.resource.uid])

    seen_cmds: list[list[str]] = []

    def fake_runner(argv: object, _cwd: Path, _timeout: int) -> SandboxCommandOutput:
        cmd = list(argv)  # type: ignore[arg-type]
        seen_cmds.append(cmd)
        return SandboxCommandOutput(returncode=0, stdout="valid")

    sand = verify_k8s_remediations_in_sandbox(
        [priv_f],
        {priv_f.finding_id: plan},
        manifest,
        cluster_name="sandbox-k8s",
        kube_context="kind-dev",
        which=lambda tool: f"/usr/bin/{tool}" if tool in {"kubeconform", "kubectl"} else None,
        command_runner=fake_runner,
    )
    assert sand.passed is True
    assert sand.fixed_count == 1
    assert sand.still_open_count == 0
    assert sand.regressions_count == 0
    assert any(cmd[0] == "/usr/bin/kubeconform" for cmd in seen_cmds)
    assert any("--dry-run=server" in cmd and "kind-dev" in cmd for cmd in seen_cmds)
    # Original manifest on disk remains strictly untouched!
    assert manifest.read_text(encoding="utf-8") == original_yaml

    # Regression check: if a bad patch removes privileged:true BUT introduces hostNetwork:true,
    # sandbox verification must flag regression and fail!
    regressing_plan = plan.model_copy(
        update={
            "code": """apiVersion: v1
kind: Pod
metadata:
  name: verify-pod
  namespace: staging
spec:
  hostNetwork: true
  containers:
    - name: app
      securityContext:
        privileged: false
"""
        }
    )
    reg_sand = verify_k8s_remediations_in_sandbox(
        [priv_f],
        {priv_f.finding_id: regressing_plan},
        manifest,
        cluster_name="sandbox-k8s",
        which=lambda _t: None,
    )
    assert reg_sand.passed is False
    assert reg_sand.regressions_count >= 1
    assert any(f.check_id == "CS-K8S-003" for f in reg_sand.regressions_found)


def test_aws_sandbox_verify_against_moto_and_cli_k8s_verify(tmp_path: Path) -> None:
    with mock_aws():
        session = boto3.Session(region_name="us-east-1")
        s3 = session.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket="sandbox-verify-bucket")
        s3.put_bucket_acl(Bucket="sandbox-verify-bucket", ACL="public-read")

        scope = ScanScope(services=("s3",), use_localstack=False, endpoint_url=None)
        sm = AWSSessionManager(scope, session=session)
        scan_res, res_map = run_aws_scan(scope, session_manager=sm)
        s3_pub = next(
            f
            for f in scan_res.findings
            if f.check_id == "CS-AWS-S3-001" and f.status == FindingStatus.OPEN
        )
        plan: RemediationPlan = TerraformRemediationGenerator().generate(
            s3_pub, res_map[s3_pub.resource.uid]
        )

        def apply_in_moto(_findings: object, _plans: object, tf_dir: Path, _sc: ScanScope) -> None:
            assert list(tf_dir.glob("*.tf"))
            s3.put_public_access_block(
                Bucket="sandbox-verify-bucket",
                PublicAccessBlockConfiguration={
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                },
            )

        res = verify_aws_remediations_in_sandbox(
            [s3_pub],
            {s3_pub.finding_id: plan},
            scope,
            session_manager=sm,
            sandbox_applier=apply_in_moto,
            which=lambda _t: None,
            allow_unsafe_inprocess_sandbox=True,
        )
        assert res.passed is True
        assert res.fixed_count == 1
        assert res.regressions_count == 0

    # CLI end-to-end `sentinel fix --verify --all --provider kubernetes`
    manifest = tmp_path / "cli-pod.yaml"
    manifest.write_text(
        """apiVersion: v1
kind: Pod
metadata:
  name: cli-verify-pod
  namespace: prod
spec:
  containers:
    - name: app
      image: nginx:1.27
      securityContext:
        privileged: true
""",
        encoding="utf-8",
    )
    runner = CliRunner()
    cli_res = runner.invoke(
        cli_app,
        ["fix", "--all", "--provider", "kubernetes", "--manifests", str(manifest), "--verify"],
    )
    assert cli_res.exit_code == 0, cli_res.output
    assert "Sandbox Verification" in cli_res.output
    assert "regressions=0" in cli_res.output
