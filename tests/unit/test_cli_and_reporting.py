"""Unit tests for scan_runner, reporters, and Typer CLI commands."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import boto3
from moto import mock_aws
from typer.testing import CliRunner

from cloudsentinel.cli.main import app
from cloudsentinel.core.config import ScanScope
from cloudsentinel.providers.aws.session import AWSSessionManager
from cloudsentinel.reporting import JsonReporter
from cloudsentinel.scan_runner import run_aws_scan

_RUNNER = CliRunner()


def test_run_aws_scan_and_json_reporter_redacts_account_id() -> None:
    with mock_aws():
        session = boto3.Session(region_name="us-east-1")
        s3 = session.client("s3")
        s3.create_bucket(Bucket="cli-vuln-bucket")
        s3.put_bucket_acl(Bucket="cli-vuln-bucket", ACL="public-read")

        scope = ScanScope(regions=("us-east-1",), use_localstack=False, endpoint_url=None)
        result, _ = run_aws_scan(scope, session_manager=AWSSessionManager(scope, session=session))
        assert "CS-AWS-S3-001" in {f.check_id for f in result.findings}
        assert len(result.integrity_hash) == 64

        raw_json = JsonReporter().render(result)
        assert "123456789012" not in raw_json
        assert "********9012" in raw_json
        parsed = json.loads(raw_json)
        assert parsed["score"]["overall"] == result.score.overall


def test_cli_scan_score_and_fix_commands(tmp_path: Path) -> None:
    with mock_aws():
        session = boto3.Session(region_name="us-east-1")
        s3 = session.client("s3")
        s3.create_bucket(Bucket="cli-test-bucket")
        s3.put_bucket_acl(Bucket="cli-test-bucket", ACL="public-read")

        def _fake_run_scan(scope: ScanScope, **kwargs: object) -> object:
            moto_scope = scope.model_copy(update={"use_localstack": False, "endpoint_url": None})
            supp = kwargs.get("suppressions_path")
            return run_aws_scan(
                moto_scope,
                session_manager=AWSSessionManager(moto_scope, session=session),
                suppressions_path=supp if isinstance(supp, Path) else None,
            )

        out_json = tmp_path / "scan.json"
        out_tf = tmp_path / "fixes"
        with patch("cloudsentinel.cli.main.run_aws_scan", side_effect=_fake_run_scan):
            ver = _RUNNER.invoke(app, ["version"])
            assert ver.exit_code == 0
            assert "CloudSentinel v" in ver.stdout

            console_res = _RUNNER.invoke(app, ["scan"])
            assert console_res.exit_code == 0
            assert "CloudSentinel Posture Summary" in console_res.stdout

            scan_res = _RUNNER.invoke(app, ["scan", "--format", "json", "--out", str(out_json)])
            assert scan_res.exit_code == 0
            data = json.loads(out_json.read_text(encoding="utf-8"))
            s3_pub = next(f for f in data["findings"] if f["check_id"] == "CS-AWS-S3-001")
            fid = s3_pub["finding_id"]

            score_res = _RUNNER.invoke(app, ["score", "--from-json", str(out_json)])
            assert score_res.exit_code == 0
            assert "Posture Score:" in score_res.stdout

            fix_res = _RUNNER.invoke(app, ["fix", "--finding", fid, "--out-dir", str(out_tf)])
            assert fix_res.exit_code == 0
            tf_content = (out_tf / f"{fid}.tf").read_text(encoding="utf-8")
            assert "aws_s3_bucket_public_access_block" in tf_content
