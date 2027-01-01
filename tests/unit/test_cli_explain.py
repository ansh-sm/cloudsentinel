"""Unit tests for `sentinel explain` CLI command."""

from __future__ import annotations

import json

from typer.testing import CliRunner

from cloudsentinel.cli.main import app


def test_explain_text_and_json_across_providers() -> None:
    runner = CliRunner()

    res_aws = runner.invoke(app, ["explain", "cs-aws-s3-001"])
    assert res_aws.exit_code == 0
    assert "CS-AWS-S3-001" in res_aws.stdout
    assert "Required Permissions" in res_aws.stdout
    assert "Known False-Positive Scenarios" in res_aws.stdout

    for cid in ("CS-K8S-001", "CS-AZ-STORAGE-001", "CS-GCP-GCS-001"):
        res_json = runner.invoke(app, ["explain", cid, "--format", "json"])
        assert res_json.exit_code == 0
        payload = json.loads(res_json.stdout)
        assert payload["id"] == cid
        assert payload["rationale"]


def test_explain_unknown_check_fails_loud() -> None:
    runner = CliRunner()
    res = runner.invoke(app, ["explain", "CS-DOES-NOT-EXIST-999"])
    assert res.exit_code == 2
    assert "Unknown check ID" in res.output
