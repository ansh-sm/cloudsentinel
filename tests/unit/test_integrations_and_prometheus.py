"""Unit tests for M6 Slack/Teams/Webhook/Jira/GitHub notifiers and Prometheus /metrics."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from cloudsentinel.api import create_app
from cloudsentinel.checks.aws import S3PublicAccessCheck
from cloudsentinel.cli.main import app as cli_app
from cloudsentinel.core.exceptions import CloudSentinelError
from cloudsentinel.core.models import (
    AttackGraphSummary,
    Confidence,
    Finding,
    FindingStatus,
    PostureScore,
    ProviderType,
    Resource,
    ScanResult,
    Severity,
)
from cloudsentinel.integrations import (
    GitHubIssueClient,
    JiraIssueClient,
    SlackNotifier,
    TeamsNotifier,
    WebhookNotifier,
    render_prometheus_metrics,
)
from cloudsentinel.storage import SQLiteScanRepository


def _sample_scan() -> ScanResult:
    now = datetime(2026, 12, 14, 16, 0, tzinfo=UTC)
    chk = S3PublicAccessCheck()
    hostile_name = 'bkt-123456789012-"evil"\\\n\x1b[31m'
    res = Resource(
        uid="aws:123456789012:us-east-1:s3:vuln-bkt",
        provider=ProviderType.AWS,
        account_id="123456789012",
        region="us-east-1",
        service="s3",
        resource_type="aws_s3_bucket",
        native_id="vuln-bkt",
        name=hostile_name,
    )
    f = Finding(
        finding_id="csf-int-001",
        check_id="CS-AWS-S3-001",
        title=f"Public bucket {hostile_name}",
        resource=res.to_ref(),
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        status=FindingStatus.OPEN,
        metadata=chk.metadata,
    )
    return ScanResult(
        scan_id="scan-m6-int",
        scanner_version="0.5.0",
        provider=ProviderType.AWS,
        target_label='aws:123456789012-"prod"',
        started_at=now,
        completed_at=now,
        resources_scanned=4,
        score=PostureScore(overall=52.5, grade="D", unevaluated_resources=1),
        findings=(f,),
        attack_graph=AttackGraphSummary(
            generated_at=now,
            node_count=2,
            edge_count=1,
            toxic_combinations_count=1,
            privesc_paths_count=2,
        ),
    )


def test_notifiers_https_guard_redaction_hmac_and_dry_run() -> None:
    scan = _sample_scan()
    finding = scan.findings[0]

    with pytest.raises(CloudSentinelError):
        SlackNotifier("http://hooks.slack.com/services/insecure")

    posted: list[tuple[str, dict[str, str], bytes]] = []

    def fake_post(url: str, headers: dict[str, str], body: bytes) -> tuple[int, dict[str, Any]]:
        posted.append((url, headers, body))
        return 200, {"key": "SEC-42", "number": 108}

    slack = SlackNotifier("https://hooks.slack.com/services/T0/B0/XX", post_fn=fake_post)
    dry_slack = slack.notify(scan, apply=False)
    assert dry_slack.dry_run is True
    assert posted == []
    assert "123456789012" not in json.dumps(dry_slack.payload)

    live_slack = slack.notify(scan, apply=True)
    assert live_slack.delivered is True
    assert len(posted) == 1

    teams = TeamsNotifier("https://outlook.office.com/webhook/abc", post_fn=fake_post)
    assert teams.notify(scan, apply=True).delivered is True

    hook_secret = "shared-webhook-key"
    wh = WebhookNotifier("https://siem.example.com/ingest", secret=hook_secret, post_fn=fake_post)
    wh_res = wh.notify(scan, apply=True)
    assert wh_res.delivered is True
    _, wh_headers, wh_body = posted[-1]
    expected_sig = (
        "sha256=" + hmac.new(hook_secret.encode("utf-8"), wh_body, hashlib.sha256).hexdigest()
    )
    assert wh_headers["X-CloudSentinel-Signature"] == expected_sig
    assert b"123456789012" not in wh_body

    jira = JiraIssueClient(
        base_url="https://org.atlassian.net",
        project_key="SEC",
        email="bot@example.com",
        api_token="jira-dummy",
        post_fn=fake_post,
    )
    jira_res = jira.create_issue(finding, scan_id=scan.scan_id, apply=True)
    assert jira_res.external_id == "SEC-42"

    gh = GitHubIssueClient(repo_slug="org/repo", token="gh-dummy", post_fn=fake_post)
    gh_res = gh.create_issue(finding, scan_id=scan.scan_id, apply=True)
    assert gh_res.external_id == "108"


def test_prometheus_metrics_and_api_endpoint(tmp_path: Path) -> None:
    empty_metrics = render_prometheus_metrics(None, ())
    assert "cloudsentinel_scans_recorded_total 0" in empty_metrics

    db_path = tmp_path / "prom.db"
    api_key = secrets.token_hex(16)
    scan = _sample_scan()
    repo = SQLiteScanRepository(db_path)
    repo.save_scan(scan)

    app = create_app(db_path=db_path, api_key=api_key)
    client = TestClient(app)

    assert client.get("/metrics").status_code == 401
    resp = client.get("/metrics", headers={"X-API-Key": api_key})
    assert resp.status_code == 200
    assert "text/plain" in resp.headers["content-type"]
    assert "123456789012" not in resp.text
    assert 'cloudsentinel_posture_score{target="aws:********9012-\\"prod\\""} 52.50' in resp.text
    assert 'cloudsentinel_findings_total{severity="CRITICAL"} 1' in resp.text
    assert 'cloudsentinel_attack_paths_total{category="iam_privesc"} 2' in resp.text


def test_cli_notify_dry_run_and_missing_token_guard(tmp_path: Path) -> None:
    scan_json = tmp_path / "scan.json"
    scan_json.write_text(_sample_scan().model_dump_json(), encoding="utf-8")
    runner = CliRunner()

    res_dry = runner.invoke(
        cli_app,
        [
            "notify",
            "--from-json",
            str(scan_json),
            "--channel",
            "slack",
            "--target",
            "https://hooks.slack.com/services/T0/B0/XX",
        ],
    )
    assert res_dry.exit_code == 0, res_dry.stdout
    assert "DRY_RUN" in res_dry.stdout
    assert "123456789012" not in res_dry.stdout

    with patch.dict(os.environ, {}, clear=True):
        res_err = runner.invoke(
            cli_app,
            [
                "notify",
                "--from-json",
                str(scan_json),
                "--channel",
                "github",
                "--target",
                "org/repo",
                "--apply",
            ],
        )
        assert res_err.exit_code == 2
