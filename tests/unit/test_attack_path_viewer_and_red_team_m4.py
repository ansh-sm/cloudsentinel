"""Unit and M4 red-team tests for AttackGraphReporter, /v1/attack-paths, and CLI."""

from __future__ import annotations

import json
import re
import secrets
from datetime import UTC, datetime
from pathlib import Path

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from cloudsentinel.api import create_app
from cloudsentinel.cli.main import app as cli_app
from cloudsentinel.core.models import (
    AttackEdge,
    AttackGraphSummary,
    AttackNode,
    AttackPath,
    Confidence,
    PostureScore,
    ProviderType,
    ScanResult,
    Severity,
)
from cloudsentinel.reporting import AttackGraphReporter
from cloudsentinel.storage import SQLiteScanRepository


def _hostile_attack_scan(*, empty_graph: bool = False) -> ScanResult:
    now = datetime(2026, 12, 14, 10, 0, tzinfo=UTC)
    hostile = (
        'acct-123456789012 "</script><script>alert(1)</script>'
        "<img src=x onerror=alert(2)>\x1b[31m;[edge]"
    )

    if empty_graph:
        graph = AttackGraphSummary(generated_at=now)
    else:
        n_internet = AttackNode(
            node_id="internet",
            node_type="internet",
            label="Internet (0.0.0.0/0)",
            severity=Severity.CRITICAL,
        )
        n_ec2 = AttackNode(
            node_id="aws:123456789012:us-east-1:ec2:i-0abc123",
            node_type="ec2_instance",
            label=f"ec2:{hostile}",
            resource_uid="aws:123456789012:us-east-1:ec2:i-0abc123",
            severity=Severity.HIGH,
        )
        n_role = AttackNode(
            node_id="aws:123456789012:global:iam:admin-role",
            node_type="iam_role",
            label="role:123456789012:admin-role",
            resource_uid="aws:123456789012:global:iam:admin-role",
            severity=Severity.CRITICAL,
        )
        e1 = AttackEdge(
            source_id=n_internet.node_id,
            target_id=n_ec2.node_id,
            relation='EXPOSES_22_TO "0.0.0.0/0"\n',
            evidence="SG open on 22 for 123456789012",
        )
        e2 = AttackEdge(
            source_id=n_ec2.node_id,
            target_id=n_role.node_id,
            relation="ASSUMES_VIA_IMDSV1",
            evidence="Instance profile on 123456789012",
        )
        toxic = AttackPath(
            path_id="path-toxic-01",
            category="toxic_combination",
            title=f"Internet -> EC2 -> Role {hostile}",
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            risk_score=91.5,
            nodes=(n_internet, n_ec2, n_role),
            edges=(e1, e2),
            mitre_attack=("T1190", "T1552.005"),
            remediation_priority="1. Enforce IMDSv2 and restrict SSH ingress.",
        )
        privesc = AttackPath(
            path_id="path-privesc-01",
            category="iam_privesc",
            title=f"Developer PassRole -> Admin ({hostile})",
            severity=Severity.HIGH,
            confidence=Confidence.MEDIUM,
            risk_score=74.0,
            nodes=(n_ec2, n_role),
            edges=(e2,),
            mitre_attack=("T1098",),
            remediation_priority="1. Attach IAM Permissions Boundary.",
        )
        graph = AttackGraphSummary(
            generated_at=now,
            node_count=3,
            edge_count=2,
            toxic_combinations_count=1,
            privesc_paths_count=1,
            nodes=(n_internet, n_ec2, n_role),
            edges=(e1, e2),
            paths=(toxic, privesc),
        )

    res = ScanResult(
        scan_id="scan-m4-redteam",
        scanner_version="0.4.0",
        provider=ProviderType.AWS,
        target_label="aws-account:123456789012",
        started_at=now,
        completed_at=now,
        resources_scanned=3,
        score=PostureScore(overall=38.0, grade="F"),
        attack_graph=graph,
    )
    return res.model_copy(update={"integrity_hash": res.compute_integrity_hash()})


def test_attack_graph_reporter_redacts_and_defends_xss_and_mermaid_injection() -> None:
    scan = _hostile_attack_scan()
    reporter = AttackGraphReporter()

    raw_json = reporter.render_json(scan)
    parsed = json.loads(raw_json)
    assert "123456789012" not in raw_json
    assert parsed["toxic_combinations_count"] == 1
    assert parsed["privesc_paths_count"] == 1
    assert len(parsed["paths"]) == 2

    mermaid = reporter.render_mermaid(scan)
    assert mermaid.startswith("flowchart LR\n")
    assert "123456789012" not in mermaid
    assert "<script>" not in mermaid
    assert "\x1b" not in mermaid
    assert ";[edge]" not in mermaid

    html = reporter.render_html(scan)
    assert "<!doctype html>" in html.lower() or "<html" in html.lower()
    assert "123456789012" not in html
    assert "<script>alert(1)</script>" not in html
    assert "</script><script>" not in html
    assert "\\u003c/script\\u003e" in html
    # Strict zero-CDN invariant (allow only static W3C SVG XML namespace literal)
    assert not re.search(r"https?://(?!www\.w3\.org/2000/svg)", html)
    assert not re.search(r"<(?:script|link|img|iframe)[^>]+\b(?:src|href)=", html, re.I)
    assert "//cdn" not in html


def test_attack_graph_reporter_clean_and_none_graphs() -> None:
    reporter = AttackGraphReporter()
    empty_scan = _hostile_attack_scan(empty_graph=True)
    none_scan = empty_scan.model_copy(update={"attack_graph": None})

    for sample in (empty_scan, none_scan):
        mermaid = reporter.render_mermaid(sample)
        assert "No toxic combinations or IAM privilege-escalation paths" in mermaid
        html = reporter.render_html(sample)
        assert "<html" in html.lower()
        payload = json.loads(reporter.render_json(sample))
        assert payload["paths"] == []


def test_api_attack_paths_endpoint_and_filters(tmp_path: Path) -> None:
    db_path = tmp_path / "m4.db"
    api_key = secrets.token_hex(16)
    scan = _hostile_attack_scan()
    SQLiteScanRepository(db_path).save_scan(scan)

    app = create_app(db_path=db_path, api_key=api_key)
    client = TestClient(app)
    headers = {"X-API-Key": api_key}

    assert client.get("/v1/attack-paths").status_code == 401

    resp = client.get("/v1/attack-paths", headers=headers)
    assert resp.status_code == 200
    body = resp.json()
    assert body["scan_id"] == "scan-m4-redteam"
    assert body["toxic_combinations_count"] == 1
    assert body["privesc_paths_count"] == 1
    assert len(body["paths"]) == 2
    assert len(body["nodes"]) == 3

    privesc_only = client.get(
        "/v1/attack-paths",
        headers=headers,
        params={"category": "iam_privesc"},
    )
    assert privesc_only.status_code == 200
    assert [p["path_id"] for p in privesc_only.json()["paths"]] == ["path-privesc-01"]

    crit_only = client.get(
        "/v1/attack-paths",
        headers=headers,
        params={"severity": "CRITICAL", "limit": 1},
    )
    assert crit_only.status_code == 200
    assert [p["path_id"] for p in crit_only.json()["paths"]] == ["path-toxic-01"]

    # None attack_graph fallback
    db_none = tmp_path / "m4_none.db"
    SQLiteScanRepository(db_none).save_scan(scan.model_copy(update={"attack_graph": None}))
    client_none = TestClient(create_app(db_path=db_none, api_key=api_key))
    empty_resp = client_none.get("/v1/attack-paths", headers=headers)
    assert empty_resp.status_code == 200
    assert empty_resp.json()["paths"] == []


def test_cli_attack_paths_and_report_formats(tmp_path: Path) -> None:
    scan_file = tmp_path / "scan.json"
    scan_file.write_text(_hostile_attack_scan().model_dump_json(), encoding="utf-8")
    runner = CliRunner()

    html_out = tmp_path / "graph.html"
    res_html = runner.invoke(
        cli_app,
        ["attack-paths", "--from-json", str(scan_file), "--format", "html", "--out", str(html_out)],
    )
    assert res_html.exit_code == 0, res_html.stdout
    assert "<!doctype html>" in html_out.read_text(encoding="utf-8").lower()

    res_mermaid = runner.invoke(
        cli_app,
        ["report", "--from-json", str(scan_file), "--format", "mermaid"],
    )
    assert res_mermaid.exit_code == 0, res_mermaid.stdout
    assert "flowchart LR" in res_mermaid.stdout

    res_json = runner.invoke(
        cli_app,
        ["attack-paths", "--from-json", str(scan_file), "--format", "json"],
    )
    assert res_json.exit_code == 0, res_json.stdout
    assert json.loads(res_json.stdout)["toxic_combinations_count"] == 1

    bad_res = runner.invoke(
        cli_app,
        ["attack-paths", "--from-json", str(scan_file), "--format", "svg"],
    )
    assert bad_res.exit_code == 2
