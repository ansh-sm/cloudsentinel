"""Unit tests for shift-left PR gate CLI, Markdown/SARIF comments, and GitHub Action YAML."""

from __future__ import annotations

import json
from pathlib import Path

import yaml
from typer.testing import CliRunner

from cloudsentinel.cli.main import app as cli_app
from cloudsentinel.reporting import RiskBudget, evaluate_pr_gate, render_pr_comment_markdown
from cloudsentinel.scan_runner import run_tfplan_scan


def _write_plan(path: Path, *, public_bucket: bool, hostile_tag: str = "") -> Path:
    resources: list[dict[str, object]] = [
        {
            "address": "aws_s3_bucket.app",
            "type": "aws_s3_bucket",
            "name": "app",
            "values": {
                "bucket": "shift-left-app-bucket",
                "acl": "public-read" if public_bucket else "private",
                "tags": {"Note": hostile_tag} if hostile_tag else {},
            },
        },
        {
            "address": "aws_ebs_volume.data",
            "type": "aws_ebs_volume",
            "name": "data",
            "values": {"encrypted": True},
        },
    ]
    if not public_bucket:
        resources.extend(
            [
                {
                    "address": "aws_s3_bucket_public_access_block.app",
                    "type": "aws_s3_bucket_public_access_block",
                    "name": "app",
                    "values": {
                        "bucket": "shift-left-app-bucket",
                        "block_public_acls": True,
                        "block_public_policy": True,
                        "ignore_public_acls": True,
                        "restrict_public_buckets": True,
                    },
                },
                {
                    "address": "aws_s3_bucket_server_side_encryption_configuration.app",
                    "type": "aws_s3_bucket_server_side_encryption_configuration",
                    "name": "app",
                    "values": {
                        "bucket": "shift-left-app-bucket",
                        "rule": [
                            {"apply_server_side_encryption_by_default": {"sse_algorithm": "AES256"}}
                        ],
                    },
                },
                {
                    "address": "aws_s3_bucket_versioning.app",
                    "type": "aws_s3_bucket_versioning",
                    "name": "app",
                    "values": {
                        "bucket": "shift-left-app-bucket",
                        "versioning_configuration": [{"status": "Enabled"}],
                    },
                },
                {
                    "address": "aws_s3_bucket_logging.app",
                    "type": "aws_s3_bucket_logging",
                    "name": "app",
                    "values": {
                        "bucket": "shift-left-app-bucket",
                        "target_bucket": "audit-logs",
                    },
                },
                {
                    "address": "aws_s3_bucket_policy.app",
                    "type": "aws_s3_bucket_policy",
                    "name": "app",
                    "values": {
                        "bucket": "shift-left-app-bucket",
                        "policy": json.dumps(
                            {
                                "Statement": [
                                    {
                                        "Effect": "Deny",
                                        "Principal": "*",
                                        "Action": "s3:*",
                                        "Resource": "arn:aws:s3:::shift-left-app-bucket/*",
                                        "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                    }
                                ]
                            }
                        ),
                    },
                },
            ]
        )
    path.write_text(
        json.dumps(
            {"format_version": "1.2", "planned_values": {"root_module": {"resources": resources}}}
        ),
        encoding="utf-8",
    )
    return path


def test_pr_gate_regression_comment_sarif_and_sanitization(tmp_path: Path) -> None:
    base_plan = _write_plan(tmp_path / "base.json", public_bucket=False)
    head_plan = _write_plan(
        tmp_path / "head.json",
        public_bucket=True,
        hostile_tag="```<script>alert(1)</script>acct123456789012",
    )

    sarif_out = tmp_path / "out.sarif"
    comment_out = tmp_path / "comment.md"
    json_out = tmp_path / "gate.json"

    runner = CliRunner()
    # Regression -> exits non-zero (1) while writing SARIF, comment, and JSON
    fail_res = runner.invoke(
        cli_app,
        [
            "pr-gate",
            "--plan",
            str(head_plan),
            "--base-plan",
            str(base_plan),
            "--max-score-drop",
            "0.0",
            "--max-new-critical",
            "0",
            "--sarif-out",
            str(sarif_out),
            "--comment-out",
            str(comment_out),
            "--json-out",
            str(json_out),
        ],
    )
    assert fail_res.exit_code == 1
    gate_data = json.loads(json_out.read_text(encoding="utf-8"))
    assert gate_data["passed"] is False
    assert gate_data["score_delta"] < 0
    assert len(gate_data["new_findings"]) >= 1

    sarif_doc = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif_doc["version"] == "2.1.0"
    assert len(sarif_doc["runs"][0]["results"]) >= 1

    comment_md = comment_out.read_text(encoding="utf-8")
    assert "<!-- cloudsentinel-pr-comment -->" in comment_md
    assert "FAIL" in comment_md
    assert "Coverage:" in comment_md
    assert "aws_s3_bucket_public_access_block" in comment_md
    assert "123456789012" not in comment_md
    assert "<script>" not in comment_md

    # Improvement (vulnerable base -> hardened head) -> exits 0 cleanly
    pass_res = runner.invoke(
        cli_app,
        [
            "pr-gate",
            "--plan",
            str(base_plan),
            "--base-plan",
            str(head_plan),
        ],
    )
    assert pass_res.exit_code == 0

    # --provider tfplan on `sentinel scan` works directly
    scan_res = runner.invoke(
        cli_app,
        ["scan", "--provider", "tfplan", "--plan", str(head_plan), "--format", "json"],
    )
    assert scan_res.exit_code == 0
    assert json.loads(scan_res.stdout)["score"]["overall"] < 100.0


def test_pr_gate_k8s_manifests_and_action_yml_valid(tmp_path: Path) -> None:
    vuln_k8s = tmp_path / "vuln.yaml"
    vuln_k8s.write_text(
        """apiVersion: v1
kind: Pod
metadata:
  name: shift-left-pod
  namespace: prod
spec:
  containers:
    - name: app
      image: nginx:latest
      securityContext:
        privileged: true
""",
        encoding="utf-8",
    )
    base_res, _ = run_tfplan_scan(_write_plan(tmp_path / "empty-ok.json", public_bucket=False))
    from cloudsentinel.scan_runner import run_kubernetes_scan

    head_res, head_map = run_kubernetes_scan(vuln_k8s, cluster_name="pr-k8s")
    ev = evaluate_pr_gate(
        head_res,
        base=base_res,
        head_resources=head_map,
        budget=RiskBudget(max_score_drop=0.0, max_new_critical=0),
    )
    assert not ev.passed
    md = render_pr_comment_markdown(ev, head_res)
    assert "privileged: false" in md

    # Validate reusable Composite GitHub Action YAML
    action_path = Path(".github/actions/cloudsentinel-pr-scan/action.yml")
    action_doc = yaml.safe_load(action_path.read_text(encoding="utf-8"))
    assert action_doc["runs"]["using"] == "composite"
    steps = action_doc["runs"]["steps"]
    uses_refs = [s["uses"] for s in steps if "uses" in s]
    assert len(uses_refs) == 3
    # Every action ref must be pinned to a 40-char hex commit SHA
    for ref in uses_refs:
        sha_part = ref.split("@", 1)[1].strip()
        assert len(sha_part) == 40
        assert all(c in "0123456789abcdef" for c in sha_part)
