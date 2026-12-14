"""Unit tests for M5 IaC unified diff patching, PR/MR automation, and CLI commands."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast
from unittest.mock import patch

import hcl2
from typer.testing import CliRunner

from cloudsentinel.cli.main import app as cli_app
from cloudsentinel.core.models import (
    CheckMetadata,
    Confidence,
    Finding,
    FindingStatus,
    ProviderType,
    RemediationFormat,
    RemediationMode,
    Resource,
    RiskBreakdown,
    ScanResult,
    Severity,
)
from cloudsentinel.iac import HclResourceMapper, RepoIaCIndex, TerraformRepoParser
from cloudsentinel.remediation import (
    GitHubPrClient,
    GitLabMrClient,
    TerraformRemediationGenerator,
    build_remediation_pr_draft,
)
from cloudsentinel.scoring import RiskEngine


def _res(
    *,
    rtype: str,
    native_id: str,
    name: str,
    service: str,
    attrs: dict[str, Any] | None = None,
) -> Resource:
    return Resource(
        uid=Resource.make_uid(
            provider=ProviderType.AWS,
            account_id="123456789012",
            region="us-east-1",
            service=service,
            native_id=native_id,
        ),
        provider=ProviderType.AWS,
        account_id="123456789012",
        region="us-east-1",
        service=service,
        resource_type=rtype,
        native_id=native_id,
        name=name,
        attributes=attrs or {},
    )


def _finding(check_id: str, resource: Resource, risk: float = 40.0) -> Finding:
    return Finding(
        finding_id=Finding.compute_id(check_id, resource.uid),
        check_id=check_id,
        title=f"Issue on {resource.name}",
        resource=resource.to_ref(),
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        status=FindingStatus.OPEN,
        risk=RiskBreakdown(
            base_severity=70.0,
            exposure_multiplier=1.0,
            sensitivity_multiplier=1.0,
            privilege_multiplier=1.0,
            exploitability_multiplier=1.0,
            confidence_factor=1.0,
            compensating_reduction=0.0,
            final_risk=risk,
        ),
        metadata=CheckMetadata(
            id=check_id,
            title=f"Check {check_id}",
            provider=ProviderType.AWS,
            service=resource.service,
            category="exposure",
            default_severity=Severity.HIGH,
            rationale="Unit test",
        ),
    )


def test_iac_patch_generator_updates_all_supported_blocks_preserving_443(tmp_path: Path) -> None:
    tf_file = tmp_path / "main.tf"
    tf_file.write_text(
        """
resource "aws_s3_bucket" "pab_bucket" {
  bucket = "bkt-with-pab"
}

resource "aws_s3_bucket_public_access_block" "pab_bucket" {
  bucket                  = aws_s3_bucket.pab_bucket.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

resource "aws_s3_bucket" "bare_bucket" {
  bucket = "bkt-bare"
}

resource "aws_security_group" "web_sg" {
  name = "web-sg"

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    from_port        = 22
    to_port          = 22
    protocol         = "tcp"
    cidr_blocks      = ["0.0.0.0/0"]
    ipv6_cidr_blocks = ["::/0"]
  }
}

resource "aws_instance" "app" {
  ami = "ami-012345"
  metadata_options {
    http_tokens = "optional"
  }
  tags = {
    Name = "app-host"
  }
}

resource "aws_ebs_volume" "disk" {
  availability_zone = "us-east-1a"
  encrypted         = false
  tags = {
    Name = "app-disk"
  }
}

resource "aws_kms_key" "cmk" {
  tags = {
    Name = "app-key"
  }
}

resource "aws_cloudtrail" "trail" {
  name                       = "org-trail"
  is_multi_region_trail      = false
  enable_log_file_validation = false
}
""".lstrip(),
        encoding="utf-8",
    )

    index = TerraformRepoParser().parse_repo(tmp_path)
    iac_index = RepoIaCIndex(index)
    gen = TerraformRemediationGenerator()

    r_s3_pab = _res(
        rtype="aws_s3_bucket",
        native_id="bkt-with-pab",
        name="bkt-with-pab",
        service="s3",
        attrs={"bucket_public_access_block": {"BlockPublicAcls": False}},
    )
    r_s3_bare = _res(
        rtype="aws_s3_bucket",
        native_id="bkt-bare",
        name="bkt-bare",
        service="s3",
    )
    r_sg = _res(
        rtype="aws_security_group",
        native_id="sg-12345",
        name="web-sg",
        service="ec2",
    )
    r_ec2 = _res(
        rtype="aws_ec2_instance",
        native_id="i-12345",
        name="app-host",
        service="ec2",
    )
    r_ebs = _res(
        rtype="aws_ebs_volume",
        native_id="vol-12345",
        name="app-disk",
        service="ebs",
    )
    r_kms = _res(
        rtype="aws_kms_key",
        native_id="key-12345",
        name="app-key",
        service="kms",
    )
    r_ct = _res(
        rtype="aws_cloudtrail",
        native_id="org-trail",
        name="org-trail",
        service="cloudtrail",
    )

    # S3-001 in-place PAB edit
    plan_pab = gen.generate(_finding("CS-AWS-S3-001", r_s3_pab), r_s3_pab, iac_index=iac_index)
    assert plan_pab.mode == RemediationMode.IAC_PATCH
    assert plan_pab.source_location is not None
    assert plan_pab.source_location.file_path == "main.tf"
    assert plan_pab.source_location.start_line == 5
    assert "+  block_public_acls = true" in (plan_pab.source_location.unified_diff or "")

    # S3-001 / S3-002 / S3-003 / S3-004 companion additions on bare bucket
    for chk_id, expected_res_type in (
        ("CS-AWS-S3-001", "aws_s3_bucket_public_access_block"),
        ("CS-AWS-S3-002", "aws_s3_bucket_server_side_encryption_configuration"),
        ("CS-AWS-S3-003", "aws_s3_bucket_versioning"),
        ("CS-AWS-S3-004", "aws_s3_bucket_logging"),
    ):
        plan = gen.generate(_finding(chk_id, r_s3_bare), r_s3_bare, iac_index=iac_index)
        assert plan.mode == RemediationMode.IAC_PATCH
        assert expected_res_type in plan.code

    # SG restricts port 22 0.0.0.0/0 & ::/0 while leaving port 443 intact!
    plan_sg = gen.generate(_finding("CS-AWS-EC2-001", r_sg), r_sg, iac_index=iac_index)
    assert plan_sg.mode == RemediationMode.IAC_PATCH
    assert '+    cidr_blocks      = ["10.0.0.0/8"]' in plan_sg.code
    assert '+    ipv6_cidr_blocks = ["fd00::/8"]' in plan_sg.code
    assert '-    cidr_blocks = ["0.0.0.0/0"]' not in plan_sg.code  # port 443 untouched!

    # EC2 IMDSv2, EBS encryption, KMS rotation, CloudTrail multi-region/validation
    plan_ec2 = gen.generate(_finding("CS-AWS-EC2-002", r_ec2), r_ec2, iac_index=iac_index)
    assert plan_ec2.mode == RemediationMode.IAC_PATCH
    assert '+    http_tokens = "required"' in plan_ec2.code

    plan_ebs = gen.generate(_finding("CS-AWS-EBS-001", r_ebs), r_ebs, iac_index=iac_index)
    assert plan_ebs.mode == RemediationMode.IAC_PATCH
    assert "+  encrypted = true" in plan_ebs.code

    plan_kms = gen.generate(_finding("CS-AWS-KMS-001", r_kms), r_kms, iac_index=iac_index)
    assert plan_kms.mode == RemediationMode.IAC_PATCH
    assert "+  enable_key_rotation = true" in plan_kms.code

    plan_ct = gen.generate(_finding("CS-AWS-CLOUDTRAIL-001", r_ct), r_ct, iac_index=iac_index)
    assert plan_ct.mode == RemediationMode.IAC_PATCH
    assert "+  is_multi_region_trail = true" in plan_ct.code
    assert "+  enable_log_file_validation = true" in plan_ct.code

    # ClickOps / unmanaged live resource gracefully falls back to STANDALONE_IMPORT
    clickops_res = _res(
        rtype="aws_s3_bucket",
        native_id="unmanaged-live-bkt",
        name="unmanaged-live-bkt",
        service="s3",
    )
    fallback_plan = gen.generate(
        _finding("CS-AWS-S3-001", clickops_res),
        clickops_res,
        fmt=RemediationFormat.TERRAFORM,
        iac_index=iac_index,
    )
    assert fallback_plan.mode == RemediationMode.STANDALONE_IMPORT
    assert fallback_plan.source_location is None
    assert cast(Any, hcl2).loads(fallback_plan.code) is not None


def test_pr_builder_xss_redaction_and_dry_run_clients(tmp_path: Path) -> None:
    (tmp_path / "bkt.tf").write_text(
        'resource "aws_s3_bucket" "hostile" {\n  bucket = "bkt-hostile"\n}\n',
        encoding="utf-8",
    )
    index = TerraformRepoParser().parse_repo(tmp_path)
    iac_index = RepoIaCIndex(index)

    r_hostile = _res(
        rtype="aws_s3_bucket",
        native_id="bkt-hostile",
        name="bkt-123456789012-<script>alert(1)</script>|```hcl\x1b[31m",
        service="s3",
    )
    f = _finding("CS-AWS-S3-001", r_hostile, risk=75.0)
    scorer = RiskEngine()
    score = scorer.score_posture((f,))
    now = datetime(2026, 12, 14, 12, 0, tzinfo=UTC)
    scan = ScanResult(
        scan_id="scan-pr-001",
        scanner_version="0.5.0",
        provider=ProviderType.AWS,
        target_label="aws:123456789012",
        started_at=now,
        completed_at=now,
        resources_scanned=1,
        score=score,
        findings=(f,),
    )
    plan = TerraformRemediationGenerator().generate(f, r_hostile, iac_index=iac_index)
    draft = build_remediation_pr_draft(scan, (plan,), scorer=scorer)

    assert draft.before_score < draft.estimated_after_score
    assert draft.score_delta > 0.0
    assert draft.files_modified == ("bkt.tf",)
    assert "123456789012" not in draft.body_markdown
    assert "<script>" not in draft.body_markdown
    assert "&lt;script&gt;" in draft.body_markdown
    assert "\x1b" not in draft.body_markdown

    sent_calls: list[tuple[str, dict[str, str], dict[str, Any]]] = []

    def fake_post(url: str, headers: dict[str, str], payload: dict[str, Any]) -> dict[str, Any]:
        sent_calls.append((url, headers, payload))
        return {
            "html_url": "https://github.com/org/repo/pull/99",
            "number": 99,
            "iid": 7,
            "web_url": "https://gitlab.com/org/repo/-/merge_requests/7",
        }

    gh = GitHubPrClient(repo_slug="org/repo", token="test-bearer-val", post_fn=fake_post)
    dry_res = gh.create_pr(draft, apply=False)
    assert dry_res.dry_run is True
    assert sent_calls == []

    live_gh = gh.create_pr(draft, apply=True)
    assert live_gh.dry_run is False
    assert live_gh.number == 99
    assert sent_calls[0][0] == "https://api.github.com/repos/org/repo/pulls"

    gl = GitLabMrClient(project_id="42", token="test-bearer-val", post_fn=fake_post)
    live_gl = gl.create_mr(draft, apply=True)
    assert live_gl.number == 7
    assert sent_calls[1][0] == "https://gitlab.com/api/v4/projects/42/merge_requests"


def test_cli_fix_with_iac_dir_and_drift_command(tmp_path: Path) -> None:
    iac_dir = tmp_path / "tf"
    iac_dir.mkdir()
    (iac_dir / "main.tf").write_text(
        'resource "aws_ebs_volume" "vol" {\n'
        '  availability_zone = "us-east-1a"\n'
        "  encrypted = false\n"
        '  tags = { Name = "cli-vol" }\n'
        "}\n",
        encoding="utf-8",
    )
    r_ebs = _res(
        rtype="aws_ebs_volume",
        native_id="vol-cli-1",
        name="cli-vol",
        service="ebs",
        attrs={"encrypted": False},
    )
    f = _finding("CS-AWS-EBS-001", r_ebs, risk=45.0)
    scorer = RiskEngine()
    now = datetime(2026, 12, 14, 12, 0, tzinfo=UTC)
    scan = ScanResult(
        scan_id="scan-cli-m5",
        scanner_version="0.5.0",
        provider=ProviderType.AWS,
        target_label="localstack",
        started_at=now,
        completed_at=now,
        resources_scanned=1,
        score=scorer.score_posture((f,)),
        findings=(f,),
    )
    scan_json = tmp_path / "scan.json"
    scan_json.write_text(scan.model_dump_json(), encoding="utf-8")

    diff_out = tmp_path / "fixes.patch"
    pr_out = tmp_path / "pr.md"
    runner = CliRunner()
    res_fix = runner.invoke(
        cli_app,
        [
            "fix",
            "--from-json",
            str(scan_json),
            "--all",
            "--iac-dir",
            str(iac_dir),
            "--diff-out",
            str(diff_out),
            "--pr-preview",
            str(pr_out),
        ],
    )
    assert res_fix.exit_code == 0, res_fix.stdout
    assert "main.tf:1-5" in res_fix.stdout
    assert "+  encrypted = true" in diff_out.read_text(encoding="utf-8")
    assert "CloudSentinel Automated Remediation Plan" in pr_out.read_text(encoding="utf-8")

    # Test `sentinel drift` using mocked run_aws_scan
    drifted_ebs = _res(
        rtype="aws_ebs_volume",
        native_id="vol-cli-1",
        name="cli-vol",
        service="ebs",
        attrs={"encrypted": True},
    )
    with patch(
        "cloudsentinel.cli.main.run_aws_scan", return_value=(scan, {drifted_ebs.uid: drifted_ebs})
    ):
        res_drift = runner.invoke(cli_app, ["drift", "--iac-dir", str(iac_dir)])
    assert res_drift.exit_code == 0, res_drift.stdout
    assert "CODE_DRIFT" in res_drift.stdout
    assert (
        HclResourceMapper()
        .locate_findings(
            TerraformRepoParser().parse_repo(iac_dir), (f,), {drifted_ebs.uid: drifted_ebs}
        )[0]
        .location.file_path
        == "main.tf"
    )
