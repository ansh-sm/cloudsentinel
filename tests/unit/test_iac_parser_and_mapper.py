"""Unit and Hypothesis fuzz tests for HCL2 parser, tfstate loader, mapper, and drift detector."""

from __future__ import annotations

import json
import os
from pathlib import Path

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from cloudsentinel.core.models import (
    CheckMetadata,
    Confidence,
    Finding,
    FindingStatus,
    ProviderType,
    Resource,
    Severity,
)
from cloudsentinel.iac import (
    DriftKind,
    HclResourceMapper,
    TerraformRepoParser,
    load_terraform_state,
)


def _make_resource(
    *,
    resource_type: str,
    native_id: str,
    name: str,
    service: str,
    attributes: dict[str, object] | None = None,
    tags: dict[str, str] | None = None,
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
        resource_type=resource_type,
        native_id=native_id,
        name=name,
        tags=tags or {},
        attributes=attributes or {},
    )


def _make_finding(check_id: str, res: Resource) -> Finding:
    return Finding(
        finding_id=f"csf-{check_id.lower()}-{res.native_id}",
        check_id=check_id,
        title=f"Finding for {check_id}",
        resource=res.to_ref(),
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        status=FindingStatus.OPEN,
        metadata=CheckMetadata(
            id=check_id,
            title=f"Check {check_id}",
            provider=ProviderType.AWS,
            service=res.service,
            category="exposure",
            default_severity=Severity.HIGH,
            rationale="Unit test",
        ),
    )


def test_parse_real_lab_stack_preserves_exact_lines_and_skips_dot_terraform() -> None:
    lab_dir = Path(__file__).resolve().parents[2] / "lab"
    # Explicit nonexistent state keeps local lab/terraform.tfstate from altering CI runs
    index = TerraformRepoParser().parse_repo(lab_dir, state_path=lab_dir / "nonexistent.tfstate")

    by_addr = {b.address: b for b in index.blocks}
    assert "aws_s3_bucket.vuln_public" in by_addr
    assert by_addr["aws_s3_bucket.vuln_public"].file_path == "main.tf"
    assert by_addr["aws_s3_bucket.vuln_public"].start_line == 25
    assert by_addr["aws_s3_bucket.vuln_public"].end_line == 33
    assert by_addr["aws_s3_bucket.vuln_public"].resolved_id == "cs-lab-vuln-public-data"

    pab = by_addr["aws_s3_bucket_public_access_block.vuln_public"]
    assert pab.start_line == 43
    assert pab.end_line == 50
    assert pab.target_address == "aws_s3_bucket.vuln_public"


def test_var_and_local_resolution_and_tfstate_v4_v3(tmp_path: Path) -> None:
    (tmp_path / "vars.tf").write_text(
        'variable "bucket_name" {\n  default = "resolved-bucket"\n}\n'
        'locals {\n  sg_name = "resolved-sg"\n}\n',
        encoding="utf-8",
    )
    (tmp_path / "main.tf").write_text(
        'resource "aws_s3_bucket" "data" {\n'
        "  bucket = var.bucket_name\n"
        "}\n"
        'resource "aws_security_group" "web" {\n'
        "  name = local.sg_name\n"
        "}\n"
        'resource "aws_ebs_volume" "disk" {\n'
        "  size = 20\n"
        "}\n",
        encoding="utf-8",
    )
    v4_state = {
        "version": 4,
        "resources": [
            {
                "type": "aws_ebs_volume",
                "name": "disk",
                "instances": [{"attributes": {"id": "vol-0abc1234"}}],
            }
        ],
    }
    (tmp_path / "terraform.tfstate").write_text(json.dumps(v4_state), encoding="utf-8")

    index = TerraformRepoParser().parse_repo(tmp_path)
    assert index.parse_issues == ()
    by_addr = {b.address: b for b in index.blocks}
    assert by_addr["aws_s3_bucket.data"].resolved_id == "resolved-bucket"
    assert by_addr["aws_security_group.web"].resolved_id == "resolved-sg"
    assert by_addr["aws_ebs_volume.disk"].resolved_id == "vol-0abc1234"

    # Also test v3 state format
    v3_path = tmp_path / "v3.tfstate"
    v3_path.write_text(
        json.dumps(
            {
                "version": 3,
                "modules": [
                    {
                        "path": ["root"],
                        "resources": {
                            "aws_s3_bucket.data": {"primary": {"attributes": {"id": "v3-bkt"}}}
                        },
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    bindings, issues = load_terraform_state(v3_path, repo_root=tmp_path)
    assert issues == []
    assert bindings["aws_s3_bucket.data"] == "v3-bkt"


def test_parse_issues_malformed_hcl_state_and_symlink_escape(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "outside.tf"
    outside.write_text('resource "aws_s3_bucket" "leak" { bucket = "x" }\n', encoding="utf-8")

    (repo / "broken.tf").write_text(
        'resource "aws_s3_bucket" "bad" {\n  bucket = [\n', encoding="utf-8"
    )
    (repo / "bad.tfstate").write_text("{not valid json", encoding="utf-8")

    link_path = repo / "escape.tf"
    try:
        os.symlink(outside, link_path)
        symlink_tested = True
    except OSError:
        symlink_tested = False

    index = TerraformRepoParser().parse_repo(repo, state_path=repo / "bad.tfstate")
    reasons = {i.reason for i in index.parse_issues}
    assert "hcl_parse_error" in reasons
    assert "malformed_state_json" in reasons
    if symlink_tested:
        assert "symlink_escape_blocked" in reasons
        assert all(b.logical_name != "leak" for b in index.blocks)

    missing_idx = TerraformRepoParser().parse_repo(tmp_path / "does_not_exist")
    assert missing_idx.parse_issues[0].reason == "missing_directory"


@given(st.text(max_size=256))
@settings(
    max_examples=50,
    deadline=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)
def test_fuzz_malformed_hcl_never_crashes(tmp_path: Path, payload: str) -> None:
    fuzz_dir = tmp_path / "fuzz"
    fuzz_dir.mkdir(exist_ok=True)
    (fuzz_dir / "fuzz.tf").write_text(payload, encoding="utf-8", errors="ignore")
    result = TerraformRepoParser().parse_repo(fuzz_dir)
    assert result.files_scanned == 1


def test_locate_findings_and_detect_all_drift_kinds(tmp_path: Path) -> None:
    (tmp_path / "infra.tf").write_text(
        """
resource "aws_s3_bucket" "bkt" {
  bucket = "app-logs-bucket"
}

resource "aws_s3_bucket_public_access_block" "bkt_pab" {
  bucket                  = aws_s3_bucket.bkt.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "bkt_ver" {
  bucket = aws_s3_bucket.bkt.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_security_group" "app_sg" {
  name = "app-sg"
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_instance" "web" {
  ami = "ami-123456"
  metadata_options {
    http_tokens = "required"
  }
  tags = {
    Name = "web-box"
  }
}

resource "aws_ebs_volume" "vol" {
  availability_zone = "us-east-1a"
  encrypted         = true
  tags = {
    Name = "app-vol"
  }
}

resource "aws_kms_key" "cmk" {
  enable_key_rotation = true
  tags = {
    Name = "app-cmk"
  }
}

resource "aws_cloudtrail" "org_trail" {
  name                       = "org-trail"
  is_multi_region_trail      = true
  enable_log_file_validation = true
}

resource "aws_s3_bucket" "orphaned" {
  bucket = "never-applied-bucket"
}
""".lstrip(),
        encoding="utf-8",
    )
    index = TerraformRepoParser().parse_repo(tmp_path)

    s3_drifted = _make_resource(
        resource_type="aws_s3_bucket",
        native_id="app-logs-bucket",
        name="app-logs-bucket",
        service="s3",
        attributes={
            "bucket_public_access_block": {
                "BlockPublicAcls": False,
                "BlockPublicPolicy": True,
                "IgnorePublicAcls": True,
                "RestrictPublicBuckets": True,
            },
            "versioning_status": "Suspended",
        },
    )
    sg_drifted = _make_resource(
        resource_type="aws_security_group",
        native_id="sg-0123",
        name="app-sg",
        service="ec2",
        attributes={
            "ip_permissions": [
                {"FromPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
                {"FromPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
            ]
        },
    )
    ec2_drifted = _make_resource(
        resource_type="aws_ec2_instance",
        native_id="i-0999",
        name="web-box",
        service="ec2",
        attributes={"http_tokens": "optional"},
    )
    ebs_aligned = _make_resource(
        resource_type="aws_ebs_volume",
        native_id="vol-0999",
        name="app-vol",
        service="ebs",
        attributes={"encrypted": True},
    )
    kms_drifted = _make_resource(
        resource_type="aws_kms_key",
        native_id="key-111",
        name="app-cmk",
        service="kms",
        attributes={"key_rotation_enabled": False},
    )
    ct_drifted = _make_resource(
        resource_type="aws_cloudtrail",
        native_id="org-trail",
        name="org-trail",
        service="cloudtrail",
        attributes={"is_multi_region_trail": False, "log_file_validation_enabled": False},
    )
    clickops_bucket = _make_resource(
        resource_type="aws_s3_bucket",
        native_id="clickops-shadow-bucket",
        name="clickops-shadow-bucket",
        service="s3",
    )

    live_resources = [
        s3_drifted,
        sg_drifted,
        ec2_drifted,
        ebs_aligned,
        kms_drifted,
        ct_drifted,
        clickops_bucket,
    ]
    res_map = {r.uid: r for r in live_resources}
    findings = [
        _make_finding("CS-AWS-S3-001", s3_drifted),
        _make_finding("CS-AWS-EC2-001", sg_drifted),
        _make_finding("CS-AWS-EC2-002", ec2_drifted),
    ]

    mapper = HclResourceMapper()
    located = mapper.locate_findings(index, findings, res_map)
    loc_by_chk = {loc.check_id: loc for loc in located}

    # S3-001 resolves directly to the companion aws_s3_bucket_public_access_block block
    assert (
        loc_by_chk["CS-AWS-S3-001"].location.address == "aws_s3_bucket_public_access_block.bkt_pab"
    )
    assert loc_by_chk["CS-AWS-S3-001"].location.file_path == "infra.tf"
    assert loc_by_chk["CS-AWS-S3-001"].location.start_line == 5
    assert loc_by_chk["CS-AWS-EC2-001"].location.address == "aws_security_group.app_sg"
    assert loc_by_chk["CS-AWS-EC2-002"].location.address == "aws_instance.web"
    assert loc_by_chk["CS-AWS-EC2-002"].match_confidence == Confidence.MEDIUM

    drift = mapper.detect_drift(index, live_resources)
    by_kind = {d.drift_kind: [] for d in drift}
    for d in drift:
        by_kind[d.drift_kind].append(d)

    assert len(by_kind[DriftKind.ALIGNED]) == 1
    assert by_kind[DriftKind.ALIGNED][0].address == "aws_ebs_volume.vol"

    assert len(by_kind[DriftKind.UNMANAGED_LIVE]) == 1
    assert by_kind[DriftKind.UNMANAGED_LIVE][0].resource_uid == clickops_bucket.uid

    assert len(by_kind[DriftKind.ORPHANED_CODE]) == 1
    assert by_kind[DriftKind.ORPHANED_CODE][0].address == "aws_s3_bucket.orphaned"

    code_drifts = {d.address: d.details for d in by_kind[DriftKind.CODE_DRIFT]}
    assert "aws_s3_bucket.bkt" in code_drifts
    assert any("S3 PAB block_public_acls" in line for line in code_drifts["aws_s3_bucket.bkt"])
    assert any("S3 versioning" in line for line in code_drifts["aws_s3_bucket.bkt"])
    assert any("ports [22]" in line for line in code_drifts["aws_security_group.app_sg"])
    assert any("http_tokens" in line for line in code_drifts["aws_instance.web"])
    assert any("key rotation" in line for line in code_drifts["aws_kms_key.cmk"])
    assert any("multi-region" in line for line in code_drifts["aws_cloudtrail.org_trail"])
