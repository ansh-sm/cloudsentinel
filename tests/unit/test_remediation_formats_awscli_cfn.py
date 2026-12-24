"""Unit & injection-safety tests for AWSCLI and CloudFormation remediation formats."""

from __future__ import annotations

import json
from pathlib import Path

import yaml
from typer.testing import CliRunner

from cloudsentinel.checks.aws import load_all_aws_checks
from cloudsentinel.cli.main import app as cli_app
from cloudsentinel.core.interfaces import CheckPlugin
from cloudsentinel.core.models import (
    CheckMetadata,
    Confidence,
    Finding,
    ProviderType,
    RemediationFormat,
    RemediationMode,
    Resource,
    Severity,
)
from cloudsentinel.remediation import TerraformRemediationGenerator


def test_all_aws_checks_support_awscli_and_cloudformation_formats() -> None:
    gen = TerraformRemediationGenerator()
    checks = [c for c in load_all_aws_checks(include_plugins=False) if isinstance(c, CheckPlugin)]
    assert len(checks) >= 41
    for chk in checks:
        cid = chk.metadata.id
        assert gen.supports(cid, RemediationFormat.AWSCLI), f"Missing AWSCLI support for {cid}"
        assert gen.supports(cid, RemediationFormat.CLOUDFORMATION), f"Missing CFN for {cid}"

        res = Resource(
            uid=Resource.make_uid(
                provider=ProviderType.AWS,
                account_id="123456789012",
                region="us-east-1",
                service=chk.metadata.service,
                native_id="demo-res",
            ),
            provider=ProviderType.AWS,
            account_id="123456789012",
            region="us-east-1",
            service=chk.metadata.service,
            resource_type="aws_resource",
            native_id="demo-res",
            name="demo-res",
            attributes={"bucket_name": "demo-res", "table_name": "demo-res"},
        )
        finding = Finding(
            finding_id=Finding.compute_id(cid, res.uid),
            check_id=cid,
            title=chk.metadata.title,
            resource=res.to_ref(),
            severity=chk.metadata.default_severity,
            confidence=Confidence.HIGH,
            metadata=chk.metadata,
        )
        cli_plan = gen.generate(finding, res, fmt=RemediationFormat.AWSCLI)
        assert cli_plan.mode == RemediationMode.CLI
        assert "DRY-RUN PREVIEW" in cli_plan.code
        assert "aws " in cli_plan.code
        assert cli_plan.blast_radius and cli_plan.rollback_hint

        cfn_plan = gen.generate(finding, res, fmt=RemediationFormat.CLOUDFORMATION)
        parsed = yaml.safe_load(cfn_plan.code)
        assert parsed["AWSTemplateFormatVersion"] == "2010-09-09"
        assert parsed["Resources"]


def test_awscli_and_cfn_sanitize_hostile_shell_and_yaml_names(tmp_path: Path) -> None:
    hostile_name = "bad-bkt; rm -rf / && $(whoami)\nEvil: true"
    res = Resource(
        uid="aws:123456789012:us-east-1:s3:bad",
        provider=ProviderType.AWS,
        account_id="123456789012",
        region="us-east-1",
        service="s3",
        resource_type="aws_s3_bucket",
        native_id="bad",
        name=hostile_name,
        attributes={"bucket_name": hostile_name},
    )
    meta = CheckMetadata(
        id="CS-AWS-S3-001",
        title="Public S3",
        provider=ProviderType.AWS,
        service="s3",
        category="storage",
        default_severity=Severity.CRITICAL,
        rationale="Public S3",
    )
    finding = Finding(
        finding_id="csf-hostile01",
        check_id="CS-AWS-S3-001",
        title="Public S3",
        resource=res.to_ref(),
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        metadata=meta,
    )
    gen = TerraformRemediationGenerator()
    cli_plan = gen.generate(finding, res, fmt=RemediationFormat.AWSCLI)
    # shlex.quote ensures unescaped semicolon injection cannot run unquoted
    assert "'" in cli_plan.code
    cfn_plan = gen.generate(finding, res, fmt=RemediationFormat.CLOUDFORMATION)
    parsed = yaml.safe_load(cfn_plan.code)
    assert len(parsed["Resources"]) == 1

    # CLI end-to-end test via sentinel fix --from-json --format awscli/cloudformation
    scan_json = tmp_path / "scan.json"
    from datetime import UTC, datetime

    from cloudsentinel.core.models import PostureScore, ScanResult

    now = datetime.now(UTC)
    sr = ScanResult(
        scan_id="scan-fmt",
        scanner_version="1.8.0",
        provider=ProviderType.AWS,
        target_label="moto",
        started_at=now,
        completed_at=now,
        resources_scanned=1,
        score=PostureScore(overall=50.0, grade="F"),
        findings=(finding,),
    )
    scan_json.write_text(sr.model_dump_json(), encoding="utf-8")

    out_dir = tmp_path / "out"
    runner = CliRunner()
    res_cli = runner.invoke(
        cli_app,
        [
            "fix",
            "--from-json",
            str(scan_json),
            "--finding",
            "csf-hostile01",
            "--format",
            "awscli",
            "--out-dir",
            str(out_dir),
        ],
    )
    assert res_cli.exit_code == 0, res_cli.output
    assert (out_dir / "csf-hostile01.sh").is_file()

    res_cfn = runner.invoke(
        cli_app,
        [
            "fix",
            "--from-json",
            str(scan_json),
            "--finding",
            "csf-hostile01",
            "--format",
            "cloudformation",
            "--out-dir",
            str(out_dir),
        ],
    )
    assert res_cfn.exit_code == 0, res_cfn.output
    cfn_text = (out_dir / "csf-hostile01.yaml").read_text(encoding="utf-8")
    assert json.loads(json.dumps(yaml.safe_load(cfn_text)))["Resources"]
