"""Dogfooding and M6 security invariants tests for deploy/terraform/aws-scanner."""

from __future__ import annotations

from pathlib import Path

from cloudsentinel.iac import TerraformRepoParser


def test_deploy_module_parses_cleanly_and_enforces_least_privilege() -> None:
    deploy_dir = Path(__file__).resolve().parents[2] / "deploy" / "terraform" / "aws-scanner"
    index = TerraformRepoParser().parse_repo(deploy_dir)

    assert index.parse_issues == ()
    assert index.files_scanned == 4  # versions.tf, variables.tf, main.tf, outputs.tf

    by_addr = {b.address: b for b in index.blocks}
    assert "aws_kms_key.scanner" in by_addr
    assert by_addr["aws_kms_key.scanner"].attributes["enable_key_rotation"] is True

    log_grp = by_addr["aws_cloudwatch_log_group.scanner"]
    assert log_grp.attributes["retention_in_days"] == 365
    assert "kms_key_id" in log_grp.attributes

    ecs_target = by_addr["aws_cloudwatch_event_target.ecs"]
    net_cfg = ecs_target.nested_blocks["ecs_target"][0]["network_configuration"][0]
    assert net_cfg["assign_public_ip"] is False

    # Verify container enforces readonlyRootFilesystem and non-root UID
    main_tf_text = (deploy_dir / "main.tf").read_text(encoding="utf-8")
    assert "readonlyRootFilesystem = true" in main_tf_text
    assert 'user                   = "10001:10001"' in main_tf_text
    assert '"iam:*"' not in main_tf_text
    assert '"*:*"' not in main_tf_text
