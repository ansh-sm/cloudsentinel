"""Unit tests for CloudSentinel entry-point Plugin SDK, validation, and CLI."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import SimpleNamespace

from typer.testing import CliRunner

from cloudsentinel.checks.registry import InMemoryEvaluationContext, evaluate_checks
from cloudsentinel.cli.main import app as cli_app
from cloudsentinel.core.models import Confidence, ProviderType, Resource
from cloudsentinel.sdk import (
    CheckMetadata,
    Finding,
    Severity,
    discover_entry_point_plugins,
)


def _load_example_plugin_cls() -> type[object]:
    plugin_init = (
        Path(__file__).resolve().parents[2]
        / "examples"
        / "plugin-template"
        / "src"
        / "cloudsentinel_example_plugin"
        / "__init__.py"
    )
    spec = importlib.util.spec_from_file_location("cloudsentinel_example_plugin", plugin_init)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    cls: type[object] = mod.S3OwnerTagCheck
    return cls


def test_discover_entry_point_plugins_handles_class_factory_and_failures() -> None:
    example_cls = _load_example_plugin_cls()

    class _OverrideBuiltin:
        metadata = CheckMetadata(
            id="CS-AWS-S3-001",
            title="Duplicate builtin ID",
            provider=ProviderType.AWS,
            service="s3",
            category="storage",
            default_severity=Severity.HIGH,
            rationale="Attempt to shadow built-in check",
        )

        def evaluate(self, resource: Resource, context: object) -> Finding | None:
            del resource, context
            return None

    class _BrokenProtocol:
        pass

    def _boom() -> object:
        raise RuntimeError("broken import for account 123456789012")

    ep_valid = SimpleNamespace(name="owner_tag", load=lambda: example_cls)
    ep_shadow = SimpleNamespace(name="shadow_builtin", load=lambda: _OverrideBuiltin)
    ep_broken_proto = SimpleNamespace(name="bad_proto", load=lambda: _BrokenProtocol())
    ep_boom = SimpleNamespace(name="exploding", load=_boom)

    discovery = discover_entry_point_plugins(
        reserved_ids=frozenset({"CS-AWS-S3-001"}),
        entry_points_fn=lambda: [ep_valid, ep_shadow, ep_broken_proto, ep_boom],
    )
    assert [c.metadata.id for c in discovery.checks] == ["EXT-AWS-S3-901"]
    assert len(discovery.issues) == 3
    assert {i.plugin_name for i in discovery.issues} == {"shadow_builtin", "bad_proto", "exploding"}
    assert all("123456789012" not in i.error for i in discovery.issues)

    # Verify the loaded example plugin detects vulnerable, stays quiet on compliant,
    # and lowers confidence on transient CDK/AWS false-positive buckets
    vuln = Resource(
        uid="aws:123456789012:us-east-1:s3:app-bkt",
        provider=ProviderType.AWS,
        account_id="123456789012",
        region="us-east-1",
        service="s3",
        resource_type="aws_s3_bucket",
        native_id="app-bkt",
        name="app-bkt",
        tags={},
    )
    compliant = vuln.model_copy(update={"native_id": "ok", "name": "ok", "tags": {"Owner": "sec"}})
    fp = vuln.model_copy(update={"native_id": "cdk-boot", "name": "cdk-boot", "tags": {}})

    ctx = InMemoryEvaluationContext((vuln, compliant, fp))
    findings = evaluate_checks((vuln, compliant, fp), discovery.checks)
    assert len(findings) == 2
    by_name = {f.resource.name: f for f in findings}
    assert by_name["app-bkt"].confidence == Confidence.HIGH
    assert by_name["cdk-boot"].confidence == Confidence.LOW
    assert discovery.checks[0].evaluate(compliant, ctx) is None


def test_cli_plugins_list_and_scaffold(tmp_path: Path) -> None:
    runner = CliRunner()
    res_list = runner.invoke(cli_app, ["plugins", "--action", "list"])
    assert res_list.exit_code == 0, res_list.stdout

    target_dir = tmp_path / "my-org-plugin"
    res_scaf = runner.invoke(
        cli_app,
        ["plugins", "--action", "scaffold", "--out", str(target_dir)],
    )
    assert res_scaf.exit_code == 0, res_scaf.stdout
    assert (target_dir / "pyproject.toml").exists()
    assert (target_dir / "src" / "cloudsentinel_custom_plugin" / "__init__.py").exists()
