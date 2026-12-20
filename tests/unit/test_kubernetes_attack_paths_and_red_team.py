"""Kubernetes attack-path correlation & adversarial red-team regression tests."""

from __future__ import annotations

from pathlib import Path

import yaml

from cloudsentinel.core.models import EvaluationReason
from cloudsentinel.providers.kubernetes import KubernetesManifestCollector
from cloudsentinel.remediation import KubernetesRemediationGenerator
from cloudsentinel.reporting import (
    AttackGraphReporter,
    DashboardReporter,
    HtmlReporter,
    JsonReporter,
    MarkdownReporter,
    SarifReporter,
)
from cloudsentinel.scan_runner import run_kubernetes_scan


def test_kubernetes_attack_paths_and_exports_on_lab_k8s() -> None:
    lab_k8s = Path(__file__).resolve().parents[2] / "lab" / "k8s"
    result, _ = run_kubernetes_scan(lab_k8s, cluster_name="lab-k8s")

    assert result.attack_graph is not None
    assert result.attack_graph.toxic_combinations_count >= 1
    titles = [p.title for p in result.attack_graph.paths]
    assert any("cs-k8s-vuln-ingress" in t and "cs-k8s-vuln-api" in t for t in titles)

    mermaid = AttackGraphReporter().render_mermaid(result)
    cypher = AttackGraphReporter().render_cypher(result)
    html_graph = AttackGraphReporter().render_html(result)
    assert "flowchart" in mermaid
    assert "MERGE (" in cypher
    assert "cs-k8s-vuln-api" in html_graph


def test_kubernetes_red_team_hostile_names_and_secret_redaction(tmp_path: Path) -> None:
    fake_key = "AKIA" + "1234567890ABCDEF"
    hostile = f"<script>alert(1)</script>\x1b[31m'; MATCH (n) DETACH DELETE n; // {fake_key}"
    manifest = tmp_path / "hostile.yaml"
    manifest.write_text(
        yaml.safe_dump(
            {
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {
                    "name": hostile,
                    "namespace": "prod-123456789012",
                    "labels": {"owner": "<img src=x onerror=alert(1)>"},
                },
                "spec": {
                    "template": {
                        "spec": {
                            "hostNetwork": True,
                            "containers": [
                                {
                                    "name": "app",
                                    "image": "repo/app:latest",
                                    "securityContext": {"privileged": True, "runAsUser": 0},
                                }
                            ],
                        }
                    }
                },
            }
        ),
        encoding="utf-8",
    )

    result, res_map = run_kubernetes_scan(manifest, cluster_name="acct-123456789012")
    assert result.findings

    gen = KubernetesRemediationGenerator()
    rems = {
        f.finding_id: gen.generate(f, res_map[f.resource.uid])
        for f in result.findings
        if gen.supports(f.check_id)
    }
    assert rems

    html_doc = HtmlReporter().render(result, remediations=rems)
    dash_doc = DashboardReporter().render(result, remediations=rems)
    md_doc = MarkdownReporter().render(result, remediations=rems)
    json_doc = JsonReporter().render(result, remediations=rems)
    sarif_doc = SarifReporter().render(result, remediations=rems)

    for doc in (html_doc, dash_doc, md_doc, json_doc, sarif_doc):
        assert fake_key not in doc
        assert "123456789012" not in doc

    for web_doc in (html_doc, dash_doc):
        assert "<script>alert(1)</script>" not in web_doc


def test_kubernetes_oversized_manifest_fails_loud(tmp_path: Path) -> None:
    huge = tmp_path / "huge.yaml"
    huge.write_text("# " + ("A" * (2 * 1024 * 1024 + 64)), encoding="utf-8")
    col = KubernetesManifestCollector(tmp_path).collect()
    assert col.resources == ()
    assert len(col.evaluation_issues) == 1
    assert col.evaluation_issues[0].reason == EvaluationReason.NOT_SUPPORTED
