"""Auto-generate docs/CHECKS.md directly from CloudSentinel's built-in checks."""

from __future__ import annotations

from pathlib import Path

from cloudsentinel.checks.aws import load_all_aws_checks
from cloudsentinel.checks.azure import load_all_azure_checks
from cloudsentinel.checks.gcp import load_all_gcp_checks
from cloudsentinel.checks.kubernetes import load_all_kubernetes_checks
from cloudsentinel.core.interfaces import CheckPlugin


def render_catalog() -> str:
    """Render Markdown table and per-check reference for all built-in checks."""
    checks = [
        c
        for c in (
            *load_all_aws_checks(include_plugins=False),
            *load_all_azure_checks(),
            *load_all_gcp_checks(),
            *load_all_kubernetes_checks(),
        )
        if isinstance(c, CheckPlugin)
    ]
    lines: list[str] = [
        "# CloudSentinel Built-In Check Catalog",
        "",
        f"Auto-generated from Python & YAML rule definitions (`{len(checks)}` built-in checks).",
        "",
        "| ID | Service | Severity | Category | Title | MITRE ATT&CK |",
        "|---|---|---|---|---|---|",
    ]
    for chk in sorted(checks, key=lambda c: c.metadata.id):
        m = chk.metadata
        mitre = ", ".join(m.mitre_attack) or "-"
        lines.append(
            f"| `{m.id}` | `{m.service}` | `{m.default_severity.value}` | "
            f"`{m.category}` | {m.title} | {mitre} |"
        )

    lines.extend(["", "## Detailed Check Reference", ""])
    for chk in sorted(checks, key=lambda c: c.metadata.id):
        m = chk.metadata
        perms = ", ".join(f"`{p}`" for p in m.required_permissions) or "none declared"
        fps = "; ".join(m.false_positive_scenarios) or "None documented"
        comp = (
            ", ".join(f"{fw}: {', '.join(ids)}" for fw, ids in sorted(m.compliance.items()))
            or "None mapped"
        )
        lines.extend(
            [
                f"### `{m.id}` — {m.title}",
                "",
                f"- **Service / Severity**: `{m.service}` / `{m.default_severity.value}`",
                f"- **Rationale**: {m.rationale}",
                f"- **Required IAM Permissions**: {perms}",
                f"- **Compliance Mappings**: {comp}",
                f"- **Known False-Positive Scenarios**: {fps}",
                "",
            ]
        )
    return "\n".join(lines).rstrip() + "\n"


def main() -> None:
    out_path = Path(__file__).resolve().parents[1] / "docs" / "CHECKS.md"
    out_path.write_text(render_catalog(), encoding="utf-8")


if __name__ == "__main__":
    main()
