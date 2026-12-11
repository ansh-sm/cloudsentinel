"""Auditor-ready Compliance Evidence Reporter in JSON, Markdown, and zero-CDN HTML."""

from __future__ import annotations

import hashlib
import html
import json
from importlib import resources as pkg_resources
from typing import Any

from jinja2 import BaseLoader, Environment, StrictUndefined, TemplateNotFound

from cloudsentinel.compliance import normalize_framework_key
from cloudsentinel.core.models import (
    ComplianceControlRecord,
    ComplianceSummary,
    FrameworkScore,
    ScanResult,
)
from cloudsentinel.core.sanitizers import redact_sensitive_text, sanitize_terminal_text


class _EvidenceTemplateLoader(BaseLoader):
    def get_source(self, environment: Environment, template: str) -> tuple[str, str, Any]:
        del environment
        try:
            ref = pkg_resources.files("cloudsentinel.reporting.templates").joinpath(template)
            source = ref.read_text(encoding="utf-8")
        except (FileNotFoundError, OSError) as exc:
            raise TemplateNotFound(template) from exc
        return source, template, lambda: True


def _md_cell(value: str) -> str:
    cleaned = sanitize_terminal_text(redact_sensitive_text(value))
    escaped = html.escape(cleaned, quote=False)
    return escaped.replace("|", "\\|")


class ComplianceEvidenceReporter:
    """Exports an auditor-verifiable compliance evidence ledger with integrity hashes."""

    def __init__(self) -> None:
        self._env = Environment(
            loader=_EvidenceTemplateLoader(),
            autoescape=True,
            undefined=StrictUndefined,
        )

    def _filtered_compliance(
        self, result: ScanResult, framework: str | None
    ) -> tuple[tuple[FrameworkScore, ...], tuple[ComplianceControlRecord, ...]]:
        comp: ComplianceSummary | None = result.compliance
        if comp is None:
            return (), ()
        if not framework:
            return comp.frameworks, comp.controls
        norm = normalize_framework_key(framework)
        return (
            tuple(f for f in comp.frameworks if f.framework == norm),
            tuple(c for c in comp.controls if c.framework == norm),
        )

    def _build_payload(self, result: ScanResult, framework: str | None) -> dict[str, Any]:
        frameworks, controls = self._filtered_compliance(result, framework)
        safe_controls = [
            {
                "framework": c.framework,
                "control_id": redact_sensitive_text(c.control_id),
                "is_partial": c.is_partial,
                "check_id": c.check_id,
                "check_title": redact_sensitive_text(c.check_title),
                "service": c.service,
                "status": c.status.value,
                "evaluated_resource_count": c.evaluated_resource_count,
                "failed_count": c.failed_count,
                "failed_resources": [redact_sensitive_text(u) for u in c.failed_resources],
                "evidence_notes": [redact_sensitive_text(n) for n in c.evidence_notes],
            }
            for c in controls
        ]
        safe_frameworks = [
            {
                **fw.model_dump(mode="json"),
                "score_display": (
                    f"{fw.compliance_pct:.1f}%" if fw.compliance_pct is not None else "N/A"
                ),
            }
            for fw in frameworks
        ]
        core_doc: dict[str, Any] = {
            "report_type": "cloudsentinel-compliance-evidence",
            "scan_id": result.scan_id,
            "scanner_version": result.scanner_version,
            "target_label": redact_sensitive_text(result.target_label),
            "started_at": result.started_at.isoformat(),
            "completed_at": result.completed_at.isoformat(),
            "resources_scanned": result.resources_scanned,
            "scan_integrity_hash": result.integrity_hash,
            "framework_filter": normalize_framework_key(framework) if framework else None,
            "auditor_caveat": (
                "Controls suffixed with '(partial)' evaluate technical cloud settings only; "
                "organizational/process controls require supplemental human audit evidence."
            ),
            "frameworks": safe_frameworks,
            "controls": safe_controls,
        }
        canonical = json.dumps(core_doc, sort_keys=True, separators=(",", ":"))
        core_doc["evidence_sha256"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        return core_doc

    def render_json(self, result: ScanResult, *, framework: str | None = None) -> str:
        """Render the compliance evidence package as canonical redacted JSON."""
        return json.dumps(self._build_payload(result, framework), indent=2, sort_keys=True)

    def render_markdown(self, result: ScanResult, *, framework: str | None = None) -> str:
        """Render the compliance evidence package as injection-safe Markdown."""
        payload = self._build_payload(result, framework)
        lines = [
            "# CloudSentinel Compliance Evidence Report",
            "",
            f"- **Target**: `{_md_cell(str(payload['target_label']))}`",
            f"- **Scan ID**: `{_md_cell(str(payload['scan_id']))}`",
            f"- **Scanner Version**: `{_md_cell(str(payload['scanner_version']))}`",
            f"- **Evaluation Window**: `{payload['started_at']}` -> `{payload['completed_at']}`",
            f"- **Resources Evaluated**: {payload['resources_scanned']}",
            f"- **Scan Integrity SHA-256**: `{payload['scan_integrity_hash']}`",
            f"- **Evidence Ledger SHA-256**: `{payload['evidence_sha256']}`",
            "",
            f"> **Auditor Caveat**: {payload['auditor_caveat']}",
            "",
            "## Framework Summary",
            "",
            "| Framework | Pass | Fail | Not Eval | Suppressed | N/A | Partial | Score |",
            "|---|---:|---:|---:|---:|---:|---:|---:|",
        ]
        for fw in payload["frameworks"]:
            lines.append(
                f"| `{_md_cell(str(fw['framework']))}` | {fw['passed_controls']} | "
                f"{fw['failed_controls']} | {fw['not_evaluated_controls']} | "
                f"{fw['suppressed_controls']} | {fw['not_applicable_controls']} | "
                f"{fw['partial_mapping_count']} | {fw['score_display']} |"
            )

        lines.extend(
            [
                "",
                "## Control Evidence Ledger",
                "",
                "| Framework | Control | Check | Status | Audit Notes |",
                "|---|---|---|---|---|",
            ]
        )
        for ctrl in payload["controls"]:
            notes = "; ".join(_md_cell(str(n)) for n in ctrl["evidence_notes"])
            partial_suffix = " *(partial)*" if ctrl["is_partial"] else ""
            lines.append(
                f"| `{_md_cell(str(ctrl['framework']))}` | "
                f"`{_md_cell(str(ctrl['control_id']))}`{partial_suffix} | "
                f"`{_md_cell(str(ctrl['check_id']))}` | {ctrl['status']} | {notes} |"
            )
        return "\n".join(lines).rstrip() + "\n"

    def render_html(self, result: ScanResult, *, framework: str | None = None) -> str:
        """Render a self-contained, zero-CDN, XSS-safe HTML compliance evidence report."""
        payload = self._build_payload(result, framework)
        template = self._env.get_template("evidence.html.j2")
        return template.render(**payload)
