"""Zero-CDN self-contained interactive Web Dashboard HTML renderer."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from importlib import resources as pkg_resources
from typing import TYPE_CHECKING, Any

from jinja2 import BaseLoader, Environment, StrictUndefined, TemplateNotFound

from cloudsentinel.core.models import RemediationPlan, ScanResult
from cloudsentinel.core.sanitizers import redact_sensitive_text, sanitize_terminal_text

if TYPE_CHECKING:
    from cloudsentinel.storage.repository import ScanSummaryRecord


class _DashboardTemplateLoader(BaseLoader):
    def get_source(self, environment: Environment, template: str) -> tuple[str, str, Any]:
        del environment
        try:
            ref = pkg_resources.files("cloudsentinel.reporting.templates").joinpath(template)
            source = ref.read_text(encoding="utf-8")
        except (FileNotFoundError, OSError) as exc:
            raise TemplateNotFound(template) from exc
        return source, template, lambda: True


class DashboardReporter:
    """Renders a self-contained interactive HTML dashboard for CloudSentinel scans."""

    def __init__(self) -> None:
        self._env = Environment(
            loader=_DashboardTemplateLoader(),
            autoescape=True,
            undefined=StrictUndefined,
        )

    def render(
        self,
        result: ScanResult,
        *,
        remediations: Mapping[str, RemediationPlan] | None = None,
        history: Sequence[ScanSummaryRecord] = (),
    ) -> str:
        """Render redacted, XSS-safe zero-CDN HTML dashboard for `result`."""
        remed_payload: dict[str, Any] = {
            fid: {
                "check_id": plan.check_id,
                "mode": plan.mode.value,
                "blast_radius": plan.blast_radius,
                "rollback_hint": plan.rollback_hint,
                "code": plan.code,
            }
            for fid, plan in (remediations or {}).items()
        }
        hist_payload = [
            {
                "scan_id": h.scan_id,
                "completed_at": h.completed_at.isoformat(),
                "overall_score": h.overall_score,
                "grade": h.grade,
            }
            for h in reversed(list(history))
        ]
        raw_payload: dict[str, Any] = {
            "scan_id": result.scan_id,
            "scanner_version": result.scanner_version,
            "target_label": result.target_label,
            "resources_scanned": result.resources_scanned,
            "unevaluated_resources": result.score.unevaluated_resources,
            "score": result.score.model_dump(mode="json"),
            "findings": [f.model_dump(mode="json") for f in result.findings],
            "evaluation_issues": [e.model_dump(mode="json") for e in result.evaluation_issues],
            "compliance": (
                result.compliance.model_dump(mode="json") if result.compliance else None
            ),
            "attack_graph": (
                result.attack_graph.model_dump(mode="json") if result.attack_graph else None
            ),
            "remediations": remed_payload,
            "history": hist_payload,
        }
        redacted_text = sanitize_terminal_text(
            redact_sensitive_text(json.dumps(raw_payload, sort_keys=True))
        )
        safe_json = (
            redacted_text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
        )
        template = self._env.get_template("dashboard.html.j2")
        return template.render(
            target_label=redact_sensitive_text(sanitize_terminal_text(result.target_label)),
            scanner_version=result.scanner_version,
            dashboard_json_safe=safe_json,
        )
