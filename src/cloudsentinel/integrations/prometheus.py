"""Prometheus text exposition (v0.0.4) metrics renderer."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence

from cloudsentinel.core.models import ScanResult, Severity
from cloudsentinel.core.sanitizers import redact_sensitive_text, sanitize_terminal_text
from cloudsentinel.storage.repository import ScanSummaryRecord


def _prom_label(value: str) -> str:
    cleaned = sanitize_terminal_text(redact_sensitive_text(value))
    return cleaned.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def render_prometheus_metrics(
    latest: ScanResult | None,
    scans: Sequence[ScanSummaryRecord] = (),
) -> str:
    """Render deterministic Prometheus exposition metrics for `/metrics`."""
    lines: list[str] = [
        "# HELP cloudsentinel_scans_recorded_total Total scans persisted in history DB.",
        "# TYPE cloudsentinel_scans_recorded_total counter",
        f"cloudsentinel_scans_recorded_total {len(scans)}",
    ]

    if latest is None:
        return "\n".join(lines) + "\n"

    target = _prom_label(latest.target_label)
    lines.extend(
        [
            "# HELP cloudsentinel_posture_score Latest overall 0-100 posture score.",
            "# TYPE cloudsentinel_posture_score gauge",
            f'cloudsentinel_posture_score{{target="{target}"}} {latest.score.overall:.2f}',
            "# HELP cloudsentinel_resources_scanned Resources inspected in latest scan.",
            "# TYPE cloudsentinel_resources_scanned gauge",
            f'cloudsentinel_resources_scanned{{target="{target}"}} {latest.resources_scanned}',
            "# HELP cloudsentinel_unevaluated_resources Blind-spot resources in latest scan.",
            "# TYPE cloudsentinel_unevaluated_resources gauge",
            (
                f'cloudsentinel_unevaluated_resources{{target="{target}"}} '
                f"{latest.score.unevaluated_resources}"
            ),
            "# HELP cloudsentinel_findings_total Active/recorded findings by severity.",
            "# TYPE cloudsentinel_findings_total gauge",
        ]
    )

    sev_counts = Counter(f.severity for f in latest.findings)
    for sev in Severity:
        lines.append(
            f'cloudsentinel_findings_total{{severity="{sev.value}"}} {sev_counts.get(sev, 0)}'
        )

    svc_counts = Counter(f.resource.service for f in latest.findings)
    if svc_counts:
        lines.extend(
            [
                "# HELP cloudsentinel_findings_by_service Findings grouped by cloud service.",
                "# TYPE cloudsentinel_findings_by_service gauge",
            ]
        )
        for svc, cnt in sorted(svc_counts.items()):
            lines.append(f'cloudsentinel_findings_by_service{{service="{_prom_label(svc)}"}} {cnt}')

    if latest.attack_graph is not None:
        lines.extend(
            [
                "# HELP cloudsentinel_attack_paths_total Detected attack paths by category.",
                "# TYPE cloudsentinel_attack_paths_total gauge",
                (
                    'cloudsentinel_attack_paths_total{category="toxic_combination"} '
                    f"{latest.attack_graph.toxic_combinations_count}"
                ),
                (
                    'cloudsentinel_attack_paths_total{category="iam_privesc"} '
                    f"{latest.attack_graph.privesc_paths_count}"
                ),
            ]
        )

    return "\n".join(lines) + "\n"
