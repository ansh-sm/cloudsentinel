"""OCSF v1.3.0 Compliance Finding (class_uid=2003) JSON exporter."""

from __future__ import annotations

import json
from typing import Any

from cloudsentinel.core.models import FindingStatus, ScanResult, Severity
from cloudsentinel.core.sanitizers import (
    redact_account_id,
    redact_sensitive_text,
    sanitize_terminal_text,
)

_OCSF_SEVERITY_ID: dict[Severity, int] = {
    Severity.INFO: 1,
    Severity.LOW: 2,
    Severity.MEDIUM: 3,
    Severity.HIGH: 4,
    Severity.CRITICAL: 5,
}

_OCSF_STATUS_ID: dict[FindingStatus, int] = {
    FindingStatus.OPEN: 1,
    FindingStatus.ACKNOWLEDGED: 2,
    FindingStatus.SUPPRESSED: 3,
    FindingStatus.FIXED: 4,
    FindingStatus.REGRESSED: 1,
}


class OcsfReporter:
    """Renders ScanResult findings as OCSF v1.3.0 Compliance Finding events."""

    def render(self, result: ScanResult) -> str:
        """Render OCSF Compliance Finding bundle as redacted, deterministic JSON."""
        events: list[dict[str, Any]] = []
        time_ms = int(result.completed_at.timestamp() * 1000)

        for finding in result.findings:
            standards: list[str] = []
            for fw, ctrls in sorted(finding.metadata.compliance.items()):
                for c in ctrls:
                    standards.append(f"{fw}:{c}")

            redacted_uid = redact_sensitive_text(sanitize_terminal_text(finding.resource.uid))
            redacted_name = redact_sensitive_text(sanitize_terminal_text(finding.resource.name))
            redacted_title = redact_sensitive_text(sanitize_terminal_text(finding.title))
            redacted_rationale = redact_sensitive_text(
                sanitize_terminal_text(finding.metadata.rationale)
            )
            masked_acct = redact_account_id(finding.resource.account_id)

            event: dict[str, Any] = {
                "activity_id": 1,
                "activity_name": "Create",
                "category_uid": 2,
                "category_name": "Findings",
                "class_uid": 2003,
                "class_name": "Compliance Finding",
                "type_uid": 200301,
                "type_name": "Compliance Finding: Create",
                "time": time_ms,
                "severity_id": _OCSF_SEVERITY_ID[finding.severity],
                "severity": finding.severity.value,
                "status_id": _OCSF_STATUS_ID[finding.status],
                "status": finding.status.value,
                "metadata": {
                    "version": "1.3.0",
                    "product": {
                        "name": "CloudSentinel",
                        "vendor_name": "CloudSentinel Open Source",
                        "version": result.scanner_version,
                    },
                    "uid": finding.finding_id,
                    "correlation_uid": result.scan_id,
                },
                "compliance": {
                    "control": finding.check_id,
                    "standards": standards,
                    "status": "Fail" if finding.status != FindingStatus.FIXED else "Pass",
                },
                "finding_info": {
                    "uid": finding.finding_id,
                    "title": redacted_title,
                    "desc": redacted_rationale,
                    "types": [finding.metadata.category],
                    "created_time": time_ms,
                },
                "resources": [
                    {
                        "uid": redacted_uid,
                        "name": redacted_name,
                        "type": finding.resource.resource_type,
                        "region": finding.resource.region,
                        "account_uid": masked_acct,
                        "cloud_partition": "aws",
                    }
                ],
                "unmapped": {
                    "confidence": finding.confidence.value,
                    "risk_score": finding.risk.final_risk if finding.risk is not None else None,
                    "mitre_attack": list(finding.metadata.mitre_attack),
                },
            }
            events.append(event)

        bundle = {
            "ocsf_version": "1.3.0",
            "scan_id": result.scan_id,
            "target_label": redact_sensitive_text(sanitize_terminal_text(result.target_label)),
            "events_count": len(events),
            "events": events,
        }
        return json.dumps(bundle, indent=2, sort_keys=True)
