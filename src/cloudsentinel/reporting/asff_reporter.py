"""AWS Security Hub ASFF (SchemaVersion 2018-10-08) JSON exporter."""

from __future__ import annotations

import json
from typing import Any

from cloudsentinel.core.models import FindingStatus, ScanResult, Severity
from cloudsentinel.core.sanitizers import (
    redact_account_id,
    redact_sensitive_text,
    sanitize_terminal_text,
)

_ASFF_SEVERITY: dict[Severity, tuple[str, int]] = {
    Severity.INFO: ("INFORMATIONAL", 0),
    Severity.LOW: ("LOW", 20),
    Severity.MEDIUM: ("MEDIUM", 50),
    Severity.HIGH: ("HIGH", 75),
    Severity.CRITICAL: ("CRITICAL", 95),
}


class AsffReporter:
    """Renders ScanResult findings into AWS Security Finding Format (ASFF 2018-10-08)."""

    def render(self, result: ScanResult) -> str:
        """Render redacted ASFF JSON payload compatible with BatchImportFindings."""
        ts = result.completed_at.strftime("%Y-%m-%dT%H:%M:%SZ")
        asff_findings: list[dict[str, Any]] = []

        for finding in result.findings:
            sev_label, sev_norm = _ASFF_SEVERITY[finding.severity]
            masked_acct = redact_account_id(finding.resource.account_id)
            region = "us-east-1" if finding.resource.region == "global" else finding.resource.region
            compliance_status = "PASSED" if finding.status == FindingStatus.FIXED else "FAILED"
            record_state = (
                "ARCHIVED"
                if finding.status in {FindingStatus.FIXED, FindingStatus.SUPPRESSED}
                else "ACTIVE"
            )
            workflow_status = (
                "RESOLVED"
                if finding.status == FindingStatus.FIXED
                else "SUPPRESSED"
                if finding.status == FindingStatus.SUPPRESSED
                else "NEW"
            )

            related_reqs = [
                f"{fw} {ctrl}"
                for fw, ctrls in sorted(finding.metadata.compliance.items())
                for ctrl in ctrls
            ]

            asff_findings.append(
                {
                    "SchemaVersion": "2018-10-08",
                    "Id": f"cloudsentinel/{result.scan_id}/{finding.finding_id}",
                    "ProductArn": f"arn:aws:securityhub:{region}::product/cloudsentinel/cspm",
                    "GeneratorId": f"cloudsentinel-{finding.check_id.lower()}",
                    "AwsAccountId": masked_acct,
                    "Types": [
                        "Software and Configuration Checks/CloudSentinel/"
                        f"{finding.metadata.category}"
                    ],
                    "CreatedAt": ts,
                    "UpdatedAt": ts,
                    "Severity": {
                        "Label": sev_label,
                        "Normalized": sev_norm,
                        "Original": finding.severity.value,
                    },
                    "Title": redact_sensitive_text(sanitize_terminal_text(finding.title)),
                    "Description": redact_sensitive_text(
                        sanitize_terminal_text(finding.metadata.rationale)
                    ),
                    "Remediation": {
                        "Recommendation": {
                            "Text": (
                                f"Run `sentinel fix --finding {finding.finding_id}` to generate "
                                "a validated Terraform (>=1.5) remediation diff."
                            )
                        }
                    },
                    "Resources": [
                        {
                            "Type": finding.resource.resource_type,
                            "Id": redact_sensitive_text(
                                sanitize_terminal_text(finding.resource.uid)
                            ),
                            "Region": region,
                            "Details": {
                                "Other": {
                                    "NativeId": redact_sensitive_text(
                                        sanitize_terminal_text(finding.resource.native_id)
                                    ),
                                    "Confidence": finding.confidence.value,
                                }
                            },
                        }
                    ],
                    "Compliance": {
                        "Status": compliance_status,
                        "RelatedRequirements": related_reqs,
                    },
                    "Workflow": {"Status": workflow_status},
                    "RecordState": record_state,
                }
            )

        return json.dumps({"Findings": asff_findings}, indent=2, sort_keys=True)
