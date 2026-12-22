"""SARIF 2.1.0 reporter for GitHub Security tab and static-analysis integrations."""

from __future__ import annotations

import json
from typing import Any

from cloudsentinel.core.models import FindingStatus, RemediationPlan, ScanResult, Severity
from cloudsentinel.core.sanitizers import redact_sensitive_text

_SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"


def _severity_to_sarif_level(severity: Severity) -> str:
    if severity in {Severity.CRITICAL, Severity.HIGH}:
        return "error"
    if severity == Severity.MEDIUM:
        return "warning"
    return "note"


def _severity_to_security_score(severity: Severity) -> str:
    return {
        Severity.CRITICAL: "9.5",
        Severity.HIGH: "7.5",
        Severity.MEDIUM: "5.0",
        Severity.LOW: "2.5",
        Severity.INFO: "1.0",
    }[severity]


class SarifReporter:
    """Renders ScanResult as SARIF 2.1.0 JSON."""

    format_name = "sarif"

    def render(
        self,
        result: ScanResult,
        remediations: dict[str, RemediationPlan] | None = None,
    ) -> str:
        rem_map = remediations or {}
        rules_by_id: dict[str, dict[str, Any]] = {}
        sarif_results: list[dict[str, Any]] = []

        for f in result.findings:
            if f.check_id not in rules_by_id:
                tags: list[str] = ["security", f"service/{f.metadata.service}"]
                for mitre in f.metadata.mitre_attack:
                    tags.append(f"mitre/{mitre}")
                for framework, controls in f.metadata.compliance.items():
                    for ctrl in controls:
                        tags.append(f"{framework}/{ctrl}")

                rules_by_id[f.check_id] = {
                    "id": f.check_id,
                    "name": f.metadata.title,
                    "shortDescription": {"text": f.metadata.title},
                    "fullDescription": {"text": f.metadata.rationale},
                    "help": {
                        "text": f.metadata.rationale,
                        "markdown": f"**{f.metadata.title}**\n\n{f.metadata.rationale}",
                    },
                    "defaultConfiguration": {
                        "level": _severity_to_sarif_level(f.metadata.default_severity)
                    },
                    "properties": {
                        "tags": tags,
                        "precision": f.confidence.value.lower(),
                        "security-severity": _severity_to_security_score(
                            f.metadata.default_severity
                        ),
                    },
                }

            plan = rem_map.get(f.finding_id)
            ev_text = "; ".join(redact_sensitive_text(e.summary) for e in f.evidence)
            msg = f"{f.title} on '{redact_sensitive_text(f.resource.name)}'."
            if ev_text:
                msg += f" Evidence: {ev_text}"
            if plan is not None:
                msg += f" Blast radius: {redact_sensitive_text(plan.blast_radius)}"

            entry: dict[str, Any] = {
                "ruleId": f.check_id,
                "level": _severity_to_sarif_level(f.severity),
                "message": {"text": msg},
                "locations": [
                    {
                        "logicalLocations": [
                            {
                                "name": redact_sensitive_text(f.resource.name),
                                "fullyQualifiedName": redact_sensitive_text(f.resource.uid),
                                "kind": f.resource.resource_type,
                            }
                        ]
                    }
                ],
                "partialFingerprints": {"primaryLocationLineHash": f.finding_id},
                "properties": {
                    "finding_id": f.finding_id,
                    "confidence": f.confidence.value,
                    "status": f.status.value,
                    "risk_score": f.risk.final_risk if f.risk else None,
                },
            }
            if f.status == FindingStatus.SUPPRESSED:
                entry["suppressions"] = [
                    {"kind": "inSource", "justification": "Baseline suppressed"}
                ]
            sarif_results.append(entry)

        sarif_doc = {
            "$schema": _SARIF_SCHEMA,
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "CloudSentinel",
                            "version": result.scanner_version,
                            "informationUri": "https://github.com/ansh-sm/cloudsentinel",
                            "rules": list(rules_by_id.values()),
                        }
                    },
                    "results": sarif_results,
                    "properties": {
                        "scan_id": result.scan_id,
                        "posture_score": result.score.overall,
                        "grade": result.score.grade,
                        "coverage_pct": result.score.coverage_pct,
                        "evaluated_resources": result.score.evaluated_resources,
                        "unevaluated_resources": result.score.unevaluated_resources,
                        "integrity_hash": result.integrity_hash,
                    },
                }
            ],
        }
        return json.dumps(sarif_doc, indent=2, sort_keys=True)
