"""Compliance framework mapping normalizer and control evaluation engine."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from datetime import UTC, datetime

from cloudsentinel.compliance.models import (
    ComplianceControlRecord,
    ComplianceSummary,
    ControlStatus,
    FrameworkScore,
)
from cloudsentinel.core.models import (
    CheckMetadata,
    EvaluationIssue,
    Finding,
    FindingStatus,
    Resource,
)
from cloudsentinel.core.sanitizers import redact_sensitive_text

FRAMEWORK_DISPLAY_NAMES: dict[str, str] = {
    "CIS_AWS_v3": "CIS AWS Foundations Benchmark v3",
    "CIS_AZURE_v2": "CIS Microsoft Azure Foundations Benchmark v2",
    "CIS_GCP_v2": "CIS Google Cloud Platform Foundations Benchmark v2",
    "CIS_K8S": "CIS Kubernetes Benchmark v1.9",
    "AWS_FSBP": "AWS Foundational Security Best Practices",
    "NIST_800_53": "NIST SP 800-53 Rev 5",
    "SOC2": "AICPA SOC 2 Trust Services Criteria",
    "PCI_DSS_v4": "PCI DSS v4.0",
    "ISO_27001": "ISO/IEC 27001:2022",
}

_FRAMEWORK_ALIASES: dict[str, str] = {
    "cis": "CIS_AWS_v3",
    "cis_aws": "CIS_AWS_v3",
    "cis_aws_v3": "CIS_AWS_v3",
    "cis_azure": "CIS_AZURE_v2",
    "cis_azure_v2": "CIS_AZURE_v2",
    "cis_gcp": "CIS_GCP_v2",
    "cis_gcp_v2": "CIS_GCP_v2",
    "cis_k8s": "CIS_K8S",
    "aws_fsbp": "AWS_FSBP",
    "fsbp": "AWS_FSBP",
    "nist-800-53": "NIST_800_53",
    "nist_800_53": "NIST_800_53",
    "soc2": "SOC2",
    "pci-dss": "PCI_DSS_v4",
    "pci_dss": "PCI_DSS_v4",
    "pci_dss_v4": "PCI_DSS_v4",
    "iso_27001": "ISO_27001",
    "iso-27001": "ISO_27001",
}


def normalize_framework_key(raw_key: str) -> str:
    """Normalize framework keys from Python checks and YAML rules to canonical IDs."""
    key = raw_key.strip().lower()
    return _FRAMEWORK_ALIASES.get(key, raw_key.strip())


def _is_partial_control(control_id: str) -> tuple[str, bool]:
    clean = control_id.strip()
    if "(partial)" in clean.lower():
        return clean, True
    return clean, False


class ComplianceEngine:
    """Evaluates technical checks against compliance frameworks with explicit caveats."""

    def evaluate(
        self,
        *,
        checks: Sequence[object],
        findings: Sequence[Finding],
        resources: Sequence[Resource],
        evaluation_issues: Sequence[EvaluationIssue],
    ) -> ComplianceSummary:
        """Build per-control evidence records and per-framework compliance percentages."""
        active_statuses = {FindingStatus.OPEN, FindingStatus.REGRESSED}

        findings_by_check: dict[str, list[Finding]] = defaultdict(list)
        for f in findings:
            findings_by_check[f.check_id].append(f)

        resources_by_service: dict[str, list[Resource]] = defaultdict(list)
        for r in resources:
            resources_by_service[r.service.lower()].append(r)

        issues_by_service: dict[str, list[EvaluationIssue]] = defaultdict(list)
        for issue in evaluation_issues:
            # Collector strings look like "aws.s3", "aws.iam", "aws.sts", "s3control"
            col = issue.collector.lower()
            svc = col.split(".")[-1] if "." in col else col
            if svc == "s3control":
                svc = "s3"
            issues_by_service[svc].append(issue)

        records: list[ComplianceControlRecord] = []
        for check in checks:
            meta: CheckMetadata | None = getattr(check, "metadata", None)
            if meta is None:
                continue

            svc = meta.service.lower()
            svc_resources = resources_by_service.get(svc, [])
            svc_issues = issues_by_service.get(svc, []) + issues_by_service.get("sts", [])
            chk_findings = findings_by_check.get(meta.id, [])
            active_findings = [f for f in chk_findings if f.status in active_statuses]
            suppressed_findings = [f for f in chk_findings if f.status == FindingStatus.SUPPRESSED]

            notes: list[str] = []
            if active_findings:
                status = ControlStatus.FAIL
                for f in active_findings:
                    ev = "; ".join(redact_sensitive_text(e.summary) for e in f.evidence)
                    notes.append(
                        redact_sensitive_text(
                            f"{f.resource.name}: {f.title}" + (f" ({ev})" if ev else "")
                        )
                    )
            elif svc_issues:
                status = ControlStatus.NOT_EVALUATED
                for iss in svc_issues:
                    notes.append(redact_sensitive_text(f"{iss.collector}: {iss.message}"))
            elif suppressed_findings:
                status = ControlStatus.SUPPRESSED
                notes.append(
                    f"{len(suppressed_findings)} finding(s) baseline-suppressed for review."
                )
            elif svc_resources:
                status = ControlStatus.PASS
                notes.append(
                    f"All {len(svc_resources)} evaluated {svc} resource(s) passed check {meta.id}."
                )
            else:
                status = ControlStatus.NOT_APPLICABLE
                notes.append(f"No {svc} resources observed in scanned scope.")

            failed_uids = tuple(redact_sensitive_text(f.resource.uid) for f in active_findings)

            for raw_fw, control_list in meta.compliance.items():
                fw = normalize_framework_key(raw_fw)
                for raw_ctrl in control_list:
                    ctrl_str, is_partial = _is_partial_control(raw_ctrl)
                    records.append(
                        ComplianceControlRecord(
                            framework=fw,
                            control_id=ctrl_str,
                            is_partial=is_partial,
                            check_id=meta.id,
                            check_title=meta.title,
                            service=svc,
                            status=status,
                            failed_resources=failed_uids,
                            failed_count=len(active_findings),
                            evaluated_resource_count=len(svc_resources),
                            evidence_notes=tuple(notes),
                        )
                    )

        by_fw: dict[str, list[ComplianceControlRecord]] = defaultdict(list)
        for rec in records:
            by_fw[rec.framework].append(rec)

        framework_scores: list[FrameworkScore] = []
        ordered_fws = list(FRAMEWORK_DISPLAY_NAMES.keys()) + sorted(
            k for k in by_fw if k not in FRAMEWORK_DISPLAY_NAMES
        )
        for fw in ordered_fws:
            fw_recs = by_fw.get(fw, [])
            if not fw_recs:
                continue
            passed = sum(1 for r in fw_recs if r.status == ControlStatus.PASS)
            failed = sum(1 for r in fw_recs if r.status == ControlStatus.FAIL)
            suppressed = sum(1 for r in fw_recs if r.status == ControlStatus.SUPPRESSED)
            not_eval = sum(1 for r in fw_recs if r.status == ControlStatus.NOT_EVALUATED)
            not_app = sum(1 for r in fw_recs if r.status == ControlStatus.NOT_APPLICABLE)
            partial_cnt = sum(1 for r in fw_recs if r.is_partial)

            denom = passed + failed + not_eval
            pct = round((passed / denom) * 100.0, 2) if denom > 0 else None

            framework_scores.append(
                FrameworkScore(
                    framework=fw,
                    display_name=FRAMEWORK_DISPLAY_NAMES.get(fw, fw),
                    total_mapped_controls=len(fw_recs),
                    passed_controls=passed,
                    failed_controls=failed,
                    suppressed_controls=suppressed,
                    not_evaluated_controls=not_eval,
                    not_applicable_controls=not_app,
                    partial_mapping_count=partial_cnt,
                    compliance_pct=pct,
                )
            )

        return ComplianceSummary(
            generated_at=datetime.now(UTC),
            frameworks=tuple(framework_scores),
            controls=tuple(records),
        )
