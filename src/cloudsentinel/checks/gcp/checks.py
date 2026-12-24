"""GCS, VPC Firewall, and Cloud SQL security checks."""

from __future__ import annotations

from cloudsentinel.checks.aws.ec2_sg_open_ports import DEFAULT_SENSITIVE_PORTS
from cloudsentinel.checks.azure.checks import _expand_port_token
from cloudsentinel.core.interfaces import EvaluationContext
from cloudsentinel.core.models import (
    CheckMetadata,
    Confidence,
    Evidence,
    Finding,
    ProviderType,
    Resource,
    Severity,
)


class GCPBucketPublicAccessCheck:
    """Detect Cloud Storage buckets granting IAM roles to allUsers/allAuthenticatedUsers."""

    metadata = CheckMetadata(
        id="CS-GCP-GCS-001",
        title="GCS Bucket Publicly Accessible via IAM Policy",
        provider=ProviderType.GCP,
        service="storage",
        category="exposure",
        default_severity=Severity.CRITICAL,
        rationale=(
            "Binding allUsers or allAuthenticatedUsers on a Cloud Storage bucket exposes objects "
            "anonymously or to any authenticated Google account on the internet."
        ),
        references=("https://cloud.google.com/storage/docs/access-control/making-data-public",),
        compliance={
            "CIS_GCP_v2": ("5.1",),
            "NIST_800_53": ("AC-3", "AC-6"),
            "SOC2": ("CC6.1",),
            "PCI_DSS_v4": ("1.3.1 (partial)",),
            "ISO_27001": ("A.8.20",),
        },
        mitre_attack=("T1530",),
        required_permissions=("storage.buckets.get", "storage.buckets.getIamPolicy"),
        false_positive_scenarios=(
            "Buckets with publicAccessPrevention='enforced' blocking anonymous policy effects, or "
            "deliberately public static website/download asset buckets.",
        ),
    )

    def evaluate(self, resource: Resource, context: EvaluationContext) -> Finding | None:
        del context
        if (
            resource.provider != ProviderType.GCP
            or resource.resource_type != "google_storage_bucket"
        ):
            return None
        members = resource.attributes.get("public_iam_members") or []
        if not members:
            return None
        pap = str(resource.attributes.get("public_access_prevention") or "inherited").lower()
        conf = Confidence.LOW if pap == "enforced" else Confidence.HIGH
        return Finding(
            finding_id=Finding.compute_id(self.metadata.id, resource.uid),
            check_id=self.metadata.id,
            title=f"GCS bucket '{resource.name}' grants public IAM access ({', '.join(members)})",
            resource=resource.to_ref(),
            severity=self.metadata.default_severity,
            confidence=conf,
            evidence=(
                Evidence(
                    source_api="storage.buckets.getIamPolicy",
                    summary=f"Found public IAM principals: {members} (prevention={pap}).",
                    raw_facts=dict(resource.attributes),
                ),
            ),
            false_positive_note=(
                "Confidence lowered: publicAccessPrevention is set to 'enforced'."
                if conf == Confidence.LOW
                else None
            ),
            metadata=self.metadata,
        )


class GCPBucketUniformAccessCheck:
    """Detect Cloud Storage buckets without Uniform Bucket-Level Access (UBLA)."""

    metadata = CheckMetadata(
        id="CS-GCP-GCS-002",
        title="GCS Bucket Lacks Uniform Bucket-Level Access",
        provider=ProviderType.GCP,
        service="storage",
        category="access_control",
        default_severity=Severity.MEDIUM,
        rationale=(
            "Legacy object-level ACLs bypass centralized IAM policies and Org Policy guardrails, "
            "increasing risk of accidental per-object public disclosure."
        ),
        references=("https://cloud.google.com/storage/docs/uniform-bucket-level-access",),
        compliance={
            "CIS_GCP_v2": ("5.2",),
            "NIST_800_53": ("AC-3", "CM-6"),
            "SOC2": ("CC6.1",),
            "ISO_27001": ("A.8.3",),
        },
        mitre_attack=("T1530",),
        required_permissions=("storage.buckets.get",),
        false_positive_scenarios=(
            "Legacy media/object workflows explicitly requiring per-object ACL overrides.",
        ),
    )

    def evaluate(self, resource: Resource, context: EvaluationContext) -> Finding | None:
        del context
        if (
            resource.provider != ProviderType.GCP
            or resource.resource_type != "google_storage_bucket"
        ):
            return None
        if bool(resource.attributes.get("uniform_bucket_level_access", False)):
            return None
        return Finding(
            finding_id=Finding.compute_id(self.metadata.id, resource.uid),
            check_id=self.metadata.id,
            title=f"GCS bucket '{resource.name}' disables Uniform Bucket-Level Access",
            resource=resource.to_ref(),
            severity=self.metadata.default_severity,
            confidence=Confidence.HIGH,
            evidence=(
                Evidence(
                    source_api="storage.buckets.get",
                    summary="iamConfiguration.uniformBucketLevelAccess.enabled is false.",
                    raw_facts=dict(resource.attributes),
                ),
            ),
            metadata=self.metadata,
        )


class GCPFirewallOpenSensitivePortsCheck:
    """Detect VPC Firewall ingress rules exposing sensitive ports to 0.0.0.0/0 or ::/0."""

    metadata = CheckMetadata(
        id="CS-GCP-FIREWALL-001",
        title="GCP VPC Firewall Allows Sensitive Ports From Public Internet",
        provider=ProviderType.GCP,
        service="compute",
        category="network_exposure",
        default_severity=Severity.HIGH,
        rationale=(
            "VPC ingress rules allowing 0.0.0.0/0 or ::/0 to SSH, RDP, database, or all ports "
            "expose Compute Engine instances to brute-force and lateral-movement attacks."
        ),
        references=("https://cloud.google.com/firewall/docs/firewalls",),
        compliance={
            "CIS_GCP_v2": ("3.6", "3.7"),
            "NIST_800_53": ("SC-7", "AC-4"),
            "SOC2": ("CC6.6",),
            "PCI_DSS_v4": ("1.3.1 (partial)",),
            "ISO_27001": ("A.8.20",),
        },
        mitre_attack=("T1190",),
        required_permissions=("compute.firewalls.list",),
        false_positive_scenarios=(
            "HTTPS (443) and HTTP (80) ingress rules on public web/proxy tiers are excluded by "
            "default.",
        ),
    )

    def evaluate(self, resource: Resource, context: EvaluationContext) -> Finding | None:
        del context
        if (
            resource.provider != ProviderType.GCP
            or resource.resource_type != "google_compute_firewall"
        ):
            return None
        if bool(resource.attributes.get("disabled", False)):
            return None
        if str(resource.attributes.get("direction", "INGRESS")).upper() != "INGRESS":
            return None

        src_ranges = [str(s).strip() for s in (resource.attributes.get("source_ranges") or [])]
        open_cidrs = [s for s in src_ranges if s in {"0.0.0.0/0", "::/0"}]
        if not open_cidrs:
            return None

        exposed: list[dict[str, object]] = []
        for rule in resource.attributes.get("allowed") or []:
            if not isinstance(rule, dict):
                continue
            proto = str(rule.get("IPProtocol") or rule.get("protocol") or "").lower()
            ports = rule.get("ports") or []
            if proto == "all" or not ports:
                exposed.append({"protocol": proto or "all", "ports": ["all"]})
                continue
            for token in ports:
                rng = _expand_port_token(str(token))
                if rng is None:
                    continue
                lo, hi = rng
                if lo == hi and lo in (80, 443):
                    continue
                if lo == -1 or any(lo <= sp <= hi for sp in DEFAULT_SENSITIVE_PORTS):
                    exposed.append({"protocol": proto, "port_range": str(token)})

        if not exposed:
            return None
        return Finding(
            finding_id=Finding.compute_id(self.metadata.id, resource.uid),
            check_id=self.metadata.id,
            title=f"GCP Firewall '{resource.name}' exposes sensitive ports to {open_cidrs[0]}",
            resource=resource.to_ref(),
            severity=self.metadata.default_severity,
            confidence=Confidence.HIGH,
            evidence=(
                Evidence(
                    source_api="compute.firewalls.list",
                    summary=f"Ingress from {open_cidrs} permits {exposed}.",
                    raw_facts={"source_ranges": open_cidrs, "exposed_rules": exposed},
                ),
            ),
            metadata=self.metadata,
        )


class GCPSQLPublicIpOrNoSslCheck:
    """Detect Cloud SQL instances exposing public IPv4 or disabling SSL enforcement."""

    metadata = CheckMetadata(
        id="CS-GCP-SQL-001",
        title="Cloud SQL Instance Uses Open Public IP or Lacks SSL Enforcement",
        provider=ProviderType.GCP,
        service="sql",
        category="database_security",
        default_severity=Severity.HIGH,
        rationale=(
            "Public IPv4 assignment (especially with 0.0.0.0/0 authorizedNetworks) or disabled SSL "
            "exposes database authentication and traffic to internet interception."
        ),
        references=("https://cloud.google.com/sql/docs/mysql/configure-ssl-instance",),
        compliance={
            "CIS_GCP_v2": ("6.4", "6.5", "6.6"),
            "NIST_800_53": ("SC-7", "SC-8"),
            "SOC2": ("CC6.6", "CC6.7"),
            "PCI_DSS_v4": ("1.3.1 (partial)", "4.2.1 (partial)"),
            "ISO_27001": ("A.8.20", "A.8.24"),
        },
        mitre_attack=("T1190", "T1557"),
        required_permissions=("cloudsql.instances.list",),
        false_positive_scenarios=(
            "Cloud SQL Auth Proxy with public IPv4 restricted to non-wildcard office/VPN CIDRs and "
            "requireSsl=true.",
        ),
    )

    def evaluate(self, resource: Resource, context: EvaluationContext) -> Finding | None:
        del context
        if (
            resource.provider != ProviderType.GCP
            or resource.resource_type != "google_sql_database_instance"
        ):
            return None
        ipv4 = bool(resource.attributes.get("ipv4_enabled", False))
        ssl_ok = bool(resource.attributes.get("require_ssl", False))
        open_net = bool(resource.attributes.get("open_authorized_network", False))
        if not ipv4 and ssl_ok:
            return None

        conf = Confidence.HIGH if (open_net or not ssl_ok) else Confidence.MEDIUM
        return Finding(
            finding_id=Finding.compute_id(self.metadata.id, resource.uid),
            check_id=self.metadata.id,
            title=f"Cloud SQL instance '{resource.name}' allows public IPv4 or unencrypted TLS",
            resource=resource.to_ref(),
            severity=self.metadata.default_severity,
            confidence=conf,
            evidence=(
                Evidence(
                    source_api="cloudsql.instances.list",
                    summary=(
                        f"ipv4_enabled={ipv4}, require_ssl={ssl_ok}, "
                        f"open_authorized_network={open_net}."
                    ),
                    raw_facts=dict(resource.attributes),
                ),
            ),
            false_positive_note=(
                "Confidence lowered: SSL is enforced and authorizedNetworks has no 0.0.0.0/0 CIDR."
                if conf == Confidence.MEDIUM
                else None
            ),
            metadata=self.metadata,
        )


def load_all_gcp_checks() -> tuple[object, ...]:
    """Return all built-in GCP security checks."""
    return (
        GCPBucketPublicAccessCheck(),
        GCPBucketUniformAccessCheck(),
        GCPFirewallOpenSensitivePortsCheck(),
        GCPSQLPublicIpOrNoSslCheck(),
    )
