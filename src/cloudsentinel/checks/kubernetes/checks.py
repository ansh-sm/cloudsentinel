"""Built-in Kubernetes posture checks (CS-K8S-001 through CS-K8S-006)."""

from __future__ import annotations

from typing import Any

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
from cloudsentinel.core.sanitizers import redact_mapping

_DANGEROUS_CAPS = frozenset({"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE"})
_SYSTEM_NAMESPACES = frozenset({"kube-system", "kube-public", "kube-node-lease"})
_SYSTEM_RBAC_PREFIXES = ("system:", "eks:", "kubeadm:")


def _is_workload(resource: Resource) -> bool:
    return (
        resource.provider == ProviderType.KUBERNETES
        and resource.service == "k8s-workload"
        and isinstance(resource.attributes.get("containers"), list)
    )


def _source_ref(resource: Resource) -> dict[str, Any]:
    return {
        "file_path": resource.attributes.get("file_path", ""),
        "start_line": resource.attributes.get("start_line", 1),
        "end_line": resource.attributes.get("end_line", 1),
    }


def _build_finding(
    *,
    metadata: CheckMetadata,
    resource: Resource,
    severity: Severity,
    confidence: Confidence,
    summary: str,
    raw_facts: dict[str, Any],
    false_positive_note: str | None = None,
) -> Finding:
    return Finding(
        finding_id=Finding.compute_id(metadata.id, resource.uid),
        check_id=metadata.id,
        title=metadata.title,
        resource=resource.to_ref(),
        severity=severity,
        confidence=confidence,
        evidence=(
            Evidence(
                source_api="kubernetes:manifest",
                summary=summary,
                raw_facts=redact_mapping({**_source_ref(resource), **raw_facts}),
            ),
        ),
        false_positive_note=false_positive_note,
        metadata=metadata,
    )


class K8sPrivilegedContainerCheck:
    """CS-K8S-001: Privileged container, dangerous capabilities, or privilege escalation."""

    metadata = CheckMetadata(
        id="CS-K8S-001",
        title="Kubernetes Container Allows Privileged Mode or Privilege Escalation",
        provider=ProviderType.KUBERNETES,
        service="k8s-workload",
        category="compute",
        default_severity=Severity.CRITICAL,
        rationale=(
            "Running containers with privileged=true, dangerous Linux capabilities (SYS_ADMIN, "
            "NET_ADMIN, ALL), or allowPrivilegeEscalation enabled allows container breakout to "
            "the underlying Kubernetes worker node."
        ),
        references=("https://kubernetes.io/docs/concepts/security/pod-security-standards/",),
        compliance={
            "CIS_K8S": ("5.2.1", "5.2.5", "5.2.8"),
            "NIST_800_53": ("AC-6", "CM-7"),
            "SOC2": ("CC6.1 (partial)",),
            "ISO_27001": ("A.8.9 (partial)",),
        },
        mitre_attack=("T1611", "T1068"),
        required_permissions=("filesystem:read",),
        false_positive_scenarios=(
            "CNI or CSI node DaemonSets in kube-system legitimately requiring NET_ADMIN/SYS_ADMIN "
            "(flagged at MEDIUM confidence).",
            "allowPrivilegeEscalation omitted rather than explicitly true with no privileged/caps "
            "(flagged at MEDIUM confidence).",
        ),
    )

    def evaluate(self, resource: Resource, context: EvaluationContext) -> Finding | None:
        del context
        if not _is_workload(resource):
            return None
        containers: list[dict[str, Any]] = resource.attributes.get("containers", [])
        high_risk_hits: list[str] = []
        default_escalation_hits: list[str] = []

        for c in containers:
            cname = str(c.get("name", "unnamed"))
            if c.get("privileged") is True:
                high_risk_hits.append(f"{cname}: privileged=true")
            caps = {str(cap).upper().removeprefix("CAP_") for cap in c.get("capabilities_add", [])}
            bad_caps = sorted(caps & _DANGEROUS_CAPS)
            if bad_caps:
                high_risk_hits.append(f"{cname}: capabilities.add={bad_caps}")
            ape = c.get("allow_privilege_escalation")
            if ape is True:
                high_risk_hits.append(f"{cname}: allowPrivilegeEscalation=true")
            elif ape is None:
                default_escalation_hits.append(
                    f"{cname}: allowPrivilegeEscalation omitted (default true)"
                )

        if not high_risk_hits and not default_escalation_hits:
            return None

        ns = str(resource.attributes.get("namespace", "default"))
        if ns in _SYSTEM_NAMESPACES:
            confidence = Confidence.MEDIUM
            fp_note: str | None = f"System namespace '{ns}' may run privileged CNI/CSI infra."
        elif high_risk_hits:
            confidence = Confidence.HIGH
            fp_note = None
        else:
            confidence = Confidence.MEDIUM
            fp_note = "allowPrivilegeEscalation was omitted (Kubernetes defaults to true)."

        reasons = high_risk_hits + default_escalation_hits
        return _build_finding(
            metadata=self.metadata,
            resource=resource,
            severity=self.metadata.default_severity if high_risk_hits else Severity.HIGH,
            confidence=confidence,
            summary="; ".join(reasons),
            raw_facts={"namespace": ns, "violations": reasons},
            false_positive_note=fp_note,
        )


class K8sRunAsRootCheck:
    """CS-K8S-002: Workload container may run as UID 0 (root)."""

    metadata = CheckMetadata(
        id="CS-K8S-002",
        title="Kubernetes Workload May Run as Root (UID 0)",
        provider=ProviderType.KUBERNETES,
        service="k8s-workload",
        category="compute",
        default_severity=Severity.HIGH,
        rationale=(
            "Without runAsNonRoot=true (or with runAsUser=0), container processes start as root "
            "inside the container namespace, widening impact of kernel or volume-mount bugs."
        ),
        references=("https://kubernetes.io/docs/concepts/security/pod-security-standards/",),
        compliance={
            "CIS_K8S": ("5.2.6",),
            "NIST_800_53": ("AC-6",),
            "SOC2": ("CC6.1 (partial)",),
            "ISO_27001": ("A.8.2 (partial)",),
        },
        mitre_attack=("T1611",),
        required_permissions=("filesystem:read",),
        false_positive_scenarios=(
            "Container base image specifies a non-root USER directive in its Dockerfile while "
            "runAsNonRoot is omitted in YAML (flagged at MEDIUM confidence).",
        ),
    )

    def evaluate(self, resource: Resource, context: EvaluationContext) -> Finding | None:
        del context
        if not _is_workload(resource):
            return None
        pod_non_root = resource.attributes.get("pod_run_as_non_root")
        pod_uid = resource.attributes.get("pod_run_as_user")
        containers: list[dict[str, Any]] = resource.attributes.get("containers", [])

        explicit_root: list[str] = []
        omitted_non_root: list[str] = []
        for c in containers:
            cname = str(c.get("name", "unnamed"))
            c_uid = c.get("run_as_user")
            c_non_root = c.get("run_as_non_root")
            eff_uid = c_uid if c_uid is not None else pod_uid
            eff_non_root = c_non_root if c_non_root is not None else pod_non_root
            if eff_uid == 0 or eff_non_root is False:
                explicit_root.append(f"{cname}: explicit root UID/runAsNonRoot=false")
            elif eff_non_root is not True and (eff_uid is None or eff_uid == 0):
                omitted_non_root.append(f"{cname}: runAsNonRoot not set to true")

        if not explicit_root and not omitted_non_root:
            return None

        confidence = Confidence.HIGH if explicit_root else Confidence.MEDIUM
        fp_note = (
            None
            if explicit_root
            else "Image Dockerfile may enforce a non-root USER, though admission cannot verify."
        )
        reasons = explicit_root + omitted_non_root
        return _build_finding(
            metadata=self.metadata,
            resource=resource,
            severity=self.metadata.default_severity,
            confidence=confidence,
            summary="; ".join(reasons),
            raw_facts={"violations": reasons},
            false_positive_note=fp_note,
        )


class K8sHostNamespaceExposureCheck:
    """CS-K8S-003: Host network/PID/IPC namespace sharing or hostPath mounts."""

    metadata = CheckMetadata(
        id="CS-K8S-003",
        title="Kubernetes Workload Shares Host Namespace or Mounts hostPath",
        provider=ProviderType.KUBERNETES,
        service="k8s-workload",
        category="compute",
        default_severity=Severity.HIGH,
        rationale=(
            "Enabling hostNetwork, hostPID, hostIPC, or mounting hostPath volumes breaks pod "
            "isolation and exposes node network sockets, host processes, or node credentials."
        ),
        references=("https://kubernetes.io/docs/concepts/security/pod-security-standards/",),
        compliance={
            "CIS_K8S": ("5.2.2", "5.2.3", "5.2.4"),
            "NIST_800_53": ("SC-7", "AC-6"),
            "SOC2": ("CC6.6 (partial)",),
            "ISO_27001": ("A.8.20 (partial)",),
        },
        mitre_attack=("T1611",),
        required_permissions=("filesystem:read",),
        false_positive_scenarios=(
            "Node monitoring agents or CNI DaemonSets in kube-system (MEDIUM confidence).",
        ),
    )

    def evaluate(self, resource: Resource, context: EvaluationContext) -> Finding | None:
        del context
        if not _is_workload(resource):
            return None
        flags: list[str] = []
        for attr, label in (
            ("host_network", "hostNetwork=true"),
            ("host_pid", "hostPID=true"),
            ("host_ipc", "hostIPC=true"),
        ):
            if resource.attributes.get(attr):
                flags.append(label)
        host_paths = resource.attributes.get("host_paths") or []
        if host_paths:
            flags.append(f"hostPath={host_paths}")
        if not flags:
            return None

        ns = str(resource.attributes.get("namespace", "default"))
        return _build_finding(
            metadata=self.metadata,
            resource=resource,
            severity=self.metadata.default_severity,
            confidence=Confidence.MEDIUM if ns in _SYSTEM_NAMESPACES else Confidence.HIGH,
            summary="; ".join(flags),
            raw_facts={"exposures": flags},
            false_positive_note=(
                f"System namespace '{ns}' may intentionally inspect node telemetry."
                if ns in _SYSTEM_NAMESPACES
                else None
            ),
        )


class K8sOverpermissiveRbacCheck:
    """CS-K8S-004: Wildcard RBAC permissions or cluster-admin bindings."""

    metadata = CheckMetadata(
        id="CS-K8S-004",
        title="Kubernetes RBAC Grants Wildcard Privileges or cluster-admin Access",
        provider=ProviderType.KUBERNETES,
        service="k8s-rbac",
        category="identity_access",
        default_severity=Severity.CRITICAL,
        rationale=(
            "Granting wildcard '*' verbs/resources, escalation verbs (escalate/bind/impersonate), "
            "or binding cluster-admin to workload ServiceAccounts allows full cluster takeover."
        ),
        references=("https://kubernetes.io/docs/concepts/security/rbac-good-practices/",),
        compliance={
            "CIS_K8S": ("5.1.1", "5.1.3"),
            "NIST_800_53": ("AC-6",),
            "SOC2": ("CC6.3 (partial)",),
            "ISO_27001": ("A.8.2 (partial)",),
        },
        mitre_attack=("T1078", "T1098"),
        required_permissions=("filesystem:read",),
        false_positive_scenarios=(
            "Built-in Kubernetes system:* / kubeadm:* control-plane roles (MEDIUM confidence).",
        ),
    )

    def evaluate(self, resource: Resource, context: EvaluationContext) -> Finding | None:
        del context
        if resource.provider != ProviderType.KUBERNETES or resource.service != "k8s-rbac":
            return None

        kind = str(resource.attributes.get("kind", ""))
        name = str(resource.attributes.get("name", ""))
        hits: list[str] = []

        if kind in {"Role", "ClusterRole"}:
            for rule in resource.attributes.get("rules") or []:
                verbs = {str(v) for v in (rule.get("verbs") or [])}
                resources = {str(r) for r in (rule.get("resources") or [])}
                if "*" in verbs and "*" in resources:
                    hits.append("rule grants verbs=['*'] on resources=['*']")
                elif "*" in verbs:
                    hits.append(f"rule grants wildcard verbs on {sorted(resources)}")
                elif "*" in resources:
                    hits.append(f"rule grants {sorted(verbs)} on wildcard resources=['*']")
                esc = sorted(verbs & {"escalate", "bind", "impersonate"})
                if esc:
                    hits.append(f"rule grants privilege-escalation verbs {esc}")
        elif kind in {"RoleBinding", "ClusterRoleBinding"}:
            ref_name = str(resource.attributes.get("role_ref_name", ""))
            subjects = resource.attributes.get("subjects") or []
            if ref_name == "cluster-admin" and subjects:
                subj_desc = [
                    f"{s.get('kind', '?')}:{s.get('namespace', '')}/{s.get('name', '?')}"
                    for s in subjects
                ]
                hits.append(f"binds ClusterRole/cluster-admin to {subj_desc}")

        if not hits:
            return None

        is_sys = name.startswith(_SYSTEM_RBAC_PREFIXES)
        return _build_finding(
            metadata=self.metadata,
            resource=resource,
            severity=self.metadata.default_severity,
            confidence=Confidence.MEDIUM if is_sys else Confidence.HIGH,
            summary="; ".join(hits),
            raw_facts={"rbac_risks": hits},
            false_positive_note=("System-prefixed control-plane RBAC binding." if is_sys else None),
        )


class K8sNetworkExposureCheck:
    """CS-K8S-005: Public LoadBalancer/NodePort or HTTP Ingress without TLS/NetworkPolicy."""

    metadata = CheckMetadata(
        id="CS-K8S-005",
        title="Kubernetes Service or Ingress Exposes Unencrypted or Unsegmented Traffic",
        provider=ProviderType.KUBERNETES,
        service="k8s-network",
        category="network_exposure",
        default_severity=Severity.HIGH,
        rationale=(
            "Public LoadBalancer/NodePort services and Ingress rules without TLS expose cluster "
            "workloads directly to external traffic without transport encryption or NetworkPolicy."
        ),
        references=("https://kubernetes.io/docs/concepts/services-networking/network-policies/",),
        compliance={
            "CIS_K8S": ("5.3.2",),
            "NIST_800_53": ("SC-7", "SC-8"),
            "SOC2": ("CC6.6 (partial)",),
            "ISO_27001": ("A.8.20 (partial)",),
        },
        mitre_attack=("T1190", "T1040"),
        required_permissions=("filesystem:read",),
        false_positive_scenarios=(
            "Cloud-provider internal load balancer annotations (aws-load-balancer-internal: true) "
            "keep traffic inside VPC (MEDIUM confidence).",
            "Ingress TLS terminated at an external WAF/CDN in front of the cluster.",
        ),
    )

    def evaluate(self, resource: Resource, context: EvaluationContext) -> Finding | None:
        del context
        if resource.provider != ProviderType.KUBERNETES or resource.service != "k8s-network":
            return None

        kind = str(resource.attributes.get("kind", ""))
        svc_type = str(resource.attributes.get("service_type", "ClusterIP"))
        has_tls = bool(resource.attributes.get("has_tls", False))
        has_netpol = bool(resource.attributes.get("has_network_policy_in_namespace", False))
        annotations = resource.attributes.get("annotations") or {}
        is_internal_lb = str(
            annotations.get("service.beta.kubernetes.io/aws-load-balancer-internal", "")
        ).lower() in {"true", "1", "0.0.0.0/0"} or (
            str(annotations.get("networking.gke.io/load-balancer-type", "")).lower() == "internal"
        )

        hits: list[str] = []
        if kind == "Service" and svc_type in {"LoadBalancer", "NodePort"}:
            if not has_netpol:
                hits.append(f"Service type={svc_type} in namespace without NetworkPolicy")
            elif not is_internal_lb:
                hits.append(f"Public Service type={svc_type}")
        elif kind == "Ingress" and not has_tls:
            hits.append("Ingress lacks spec.tls HTTPS configuration")

        if not hits:
            return None

        return _build_finding(
            metadata=self.metadata,
            resource=resource,
            severity=self.metadata.default_severity,
            confidence=Confidence.MEDIUM if is_internal_lb else Confidence.HIGH,
            summary="; ".join(hits),
            raw_facts={"findings": hits},
            false_positive_note=(
                "Internal load balancer annotation detected." if is_internal_lb else None
            ),
        )


class K8sResourceLimitsAndImageCheck:
    """CS-K8S-006: Missing CPU/memory limits or mutable :latest / untagged container images."""

    metadata = CheckMetadata(
        id="CS-K8S-006",
        title="Kubernetes Container Lacks Resource Limits or Uses Mutable :latest Image",
        provider=ProviderType.KUBERNETES,
        service="k8s-workload",
        category="resilience",
        default_severity=Severity.MEDIUM,
        rationale=(
            "Containers without CPU/memory limits can starve co-located pods on a node (noisy "
            "neighbor / DoS), and ':latest' or untagged images break supply-chain immutability."
        ),
        references=(
            "https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/",
        ),
        compliance={
            "CIS_K8S": ("5.4.1 (partial)",),
            "NIST_800_53": ("SC-6", "CM-2"),
            "SOC2": ("CC7.1 (partial)",),
            "ISO_27001": ("A.8.9 (partial)",),
        },
        mitre_attack=("T1496", "T1525"),
        required_permissions=("filesystem:read",),
        false_positive_scenarios=(
            "Namespace LimitRange admission defaults apply CPU/memory limits at deploy time "
            "(not visible in a single workload YAML).",
        ),
    )

    def evaluate(self, resource: Resource, context: EvaluationContext) -> Finding | None:
        del context
        if not _is_workload(resource):
            return None

        hits: list[str] = []
        for c in resource.attributes.get("containers", []):
            cname = str(c.get("name", "unnamed"))
            if not c.get("has_cpu_limit") or not c.get("has_memory_limit"):
                hits.append(f"{cname}: missing CPU or memory limits")
            image = str(c.get("image", "")).strip()
            if (
                image
                and ("@sha256:" not in image)
                and (":" not in image or image.endswith(":latest"))
            ):
                hits.append(f"{cname}: unpinned or :latest image '{image}'")

        if not hits:
            return None

        ns = str(resource.attributes.get("namespace", "default"))
        return _build_finding(
            metadata=self.metadata,
            resource=resource,
            severity=self.metadata.default_severity,
            confidence=Confidence.MEDIUM if ns in _SYSTEM_NAMESPACES else Confidence.HIGH,
            summary="; ".join(hits),
            raw_facts={"issues": hits},
            false_positive_note=(
                "Namespace LimitRange defaults may enforce limits during admission."
            ),
        )


class K8sServiceAccountTokenCheck:
    """CS-K8S-007: Workload automounts default ServiceAccount API token."""

    metadata = CheckMetadata(
        id="CS-K8S-007",
        title="Kubernetes Workload Automounts ServiceAccount Token",
        provider=ProviderType.KUBERNETES,
        service="k8s-workload",
        category="identity_access",
        default_severity=Severity.MEDIUM,
        rationale=(
            "By default, Kubernetes mounts a ServiceAccount bearer token into every pod at "
            "/var/run/secrets/kubernetes.io/serviceaccount/token. If the pod is compromised via "
            "RCE/SSRF, attackers can immediately query the Kubernetes API using that token."
        ),
        references=(
            "https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/",
        ),
        compliance={
            "CIS_K8S": ("5.1.6",),
            "NIST_800_53": ("AC-6", "CM-7"),
            "SOC2": ("CC6.1 (partial)",),
            "ISO_27001": ("A.8.2 (partial)",),
        },
        mitre_attack=("T1552.001", "T1078"),
        required_permissions=("filesystem:read",),
        false_positive_scenarios=(
            "Operators or controllers in kube-system legitimately calling the Kubernetes API "
            "(flagged at MEDIUM confidence).",
            "ServiceAccount itself disables automountServiceAccountToken: false at the SA object "
            "level (not visible inside the Deployment manifest alone).",
        ),
    )

    def evaluate(self, resource: Resource, context: EvaluationContext) -> Finding | None:
        del context
        if not _is_workload(resource):
            return None
        if resource.attributes.get("automount_service_account_token", True) is False:
            return None

        ns = str(resource.attributes.get("namespace", "default"))
        is_sys = ns in _SYSTEM_NAMESPACES
        return _build_finding(
            metadata=self.metadata,
            resource=resource,
            severity=self.metadata.default_severity,
            confidence=Confidence.MEDIUM if is_sys else Confidence.HIGH,
            summary="automountServiceAccountToken is omitted or true (default mounts API token)",
            raw_facts={"namespace": ns, "automount_service_account_token": True},
            false_positive_note=(
                f"System namespace '{ns}' controllers may require in-cluster Kubernetes API access."
                if is_sys
                else "Set automountServiceAccountToken: false unless pod calls the Kubernetes API."
            ),
        )


class K8sDropAllCapabilitiesCheck:
    """CS-K8S-009: Container does not drop ALL Linux capabilities."""

    metadata = CheckMetadata(
        id="CS-K8S-009",
        title="Kubernetes Container Does Not Drop ALL Linux Capabilities",
        provider=ProviderType.KUBERNETES,
        service="k8s-workload",
        category="compute",
        default_severity=Severity.MEDIUM,
        rationale=(
            "Linux containers inherit a default set of kernel capabilities (such as NET_RAW, "
            "CHOWN, and SYS_CHROOT) unless explicitly dropped. Dropping ALL capabilities and "
            "adding back only what is strictly required shrinks the kernel attack surface and "
            "limits post-exploitation privilege escalation."
        ),
        references=("https://kubernetes.io/docs/concepts/security/pod-security-standards/",),
        compliance={
            "CIS_K8S": ("5.2.9",),
            "NIST_800_53": ("AC-6", "CM-7"),
            "SOC2": ("CC6.1 (partial)",),
            "ISO_27001": ("A.8.9 (partial)",),
        },
        mitre_attack=("T1611", "T1068"),
        required_permissions=("filesystem:read",),
        false_positive_scenarios=(
            "System DaemonSets or network/storage agents in kube-system that require default "
            "kernel capabilities (flagged at MEDIUM confidence).",
            "Cluster-level admission policies (Kyverno/OPA/PSA Restricted) mutating containers "
            "to drop ALL capabilities at deploy time (not visible in a single manifest).",
        ),
    )

    def evaluate(self, resource: Resource, context: EvaluationContext) -> Finding | None:
        del context
        if not _is_workload(resource):
            return None

        missing: list[str] = []
        for c in resource.attributes.get("containers", []):
            cname = str(c.get("name", "unnamed"))
            drop_caps = {
                str(cap).upper().removeprefix("CAP_") for cap in c.get("capabilities_drop", [])
            }
            if "ALL" not in drop_caps:
                missing.append(cname)

        if not missing:
            return None

        ns = str(resource.attributes.get("namespace", "default"))
        is_sys = ns in _SYSTEM_NAMESPACES
        return _build_finding(
            metadata=self.metadata,
            resource=resource,
            severity=self.metadata.default_severity,
            confidence=Confidence.MEDIUM if is_sys else Confidence.HIGH,
            summary=f"Containers do not drop ALL capabilities: {', '.join(missing)}",
            raw_facts={"namespace": ns, "containers_missing_drop_all": missing},
            false_positive_note=(
                f"System namespace '{ns}' workloads may require specific Linux capabilities."
                if is_sys
                else (
                    "Set securityContext.capabilities.drop: ['ALL'] and add back only "
                    "required capabilities."
                )
            ),
        )


K8S_CHECKS = (
    K8sPrivilegedContainerCheck(),
    K8sRunAsRootCheck(),
    K8sHostNamespaceExposureCheck(),
    K8sOverpermissiveRbacCheck(),
    K8sNetworkExposureCheck(),
    K8sResourceLimitsAndImageCheck(),
    K8sServiceAccountTokenCheck(),
    K8sDropAllCapabilitiesCheck(),
)


def load_all_kubernetes_checks() -> tuple[Any, ...]:
    """Return all built-in Kubernetes security checks."""
    return K8S_CHECKS
