"""Kubernetes YAML strategic-merge remediation generator for CS-K8S-001..006."""

from __future__ import annotations

from typing import Any

import yaml

from cloudsentinel.core.models import (
    Finding,
    PreflightCheck,
    PreflightStatus,
    RemediationFormat,
    RemediationMode,
    RemediationPlan,
    Resource,
)
from cloudsentinel.core.sanitizers import redact_sensitive_text, sanitize_terminal_text

_SUPPORTED_K8S_CHECKS = frozenset(
    {
        "CS-K8S-001",
        "CS-K8S-002",
        "CS-K8S-003",
        "CS-K8S-004",
        "CS-K8S-005",
        "CS-K8S-006",
        "CS-K8S-007",
        "CS-K8S-009",
    }
)


def _safe_yaml_str(value: str) -> str:
    cleaned = sanitize_terminal_text(redact_sensitive_text(value))
    return cleaned.replace("\n", " ").replace("\r", " ").strip()


def _source_comment(attrs: dict[str, Any]) -> str:
    fpath = _safe_yaml_str(str(attrs.get("file_path", "manifest.yaml")))
    start = int(attrs.get("start_line", 1))
    end = int(attrs.get("end_line", start))
    return f"# Source: {fpath}:{start}-{end}"


def _build_workload_patch(
    *,
    kind: str,
    name: str,
    namespace: str,
    pod_spec_patch: dict[str, Any],
) -> dict[str, Any]:
    meta = {"name": name, "namespace": namespace}
    if kind == "Pod":
        return {"apiVersion": "v1", "kind": "Pod", "metadata": meta, "spec": pod_spec_patch}
    if kind == "CronJob":
        return {
            "apiVersion": "batch/v1",
            "kind": "CronJob",
            "metadata": meta,
            "spec": {"jobTemplate": {"spec": {"template": {"spec": pod_spec_patch}}}},
        }
    api_ver = "batch/v1" if kind == "Job" else "apps/v1"
    return {
        "apiVersion": api_ver,
        "kind": kind,
        "metadata": meta,
        "spec": {"template": {"spec": pod_spec_patch}},
    }


class KubernetesRemediationGenerator:
    """Generates YAML-validated Kubernetes patches with blast-radius and rollback guidance."""

    def supports(
        self, check_id: str, fmt: RemediationFormat = RemediationFormat.KUBERNETES_YAML
    ) -> bool:
        return fmt == RemediationFormat.KUBERNETES_YAML and check_id in _SUPPORTED_K8S_CHECKS

    def generate(
        self,
        finding: Finding,
        resource: Resource,
        fmt: RemediationFormat = RemediationFormat.KUBERNETES_YAML,
    ) -> RemediationPlan:
        if not self.supports(finding.check_id, fmt):
            raise ValueError(f"Unsupported Kubernetes remediation: {finding.check_id} ({fmt})")

        attrs = resource.attributes
        kind = _safe_yaml_str(str(attrs.get("kind", "Deployment")))
        name = _safe_yaml_str(str(attrs.get("name", "workload")))
        namespace = _safe_yaml_str(str(attrs.get("namespace", "default")))
        containers_raw = attrs.get("containers")
        containers = containers_raw if isinstance(containers_raw, list) else []
        first_container = (
            _safe_yaml_str(str(containers[0].get("name", "app"))) if containers else "app"
        )

        preflights: list[PreflightCheck] = []
        if finding.check_id == "CS-K8S-001":
            doc = _build_workload_patch(
                kind=kind,
                name=name,
                namespace=namespace,
                pod_spec_patch={
                    "containers": [
                        {
                            "name": first_container,
                            "securityContext": {
                                "privileged": False,
                                "allowPrivilegeEscalation": False,
                                "capabilities": {"drop": ["ALL"]},
                            },
                        }
                    ]
                },
            )
            blast = (
                "Dropping privileged=true and capabilities may break CNI/CSI or raw-socket "
                "containers that genuinely require kernel capabilities."
            )
            rollback = "Re-add only the minimum required capability under capabilities.add."
        elif finding.check_id == "CS-K8S-002":
            doc = _build_workload_patch(
                kind=kind,
                name=name,
                namespace=namespace,
                pod_spec_patch={"securityContext": {"runAsNonRoot": True, "runAsUser": 10001}},
            )
            blast = (
                "Container entrypoint will fail if the image relies on root UID 0 for writing "
                "to root-owned paths or binding privileged ports (<1024)."
            )
            rollback = "Verify image USER directive and set runAsUser to the image non-root UID."
            preflights.append(
                PreflightCheck(
                    name="non_root_entrypoint",
                    status=PreflightStatus.WARN,
                    detail="Confirm container image supports UID 10001 without root-owned writes.",
                )
            )
        elif finding.check_id == "CS-K8S-003":
            doc = _build_workload_patch(
                kind=kind,
                name=name,
                namespace=namespace,
                pod_spec_patch={"hostNetwork": False, "hostPID": False, "hostIPC": False},
            )
            blast = (
                "Disabling hostNetwork/hostPID and removing hostPath mounts isolates pod "
                "networking; host-port listeners or node log readers will lose host access."
            )
            rollback = "Migrate hostPath reads to emptyDir, ConfigMap, or a scoped CSI volume."
        elif finding.check_id == "CS-K8S-004":
            doc = {
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "Role",
                "metadata": {"name": f"{name}-scoped", "namespace": namespace},
                "rules": [
                    {
                        "apiGroups": [""],
                        "resources": ["configmaps"],
                        "verbs": ["get", "list"],
                    }
                ],
            }
            blast = (
                "Replacing cluster-admin or wildcard '*' permissions revokes broad API access; "
                "workload controllers may receive 403 Forbidden until exact verbs are added."
            )
            rollback = f"Restore previous {kind}/{name} binding after auditing RBAC AuditLogs."
            preflights.append(
                PreflightCheck(
                    name="rbac_audit_review",
                    status=PreflightStatus.WARN,
                    detail="Replace wildcard/cluster-admin with namespace-scoped Role permissions.",
                )
            )
        elif finding.check_id == "CS-K8S-005":
            if kind == "Ingress":
                doc = {
                    "apiVersion": "networking.k8s.io/v1",
                    "kind": "Ingress",
                    "metadata": {"name": name, "namespace": namespace},
                    "spec": {
                        "tls": [
                            {
                                "hosts": ["app.example.com"],
                                "secretName": f"{name}-tls",
                            }
                        ]
                    },
                }
                blast = f"Requires TLS Secret '{name}-tls' (cert-manager) in '{namespace}'."
                rollback = "Revert spec.tls block if TLS is terminated upstream."
            else:
                doc = {
                    "apiVersion": "networking.k8s.io/v1",
                    "kind": "NetworkPolicy",
                    "metadata": {"name": f"{name}-default-deny-ingress", "namespace": namespace},
                    "spec": {"podSelector": {}, "policyTypes": ["Ingress"]},
                }
                blast = (
                    f"Default-deny NetworkPolicy blocks pod ingress in '{namespace}' until "
                    "explicit allow rules are added."
                )
                rollback = (
                    f"kubectl delete networkpolicy {name}-default-deny-ingress -n {namespace}"
                )
        elif finding.check_id == "CS-K8S-006":
            cur_img = _safe_yaml_str(
                str(containers[0].get("image", "app:v1.0.0")) if containers else "app:v1.0.0"
            )
            pinned_img = (
                cur_img.removesuffix(":latest") + ":v1.0.0"
                if cur_img.endswith(":latest") or ":" not in cur_img
                else cur_img
            )
            doc = _build_workload_patch(
                kind=kind,
                name=name,
                namespace=namespace,
                pod_spec_patch={
                    "containers": [
                        {
                            "name": first_container,
                            "image": pinned_img,
                            "resources": {
                                "requests": {"cpu": "100m", "memory": "128Mi"},
                                "limits": {"cpu": "500m", "memory": "256Mi"},
                            },
                        }
                    ]
                },
            )
            blast = (
                "Setting 500m CPU / 256Mi memory limits may OOMKill workloads that spike higher; "
                "pin ':v1.0.0' to a real immutable digest/tag from your registry."
            )
            rollback = "Tune resources.limits based on observed Pod metrics."
        elif finding.check_id == "CS-K8S-007":
            doc = _build_workload_patch(
                kind=kind,
                name=name,
                namespace=namespace,
                pod_spec_patch={"automountServiceAccountToken": False},
            )
            blast = (
                "Disabling automountServiceAccountToken breaks pods that read "
                "/var/run/secrets/kubernetes.io/serviceaccount/token for Kubernetes API calls."
            )
            rollback = "Set automountServiceAccountToken: true if in-cluster API access is needed."
        else:  # CS-K8S-009
            doc = _build_workload_patch(
                kind=kind,
                name=name,
                namespace=namespace,
                pod_spec_patch={
                    "containers": [
                        {
                            "name": first_container,
                            "securityContext": {
                                "capabilities": {"drop": ["ALL"]},
                            },
                        }
                    ]
                },
            )
            blast = (
                "Dropping ALL Linux capabilities may break containers that rely on default "
                "capabilities (for example binding ports <1024 or changing file ownership)."
            )
            rollback = "Add back only the minimum required capability under capabilities.add."

        yaml_body = yaml.safe_dump(doc, sort_keys=False).rstrip()
        header = "\n".join(
            [
                f"# Generated by CloudSentinel for {finding.check_id}",
                f"# Target: {namespace}/{kind}/{name}",
                _source_comment(attrs),
                f"# Blast Radius: {blast}",
            ]
        )
        full_code = f"{header}\n{yaml_body}\n"

        # Validate parseability of generated YAML defensively
        list(yaml.safe_load_all(full_code))

        return RemediationPlan(
            finding_id=finding.finding_id,
            check_id=finding.check_id,
            format=RemediationFormat.KUBERNETES_YAML,
            mode=RemediationMode.IAC_PATCH,
            target_file=str(attrs.get("file_path", "")),
            target_line=int(attrs.get("start_line", 1)),
            code=full_code,
            summary=f"Apply hardened Kubernetes YAML patch for {finding.check_id} on {kind}/{name}",
            blast_radius=blast,
            rollback_hint=rollback,
            preflight_checks=tuple(preflights),
        )
