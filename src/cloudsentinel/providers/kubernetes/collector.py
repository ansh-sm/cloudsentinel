"""Read-only Kubernetes YAML/JSON manifest collector with exact file:line tracking."""

from __future__ import annotations

import os
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any

import yaml

from cloudsentinel.core.models import (
    CollectionResult,
    EvaluationIssue,
    EvaluationReason,
    ExposureContext,
    ExposureLevel,
    PrivilegeLevel,
    ProviderType,
    Resource,
)
from cloudsentinel.core.sanitizers import redact_sensitive_text, sanitize_terminal_text
from cloudsentinel.providers.kubernetes.renderers import (
    CommandRunner,
    is_helm_chart_dir,
    is_kustomize_dir,
    render_helm_chart,
    render_kustomize_dir,
)

_MAX_MANIFEST_BYTES = 2 * 1024 * 1024  # 2 MiB per manifest file
_IGNORED_DIRS = frozenset({".git", ".terraform", ".venv", "__pycache__", "node_modules"})
_WORKLOAD_KINDS = frozenset({"Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob"})
_RBAC_KINDS = frozenset(
    {"Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding", "ServiceAccount"}
)
_NETWORK_KINDS = frozenset({"Service", "Ingress", "NetworkPolicy"})


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _extract_pod_spec(kind: str, raw: dict[str, Any]) -> dict[str, Any]:
    spec = _as_dict(raw.get("spec"))
    if not spec:
        return {}
    if kind == "Pod":
        return spec
    if kind == "CronJob":
        job_spec = _as_dict(_as_dict(spec.get("jobTemplate")).get("spec"))
        return _as_dict(_as_dict(job_spec.get("template")).get("spec"))
    return _as_dict(_as_dict(spec.get("template")).get("spec"))


def _normalize_containers(pod_spec: dict[str, Any]) -> list[dict[str, Any]]:
    containers: list[dict[str, Any]] = []
    for key, is_init in (("containers", False), ("initContainers", True)):
        for c in _as_list(pod_spec.get(key)):
            if not isinstance(c, dict):
                continue
            sc = _as_dict(c.get("securityContext"))
            caps = _as_dict(sc.get("capabilities"))
            add_caps = [str(x) for x in _as_list(caps.get("add")) if x]
            limits = _as_dict(_as_dict(c.get("resources")).get("limits"))
            containers.append(
                {
                    "name": str(c.get("name", "unnamed")),
                    "image": str(c.get("image", "")),
                    "is_init": is_init,
                    "privileged": sc.get("privileged"),
                    "allow_privilege_escalation": sc.get("allowPrivilegeEscalation"),
                    "run_as_non_root": sc.get("runAsNonRoot"),
                    "run_as_user": sc.get("runAsUser"),
                    "read_only_root_filesystem": sc.get("readOnlyRootFilesystem"),
                    "capabilities_add": add_caps,
                    "has_cpu_limit": "cpu" in limits and bool(limits.get("cpu")),
                    "has_memory_limit": "memory" in limits and bool(limits.get("memory")),
                }
            )
    return containers


class KubernetesManifestCollector:
    """Safely parses Kubernetes YAML/JSON manifests into canonical Resource objects."""

    provider = ProviderType.KUBERNETES
    service = "kubernetes"

    def __init__(
        self,
        manifest_path: Path,
        cluster_name: str = "manifest-cluster",
        *,
        command_runner: CommandRunner | None = None,
        which: Callable[[str], str | None] | None = None,
    ) -> None:
        self._manifest_path = manifest_path
        self._cluster_name = cluster_name
        self._command_runner = command_runner
        self._which = which or shutil.which

    def required_permissions(self) -> tuple[str, ...]:
        return ("filesystem:read",)

    @staticmethod
    def _parse_yaml_stream(
        source_label: str,
        content: str,
        raw_docs: list[tuple[str, int, int, dict[str, Any]]],
        issues: list[EvaluationIssue],
    ) -> None:
        try:
            loader = yaml.SafeLoader(content)
            try:
                while loader.check_node():
                    node = loader.get_node()
                    if node is None:
                        continue
                    start_line = int(node.start_mark.line) + 1
                    end_line = max(start_line, int(node.end_mark.line))
                    doc = loader.construct_document(node)
                    if isinstance(doc, dict):
                        if doc.get("kind") == "List" and isinstance(doc.get("items"), list):
                            for item in doc["items"]:
                                if isinstance(item, dict):
                                    raw_docs.append((source_label, start_line, end_line, item))
                        else:
                            raw_docs.append((source_label, start_line, end_line, doc))
            finally:
                loader.dispose()
        except (yaml.YAMLError, OSError, UnicodeDecodeError) as exc:
            issues.append(
                EvaluationIssue(
                    collector="kubernetes.manifests",
                    reason=EvaluationReason.API_ERROR,
                    message=(
                        f"Failed to parse {source_label}: "
                        f"{redact_sensitive_text(sanitize_terminal_text(str(exc)))}"
                    ),
                )
            )

    def collect(self) -> CollectionResult:
        root_resolved = self._manifest_path.resolve()
        if not root_resolved.exists():
            return CollectionResult(
                resources=(),
                evaluation_issues=(
                    EvaluationIssue(
                        collector="kubernetes.manifests",
                        reason=EvaluationReason.NOT_SUPPORTED,
                        message=(
                            f"Manifest path does not exist: "
                            f"{sanitize_terminal_text(str(self._manifest_path))}"
                        ),
                    ),
                ),
            )

        files: list[Path] = []
        helm_dirs: list[Path] = []
        kustomize_dirs: list[Path] = []
        if root_resolved.is_file():
            files = [root_resolved]
            base_dir = root_resolved.parent
        else:
            base_dir = root_resolved
            for dirpath, dirnames, filenames in os.walk(root_resolved, followlinks=False):
                current_dir = Path(dirpath)
                sorted_names = sorted(filenames)
                if is_helm_chart_dir(sorted_names):
                    helm_dirs.append(current_dir)
                    dirnames[:] = []
                    continue
                if is_kustomize_dir(sorted_names):
                    kustomize_dirs.append(current_dir)
                    dirnames[:] = []
                    continue
                dirnames[:] = sorted(d for d in dirnames if d not in _IGNORED_DIRS)
                for fname in sorted_names:
                    if fname.endswith((".yaml", ".yml", ".json")):
                        files.append(current_dir / fname)

        raw_docs: list[tuple[str, int, int, dict[str, Any]]] = []
        issues: list[EvaluationIssue] = []

        for fpath in files:
            rel_str = fpath.relative_to(base_dir).as_posix()
            if fpath.is_symlink():
                try:
                    target = fpath.resolve(strict=True)
                    if not target.is_relative_to(base_dir):
                        issues.append(
                            EvaluationIssue(
                                collector="kubernetes.manifests",
                                reason=EvaluationReason.ACCESS_DENIED,
                                message=(
                                    f"Refused symlink pointing outside manifest root: {rel_str}"
                                ),
                            )
                        )
                        continue
                except OSError as exc:
                    issues.append(
                        EvaluationIssue(
                            collector="kubernetes.manifests",
                            reason=EvaluationReason.API_ERROR,
                            message=f"Broken symlink {rel_str}: {redact_sensitive_text(str(exc))}",
                        )
                    )
                    continue

            try:
                size = fpath.stat().st_size
                if size > _MAX_MANIFEST_BYTES:
                    issues.append(
                        EvaluationIssue(
                            collector="kubernetes.manifests",
                            reason=EvaluationReason.NOT_SUPPORTED,
                            message=f"Manifest exceeds {_MAX_MANIFEST_BYTES} bytes: {rel_str}",
                        )
                    )
                    continue
                content = fpath.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                issues.append(
                    EvaluationIssue(
                        collector="kubernetes.manifests",
                        reason=EvaluationReason.API_ERROR,
                        message=(
                            f"Failed to parse {rel_str}: "
                            f"{redact_sensitive_text(sanitize_terminal_text(str(exc)))}"
                        ),
                    )
                )
                continue
            self._parse_yaml_stream(rel_str, content, raw_docs, issues)

        for chart_dir in helm_dirs:
            outcome = render_helm_chart(
                chart_dir,
                base_dir,
                command_runner=self._command_runner,
                which=self._which,
            )
            issues.extend(outcome.issues)
            for rendered in outcome.rendered:
                self._parse_yaml_stream(rendered.source_label, rendered.yaml_text, raw_docs, issues)

        for kustomize_dir in kustomize_dirs:
            outcome = render_kustomize_dir(
                kustomize_dir,
                base_dir,
                command_runner=self._command_runner,
                which=self._which,
            )
            issues.extend(outcome.issues)
            for rendered in outcome.rendered:
                self._parse_yaml_stream(rendered.source_label, rendered.yaml_text, raw_docs, issues)

        namespaces_with_netpol: set[str] = set()
        for _, _, _, doc in raw_docs:
            if doc.get("kind") == "NetworkPolicy":
                meta = _as_dict(doc.get("metadata"))
                namespaces_with_netpol.add(str(meta.get("namespace", "default")))

        resources: list[Resource] = []
        for rel_str, start_line, end_line, doc in raw_docs:
            kind = str(doc.get("kind", "")).strip()
            if not kind:
                continue
            meta = _as_dict(doc.get("metadata"))
            name = str(meta.get("name", "unnamed"))
            namespace = str(meta.get("namespace", "default"))
            labels = _as_dict(meta.get("labels"))
            annotations = _as_dict(meta.get("annotations"))
            clean_tags = {str(k): str(v) for k, v in labels.items()}

            if kind in _WORKLOAD_KINDS:
                pod_spec = _extract_pod_spec(kind, doc)
                pod_sc = _as_dict(pod_spec.get("securityContext"))
                volumes = _as_list(pod_spec.get("volumes"))
                host_paths = [
                    str(_as_dict(v.get("hostPath")).get("path", "/"))
                    for v in volumes
                    if isinstance(v, dict) and isinstance(v.get("hostPath"), dict)
                ]
                service_name = "k8s-workload"
                attrs: dict[str, Any] = {
                    "kind": kind,
                    "name": name,
                    "namespace": namespace,
                    "file_path": rel_str,
                    "start_line": start_line,
                    "end_line": end_line,
                    "pod_run_as_non_root": pod_sc.get("runAsNonRoot"),
                    "pod_run_as_user": pod_sc.get("runAsUser"),
                    "host_network": bool(pod_spec.get("hostNetwork", False)),
                    "host_pid": bool(pod_spec.get("hostPID", False)),
                    "host_ipc": bool(pod_spec.get("hostIPC", False)),
                    "host_paths": host_paths,
                    "automount_service_account_token": pod_spec.get(
                        "automountServiceAccountToken", True
                    ),
                    "service_account_name": str(
                        pod_spec.get("serviceAccountName")
                        or pod_spec.get("serviceAccount")
                        or "default"
                    ).strip(),
                    "containers": _normalize_containers(pod_spec),
                }
                context = ExposureContext(
                    exposure=(
                        ExposureLevel.PUBLIC_INTERNET
                        if attrs["host_network"]
                        else ExposureLevel.VPC_INTERNAL
                    ),
                    internet_reachable=bool(attrs["host_network"]),
                )
            elif kind == "ServiceAccount":
                service_name = "k8s-rbac"
                sa_annotations = {str(k): str(v) for k, v in annotations.items()}
                attrs = {
                    "kind": kind,
                    "name": name,
                    "namespace": namespace,
                    "file_path": rel_str,
                    "start_line": start_line,
                    "end_line": end_line,
                    "automount_service_account_token": doc.get(
                        "automountServiceAccountToken", True
                    ),
                    "eks_role_arn": sa_annotations.get("eks.amazonaws.com/role-arn", "").strip(),
                    "eks_pod_identity_role_arn": sa_annotations.get(
                        "eks.amazonaws.com/pod-identity-role-arn", ""
                    ).strip(),
                    "annotations": sa_annotations,
                }
                context = ExposureContext(
                    exposure=ExposureLevel.VPC_INTERNAL,
                    privilege=(
                        PrivilegeLevel.WRITE
                        if (attrs["eks_role_arn"] or attrs["eks_pod_identity_role_arn"])
                        else PrivilegeLevel.READ
                    ),
                )
            elif kind in _RBAC_KINDS:
                service_name = "k8s-rbac"
                rules = _as_list(doc.get("rules"))
                role_ref = _as_dict(doc.get("roleRef"))
                subjects = _as_list(doc.get("subjects"))
                attrs = {
                    "kind": kind,
                    "name": name,
                    "namespace": namespace if kind.startswith("Role") else "cluster",
                    "file_path": rel_str,
                    "start_line": start_line,
                    "end_line": end_line,
                    "rules": [r for r in rules if isinstance(r, dict)],
                    "role_ref_name": str(role_ref.get("name", "")),
                    "role_ref_kind": str(role_ref.get("kind", "")),
                    "subjects": [s for s in subjects if isinstance(s, dict)],
                }
                context = ExposureContext(
                    exposure=ExposureLevel.VPC_INTERNAL,
                    privilege=PrivilegeLevel.ADMIN,
                )
            elif kind in _NETWORK_KINDS:
                service_name = "k8s-network"
                spec = _as_dict(doc.get("spec"))
                svc_type = str(spec.get("type", "ClusterIP"))
                tls_list = _as_list(spec.get("tls"))
                is_public = (kind == "Service" and svc_type in {"LoadBalancer", "NodePort"}) or (
                    kind == "Ingress"
                )
                attrs = {
                    "kind": kind,
                    "name": name,
                    "namespace": namespace,
                    "file_path": rel_str,
                    "start_line": start_line,
                    "end_line": end_line,
                    "service_type": svc_type,
                    "has_tls": len(tls_list) > 0,
                    "has_network_policy_in_namespace": namespace in namespaces_with_netpol,
                    "annotations": {str(k): str(v) for k, v in annotations.items()},
                }
                context = ExposureContext(
                    exposure=(
                        ExposureLevel.PUBLIC_INTERNET if is_public else ExposureLevel.VPC_INTERNAL
                    ),
                    internet_reachable=is_public,
                )
            else:
                continue

            region_val = (
                namespace if kind not in {"ClusterRole", "ClusterRoleBinding"} else "cluster"
            )
            uid = Resource.make_uid(
                provider=ProviderType.KUBERNETES,
                account_id=self._cluster_name,
                region=region_val,
                service=service_name,
                native_id=f"{kind}/{name}@{rel_str}:{start_line}",
            )
            resources.append(
                Resource(
                    uid=uid,
                    provider=ProviderType.KUBERNETES,
                    account_id=self._cluster_name,
                    region=region_val,
                    service=service_name,
                    resource_type=f"k8s_{kind.lower()}",
                    native_id=f"{kind}/{name}",
                    name=f"{namespace}/{kind}/{name}",
                    tags=clean_tags,
                    attributes=attrs,
                    context=context,
                )
            )

        return CollectionResult(resources=tuple(resources), evaluation_issues=tuple(issues))
