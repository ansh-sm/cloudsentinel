"""Strictly read-only live Kubernetes API cluster collector via kubeconfig (HTTP GET only)."""

from __future__ import annotations

import base64
import json
import os
import ssl
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any, TextIO

import yaml

from cloudsentinel.core.exceptions import ProviderConnectionError
from cloudsentinel.core.models import (
    CollectionResult,
    EvaluationIssue,
    EvaluationReason,
    ProviderType,
)
from cloudsentinel.core.sanitizers import redact_sensitive_text, sanitize_terminal_text
from cloudsentinel.providers.kubernetes.collector import normalize_k8s_objects

_MAX_KUBECONFIG_BYTES = 2 * 1024 * 1024  # 2 MiB cap
_MAX_API_RESPONSE_BYTES = 10 * 1024 * 1024  # 10 MiB cap per paginated API response
_MAX_BEARER_TOKEN_BYTES = 16 * 1024  # 16 KiB cap for OIDC/JWT bearer tokens
_REQUEST_TIMEOUT_SEC = 10.0

HttpGetFn = Callable[[str, dict[str, str], ssl.SSLContext | None], tuple[int, dict[str, Any]]]


def resolve_k8s_bearer_token(
    *,
    token_env: str = "CLOUDSENTINEL_K8S_TOKEN",  # noqa: S107
    token_stdin: bool = False,
    stdin_stream: TextIO | None = None,
) -> str | None:
    """Read a short-lived Kubernetes bearer token from stdin or an environment variable."""
    raw_token = ""
    if token_stdin:
        stream = stdin_stream or sys.stdin
        raw_token = stream.read(_MAX_BEARER_TOKEN_BYTES + 1)
        if len(raw_token) > _MAX_BEARER_TOKEN_BYTES:
            raise ProviderConnectionError(
                f"Bearer token from stdin exceeds {_MAX_BEARER_TOKEN_BYTES} bytes."
            )
        raw_token = raw_token.strip()
        if not raw_token:
            raise ProviderConnectionError("No bearer token received on stdin (--token-stdin).")
    elif token_env:
        raw_token = os.environ.get(token_env, "").strip()
        if len(raw_token) > _MAX_BEARER_TOKEN_BYTES:
            raise ProviderConnectionError(
                f"Bearer token in env var '{token_env}' exceeds {_MAX_BEARER_TOKEN_BYTES} bytes."
            )

    if not raw_token:
        return None
    if raw_token.lower().startswith("bearer "):
        raw_token = raw_token[7:].strip()
    return raw_token or None


class _KubeApiHttpError(Exception):
    """HTTP error raised by K8s API transport with status code preserved."""

    def __init__(self, status: int, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail


def _default_http_get(
    url: str,
    headers: dict[str, str],
    ssl_ctx: ssl.SSLContext | None,
) -> tuple[int, dict[str, Any]]:
    req = urllib.request.Request(url=url, headers=headers, method="GET")  # noqa: S310
    try:
        with urllib.request.urlopen(  # noqa: S310
            req, timeout=_REQUEST_TIMEOUT_SEC, context=ssl_ctx
        ) as resp:
            raw = resp.read(_MAX_API_RESPONSE_BYTES + 1)
            if len(raw) > _MAX_API_RESPONSE_BYTES:
                raise ValueError(f"K8s API response exceeded {_MAX_API_RESPONSE_BYTES} bytes")
            payload = json.loads(raw.decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("K8s API response JSON root must be an object")
            return int(resp.status), payload
    except urllib.error.HTTPError as exc:
        body = exc.read(1024).decode("utf-8", errors="replace")
        raise _KubeApiHttpError(int(exc.code), body) from exc


def _is_loopback_http(url: str) -> bool:
    parsed = urllib.parse.urlparse(url)
    return parsed.scheme == "http" and (parsed.hostname or "").lower() in {
        "127.0.0.1",
        "localhost",
        "::1",
    }


def _resolve_kube_path(raw_path: str, kube_dir: Path) -> Path:
    candidate = Path(raw_path)
    if not candidate.is_absolute():
        candidate = kube_dir / candidate
    return candidate.resolve()


class KubernetesClusterCollector:
    """Strictly read-only (HTTP GET) live Kubernetes cluster collector."""

    provider = ProviderType.KUBERNETES
    service = "kubernetes"

    def __init__(
        self,
        kubeconfig_path: Path,
        *,
        context_name: str | None = None,
        namespace: str | None = None,
        cluster_name: str | None = None,
        bearer_token: str | None = None,
        http_get: HttpGetFn | None = None,
        allow_insecure_localhost: bool = False,
    ) -> None:
        self._kubeconfig_path = kubeconfig_path
        self._context_name = context_name
        self._namespace = namespace.strip() if namespace else None
        self._cluster_name_override = cluster_name
        clean_tok = (bearer_token or "").strip()
        if clean_tok.lower().startswith("bearer "):
            clean_tok = clean_tok[7:].strip()
        self._bearer_token = clean_tok or None
        self._http_get = http_get or _default_http_get
        self._allow_insecure_localhost = allow_insecure_localhost

    def required_permissions(self) -> tuple[str, ...]:
        return (
            "k8s:pods:get,list",
            "k8s:deployments,statefulsets,daemonsets,jobs,cronjobs:get,list",
            "k8s:serviceaccounts,roles,rolebindings,clusterroles,clusterrolebindings:get,list",
            "k8s:services,ingresses,networkpolicies:get,list",
        )

    def _build_resource_endpoints(self) -> tuple[tuple[str, str], ...]:
        ns = urllib.parse.quote(self._namespace, safe="") if self._namespace else None
        endpoints: list[tuple[str, str]] = [
            ("Pod", f"/api/v1/namespaces/{ns}/pods" if ns else "/api/v1/pods"),
            (
                "Deployment",
                f"/apis/apps/v1/namespaces/{ns}/deployments" if ns else "/apis/apps/v1/deployments",
            ),
            (
                "StatefulSet",
                f"/apis/apps/v1/namespaces/{ns}/statefulsets"
                if ns
                else "/apis/apps/v1/statefulsets",
            ),
            (
                "DaemonSet",
                f"/apis/apps/v1/namespaces/{ns}/daemonsets" if ns else "/apis/apps/v1/daemonsets",
            ),
            ("Job", f"/apis/batch/v1/namespaces/{ns}/jobs" if ns else "/apis/batch/v1/jobs"),
            (
                "CronJob",
                f"/apis/batch/v1/namespaces/{ns}/cronjobs" if ns else "/apis/batch/v1/cronjobs",
            ),
            (
                "ServiceAccount",
                f"/api/v1/namespaces/{ns}/serviceaccounts" if ns else "/api/v1/serviceaccounts",
            ),
            ("Service", f"/api/v1/namespaces/{ns}/services" if ns else "/api/v1/services"),
            (
                "Ingress",
                f"/apis/networking.k8s.io/v1/namespaces/{ns}/ingresses"
                if ns
                else "/apis/networking.k8s.io/v1/ingresses",
            ),
            (
                "NetworkPolicy",
                f"/apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies"
                if ns
                else "/apis/networking.k8s.io/v1/networkpolicies",
            ),
            (
                "Role",
                f"/apis/rbac.authorization.k8s.io/v1/namespaces/{ns}/roles"
                if ns
                else "/apis/rbac.authorization.k8s.io/v1/roles",
            ),
            (
                "RoleBinding",
                f"/apis/rbac.authorization.k8s.io/v1/namespaces/{ns}/rolebindings"
                if ns
                else "/apis/rbac.authorization.k8s.io/v1/rolebindings",
            ),
            ("ClusterRole", "/apis/rbac.authorization.k8s.io/v1/clusterroles"),
            ("ClusterRoleBinding", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings"),
        ]
        return tuple(endpoints)

    def _issue(
        self, reason: EvaluationReason, msg: str, *, uid: str | None = None
    ) -> EvaluationIssue:
        cleaned = msg
        if self._bearer_token:
            cleaned = cleaned.replace(self._bearer_token, "***REDACTED***")
        return EvaluationIssue(
            collector="kubernetes.cluster",
            reason=reason,
            message=redact_sensitive_text(sanitize_terminal_text(cleaned)),
            resource_uid=uid,
        )

    def collect(self) -> CollectionResult:
        kc_path = self._kubeconfig_path.resolve()
        if not kc_path.is_file():
            return CollectionResult(
                resources=(),
                evaluation_issues=(
                    self._issue(
                        EvaluationReason.NOT_SUPPORTED,
                        f"Kubeconfig file does not exist: {self._kubeconfig_path}",
                    ),
                ),
            )
        try:
            if kc_path.stat().st_size > _MAX_KUBECONFIG_BYTES:
                return CollectionResult(
                    resources=(),
                    evaluation_issues=(
                        self._issue(
                            EvaluationReason.API_ERROR,
                            f"Kubeconfig exceeds max size ({_MAX_KUBECONFIG_BYTES} bytes).",
                        ),
                    ),
                )
            kc_data = yaml.safe_load(kc_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
            return CollectionResult(
                resources=(),
                evaluation_issues=(
                    self._issue(EvaluationReason.API_ERROR, f"Failed to parse kubeconfig: {exc}"),
                ),
            )

        if not isinstance(kc_data, dict):
            return CollectionResult(
                resources=(),
                evaluation_issues=(
                    self._issue(EvaluationReason.API_ERROR, "Kubeconfig root must be a mapping."),
                ),
            )

        ctx_name = self._context_name or str(kc_data.get("current-context") or "").strip()
        contexts = {
            str(entry.get("name")): entry.get("context", {})
            for entry in (kc_data.get("contexts") or [])
            if isinstance(entry, dict) and entry.get("name")
        }
        if not ctx_name or ctx_name not in contexts:
            return CollectionResult(
                resources=(),
                evaluation_issues=(
                    self._issue(
                        EvaluationReason.NOT_SUPPORTED,
                        f"Kubeconfig context '{ctx_name or '<empty>'}' not found.",
                    ),
                ),
            )

        ctx_obj = contexts[ctx_name] or {}
        cluster_ref = str(ctx_obj.get("cluster") or "").strip()
        user_ref = str(ctx_obj.get("user") or "").strip()

        clusters = {
            str(entry.get("name")): entry.get("cluster", {})
            for entry in (kc_data.get("clusters") or [])
            if isinstance(entry, dict) and entry.get("name")
        }
        users = {
            str(entry.get("name")): entry.get("user", {})
            for entry in (kc_data.get("users") or [])
            if isinstance(entry, dict) and entry.get("name")
        }

        cluster_cfg = clusters.get(cluster_ref) or {}
        user_cfg = users.get(user_ref) or {}
        server_url = str(cluster_cfg.get("server") or "").strip().rstrip("/")
        parsed = urllib.parse.urlparse(server_url)
        is_valid_scheme = parsed.scheme == "https" or (
            self._allow_insecure_localhost and _is_loopback_http(server_url)
        )
        if not server_url or not parsed.netloc or not is_valid_scheme:
            return CollectionResult(
                resources=(),
                evaluation_issues=(
                    self._issue(
                        EvaluationReason.NOT_SUPPORTED,
                        "Cluster API server URL must use https:// (insecure http:// blocked).",
                    ),
                ),
            )

        # Fail closed against arbitrary command execution via untrusted kubeconfig `exec` plugins
        # unless the caller explicitly supplies a short-lived static bearer token (env/stdin),
        # in which case `user.exec` is ignored completely and never executed.
        if self._bearer_token is None and isinstance(user_cfg, dict) and user_cfg.get("exec"):
            return CollectionResult(
                resources=(),
                evaluation_issues=(
                    self._issue(
                        EvaluationReason.NOT_SUPPORTED,
                        "Refused kubeconfig `user.exec` plugin for read-only safety; "
                        "pass a short-lived token via CLOUDSENTINEL_K8S_TOKEN / --token-stdin "
                        "or use a static token/client-cert context.",
                    ),
                ),
            )

        if bool(cluster_cfg.get("insecure-skip-tls-verify", False)):
            return CollectionResult(
                resources=(),
                evaluation_issues=(
                    self._issue(
                        EvaluationReason.NOT_SUPPORTED,
                        "Refused kubeconfig with `insecure-skip-tls-verify: true`; "
                        "configure a valid cluster CA certificate.",
                    ),
                ),
            )

        headers: dict[str, str] = {"Accept": "application/json"}
        if self._bearer_token:
            headers["Authorization"] = f"Bearer {self._bearer_token}"
        elif isinstance(user_cfg, dict):
            token = str(user_cfg.get("token") or "").strip()
            token_file = str(user_cfg.get("tokenFile") or "").strip()
            if token_file and not token:
                tf_path = _resolve_kube_path(token_file, kc_path.parent)
                if tf_path.is_file():
                    token = tf_path.read_text(encoding="utf-8").strip()
            if token:
                headers["Authorization"] = f"Bearer {token}"

        cluster_label = self._cluster_name_override or cluster_ref or ctx_name
        raw_docs: list[tuple[str, int, int, dict[str, Any]]] = []
        issues: list[EvaluationIssue] = []

        with tempfile.TemporaryDirectory() as tmpdir:
            ssl_ctx: ssl.SSLContext | None = None
            if parsed.scheme == "https":
                ca_file: str | None = None
                ca_data = cluster_cfg.get("certificate-authority-data")
                ca_path = cluster_cfg.get("certificate-authority")
                if isinstance(ca_data, str) and ca_data.strip():
                    ca_dest = Path(tmpdir) / "ca.crt"
                    ca_dest.write_bytes(base64.b64decode(ca_data.strip()))
                    ca_file = str(ca_dest)
                elif isinstance(ca_path, str) and ca_path.strip():
                    resolved_ca = _resolve_kube_path(ca_path.strip(), kc_path.parent)
                    if resolved_ca.is_file():
                        ca_file = str(resolved_ca)

                ssl_ctx = ssl.create_default_context(cafile=ca_file)
                ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2

                if isinstance(user_cfg, dict):
                    cert_file: str | None = None
                    key_file: str | None = None
                    c_data = user_cfg.get("client-certificate-data")
                    k_data = user_cfg.get("client-key-data")
                    c_path = user_cfg.get("client-certificate")
                    k_path = user_cfg.get("client-key")
                    if isinstance(c_data, str) and isinstance(k_data, str):
                        cd = Path(tmpdir) / "client.crt"
                        kd = Path(tmpdir) / "client.key"
                        cd.write_bytes(base64.b64decode(c_data.strip()))
                        kd.write_bytes(base64.b64decode(k_data.strip()))
                        os.chmod(kd, 0o600)
                        cert_file, key_file = str(cd), str(kd)
                    elif isinstance(c_path, str) and isinstance(k_path, str):
                        rc = _resolve_kube_path(c_path.strip(), kc_path.parent)
                        rk = _resolve_kube_path(k_path.strip(), kc_path.parent)
                        if rc.is_file() and rk.is_file():
                            cert_file, key_file = str(rc), str(rk)
                    if cert_file and key_file:
                        ssl_ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)

            for kind, base_path in self._build_resource_endpoints():
                continue_token: str | None = None
                while True:
                    query = "?limit=250"
                    if continue_token:
                        query += f"&continue={urllib.parse.quote(continue_token, safe='')}"
                    url = f"{server_url}{base_path}{query}"
                    try:
                        status, body = self._http_get(url, headers, ssl_ctx)
                        if status >= 400:
                            raise _KubeApiHttpError(status, str(body.get("message") or ""))
                    except _KubeApiHttpError as exc:
                        if exc.status in {401, 403}:
                            issues.append(
                                self._issue(
                                    EvaluationReason.ACCESS_DENIED,
                                    f"HTTP {exc.status} listing K8s {kind} at {base_path}",
                                )
                            )
                        elif exc.status == 429:
                            issues.append(
                                self._issue(
                                    EvaluationReason.THROTTLED,
                                    f"HTTP 429 rate-limited listing K8s {kind} at {base_path}",
                                )
                            )
                        elif exc.status == 404:
                            issues.append(
                                self._issue(
                                    EvaluationReason.NOT_SUPPORTED,
                                    f"HTTP 404 endpoint unsupported for K8s {kind} at {base_path}",
                                )
                            )
                        else:
                            issues.append(
                                self._issue(
                                    EvaluationReason.API_ERROR,
                                    f"HTTP {exc.status} error listing K8s {kind}: {exc.detail}",
                                )
                            )
                        break
                    except Exception as exc:
                        issues.append(
                            self._issue(
                                EvaluationReason.API_ERROR,
                                f"Failed querying K8s {kind} at {base_path}: {exc}",
                            )
                        )
                        break

                    items = body.get("items") or []
                    if isinstance(items, list):
                        for item in items:
                            if not isinstance(item, dict):
                                continue
                            obj = dict(item)
                            obj.setdefault("kind", kind)
                            raw_docs.append(("cluster-api", 1, 1, obj))

                    md = body.get("metadata")
                    next_tok = md.get("continue") if isinstance(md, dict) else None
                    if isinstance(next_tok, str) and next_tok:
                        continue_token = next_tok
                    else:
                        break

        resources = normalize_k8s_objects(raw_docs, cluster_name=cluster_label)
        return CollectionResult(resources=tuple(resources), evaluation_issues=tuple(issues))
