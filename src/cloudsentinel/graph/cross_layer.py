"""Cross-layer K8s (IRSA / EKS Pod Identity) -> AWS IAM -> AWS Resource attack-path engine."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Sequence
from typing import Any

import networkx as nx
from pydantic import BaseModel, ConfigDict

from cloudsentinel.core.models import (
    AttackEdge,
    AttackGraphSummary,
    AttackNode,
    AttackPath,
    Confidence,
    Finding,
    FindingStatus,
    ProviderType,
    Resource,
    Severity,
)
from cloudsentinel.core.sanitizers import redact_sensitive_text, sanitize_terminal_text

_INTERNET_NODE_ID = "internet"
_NODE_BREAKOUT_ID = "k8s_node_breakout"
_ADMIN_SINK_NODE_ID = "iam_admin_privilege"


class HopLeverage(BaseModel):
    """Quantified attack-path and posture impact of fixing a single chokepoint node."""

    model_config = ConfigDict(frozen=True)

    node_id: str
    label: str
    node_type: str
    resource_uid: str | None = None
    paths_broken: int
    total_risk_eliminated: float
    path_ids_broken: tuple[str, ...] = ()
    recommended_action: str


def _as_list(val: Any) -> list[Any]:
    if isinstance(val, list):
        return val
    if val is None:
        return []
    return [val]


def _as_dict(val: Any) -> dict[str, Any]:
    return val if isinstance(val, dict) else {}


def _compute_path_id(category: str, node_ids: Sequence[str]) -> str:
    raw = f"{category}::{'->'.join(node_ids)}"
    return f"csap-{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:12]}"


_OIDC_EKS_RE = re.compile(
    r"^(?:arn:aws[^:]*:iam::[^:]+:oidc-provider/|https://)oidc\.eks\.[a-z0-9-]+\.amazonaws\.com(?:/|$)",
    re.I,
)


def _has_exact_service_principal(principal_service: Any, target: str) -> bool:
    if isinstance(principal_service, str):
        return principal_service.strip().lower() == target
    if isinstance(principal_service, list):
        return any(isinstance(v, str) and v.strip().lower() == target for v in principal_service)
    return False


def _role_matches_arn(role: Resource, role_arn: str) -> bool:
    if not role_arn:
        return False
    r_arn = str(role.attributes.get("arn") or "").strip()
    if r_arn and r_arn == role_arn:
        return True
    parsed_name = role_arn.split("/")[-1].strip()
    return bool(parsed_name) and parsed_name == role.name


def _condition_sub_patterns(stmt: dict[str, Any]) -> list[str]:
    """Extract all :sub claim values from Condition blocks (StringEquals/StringLike)."""
    cond = _as_dict(stmt.get("Condition"))
    patterns: list[str] = []
    for op in ("StringEquals", "StringLike", "ForAnyValue:StringEquals", "ForAnyValue:StringLike"):
        op_map = _as_dict(cond.get(op))
        for key, val in op_map.items():
            if str(key).endswith(":sub"):
                patterns.extend(str(v) for v in _as_list(val) if v is not None)
    return patterns


def evaluate_sa_role_trust(
    role: Resource,
    *,
    namespace: str,
    sa_name: str,
    explicit_irsa_arn: str = "",
    explicit_pod_id_arn: str = "",
    sa_location: str = "",
) -> tuple[str, Confidence, str] | None:
    """Evaluate whether an AWS IAM Role trusts a Kubernetes ServiceAccount via IRSA or Pod Identity.

    Returns ``(edge_relation, confidence, redacted_evidence)`` or ``None``.
    """
    expected_sub = f"system:serviceaccount:{namespace}:{sa_name}"
    loc_note = f" (SA defined at {sa_location})" if sa_location else ""
    trust_doc = role.attributes.get("assume_role_policy_document") or role.attributes.get(
        "assume_role_policy"
    )

    if isinstance(trust_doc, dict):
        for stmt in _as_list(trust_doc.get("Statement")):
            if not isinstance(stmt, dict) or str(stmt.get("Effect", "")).strip() != "Allow":
                continue
            actions = {str(a).lower() for a in _as_list(stmt.get("Action"))}
            principal = _as_dict(stmt.get("Principal"))

            # 1. IRSA: sts:AssumeRoleWithWebIdentity + Federated EKS OIDC
            federated_vals = [str(v).strip() for v in _as_list(principal.get("Federated"))]
            is_oidc = any(
                fv == "*" or ":oidc-provider/" in fv or bool(_OIDC_EKS_RE.match(fv))
                for fv in federated_vals
            )
            if is_oidc and any(
                a in {"sts:assumerolewithwebidentity", "sts:*", "*"} for a in actions
            ):
                subs = _condition_sub_patterns(stmt)
                if not subs:
                    if explicit_irsa_arn and not _role_matches_arn(role, explicit_irsa_arn):
                        continue
                    return (
                        "IRSA_ASSUME_ROLE",
                        Confidence.HIGH,
                        redact_sensitive_text(
                            f"Trust policy allows unrestricted OIDC WebIdentity without :sub "
                            f"condition for '{namespace}/{sa_name}'{loc_note}"
                        ),
                    )
                for pat in subs:
                    if pat == expected_sub:
                        return (
                            "IRSA_ASSUME_ROLE",
                            Confidence.HIGH,
                            redact_sensitive_text(
                                f"Trust policy Condition :sub matches '{expected_sub}'{loc_note}"
                            ),
                        )
                    if pat in {
                        "*",
                        f"system:serviceaccount:{namespace}:*",
                        "system:serviceaccount:*",
                    }:
                        return (
                            "IRSA_ASSUME_ROLE",
                            Confidence.HIGH,
                            redact_sensitive_text(
                                f"Trust policy wildcard :sub '{pat}' "
                                f"allows '{expected_sub}'{loc_note}"
                            ),
                        )

            # 2. EKS Pod Identity: Service pods.eks.amazonaws.com + sts:AssumeRole
            if (
                _has_exact_service_principal(principal.get("Service"), "pods.eks.amazonaws.com")
                and any(a in {"sts:assumerole", "sts:*", "*"} for a in actions)
                and explicit_pod_id_arn
                and _role_matches_arn(role, explicit_pod_id_arn)
            ):
                return (
                    "EKS_POD_IDENTITY",
                    Confidence.HIGH,
                    redact_sensitive_text(
                        f"Pod Identity annotation + trust Principal pods.eks.amazonaws.com "
                        f"grants '{namespace}/{sa_name}' access{loc_note}"
                    ),
                )

    if explicit_irsa_arn and _role_matches_arn(role, explicit_irsa_arn):
        return (
            "IRSA_ASSUME_ROLE",
            Confidence.MEDIUM,
            redact_sensitive_text(
                f"ServiceAccount annotation eks.amazonaws.com/role-arn references role "
                f"(trust policy unverified){loc_note}"
            ),
        )
    if explicit_pod_id_arn and _role_matches_arn(role, explicit_pod_id_arn):
        return (
            "EKS_POD_IDENTITY",
            Confidence.MEDIUM,
            redact_sensitive_text(
                f"ServiceAccount annotation eks.amazonaws.com/pod-identity-role-arn references "
                f"role (trust policy unverified){loc_note}"
            ),
        )
    return None


def populate_kubernetes_and_cross_layer_edges(
    *,
    g: nx.DiGraph[str],
    add_node: Callable[[AttackNode], None],
    add_edge: Callable[[AttackEdge], None],
    edge_confidence: dict[tuple[str, str], Confidence],
    resources: Sequence[Resource],
    findings: Sequence[Finding],
    aws_roles: Sequence[Resource],
) -> None:
    """Populate Kubernetes topology and K8s ServiceAccount -> AWS IAM Role cross-layer edges."""
    active_by_uid: dict[str, set[str]] = {}
    for f in findings:
        if f.status != FindingStatus.SUPPRESSED:
            active_by_uid.setdefault(f.resource.uid, set()).add(f.check_id)

    k8s_res = [r for r in resources if r.provider == ProviderType.KUBERNETES]
    workloads = [r for r in k8s_res if r.service == "k8s-workload"]
    networks = [r for r in k8s_res if r.service == "k8s-network"]
    rbacs = [
        r for r in k8s_res if r.service == "k8s-rbac" and r.resource_type != "k8s_serviceaccount"
    ]
    service_accounts = [r for r in k8s_res if r.resource_type == "k8s_serviceaccount"]

    sa_by_ns_name: dict[tuple[str, str], Resource] = {}
    for sa in service_accounts:
        ns = str(sa.attributes.get("namespace", "default"))
        sa_name = str(sa.attributes.get("name", sa.native_id.split("/")[-1]))
        sa_by_ns_name[(ns, sa_name)] = sa
        sa_uid = redact_sensitive_text(sa.uid)
        add_node(
            AttackNode(
                node_id=sa_uid,
                node_type="k8s_serviceaccount",
                label=redact_sensitive_text(f"SA:{ns}/{sa_name}"),
                resource_uid=sa_uid,
                severity=Severity.MEDIUM,
                metadata={
                    "namespace": sanitize_terminal_text(ns),
                    "automount": str(
                        bool(sa.attributes.get("automount_service_account_token", True))
                    ).lower(),
                },
            )
        )

    exposed_nets_by_ns: dict[str, list[Resource]] = {}
    for net in networks:
        net_checks = active_by_uid.get(net.uid, set())
        kind = str(net.attributes.get("kind", ""))
        svc_type = str(net.attributes.get("service_type", "ClusterIP"))
        if "CS-K8S-005" in net_checks or (
            kind in {"Service", "Ingress"}
            and (svc_type in {"LoadBalancer", "NodePort"} or kind == "Ingress")
        ):
            ns = str(net.attributes.get("namespace", "default"))
            exposed_nets_by_ns.setdefault(ns, []).append(net)
            net_id = redact_sensitive_text(net.uid)
            add_node(
                AttackNode(
                    node_id=net_id,
                    label=redact_sensitive_text(net.name),
                    node_type=net.resource_type,
                    resource_uid=net_id,
                    severity=Severity.HIGH,
                )
            )
            e_net = AttackEdge(
                source_id=_INTERNET_NODE_ID,
                target_id=net_id,
                relation="EXPOSES_WORKLOAD",
                evidence=redact_sensitive_text(
                    f"{kind} ({svc_type}) routes external traffic into namespace '{ns}'"
                ),
            )
            add_edge(e_net)
            edge_confidence[(e_net.source_id, e_net.target_id)] = Confidence.HIGH

    # Connect Workloads <-> Network, Node Breakout, RBAC, and ServiceAccounts
    sa_usage_by_ns_name: set[tuple[str, str]] = set()
    for w in workloads:
        w_checks = active_by_uid.get(w.uid, set())
        ns = str(w.attributes.get("namespace", "default"))
        sa_name = str(w.attributes.get("service_account_name", "default"))
        sa_res = sa_by_ns_name.get((ns, sa_name))
        pod_automount = bool(w.attributes.get("automount_service_account_token", True))
        sa_automount = (
            bool(sa_res.attributes.get("automount_service_account_token", True))
            if sa_res is not None
            else True
        )
        has_irsa_link = sa_res is not None and (
            bool(sa_res.attributes.get("eks_role_arn"))
            or bool(sa_res.attributes.get("eks_pod_identity_role_arn"))
            or any(
                evaluate_sa_role_trust(role, namespace=ns, sa_name=sa_name) is not None
                for role in aws_roles
            )
        )
        if not w_checks and not has_irsa_link:
            continue

        w_id = redact_sensitive_text(w.uid)
        sev = (
            Severity.CRITICAL
            if "CS-K8S-001" in w_checks
            else Severity.HIGH
            if w_checks & {"CS-K8S-002", "CS-K8S-003"}
            else Severity.MEDIUM
        )
        add_node(
            AttackNode(
                node_id=w_id,
                label=redact_sensitive_text(w.name),
                node_type=w.resource_type,
                resource_uid=w_id,
                severity=sev,
            )
        )
        if bool(w.attributes.get("host_network")):
            e_host = AttackEdge(
                source_id=_INTERNET_NODE_ID,
                target_id=w_id,
                relation="HOST_NETWORK_EXPOSURE",
                evidence="Workload runs with hostNetwork: true",
            )
            add_edge(e_host)
            edge_confidence[(e_host.source_id, e_host.target_id)] = Confidence.HIGH

        for net in exposed_nets_by_ns.get(ns, []):
            e_route = AttackEdge(
                source_id=redact_sensitive_text(net.uid),
                target_id=w_id,
                relation="ROUTES_TO_POD",
                evidence=redact_sensitive_text(
                    f"Ingress/Service in '{ns}' reaches workload {w.native_id}"
                ),
            )
            add_edge(e_route)
            edge_confidence[(e_route.source_id, e_route.target_id)] = Confidence.HIGH

        if w_checks & {"CS-K8S-001", "CS-K8S-003"}:
            add_node(
                AttackNode(
                    node_id=_NODE_BREAKOUT_ID,
                    label="Worker Node Escape / Host Root",
                    node_type="node_breakout",
                    severity=Severity.CRITICAL,
                )
            )
            matched = ", ".join(sorted(w_checks & {"CS-K8S-001", "CS-K8S-003"}))
            e_esc = AttackEdge(
                source_id=w_id,
                target_id=_NODE_BREAKOUT_ID,
                relation="CAN_ESCAPE_TO_NODE",
                evidence=f"Workload flagged for {matched}",
            )
            add_edge(e_esc)
            edge_confidence[(e_esc.source_id, e_esc.target_id)] = Confidence.HIGH

        for rbac in rbacs:
            if "CS-K8S-004" not in active_by_uid.get(rbac.uid, set()):
                continue
            rbac_ns = str(rbac.attributes.get("namespace", "cluster"))
            subjects = rbac.attributes.get("subjects") or []
            matches_ns = rbac_ns == ns or any(
                isinstance(s, dict) and s.get("namespace") == ns for s in subjects
            )
            if rbac_ns == "cluster" and not subjects:
                matches_ns = True
            if matches_ns:
                r_id = redact_sensitive_text(rbac.uid)
                add_node(
                    AttackNode(
                        node_id=r_id,
                        label=redact_sensitive_text(rbac.name),
                        node_type=rbac.resource_type,
                        resource_uid=r_id,
                        severity=Severity.CRITICAL,
                    )
                )
                e_rbac = AttackEdge(
                    source_id=w_id,
                    target_id=r_id,
                    relation="ASSUMES_RBAC_PRIVILEGE",
                    evidence=redact_sensitive_text(
                        f"Namespace '{ns}' holds over-permissive RBAC {rbac.native_id}"
                    ),
                )
                add_edge(e_rbac)
                edge_confidence[(e_rbac.source_id, e_rbac.target_id)] = Confidence.HIGH

        # Workload -> ServiceAccount token edge (only when automountServiceAccountToken is active)
        if pod_automount and sa_automount and sa_res is not None:
            sa_uid = redact_sensitive_text(sa_res.uid)
            sa_usage_by_ns_name.add((ns, sa_name))
            e_sa = AttackEdge(
                source_id=w_id,
                target_id=sa_uid,
                relation="MOUNTS_SERVICE_ACCOUNT",
                evidence=redact_sensitive_text(
                    f"Workload mounts ServiceAccount '{ns}/{sa_name}' token "
                    "(automountServiceAccountToken enabled)"
                ),
            )
            add_edge(e_sa)
            edge_confidence[(e_sa.source_id, e_sa.target_id)] = Confidence.HIGH

    # ServiceAccount -> AWS IAM Role (IRSA / EKS Pod Identity)
    for sa in service_accounts:
        ns = str(sa.attributes.get("namespace", "default"))
        sa_name = str(sa.attributes.get("name", sa.native_id.split("/")[-1]))
        sa_uid = redact_sensitive_text(sa.uid)
        irsa_arn = str(sa.attributes.get("eks_role_arn", "")).strip()
        pod_id_arn = str(sa.attributes.get("eks_pod_identity_role_arn", "")).strip()
        fpath = str(sa.attributes.get("file_path", ""))
        sline = sa.attributes.get("start_line")
        sa_loc = f"{fpath}:{sline}" if fpath and sline else fpath

        matched_existing_role = False
        for role in aws_roles:
            match = evaluate_sa_role_trust(
                role,
                namespace=ns,
                sa_name=sa_name,
                explicit_irsa_arn=irsa_arn,
                explicit_pod_id_arn=pod_id_arn,
                sa_location=sa_loc,
            )
            if match is None:
                continue
            matched_existing_role = True
            relation, conf, ev = match
            role_uid = redact_sensitive_text(role.uid)
            e_irsa = AttackEdge(
                source_id=sa_uid,
                target_id=role_uid,
                relation=relation,
                evidence=ev,
            )
            add_edge(e_irsa)
            edge_confidence[(e_irsa.source_id, e_irsa.target_id)] = conf

        # Manifest-only fallback: SA declares Role ARN not present in collected AWS roles
        explicit_arn = irsa_arn or pod_id_arn
        if explicit_arn and not matched_existing_role:
            role_short = explicit_arn.split("/")[-1] or explicit_arn
            synth_uid = redact_sensitive_text(f"aws:unscanned:global:iam:role/{role_short}")
            add_node(
                AttackNode(
                    node_id=synth_uid,
                    node_type="iam_role",
                    label=redact_sensitive_text(f"Role:{role_short}"),
                    resource_uid=synth_uid,
                    severity=Severity.HIGH,
                    metadata={"resolved": "manifest_only"},
                )
            )
            rel_name = "IRSA_ASSUME_ROLE" if irsa_arn else "EKS_POD_IDENTITY"
            e_synth = AttackEdge(
                source_id=sa_uid,
                target_id=synth_uid,
                relation=rel_name,
                evidence=redact_sensitive_text(
                    f"ServiceAccount declares role ARN ({sa_loc}); live AWS IAM policies not "
                    "correlated"
                ),
            )
            add_edge(e_synth)
            edge_confidence[(e_synth.source_id, e_synth.target_id)] = Confidence.MEDIUM


def _min_confidence(
    path_edges: Sequence[AttackEdge],
    edge_confidence: dict[tuple[str, str], Confidence],
) -> Confidence:
    rank = {Confidence.LOW: 0, Confidence.MEDIUM: 1, Confidence.HIGH: 2}
    lowest = Confidence.HIGH
    for edge in path_edges:
        c = edge_confidence.get((edge.source_id, edge.target_id), Confidence.HIGH)
        if rank[c] < rank[lowest]:
            lowest = c
    return lowest


def extract_cross_layer_paths(
    *,
    g: nx.DiGraph[str],
    node_map: dict[str, AttackNode],
    edge_lookup: dict[tuple[str, str], AttackEdge],
    edge_confidence: dict[tuple[str, str], Confidence],
    seen_ids: set[str],
) -> list[AttackPath]:
    """Extract multi-hop cross-layer attack paths traversing Kubernetes -> AWS IAM -> targets."""
    if _INTERNET_NODE_ID not in g:
        return []

    has_k8s_aws_bridge = any(
        e.relation in {"IRSA_ASSUME_ROLE", "EKS_POD_IDENTITY"} for e in edge_lookup.values()
    )
    target_types = (
        {
            "storage",
            "secret",
            "database",
            "iam_admin",
            "iam_role",
            "node_breakout",
        }
        if has_k8s_aws_bridge
        else {"node_breakout"}
    )
    paths: list[AttackPath] = []
    reachable_from_internet: set[str] = nx.descendants(g, _INTERNET_NODE_ID)
    target_nodes = [
        n
        for n in node_map.values()
        if n.node_type in target_types or (n.node_type.startswith("k8s_clusterrole"))
    ]

    for target in target_nodes:
        if target.node_id == _INTERNET_NODE_ID or target.node_id not in reachable_from_internet:
            continue
        for raw_path in nx.all_simple_paths(
            g, source=_INTERNET_NODE_ID, target=target.node_id, cutoff=7
        ):
            path_nodes = tuple(node_map[nid] for nid in raw_path)
            path_edges = tuple(
                edge_lookup[(raw_path[i], raw_path[i + 1])] for i in range(len(raw_path) - 1)
            )
            relations = {e.relation for e in path_edges}
            has_k8s_to_aws = bool(relations & {"IRSA_ASSUME_ROLE", "EKS_POD_IDENTITY"})
            if has_k8s_to_aws:
                category = "cross_layer_k8s_aws"
                # Skip paths ending at iam_role if they already continue to downstream data/admin
                if target.node_type == "iam_role" and any(
                    edge_lookup.get((target.node_id, nbr)) is not None
                    and node_map[nbr].node_type in {"storage", "secret", "database", "iam_admin"}
                    for nbr in g.successors(target.node_id)
                ):
                    continue
                conf = _min_confidence(path_edges, edge_confidence)
                sev = (
                    Severity.CRITICAL
                    if target.node_type in {"storage", "secret", "database", "iam_admin"}
                    else Severity.HIGH
                )
                score = 96.0 if sev == Severity.CRITICAL else 84.0
                if conf == Confidence.MEDIUM:
                    score -= 10.0
                title = f"Cross-Layer K8s->AWS: {' -> '.join(n.label for n in path_nodes)}"
                mitre: tuple[str, ...] = ("T1190", "T1552.007", "T1078.004", "T1530")
                remediation_priority = (
                    "Break chain by disabling automountServiceAccountToken, scoping "
                    "Ingress/NetworkPolicy, restricting IRSA OIDC :sub trust conditions, "
                    "or narrowing IAM Role permissions."
                )
            elif any(n.node_type.startswith("k8s_") for n in path_nodes) and (
                target.node_type == "node_breakout"
                or target.node_type.startswith("k8s_clusterrole")
            ):
                category = "toxic_combination"
                conf = Confidence.HIGH
                sev = Severity.CRITICAL
                score = 94.0
                title = f"Kubernetes Chain: {' -> '.join(n.label for n in path_nodes)}"
                mitre = ("T1190", "T1611", "T1078")
                remediation_priority = (
                    "Enforce TLS/NetworkPolicy on ingress, drop privileged/host flags, "
                    "and replace cluster-admin/wildcard RBAC with scoped Roles."
                )
            else:
                continue

            pid = _compute_path_id(category, raw_path)
            if pid in seen_ids:
                continue
            seen_ids.add(pid)
            paths.append(
                AttackPath(
                    path_id=pid,
                    category=category,
                    title=redact_sensitive_text(title),
                    severity=sev,
                    confidence=conf,
                    risk_score=round(max(0.0, min(100.0, score)), 2),
                    nodes=path_nodes,
                    edges=path_edges,
                    mitre_attack=mitre,
                    remediation_priority=remediation_priority,
                )
            )
    return paths


def _node_fix_hint(node: AttackNode) -> str:
    if node.node_type == "k8s_serviceaccount":
        return (
            f"Set automountServiceAccountToken: false or scope IRSA/Pod Identity on {node.label}."
        )
    if node.node_type in {"k8s_ingress", "k8s_service"}:
        return f"Restrict public ingress exposure and add TLS/NetworkPolicy on {node.label}."
    if node.node_type.startswith("k8s_"):
        return f"Harden Pod securityContext and disable token automount on {node.label}."
    if node.node_type == "iam_role":
        return f"Restrict trust :sub condition and scope least-privilege policies on {node.label}."
    if node.node_type == "security_group":
        return f"Close 0.0.0.0/0 / ::/0 ingress rules on {node.label}."
    if node.node_type == "compute":
        return f"Enforce IMDSv2 (HttpTokens=required) and remove public IP on {node.label}."
    if node.node_type == "serverless":
        return f"Require AWS_IAM authentication on Function URL for {node.label}."
    return f"Remediate misconfiguration at chokepoint {node.label}."


def analyze_attack_path_leverage(summary: AttackGraphSummary) -> tuple[HopLeverage, ...]:
    """Rank chokepoint nodes by how many attack paths break if that single node is fixed."""
    if not summary.paths:
        return ()

    candidates: dict[str, AttackNode] = {}
    broken_by_node: dict[str, list[AttackPath]] = {}
    for path in summary.paths:
        # Consider intermediate nodes (excluding generic Public Internet entrypoint)
        # as well as terminal security controls like iam_role when manifest-only.
        seen_in_path: set[str] = set()
        for node in path.nodes[1:]:
            if node.node_type in {"storage", "secret", "database", "iam_admin", "node_breakout"}:
                continue
            if node.node_id in seen_in_path:
                continue
            seen_in_path.add(node.node_id)
            candidates[node.node_id] = node
            broken_by_node.setdefault(node.node_id, []).append(path)

    ranked: list[HopLeverage] = []
    for nid, node in candidates.items():
        broken = broken_by_node.get(nid, [])
        if not broken:
            continue
        ranked.append(
            HopLeverage(
                node_id=nid,
                label=node.label,
                node_type=node.node_type,
                resource_uid=node.resource_uid,
                paths_broken=len(broken),
                total_risk_eliminated=round(sum(p.risk_score for p in broken), 2),
                path_ids_broken=tuple(p.path_id for p in broken),
                recommended_action=_node_fix_hint(node),
            )
        )

    ranked.sort(key=lambda item: (-item.paths_broken, -item.total_risk_eliminated, item.node_id))
    return tuple(ranked)
