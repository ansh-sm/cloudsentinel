"""Kubernetes attack-path graph builder (Ingress/Service -> Workload -> Node/RBAC)."""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from datetime import UTC, datetime

import networkx as nx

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
from cloudsentinel.core.sanitizers import redact_sensitive_text

_INTERNET_NODE_ID = "internet"
_NODE_BREAKOUT_ID = "k8s_node_breakout"


def _compute_path_id(prefix: str, node_ids: Sequence[str]) -> str:
    raw = f"{prefix}:" + "->".join(node_ids)
    return f"ap-{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:12]}"


def build_kubernetes_attack_graph(
    *,
    resources: Sequence[Resource],
    findings: Sequence[Finding],
) -> AttackGraphSummary:
    """Build a bounded NetworkX attack graph for Kubernetes workloads, network, and RBAC."""
    g: nx.DiGraph[str] = nx.DiGraph()
    node_map: dict[str, AttackNode] = {}
    edge_lookup: dict[tuple[str, str], AttackEdge] = {}
    edges_list: list[AttackEdge] = []

    def add_node(node: AttackNode) -> None:
        if node.node_id not in node_map:
            node_map[node.node_id] = node
            g.add_node(node.node_id)

    def add_edge(src: str, dst: str, relation: str, evidence: str) -> None:
        edge = AttackEdge(source_id=src, target_id=dst, relation=relation, evidence=evidence)
        if (src, dst) not in edge_lookup:
            edge_lookup[(src, dst)] = edge
            edges_list.append(edge)
            g.add_edge(src, dst)

    active_by_uid: dict[str, set[str]] = {}
    for f in findings:
        if f.status != FindingStatus.SUPPRESSED:
            active_by_uid.setdefault(f.resource.uid, set()).add(f.check_id)

    k8s_res = [r for r in resources if r.provider == ProviderType.KUBERNETES]
    workloads = [r for r in k8s_res if r.service == "k8s-workload"]
    networks = [r for r in k8s_res if r.service == "k8s-network"]
    rbacs = [r for r in k8s_res if r.service == "k8s-rbac"]

    # Register public network entrypoints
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
                    node_id=_INTERNET_NODE_ID,
                    label="Public Internet",
                    node_type="internet",
                    severity=Severity.CRITICAL,
                )
            )
            add_node(
                AttackNode(
                    node_id=net_id,
                    label=redact_sensitive_text(net.name),
                    node_type=net.resource_type,
                    severity=Severity.HIGH,
                )
            )
            add_edge(
                _INTERNET_NODE_ID,
                net_id,
                "EXPOSES_WORKLOAD",
                f"{kind} ({svc_type}) routes external traffic into namespace '{ns}'",
            )

    # Connect exposed entrypoints -> risky workloads -> node breakout & RBAC escalation
    for w in workloads:
        w_checks = active_by_uid.get(w.uid, set())
        if not w_checks:
            continue
        ns = str(w.attributes.get("namespace", "default"))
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
                severity=sev,
            )
        )
        for net in exposed_nets_by_ns.get(ns, []):
            add_edge(
                redact_sensitive_text(net.uid),
                w_id,
                "ROUTES_TO_POD",
                f"Ingress/Service in '{ns}' reaches workload {w.native_id}",
            )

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
            add_edge(
                w_id,
                _NODE_BREAKOUT_ID,
                "CAN_ESCAPE_TO_NODE",
                f"Workload flagged for {matched}",
            )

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
                        severity=Severity.CRITICAL,
                    )
                )
                add_edge(
                    w_id,
                    r_id,
                    "ASSUMES_RBAC_PRIVILEGE",
                    f"Namespace '{ns}' holds over-permissive RBAC {rbac.native_id}",
                )

    detected_paths: list[AttackPath] = []
    seen_ids: set[str] = set()
    sinks = [
        node_map[nid]
        for nid in node_map
        if nid == _NODE_BREAKOUT_ID or node_map[nid].node_type.startswith("k8s_clusterrole")
    ]
    sources = [_INTERNET_NODE_ID] if _INTERNET_NODE_ID in g else []
    for src in sources:
        for sink in sinks:
            if sink.node_id == src or not nx.has_path(g, src, sink.node_id):
                continue
            for raw_path in nx.all_simple_paths(g, source=src, target=sink.node_id, cutoff=5):
                pid = _compute_path_id("k8s_toxic", raw_path)
                if pid in seen_ids:
                    continue
                seen_ids.add(pid)
                path_nodes = tuple(node_map[nid] for nid in raw_path)
                path_edges = tuple(
                    edge_lookup[(raw_path[i], raw_path[i + 1])] for i in range(len(raw_path) - 1)
                )
                detected_paths.append(
                    AttackPath(
                        path_id=pid,
                        category="toxic_combination",
                        title=f"Kubernetes Chain: {' -> '.join(n.label for n in path_nodes)}",
                        severity=Severity.CRITICAL,
                        confidence=Confidence.HIGH,
                        risk_score=94.0,
                        nodes=path_nodes,
                        edges=path_edges,
                        mitre_attack=("T1190", "T1611", "T1078"),
                        remediation_priority=(
                            "Enforce TLS/NetworkPolicy on ingress, drop privileged/host flags, "
                            "and replace cluster-admin/wildcard RBAC with scoped Roles."
                        ),
                    )
                )

    detected_paths.sort(key=lambda p: (-p.risk_score, p.path_id))
    return AttackGraphSummary(
        generated_at=datetime.now(UTC),
        node_count=len(node_map),
        edge_count=len(edges_list),
        toxic_combinations_count=len(detected_paths),
        privesc_paths_count=0,
        nodes=tuple(node_map.values()),
        edges=tuple(edges_list),
        paths=tuple(detected_paths),
    )
