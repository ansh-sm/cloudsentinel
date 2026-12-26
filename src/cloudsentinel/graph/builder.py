"""NetworkX attack-path graph builder and toxic combination detector."""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

import networkx as nx

from cloudsentinel.checks.aws.ec2_sg_open_ports import DEFAULT_SENSITIVE_PORTS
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
    SensitivityLevel,
    Severity,
)
from cloudsentinel.core.sanitizers import redact_sensitive_text
from cloudsentinel.graph.cross_layer import (
    extract_cross_layer_paths,
    populate_kubernetes_and_cross_layer_edges,
)
from cloudsentinel.graph.k8s_graph import build_kubernetes_attack_graph
from cloudsentinel.graph.privesc import (
    _action_matches,
    _collect_effective_allows,
    analyze_identity_privesc,
    extract_identity_policy_docs,
    role_matches_resource_patterns,
    role_trust_allows_account,
)

_INTERNET_NODE_ID = "internet"
_ADMIN_SINK_NODE_ID = "iam_admin_privilege"


def _as_list(val: Any) -> list[Any]:
    if isinstance(val, list):
        return val
    if val is None:
        return []
    return [val]


def _extract_policy_docs(resource: Resource) -> list[dict[str, Any]]:
    docs: list[dict[str, Any]] = []
    for item in _as_list(resource.attributes.get("attached_policies")):
        if isinstance(item, dict) and isinstance(item.get("document"), dict):
            docs.append(item["document"])
    for item in _as_list(resource.attributes.get("inline_policies")):
        if isinstance(item, dict) and isinstance(item.get("document"), dict):
            docs.append(item["document"])
    return docs


def _policy_grants_service_access(
    docs: Sequence[dict[str, Any]],
    *,
    wildcard_actions: set[str],
    data_prefixes: tuple[str, ...],
    target_arns: tuple[str, ...],
    arn_prefix_match: bool = True,
    broad_desc: str,
    scoped_desc: str,
) -> str | None:
    """Return granted privilege description if identity policy docs allow target access."""
    for doc in docs:
        stmts = _as_list(doc.get("Statement"))
        for stmt in stmts:
            if not isinstance(stmt, dict) or str(stmt.get("Effect", "")).strip() != "Allow":
                continue
            actions = [str(a).lower() for a in _as_list(stmt.get("Action"))]
            resources = [str(r) for r in _as_list(stmt.get("Resource"))]
            is_broad = any(a in wildcard_actions for a in actions)
            is_data = any(a.startswith(prefix) for a in actions for prefix in data_prefixes)
            if not (is_broad or is_data):
                continue
            for res in resources:
                if res == "*" or res in target_arns:
                    return broad_desc if is_broad else scoped_desc
                if arn_prefix_match and any(res.startswith(f"{arn}/") for arn in target_arns):
                    return broad_desc if is_broad else scoped_desc
    return None


def _policy_grants_s3_access(docs: Sequence[dict[str, Any]], bucket_name: str) -> str | None:
    """Return granted S3 privilege description if docs allow access to bucket_name."""
    bucket_arn = f"arn:aws:s3:::{bucket_name}"
    return _policy_grants_service_access(
        docs,
        wildcard_actions={"*", "*:*", "s3:*"},
        data_prefixes=("s3:get", "s3:put", "s3:list"),
        target_arns=(bucket_arn, "arn:aws:s3:::*"),
        arn_prefix_match=True,
        broad_desc="full s3:* / admin wildcard",
        scoped_desc="s3 object data access",
    )


def _sg_open_sensitive_ports(
    sg: Resource, sensitive_ports: frozenset[int] = DEFAULT_SENSITIVE_PORTS
) -> list[int]:
    matched: set[int] = set()
    for perm in _as_list(sg.attributes.get("ip_permissions")):
        if not isinstance(perm, dict):
            continue
        proto = str(perm.get("IpProtocol", ""))
        cidrs = [
            str(r.get("CidrIp", "")) for r in _as_list(perm.get("IpRanges")) if isinstance(r, dict)
        ] + [
            str(r.get("CidrIpv6", ""))
            for r in _as_list(perm.get("Ipv6Ranges"))
            if isinstance(r, dict)
        ]
        if not any(c.strip() in {"0.0.0.0/0", "::/0"} for c in cidrs):
            continue
        if proto == "-1":
            matched.add(-1)
            continue
        from_p = perm.get("FromPort")
        to_p = perm.get("ToPort")
        if isinstance(from_p, int) and isinstance(to_p, int):
            for sp in sensitive_ports:
                if from_p <= sp <= to_p:
                    matched.add(sp)
    return sorted(matched)


def _compute_path_id(category: str, node_ids: Sequence[str]) -> str:
    raw = f"{category}::{'->'.join(node_ids)}"
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    return f"csap-{digest[:12]}"


class AttackGraphBuilder:
    """Builds a NetworkX directed attack graph and detects toxic combinations."""

    def __init__(
        self,
        *,
        sensitive_ports: frozenset[int] = DEFAULT_SENSITIVE_PORTS,
    ) -> None:
        self._sensitive_ports = sensitive_ports

    def build(
        self,
        *,
        resources: Sequence[Resource],
        findings: Sequence[Finding] = (),
    ) -> AttackGraphSummary:
        """Build graph vertices/edges from scan resources and extract multi-hop toxic paths."""
        has_k8s = any(r.provider == ProviderType.KUBERNETES for r in resources)
        has_aws = any(r.provider == ProviderType.AWS for r in resources)
        has_irsa_annotation = any(
            r.provider == ProviderType.KUBERNETES
            and r.resource_type == "k8s_serviceaccount"
            and bool(
                r.attributes.get("eks_role_arn") or r.attributes.get("eks_pod_identity_role_arn")
            )
            for r in resources
        )
        if has_k8s and not has_aws and not has_irsa_annotation:
            return build_kubernetes_attack_graph(resources=resources, findings=findings)

        g: nx.DiGraph[str] = nx.DiGraph()
        node_map: dict[str, AttackNode] = {}
        edges_list: list[AttackEdge] = []
        edge_confidence: dict[tuple[str, str], Confidence] = {}

        def _add_node(node: AttackNode) -> None:
            if node.node_id not in node_map:
                node_map[node.node_id] = node
                g.add_node(node.node_id, node_type=node.node_type, label=node.label)

        def _add_edge(edge: AttackEdge) -> None:
            edges_list.append(edge)
            g.add_edge(edge.source_id, edge.target_id, relation=edge.relation)

        _add_node(
            AttackNode(
                node_id=_INTERNET_NODE_ID,
                node_type="internet",
                label="Public Internet (0.0.0.0/0)",
                severity=Severity.HIGH,
            )
        )

        active_findings_by_uid: dict[str, list[Finding]] = {}
        for f in findings:
            if f.status in {FindingStatus.OPEN, FindingStatus.REGRESSED}:
                active_findings_by_uid.setdefault(f.resource.uid, []).append(f)

        sgs_by_id: dict[str, Resource] = {}
        instances: list[Resource] = []
        roles_by_profile_arn: dict[str, list[Resource]] = {}
        roles: list[Resource] = []
        users: list[Resource] = []
        buckets: list[Resource] = []
        lbs: list[Resource] = []
        lambdas: list[Resource] = []
        secrets: list[Resource] = []
        dbs: list[Resource] = []
        apigw_stages: list[Resource] = []
        r53_records: list[Resource] = []

        for r in resources:
            redacted_uid = redact_sensitive_text(r.uid)
            redacted_name = redact_sensitive_text(r.name)
            top_sev = max(
                (f.severity for f in active_findings_by_uid.get(r.uid, ())),
                key=lambda s: {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}[s.value],
                default=Severity.INFO,
            )
            if r.resource_type == "aws_security_group":
                gid = str(r.attributes.get("group_id") or r.native_id)
                sgs_by_id[gid] = r
                _add_node(
                    AttackNode(
                        node_id=redacted_uid,
                        node_type="security_group",
                        label=f"SG:{redacted_name}",
                        resource_uid=redacted_uid,
                        severity=top_sev,
                    )
                )
            elif r.resource_type == "aws_ec2_instance":
                instances.append(r)
                _add_node(
                    AttackNode(
                        node_id=redacted_uid,
                        node_type="compute",
                        label=f"EC2:{redacted_name}",
                        resource_uid=redacted_uid,
                        severity=top_sev,
                        metadata={
                            "state": str(r.attributes.get("state", "")),
                            "http_tokens": str(r.attributes.get("http_tokens", "")),
                        },
                    )
                )
            elif r.resource_type == "aws_iam_role":
                roles.append(r)
                _add_node(
                    AttackNode(
                        node_id=redacted_uid,
                        node_type="iam_role",
                        label=f"Role:{redacted_name}",
                        resource_uid=redacted_uid,
                        severity=top_sev,
                    )
                )
                for prof_arn in _as_list(r.attributes.get("instance_profile_arns")):
                    roles_by_profile_arn.setdefault(str(prof_arn), []).append(r)
            elif r.resource_type == "aws_iam_user":
                users.append(r)
                _add_node(
                    AttackNode(
                        node_id=redacted_uid,
                        node_type="iam_user",
                        label=f"User:{redacted_name}",
                        resource_uid=redacted_uid,
                        severity=top_sev,
                    )
                )
            elif r.resource_type == "aws_s3_bucket":
                buckets.append(r)
                _add_node(
                    AttackNode(
                        node_id=redacted_uid,
                        node_type="storage",
                        label=f"S3:{redacted_name}",
                        resource_uid=redacted_uid,
                        severity=top_sev,
                        metadata={"sensitivity": r.context.data_sensitivity.value},
                    )
                )
            elif r.resource_type == "aws_lb":
                lbs.append(r)
                _add_node(
                    AttackNode(
                        node_id=redacted_uid,
                        node_type="load_balancer",
                        label=f"LB:{redacted_name}",
                        resource_uid=redacted_uid,
                        severity=top_sev,
                        metadata={"scheme": str(r.attributes.get("scheme", ""))},
                    )
                )
            elif r.resource_type == "aws_lambda_function":
                lambdas.append(r)
                _add_node(
                    AttackNode(
                        node_id=redacted_uid,
                        node_type="serverless",
                        label=f"Lambda:{redacted_name}",
                        resource_uid=redacted_uid,
                        severity=top_sev,
                        metadata={"auth_type": str(r.attributes.get("auth_type") or "")},
                    )
                )
            elif r.resource_type == "aws_secretsmanager_secret":
                secrets.append(r)
                _add_node(
                    AttackNode(
                        node_id=redacted_uid,
                        node_type="secret",
                        label=f"Secret:{redacted_name}",
                        resource_uid=redacted_uid,
                        severity=top_sev,
                        metadata={"sensitivity": SensitivityLevel.RESTRICTED.value},
                    )
                )
            elif r.resource_type == "aws_db_instance":
                dbs.append(r)
                _add_node(
                    AttackNode(
                        node_id=redacted_uid,
                        node_type="database",
                        label=f"RDS:{redacted_name}",
                        resource_uid=redacted_uid,
                        severity=top_sev,
                        metadata={"engine": str(r.attributes.get("engine", ""))},
                    )
                )
            elif r.resource_type == "aws_api_gateway_stage":
                apigw_stages.append(r)
                _add_node(
                    AttackNode(
                        node_id=redacted_uid,
                        node_type="api_gateway",
                        label=f"APIGW:{redacted_name}",
                        resource_uid=redacted_uid,
                        severity=top_sev,
                        metadata={"has_waf": str(bool(r.attributes.get("has_waf")))},
                    )
                )
            elif r.resource_type == "aws_route53_record":
                r53_records.append(r)
                _add_node(
                    AttackNode(
                        node_id=redacted_uid,
                        node_type="dns_record",
                        label=f"Route53:{redacted_name}",
                        resource_uid=redacted_uid,
                        severity=top_sev,
                        metadata={
                            "dangling": str(bool(r.attributes.get("potential_dangling_target"))),
                        },
                    )
                )

        # 1. Internet -> Security Group (sensitive ports open)
        exposed_sgs: set[str] = set()
        for gid, sg in sgs_by_id.items():
            ports = _sg_open_sensitive_ports(sg, self._sensitive_ports)
            if ports:
                sg_uid = redact_sensitive_text(sg.uid)
                exposed_sgs.add(gid)
                port_str = "all-ports" if -1 in ports else ",".join(str(p) for p in ports)
                _add_edge(
                    AttackEdge(
                        source_id=_INTERNET_NODE_ID,
                        target_id=sg_uid,
                        relation="EXPOSES_PORT",
                        evidence=f"0.0.0.0/0 or ::/0 allowed on port(s) {port_str}",
                    )
                )

        # 2. SG -> EC2 Instance & Internet -> Public EC2, plus EC2 -> IAM Role via IMDS
        for inst in instances:
            if str(inst.attributes.get("state", "running")).lower() == "terminated":
                continue
            inst_uid = redact_sensitive_text(inst.uid)
            pub_ip = inst.attributes.get("public_ip")
            for gid in _as_list(inst.attributes.get("security_group_ids")):
                sg_res = sgs_by_id.get(str(gid))
                if sg_res is not None:
                    sg_uid = redact_sensitive_text(sg_res.uid)
                    _add_edge(
                        AttackEdge(
                            source_id=sg_uid,
                            target_id=inst_uid,
                            relation="ATTACHED_TO",
                            evidence=(
                                "Instance has public IP exposure"
                                if pub_ip
                                else "Security group attached to VPC instance"
                            ),
                        )
                    )
            if pub_ip and not any(
                str(gid) in exposed_sgs
                for gid in _as_list(inst.attributes.get("security_group_ids"))
            ):
                _add_edge(
                    AttackEdge(
                        source_id=_INTERNET_NODE_ID,
                        target_id=inst_uid,
                        relation="PUBLIC_IP_REACHABLE",
                        evidence="Instance holds public IPv4 address",
                    )
                )

            profile_arn = inst.attributes.get("iam_instance_profile_arn")
            if profile_arn:
                matched_roles = roles_by_profile_arn.get(str(profile_arn), [])
                if not matched_roles:
                    prof_name = str(profile_arn).split("/")[-1]
                    matched_roles = [r for r in roles if r.name == prof_name]
                imdsv1 = (
                    str(inst.attributes.get("http_tokens", "optional")).lower() != "required"
                    and str(inst.attributes.get("http_endpoint", "enabled")).lower() != "disabled"
                )
                for role in matched_roles:
                    role_uid = redact_sensitive_text(role.uid)
                    _add_edge(
                        AttackEdge(
                            source_id=inst_uid,
                            target_id=role_uid,
                            relation="IMDSV1_CREDENTIAL_THEFT"
                            if imdsv1
                            else "ASSUMES_INSTANCE_ROLE",
                            evidence=(
                                "IMDSv1 enabled (HttpTokens != required) allows SSRF token theft"
                                if imdsv1
                                else "Instance can assume attached IAM role via IMDSv2"
                            ),
                        )
                    )

        # 3. IAM Role -> S3 Bucket data reachability & Internet -> Public S3
        for bucket in buckets:
            b_uid = redact_sensitive_text(bucket.uid)
            b_name = str(bucket.attributes.get("bucket_name") or bucket.native_id)
            if any(
                f.check_id == "CS-AWS-S3-001" for f in active_findings_by_uid.get(bucket.uid, ())
            ):
                _add_edge(
                    AttackEdge(
                        source_id=_INTERNET_NODE_ID,
                        target_id=b_uid,
                        relation="PUBLIC_S3_ACCESS",
                        evidence=(
                            "Public bucket ACL, wildcard policy, or missing Public Access Block"
                        ),
                    )
                )

            for role in roles:
                grant_desc = _policy_grants_s3_access(_extract_policy_docs(role), b_name)
                if grant_desc:
                    role_uid = redact_sensitive_text(role.uid)
                    _add_edge(
                        AttackEdge(
                            source_id=role_uid,
                            target_id=b_uid,
                            relation="ACCESSES_DATA",
                            evidence=f"IAM role grants {grant_desc} on bucket",
                        )
                    )

        # 3b. ALB -> SG and Lambda URL -> Role -> Secrets / RDS edges
        for lb in lbs:
            lb_uid = redact_sensitive_text(lb.uid)
            if str(lb.attributes.get("scheme") or "").lower() == "internet-facing":
                _add_edge(
                    AttackEdge(
                        source_id=_INTERNET_NODE_ID,
                        target_id=lb_uid,
                        relation="EXPOSES_LOAD_BALANCER",
                        evidence="Internet-facing ALB/NLB accepts external traffic",
                    )
                )
            for gid in _as_list(lb.attributes.get("security_groups")):
                sg_res = sgs_by_id.get(str(gid))
                if sg_res is not None:
                    _add_edge(
                        AttackEdge(
                            source_id=lb_uid,
                            target_id=redact_sensitive_text(sg_res.uid),
                            relation="ROUTES_TO_SG",
                            evidence="Load balancer forwards traffic through security group",
                        )
                    )

        for fn in lambdas:
            fn_uid = redact_sensitive_text(fn.uid)
            if (
                fn.attributes.get("url_evaluated") is True
                and fn.attributes.get("function_url")
                and str(fn.attributes.get("auth_type") or "").upper() == "NONE"
            ):
                _add_edge(
                    AttackEdge(
                        source_id=_INTERNET_NODE_ID,
                        target_id=fn_uid,
                        relation="EXPOSES_FUNCTION_URL",
                        evidence="Lambda Function URL permits unauthenticated AuthType=NONE",
                    )
                )
            fn_role_arn = str(fn.attributes.get("role_arn") or "")
            if fn_role_arn:
                for role in roles:
                    r_arn = str(role.attributes.get("arn") or "")
                    if r_arn == fn_role_arn or role.name == fn_role_arn.split("/")[-1]:
                        _add_edge(
                            AttackEdge(
                                source_id=fn_uid,
                                target_id=redact_sensitive_text(role.uid),
                                relation="ASSUMES_EXECUTION_ROLE",
                                evidence="Lambda executes with IAM execution role",
                            )
                        )

        # 3b-perim. Route53 -> Public API Gateway Stage (without WAFv2) / ALB edges
        for stage in apigw_stages:
            st_uid = redact_sensitive_text(stage.uid)
            if bool(stage.attributes.get("is_public", True)) and not bool(
                stage.attributes.get("has_waf", False)
            ):
                _add_edge(
                    AttackEdge(
                        source_id=_INTERNET_NODE_ID,
                        target_id=st_uid,
                        relation="EXPOSES_API_GATEWAY",
                        evidence="Public API Gateway stage lacks WAFv2 WebACL protection",
                    )
                )

        for rec in r53_records:
            if bool(rec.attributes.get("is_private_zone", False)):
                continue
            rec_uid = redact_sensitive_text(rec.uid)
            targets_lower = [str(t).lower() for t in _as_list(rec.attributes.get("targets"))]
            for stage in apigw_stages:
                api_id = str(stage.attributes.get("api_id") or "").lower()
                if api_id and any(api_id in t for t in targets_lower):
                    _add_edge(
                        AttackEdge(
                            source_id=_INTERNET_NODE_ID,
                            target_id=rec_uid,
                            relation="EXPOSES_DNS_RECORD",
                            evidence="Public Route 53 DNS record resolves external client traffic",
                        )
                    )
                    _add_edge(
                        AttackEdge(
                            source_id=rec_uid,
                            target_id=redact_sensitive_text(stage.uid),
                            relation="ROUTES_TO_API_GATEWAY",
                            evidence="Route 53 record targets API Gateway endpoint",
                        )
                    )
            for lb in lbs:
                lb_dns = str(lb.attributes.get("dns_name") or "").lower()
                if lb_dns and any(lb_dns == t or lb_dns in t for t in targets_lower):
                    _add_edge(
                        AttackEdge(
                            source_id=_INTERNET_NODE_ID,
                            target_id=rec_uid,
                            relation="EXPOSES_DNS_RECORD",
                            evidence="Public Route 53 DNS record resolves external client traffic",
                        )
                    )
                    _add_edge(
                        AttackEdge(
                            source_id=rec_uid,
                            target_id=redact_sensitive_text(lb.uid),
                            relation="ROUTES_TO_LOAD_BALANCER",
                            evidence="Route 53 record targets internet-facing ALB/NLB",
                        )
                    )

        for sec in secrets:
            sec_uid = redact_sensitive_text(sec.uid)
            sec_arn = str(sec.attributes.get("arn") or sec.native_id)
            for role in roles:
                sec_grant = _policy_grants_service_access(
                    _extract_policy_docs(role),
                    wildcard_actions={"*", "*:*", "secretsmanager:*"},
                    data_prefixes=("secretsmanager:getsecretvalue", "secretsmanager:describe"),
                    target_arns=(sec_arn, "arn:aws:secretsmanager:*:*:secret:*"),
                    arn_prefix_match=False,
                    broad_desc="secretsmanager:* / admin wildcard",
                    scoped_desc="GetSecretValue access",
                )
                if sec_grant:
                    _add_edge(
                        AttackEdge(
                            source_id=redact_sensitive_text(role.uid),
                            target_id=sec_uid,
                            relation="READS_SECRET",
                            evidence=f"IAM role grants {sec_grant}",
                        )
                    )

        for db in dbs:
            db_uid = redact_sensitive_text(db.uid)
            db_arn = str(db.attributes.get("arn") or db.native_id)
            if bool(db.attributes.get("publicly_accessible")):
                _add_edge(
                    AttackEdge(
                        source_id=_INTERNET_NODE_ID,
                        target_id=db_uid,
                        relation="PUBLIC_RDS_ACCESS",
                        evidence="RDS DB instance has PubliclyAccessible=true",
                    )
                )
            for gid in _as_list(db.attributes.get("vpc_security_group_ids")):
                sg_res = sgs_by_id.get(str(gid))
                if sg_res is not None:
                    _add_edge(
                        AttackEdge(
                            source_id=redact_sensitive_text(sg_res.uid),
                            target_id=db_uid,
                            relation="ALLOWS_DB_INGRESS",
                            evidence="VPC security group attached to RDS DB instance",
                        )
                    )
            for role in roles:
                db_grant = _policy_grants_service_access(
                    _extract_policy_docs(role),
                    wildcard_actions={"*", "*:*", "rds:*"},
                    data_prefixes=("rds-db:connect", "rds:describedb"),
                    target_arns=(db_arn, "arn:aws:rds-db:*:*:dbuser:*/*"),
                    arn_prefix_match=False,
                    broad_desc="rds:* / admin wildcard",
                    scoped_desc="rds-db:connect IAM DB auth",
                )
                if db_grant:
                    _add_edge(
                        AttackEdge(
                            source_id=redact_sensitive_text(role.uid),
                            target_id=db_uid,
                            relation="ACCESSES_DB",
                            evidence=f"IAM role grants {db_grant}",
                        )
                    )

        # 3c. IAM privilege-escalation edges (PassRole, AssumeRole, Policy/Trust abuse)
        privesc_hits: list[tuple[str, Resource, list[Any]]] = []
        for identity in (*users, *roles):
            id_uid = redact_sensitive_text(identity.uid)
            vectors = list(analyze_identity_privesc(identity))
            if vectors:
                if _ADMIN_SINK_NODE_ID not in node_map:
                    _add_node(
                        AttackNode(
                            node_id=_ADMIN_SINK_NODE_ID,
                            node_type="iam_admin",
                            label="AWS Account Administrative Control",
                            severity=Severity.CRITICAL,
                        )
                    )
                vec_names = ", ".join(v.vector_id for v in vectors)
                _add_edge(
                    AttackEdge(
                        source_id=id_uid,
                        target_id=_ADMIN_SINK_NODE_ID,
                        relation="PRIVESC_ESCALATION",
                        evidence=f"Escalation vector(s): {vec_names}",
                    )
                )
                privesc_hits.append((id_uid, identity, vectors))
                for vec in vectors:
                    if vec.vector_id == "PASSROLE_COMPUTE":
                        for target_role in roles:
                            if target_role.uid == identity.uid:
                                continue
                            if role_matches_resource_patterns(target_role, vec.target_resources):
                                _add_edge(
                                    AttackEdge(
                                        source_id=id_uid,
                                        target_id=redact_sensitive_text(target_role.uid),
                                        relation="CAN_PASS_ROLE",
                                        evidence=(
                                            "iam:PassRole + compute launch permits role assumption"
                                        ),
                                    )
                                )

            allows = _collect_effective_allows(extract_identity_policy_docs(identity))
            sts_ok, sts_res, _ = _action_matches(allows, "sts:assumerole")
            if sts_ok:
                for target_role in roles:
                    if target_role.uid == identity.uid:
                        continue
                    if role_trust_allows_account(
                        target_role, identity.account_id
                    ) and role_matches_resource_patterns(target_role, sts_res):
                        _add_edge(
                            AttackEdge(
                                source_id=id_uid,
                                target_id=redact_sensitive_text(target_role.uid),
                                relation="CAN_ASSUME_ROLE",
                                evidence=(
                                    "Identity allows sts:AssumeRole matching role trust policy"
                                ),
                            )
                        )

        if has_k8s:
            populate_kubernetes_and_cross_layer_edges(
                g=g,
                add_node=_add_node,
                add_edge=_add_edge,
                edge_confidence=edge_confidence,
                resources=resources,
                findings=findings,
                aws_roles=roles,
            )

        # 4. Extract toxic combination paths starting from internet
        edge_lookup = {(e.source_id, e.target_id): e for e in edges_list}
        reachable_from_internet: set[str] = (
            nx.descendants(g, _INTERNET_NODE_ID) if _INTERNET_NODE_ID in g else set()
        )
        detected_paths: list[AttackPath] = []
        seen_ids: set[str] = set()

        for bucket in buckets:
            target_uid = redact_sensitive_text(bucket.uid)
            if target_uid not in reachable_from_internet:
                continue
            sensitive = bucket.context.data_sensitivity in {
                SensitivityLevel.CONFIDENTIAL,
                SensitivityLevel.RESTRICTED,
            }
            simple_paths = (
                [[_INTERNET_NODE_ID, target_uid]]
                if g.in_degree(target_uid) == 1 and (_INTERNET_NODE_ID, target_uid) in edge_lookup
                else nx.all_simple_paths(g, source=_INTERNET_NODE_ID, target=target_uid, cutoff=6)
            )
            for raw_path in simple_paths:
                path_nodes = tuple(node_map[nid] for nid in raw_path)
                path_edges = tuple(
                    edge_lookup[(raw_path[i], raw_path[i + 1])] for i in range(len(raw_path) - 1)
                )
                has_imdsv1 = any(e.relation == "IMDSV1_CREDENTIAL_THEFT" for e in path_edges)
                has_open_sg = any(e.relation == "EXPOSES_PORT" for e in path_edges)

                if len(raw_path) >= 4:
                    # Multi-hop toxic combination (Internet -> SG/EC2 -> Role -> S3)
                    sev = (
                        Severity.CRITICAL
                        if (has_imdsv1 or has_open_sg or sensitive)
                        else Severity.HIGH
                    )
                    conf = Confidence.HIGH if (has_open_sg and has_imdsv1) else Confidence.MEDIUM
                    score = min(
                        100.0,
                        70.0
                        + (15.0 if has_imdsv1 else 0.0)
                        + (10.0 if has_open_sg else 0.0)
                        + (5.0 if sensitive else 0.0),
                    )
                    title = (
                        f"Toxic chain: Internet -> {path_nodes[-2].label} -> {path_nodes[-1].label}"
                    )
                    priority = (
                        "Enforce IMDSv2 (HttpTokens=required), close open SG ingress, and scope "
                        f"down {path_nodes[-2].label} S3 permissions."
                    )
                    mitre: tuple[str, ...] = ("T1190", "T1552.005", "T1530")
                else:
                    # Direct internet -> S3 bucket path
                    sev = Severity.CRITICAL if sensitive else Severity.HIGH
                    conf = Confidence.HIGH
                    score = 90.0 if sensitive else 75.0
                    title = f"Direct internet exposure to {path_nodes[-1].label}"
                    priority = f"Enable S3 Public Access Block on {path_nodes[-1].label}."
                    mitre = ("T1530",)

                pid = _compute_path_id("toxic_combination", raw_path)
                if pid not in seen_ids:
                    seen_ids.add(pid)
                    detected_paths.append(
                        AttackPath(
                            path_id=pid,
                            category="toxic_combination",
                            title=title,
                            severity=sev,
                            confidence=conf,
                            risk_score=score,
                            nodes=path_nodes,
                            edges=path_edges,
                            mitre_attack=mitre,
                            remediation_priority=priority,
                        )
                    )

        # Extract multi-service toxic combinations reaching Secrets Manager or RDS
        for target_res, is_sensitive, mitre_tup, fix_hint in [
            *[
                (
                    s,
                    True,
                    ("T1190", "T1552.001"),
                    (
                        "Enforce AWS_IAM on Function URLs / close open SGs and scope Secrets "
                        "Manager IAM permissions."
                    ),
                )
                for s in secrets
            ],
            *[
                (
                    d,
                    True,
                    ("T1190", "T1530"),
                    (
                        "Disable PubliclyAccessible on RDS, restrict DB security groups, and "
                        "isolate subnets."
                    ),
                )
                for d in dbs
            ],
        ]:
            t_uid = redact_sensitive_text(target_res.uid)
            if t_uid not in reachable_from_internet:
                continue
            for raw_path in nx.all_simple_paths(
                g, source=_INTERNET_NODE_ID, target=t_uid, cutoff=6
            ):
                path_nodes = tuple(node_map[nid] for nid in raw_path)
                path_edges = tuple(
                    edge_lookup[(raw_path[i], raw_path[i + 1])] for i in range(len(raw_path) - 1)
                )
                has_fn_url = any(e.relation == "EXPOSES_FUNCTION_URL" for e in path_edges)
                has_open_sg = any(e.relation == "EXPOSES_PORT" for e in path_edges)
                has_pub_rds = any(e.relation == "PUBLIC_RDS_ACCESS" for e in path_edges)
                if len(raw_path) == 2 and not has_pub_rds:
                    continue
                sev = (
                    Severity.CRITICAL
                    if (has_fn_url or has_open_sg or has_pub_rds or is_sensitive)
                    else Severity.HIGH
                )
                conf = (
                    Confidence.HIGH
                    if (has_fn_url or has_open_sg or has_pub_rds)
                    else Confidence.MEDIUM
                )
                score = min(
                    100.0,
                    75.0
                    + (15.0 if has_fn_url else 0.0)
                    + (10.0 if (has_open_sg or has_pub_rds) else 0.0),
                )
                chain_desc = " -> ".join(n.label for n in path_nodes[1:])
                pid = _compute_path_id("toxic_combination", raw_path)
                if pid not in seen_ids:
                    seen_ids.add(pid)
                    detected_paths.append(
                        AttackPath(
                            path_id=pid,
                            category="toxic_combination",
                            title=f"Toxic chain: Internet -> {chain_desc}",
                            severity=sev,
                            confidence=conf,
                            risk_score=score,
                            nodes=path_nodes,
                            edges=path_edges,
                            mitre_attack=mitre_tup,
                            remediation_priority=fix_hint,
                        )
                    )

        # Also catch Internet -> Open SG -> Public Running EC2 without S3 target
        for inst in instances:
            if str(inst.attributes.get("state", "running")).lower() == "terminated":
                continue
            if not inst.attributes.get("public_ip"):
                continue
            inst_uid = redact_sensitive_text(inst.uid)
            if inst_uid not in g:
                continue
            for raw_path in nx.all_simple_paths(
                g, source=_INTERNET_NODE_ID, target=inst_uid, cutoff=3
            ):
                path_edges = tuple(
                    edge_lookup[(raw_path[i], raw_path[i + 1])] for i in range(len(raw_path) - 1)
                )
                if not any(e.relation == "EXPOSES_PORT" for e in path_edges):
                    continue
                path_nodes = tuple(node_map[nid] for nid in raw_path)
                imdsv1 = str(inst.attributes.get("http_tokens", "optional")).lower() != "required"
                pid = _compute_path_id("toxic_combination", raw_path)
                if pid not in seen_ids:
                    seen_ids.add(pid)
                    detected_paths.append(
                        AttackPath(
                            path_id=pid,
                            category="toxic_combination",
                            title=(
                                f"Exposed compute: Internet -> {path_nodes[1].label} "
                                f"-> {path_nodes[-1].label}"
                            ),
                            severity=Severity.HIGH if imdsv1 else Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            risk_score=78.0 if imdsv1 else 62.0,
                            nodes=path_nodes,
                            edges=path_edges,
                            mitre_attack=("T1190", "T1078"),
                            remediation_priority=(
                                f"Restrict 0.0.0.0/0 ingress on {path_nodes[1].label} "
                                "and enforce IMDSv2 on the attached instance."
                            ),
                        )
                    )

        # 5. Extract IAM privilege-escalation paths (direct + multi-hop role assumption/PassRole)
        admin_ancestors: set[str] = (
            nx.ancestors(g, _ADMIN_SINK_NODE_ID) if _ADMIN_SINK_NODE_ID in g else set()
        )
        for id_uid, _identity, vectors in privesc_hits:
            id_descendants: set[str] | None = None
            if id_uid in admin_ancestors:
                top_v = max(
                    vectors,
                    key=lambda v: {
                        "CRITICAL": 4,
                        "HIGH": 3,
                        "MEDIUM": 2,
                        "LOW": 1,
                        "INFO": 0,
                    }[v.severity.value],
                )
                for raw_path in nx.all_simple_paths(
                    g, source=id_uid, target=_ADMIN_SINK_NODE_ID, cutoff=4
                ):
                    path_nodes = tuple(node_map[nid] for nid in raw_path)
                    path_edges = tuple(
                        edge_lookup[(raw_path[i], raw_path[i + 1])]
                        for i in range(len(raw_path) - 1)
                    )
                    pid = _compute_path_id("iam_privesc", raw_path)
                    if pid not in seen_ids:
                        seen_ids.add(pid)
                        sev = top_v.severity
                        score = 92.0 if sev == Severity.CRITICAL else 82.0
                        if top_v.confidence == Confidence.MEDIUM:
                            score -= 10.0
                        detected_paths.append(
                            AttackPath(
                                path_id=pid,
                                category="iam_privesc",
                                title=f"IAM PrivEsc: {path_nodes[0].label} -> {top_v.vector_id}",
                                severity=sev,
                                confidence=top_v.confidence,
                                risk_score=score,
                                nodes=path_nodes,
                                edges=path_edges,
                                mitre_attack=top_v.mitre_attack,
                                remediation_priority=(
                                    "Attach an IAM Permissions Boundary and remove "
                                    f"{', '.join(top_v.matched_actions)} from "
                                    f"{path_nodes[0].label}."
                                ),
                            )
                        )

            if buckets:
                id_descendants = nx.descendants(g, id_uid) if id_uid in g else set()
            for bucket in buckets:
                b_uid = redact_sensitive_text(bucket.uid)
                if id_descendants is not None and b_uid in id_descendants:
                    for raw_path in nx.all_simple_paths(g, source=id_uid, target=b_uid, cutoff=4):
                        path_edges = tuple(
                            edge_lookup[(raw_path[i], raw_path[i + 1])]
                            for i in range(len(raw_path) - 1)
                        )
                        if not any(
                            e.relation in {"CAN_PASS_ROLE", "CAN_ASSUME_ROLE"} for e in path_edges
                        ):
                            continue
                        path_nodes = tuple(node_map[nid] for nid in raw_path)
                        pid = _compute_path_id("iam_privesc", raw_path)
                        if pid not in seen_ids:
                            seen_ids.add(pid)
                            detected_paths.append(
                                AttackPath(
                                    path_id=pid,
                                    category="iam_privesc",
                                    title=(
                                        f"IAM Lateral PrivEsc: {path_nodes[0].label} "
                                        f"-> {path_nodes[-2].label} -> {path_nodes[-1].label}"
                                    ),
                                    severity=Severity.HIGH,
                                    confidence=Confidence.HIGH,
                                    risk_score=84.0,
                                    nodes=path_nodes,
                                    edges=path_edges,
                                    mitre_attack=("T1078.004", "T1530"),
                                    remediation_priority=(
                                        f"Restrict iam:PassRole/sts:AssumeRole target ARNs on "
                                        f"{path_nodes[0].label}."
                                    ),
                                )
                            )

        if has_k8s:
            detected_paths.extend(
                extract_cross_layer_paths(
                    g=g,
                    node_map=node_map,
                    edge_lookup=edge_lookup,
                    edge_confidence=edge_confidence,
                    seen_ids=seen_ids,
                )
            )

        detected_paths.sort(key=lambda p: (-p.risk_score, p.path_id))
        return AttackGraphSummary(
            generated_at=datetime.now(UTC),
            node_count=len(node_map),
            edge_count=len(edges_list),
            toxic_combinations_count=sum(
                1
                for p in detected_paths
                if p.category in {"toxic_combination", "cross_layer_k8s_aws"}
            ),
            privesc_paths_count=sum(1 for p in detected_paths if p.category == "iam_privesc"),
            nodes=tuple(node_map.values()),
            edges=tuple(edges_list),
            paths=tuple(detected_paths),
        )
