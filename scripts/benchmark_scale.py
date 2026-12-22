"""Synthetic 10,000+ resource scale benchmark enforcing CloudSentinel CI performance budget."""

from __future__ import annotations

import json
import time
from typing import Any

from cloudsentinel.checks.aws import load_all_aws_checks
from cloudsentinel.checks.kubernetes import load_all_kubernetes_checks
from cloudsentinel.checks.registry import evaluate_checks
from cloudsentinel.core.models import (
    ExposureContext,
    ExposureLevel,
    ProviderType,
    Resource,
    SensitivityLevel,
)
from cloudsentinel.graph import AttackGraphBuilder
from cloudsentinel.scoring import RiskEngine


def generate_synthetic_resources(total_resources: int = 10000) -> list[Resource]:
    """Generate a mixed AWS + Kubernetes fleet of `total_resources` canonical objects."""
    resources: list[Resource] = []
    for i in range(total_resources):
        bucket_kind = i % 5
        if bucket_kind == 0:
            is_vuln = (i % 10) == 0
            resources.append(
                Resource(
                    uid=f"aws:123456789012:us-east-1:s3:scale-bucket-{i}",
                    provider=ProviderType.AWS,
                    account_id="123456789012",
                    region="us-east-1",
                    service="s3",
                    resource_type="aws_s3_bucket",
                    native_id=f"scale-bucket-{i}",
                    name=f"scale-bucket-{i}",
                    attributes={
                        "bucket_name": f"scale-bucket-{i}",
                        "public_acl": is_vuln,
                        "policy_evaluated": True,
                        "bucket_pab_evaluated": True,
                        "bucket_public_access_block": None
                        if is_vuln
                        else {
                            "BlockPublicAcls": True,
                            "IgnorePublicAcls": True,
                            "BlockPublicPolicy": True,
                            "RestrictPublicBuckets": True,
                        },
                        "encryption_evaluated": True,
                        "encryption_algorithm": None if is_vuln else "AES256",
                        "versioning_evaluated": True,
                        "versioning_status": "Disabled" if is_vuln else "Enabled",
                        "logging_evaluated": True,
                        "logging_enabled": not is_vuln,
                        "enforces_tls": not is_vuln,
                    },
                    context=ExposureContext(
                        exposure=(
                            ExposureLevel.PUBLIC_INTERNET if is_vuln else ExposureLevel.ISOLATED
                        ),
                        internet_reachable=is_vuln,
                        data_sensitivity=SensitivityLevel.CONFIDENTIAL,
                    ),
                )
            )
        elif bucket_kind == 1:
            is_vuln = (i % 15) == 1
            resources.append(
                Resource(
                    uid=f"aws:123456789012:us-east-1:ec2:sg-scale-{i}",
                    provider=ProviderType.AWS,
                    account_id="123456789012",
                    region="us-east-1",
                    service="ec2",
                    resource_type="aws_security_group",
                    native_id=f"sg-scale-{i}",
                    name=f"sg-scale-{i}",
                    attributes={
                        "group_id": f"sg-scale-{i}",
                        "ip_permissions": (
                            [
                                {
                                    "IpProtocol": "tcp",
                                    "FromPort": 22,
                                    "ToPort": 22,
                                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                                }
                            ]
                            if is_vuln
                            else [
                                {
                                    "IpProtocol": "tcp",
                                    "FromPort": 443,
                                    "ToPort": 443,
                                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                                }
                            ]
                        ),
                        "attached_enis": ["eni-1"] if is_vuln else [],
                        "attached_public_instance": is_vuln,
                    },
                )
            )
        elif bucket_kind == 2:
            is_vuln = (i % 15) == 2
            resources.append(
                Resource(
                    uid=f"aws:123456789012:us-east-1:ebs:vol-scale-{i}",
                    provider=ProviderType.AWS,
                    account_id="123456789012",
                    region="us-east-1",
                    service="ebs",
                    resource_type="aws_ebs_volume",
                    native_id=f"vol-scale-{i}",
                    name=f"vol-scale-{i}",
                    attributes={
                        "encrypted": not is_vuln,
                        "attachments": [{"InstanceId": f"i-{i}"}] if is_vuln else [],
                    },
                )
            )
        elif bucket_kind == 3:
            resources.append(
                Resource(
                    uid=f"aws:123456789012:us-east-1:ec2:i-scale-{i}",
                    provider=ProviderType.AWS,
                    account_id="123456789012",
                    region="us-east-1",
                    service="ec2",
                    resource_type="aws_ec2_instance",
                    native_id=f"i-scale-{i}",
                    name=f"i-scale-{i}",
                    attributes={
                        "state": "running",
                        "http_endpoint": "enabled",
                        "http_tokens": "optional" if (i % 20) == 3 else "required",
                        "security_group_ids": [],
                    },
                )
            )
        else:
            is_vuln = (i % 25) == 4
            resources.append(
                Resource(
                    uid=f"k8s:scale-cluster:prod:k8s-workload:Deployment/app-{i}",
                    provider=ProviderType.KUBERNETES,
                    account_id="scale-cluster",
                    region="prod",
                    service="k8s-workload",
                    resource_type="k8s_deployment",
                    native_id=f"Deployment/app-{i}",
                    name=f"prod/Deployment/app-{i}",
                    attributes={
                        "kind": "Deployment",
                        "name": f"app-{i}",
                        "namespace": "prod",
                        "pod_run_as_non_root": not is_vuln,
                        "pod_run_as_user": 0 if is_vuln else 10001,
                        "host_network": False,
                        "host_pid": False,
                        "host_ipc": False,
                        "host_paths": [],
                        "automount_service_account_token": is_vuln,
                        "service_account_name": "default",
                        "containers": [
                            {
                                "name": "app",
                                "image": "ghcr.io/acme/app:1.0.0",
                                "is_init": False,
                                "privileged": is_vuln,
                                "allow_privilege_escalation": is_vuln,
                                "run_as_non_root": not is_vuln,
                                "run_as_user": 0 if is_vuln else 10001,
                                "read_only_root_filesystem": not is_vuln,
                                "capabilities_add": [],
                                "capabilities_drop": [] if is_vuln else ["ALL"],
                                "has_cpu_limit": True,
                                "has_memory_limit": True,
                            }
                        ],
                    },
                )
            )
    return resources


def run_scale_benchmark(total_resources: int = 10000) -> dict[str, Any]:
    """Benchmark check evaluation, scoring, and graph build on 10,000+ resources."""
    resources = generate_synthetic_resources(total_resources)
    all_checks = (*load_all_aws_checks(), *load_all_kubernetes_checks())
    engine = RiskEngine()

    t0 = time.perf_counter()
    raw_findings = evaluate_checks(resources, all_checks)
    t_eval = time.perf_counter() - t0

    t1 = time.perf_counter()
    scored = engine.score_findings(raw_findings, resources)
    posture = engine.score_posture(scored, resources=resources)
    t_score = time.perf_counter() - t1

    t2 = time.perf_counter()
    graph = AttackGraphBuilder().build(resources=resources, findings=scored)
    t_graph = time.perf_counter() - t2

    total_elapsed = max(0.001, t_eval + t_score + t_graph)
    return {
        "total_resources": len(resources),
        "findings": len(scored),
        "score": posture.overall,
        "coverage_pct": posture.coverage_pct,
        "eval_seconds": round(t_eval, 3),
        "score_seconds": round(t_score, 3),
        "graph_seconds": round(t_graph, 3),
        "total_seconds": round(total_elapsed, 3),
        "resources_per_second": round(len(resources) / total_elapsed, 1),
        "graph_nodes": graph.node_count,
        "graph_edges": graph.edge_count,
    }


if __name__ == "__main__":
    print(json.dumps(run_scale_benchmark(), indent=2))
