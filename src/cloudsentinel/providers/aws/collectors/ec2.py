"""Read-only AWS EC2 Security Group collector with attachment and public IP context."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from botocore.exceptions import ClientError

from cloudsentinel.core.config import ScanScope
from cloudsentinel.core.models import (
    CollectionResult,
    EvaluationIssue,
    ExposureContext,
    ExposureLevel,
    ProviderType,
    Resource,
)
from cloudsentinel.providers.aws.session import AWSSessionManager, classify_client_error


def _ec2_tags_to_dict(tags: list[dict[str, Any]] | None) -> dict[str, str]:
    if not tags:
        return {}
    return {str(t["Key"]): str(t["Value"]) for t in tags if "Key" in t and "Value" in t}


class EC2Collector:
    """Collects EC2 Security Groups and correlates ENI/instance public reachability."""

    provider = ProviderType.AWS
    service = "ec2"

    def __init__(self, session_manager: AWSSessionManager) -> None:
        self._sm = session_manager

    def required_permissions(self) -> tuple[str, ...]:
        return (
            "ec2:DescribeSecurityGroups",
            "ec2:DescribeNetworkInterfaces",
            "ec2:DescribeInstances",
        )

    def collect(self, scope: ScanScope) -> CollectionResult:
        issues: list[EvaluationIssue] = []
        resources: list[Resource] = []
        account_id = self._sm.get_account_id()

        for region in scope.regions:
            ec2 = self._sm.client("ec2", region_name=region)
            attachments, attachments_evaluated = self._collect_sg_attachments(
                ec2, region, scope, issues
            )

            sgs: list[dict[str, Any]] = []
            try:
                paginator = ec2.get_paginator("describe_security_groups")
                for page in paginator.paginate():
                    self._sm.rate_limiter.acquire()
                    sgs.extend(page.get("SecurityGroups", []))
            except ClientError as exc:
                reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
                issues.append(
                    EvaluationIssue(
                        collector="aws.ec2",
                        reason=reason,
                        message=f"ec2:DescribeSecurityGroups({region}): {msg}",
                        raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                    )
                )
                continue

            for sg in sgs:
                sg_id = str(sg["GroupId"])
                sg_name = str(sg.get("GroupName", sg_id))
                uid = Resource.make_uid(
                    provider=ProviderType.AWS,
                    account_id=account_id,
                    region=region,
                    service="ec2",
                    native_id=sg_id,
                )
                att = attachments.get(sg_id, {"targets": [], "public_ips": []})
                attached_targets = tuple(att["targets"])
                public_ips = tuple(att["public_ips"])

                if public_ips:
                    exposure = ExposureLevel.PUBLIC_INTERNET
                    reachable: bool | None = True
                elif attached_targets:
                    exposure = ExposureLevel.VPC_INTERNAL
                    reachable = False
                else:
                    exposure = ExposureLevel.UNKNOWN
                    reachable = None

                resources.append(
                    Resource(
                        uid=uid,
                        provider=ProviderType.AWS,
                        account_id=account_id,
                        region=region,
                        service="ec2",
                        resource_type="aws_security_group",
                        native_id=sg_id,
                        name=sg_name,
                        tags=_ec2_tags_to_dict(sg.get("Tags")),
                        attributes={
                            "group_id": sg_id,
                            "group_name": sg_name,
                            "vpc_id": str(sg.get("VpcId", "")),
                            "description": str(sg.get("Description", "")),
                            "ip_permissions": list(sg.get("IpPermissions", [])),
                            "attached_resources": list(attached_targets),
                            "attached_public_ips": list(public_ips),
                            "attachments_evaluated": attachments_evaluated,
                        },
                        context=ExposureContext(
                            exposure=exposure,
                            internet_reachable=reachable,
                            attached_to=attached_targets,
                        ),
                    )
                )

        return CollectionResult(
            resources=tuple(resources),
            evaluation_issues=tuple(issues),
        )

    def _collect_sg_attachments(
        self,
        ec2: Any,
        region: str,
        scope: ScanScope,
        issues: list[EvaluationIssue],
    ) -> tuple[dict[str, dict[str, list[str]]], bool]:
        mapping: dict[str, dict[str, list[str]]] = defaultdict(
            lambda: {"targets": [], "public_ips": []}
        )
        evaluated = True

        try:
            paginator = ec2.get_paginator("describe_network_interfaces")
            for page in paginator.paginate():
                self._sm.rate_limiter.acquire()
                for eni in page.get("NetworkInterfaces", []):
                    eni_id = str(eni.get("NetworkInterfaceId", ""))
                    pub_ip = eni.get("Association", {}).get("PublicIp")
                    for grp in eni.get("Groups", []):
                        gid = str(grp.get("GroupId", ""))
                        if gid and eni_id:
                            mapping[gid]["targets"].append(eni_id)
                            if pub_ip:
                                mapping[gid]["public_ips"].append(str(pub_ip))
        except ClientError as exc:
            evaluated = False
            reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
            issues.append(
                EvaluationIssue(
                    collector="aws.ec2",
                    reason=reason,
                    message=f"ec2:DescribeNetworkInterfaces({region}): {msg}",
                    raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                )
            )

        try:
            paginator = ec2.get_paginator("describe_instances")
            for page in paginator.paginate():
                self._sm.rate_limiter.acquire()
                for resv in page.get("Reservations", []):
                    for inst in resv.get("Instances", []):
                        state = inst.get("State", {}).get("Name", "")
                        if state == "terminated":
                            continue
                        inst_id = str(inst.get("InstanceId", ""))
                        pub_ip = inst.get("PublicIpAddress")
                        for grp in inst.get("SecurityGroups", []):
                            gid = str(grp.get("GroupId", ""))
                            if gid and inst_id:
                                mapping[gid]["targets"].append(inst_id)
                                if pub_ip and str(pub_ip) not in mapping[gid]["public_ips"]:
                                    mapping[gid]["public_ips"].append(str(pub_ip))
        except ClientError as exc:
            evaluated = False
            reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
            issues.append(
                EvaluationIssue(
                    collector="aws.ec2",
                    reason=reason,
                    message=f"ec2:DescribeInstances({region}): {msg}",
                    raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                )
            )

        return mapping, evaluated
