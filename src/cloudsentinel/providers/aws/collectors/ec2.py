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
            "ec2:DescribeVpcs",
            "ec2:DescribeFlowLogs",
            "ec2:DescribeNetworkAcls",
        )

    def collect(self, scope: ScanScope) -> CollectionResult:
        issues: list[EvaluationIssue] = []
        resources: list[Resource] = []
        account_id = self._sm.get_account_id()

        for region in scope.regions:
            ec2 = self._sm.client("ec2", region_name=region)
            attachments, instance_dicts, enis_by_vpc, attachments_evaluated = (
                self._collect_network_context(ec2, region, scope, issues)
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

            resources.extend(self._build_instance_resources(account_id, region, instance_dicts))
            resources.extend(
                self._collect_vpc_resources(ec2, account_id, region, enis_by_vpc, scope, issues)
            )
            resources.extend(
                self._collect_network_acl_resources(ec2, account_id, region, scope, issues)
            )

        return CollectionResult(
            resources=tuple(resources),
            evaluation_issues=tuple(issues),
        )

    def _build_instance_resources(
        self,
        account_id: str,
        region: str,
        instances: list[dict[str, Any]],
    ) -> list[Resource]:
        built: list[Resource] = []
        for inst in instances:
            inst_id = str(inst.get("InstanceId", ""))
            if not inst_id:
                continue
            tags = _ec2_tags_to_dict(inst.get("Tags"))
            name = tags.get("Name", inst_id)
            state = str(inst.get("State", {}).get("Name", "unknown"))
            pub_ip = inst.get("PublicIpAddress")
            meta_opts = inst.get("MetadataOptions") or {}
            http_tokens = str(meta_opts.get("HttpTokens", "optional"))
            http_endpoint = str(meta_opts.get("HttpEndpoint", "enabled"))
            profile_arn = str((inst.get("IamInstanceProfile") or {}).get("Arn", ""))
            sg_ids = [
                str(g.get("GroupId", ""))
                for g in inst.get("SecurityGroups", [])
                if isinstance(g, dict) and g.get("GroupId")
            ]
            uid = Resource.make_uid(
                provider=ProviderType.AWS,
                account_id=account_id,
                region=region,
                service="ec2",
                native_id=inst_id,
            )
            built.append(
                Resource(
                    uid=uid,
                    provider=ProviderType.AWS,
                    account_id=account_id,
                    region=region,
                    service="ec2",
                    resource_type="aws_ec2_instance",
                    native_id=inst_id,
                    name=name,
                    tags=tags,
                    attributes={
                        "instance_id": inst_id,
                        "state": state,
                        "public_ip": str(pub_ip) if pub_ip else None,
                        "vpc_id": str(inst.get("VpcId", "")),
                        "http_tokens": http_tokens,
                        "http_endpoint": http_endpoint,
                        "iam_instance_profile_arn": profile_arn or None,
                        "security_group_ids": sg_ids,
                    },
                    context=ExposureContext(
                        exposure=(
                            ExposureLevel.PUBLIC_INTERNET if pub_ip else ExposureLevel.VPC_INTERNAL
                        ),
                        internet_reachable=bool(pub_ip),
                    ),
                )
            )
        return built

    def _collect_vpc_resources(
        self,
        ec2: Any,
        account_id: str,
        region: str,
        enis_by_vpc: dict[str, int],
        scope: ScanScope,
        issues: list[EvaluationIssue],
    ) -> list[Resource]:
        vpcs: list[dict[str, Any]] = []
        try:
            paginator = ec2.get_paginator("describe_vpcs")
            for page in paginator.paginate():
                self._sm.rate_limiter.acquire()
                items = page.get("Vpcs", []) if isinstance(page, dict) else []
                if isinstance(items, list):
                    vpcs.extend(v for v in items if isinstance(v, dict))
        except ClientError as exc:
            reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
            issues.append(
                EvaluationIssue(
                    collector="aws.ec2",
                    reason=reason,
                    message=f"ec2:DescribeVpcs({region}): {msg}",
                    raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                )
            )
            return []

        active_flow_vpc_ids: set[str] = set()
        flow_logs_evaluated = True
        try:
            paginator = ec2.get_paginator("describe_flow_logs")
            for page in paginator.paginate():
                self._sm.rate_limiter.acquire()
                logs = page.get("FlowLogs", []) if isinstance(page, dict) else []
                for fl in logs if isinstance(logs, list) else []:
                    if not isinstance(fl, dict):
                        continue
                    rid = str(fl.get("ResourceId", ""))
                    status = str(fl.get("FlowLogStatus", "ACTIVE")).upper()
                    if rid.startswith("vpc-") and status == "ACTIVE":
                        active_flow_vpc_ids.add(rid)
        except ClientError as exc:
            flow_logs_evaluated = False
            reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
            issues.append(
                EvaluationIssue(
                    collector="aws.ec2",
                    reason=reason,
                    message=f"ec2:DescribeFlowLogs({region}): {msg}",
                    raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                )
            )

        built: list[Resource] = []
        for vpc in vpcs:
            vpc_id = str(vpc.get("VpcId", ""))
            if not vpc_id:
                continue
            tags = _ec2_tags_to_dict(vpc.get("Tags"))
            name = tags.get("Name", vpc_id)
            uid = Resource.make_uid(
                provider=ProviderType.AWS,
                account_id=account_id,
                region=region,
                service="ec2",
                native_id=vpc_id,
            )
            flow_enabled = vpc_id in active_flow_vpc_ids if flow_logs_evaluated else None
            built.append(
                Resource(
                    uid=uid,
                    provider=ProviderType.AWS,
                    account_id=account_id,
                    region=region,
                    service="ec2",
                    resource_type="aws_vpc",
                    native_id=vpc_id,
                    name=name,
                    tags=tags,
                    attributes={
                        "vpc_id": vpc_id,
                        "is_default": bool(vpc.get("IsDefault", False)),
                        "cidr_block": str(vpc.get("CidrBlock", "")),
                        "flow_logs_enabled": flow_enabled,
                        "flow_logs_evaluated": flow_logs_evaluated,
                        "attached_enis": enis_by_vpc.get(vpc_id, 0),
                    },
                    context=ExposureContext(
                        exposure=ExposureLevel.VPC_INTERNAL,
                        internet_reachable=False,
                    ),
                )
            )
        return built

    def _collect_network_acl_resources(
        self,
        ec2: Any,
        account_id: str,
        region: str,
        scope: ScanScope,
        issues: list[EvaluationIssue],
    ) -> list[Resource]:
        built: list[Resource] = []
        try:
            paginator = ec2.get_paginator("describe_network_acls")
            for page in paginator.paginate():
                self._sm.rate_limiter.acquire()
                for acl in page.get("NetworkAcls", []):
                    acl_id = str(acl.get("NetworkAclId", ""))
                    if not acl_id:
                        continue
                    tags = _ec2_tags_to_dict(acl.get("Tags"))
                    name = tags.get("Name", acl_id)
                    uid = Resource.make_uid(
                        provider=ProviderType.AWS,
                        account_id=account_id,
                        region=region,
                        service="ec2",
                        native_id=acl_id,
                    )
                    entries = list(acl.get("Entries", []))
                    sub_assocs = [
                        str(a.get("SubnetId", ""))
                        for a in acl.get("Associations", [])
                        if isinstance(a, dict) and a.get("SubnetId")
                    ]
                    built.append(
                        Resource(
                            uid=uid,
                            provider=ProviderType.AWS,
                            account_id=account_id,
                            region=region,
                            service="ec2",
                            resource_type="aws_network_acl",
                            native_id=acl_id,
                            name=name,
                            tags=tags,
                            attributes={
                                "network_acl_id": acl_id,
                                "vpc_id": str(acl.get("VpcId", "")),
                                "is_default": bool(acl.get("IsDefault", False)),
                                "entries": entries,
                                "subnet_associations": sub_assocs,
                            },
                            context=ExposureContext(
                                exposure=ExposureLevel.VPC_INTERNAL,
                                attached_to=tuple(sub_assocs),
                            ),
                        )
                    )
        except ClientError as exc:
            reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
            issues.append(
                EvaluationIssue(
                    collector="aws.ec2",
                    reason=reason,
                    message=f"ec2:DescribeNetworkAcls({region}): {msg}",
                    raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                )
            )
        return built

    def _collect_network_context(
        self,
        ec2: Any,
        region: str,
        scope: ScanScope,
        issues: list[EvaluationIssue],
    ) -> tuple[
        dict[str, dict[str, list[str]]],
        list[dict[str, Any]],
        dict[str, int],
        bool,
    ]:
        mapping: dict[str, dict[str, list[str]]] = defaultdict(
            lambda: {"targets": [], "public_ips": []}
        )
        instances: list[dict[str, Any]] = []
        enis_by_vpc: dict[str, int] = defaultdict(int)
        evaluated = True

        try:
            paginator = ec2.get_paginator("describe_network_interfaces")
            for page in paginator.paginate():
                self._sm.rate_limiter.acquire()
                for eni in page.get("NetworkInterfaces", []):
                    eni_id = str(eni.get("NetworkInterfaceId", ""))
                    vpc_id = str(eni.get("VpcId", ""))
                    if vpc_id:
                        enis_by_vpc[vpc_id] += 1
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
                        instances.append(inst)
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

        return mapping, instances, dict(enis_by_vpc), evaluated
