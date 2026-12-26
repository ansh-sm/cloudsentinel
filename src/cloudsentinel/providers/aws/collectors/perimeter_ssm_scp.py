"""Read-only metadata-only AWS collectors for API Gateway, WAFv2, Route 53, SSM, and SCPs."""

from __future__ import annotations

import json
import re
from typing import Any

from botocore.exceptions import ClientError

from cloudsentinel.core.config import ScanScope
from cloudsentinel.core.models import (
    CollectionResult,
    EvaluationIssue,
    EvaluationReason,
    ExposureContext,
    ExposureLevel,
    ProviderType,
    Resource,
)
from cloudsentinel.providers.aws.session import AWSSessionManager, classify_client_error

_SECRET_PARAM_RE = re.compile(
    r"(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|"
    r"auth[_-]?key|db[_-]?pass|jwt[_-]?secret|signing[_-]?key)",
    re.IGNORECASE,
)

_DANGLING_SUFFIXES = (
    ".herokuapp.com",
    ".azurewebsites.net",
    ".github.io",
    ".cloudfront.net",
    ".elb.amazonaws.com",
)


def _str_tags(raw: Any) -> dict[str, str]:
    if isinstance(raw, dict):
        return {str(k): str(v) for k, v in raw.items()}
    if isinstance(raw, list):
        out: dict[str, str] = {}
        for item in raw:
            if isinstance(item, dict) and "Key" in item:
                out[str(item["Key"])] = str(item.get("Value", ""))
        return out
    return {}


class APIGatewayCollector:
    """Collects API Gateway v1 REST stages metadata (no payload/data-plane reads)."""

    provider = ProviderType.AWS
    service = "apigateway"

    def __init__(self, session_manager: AWSSessionManager) -> None:
        self._sm = session_manager

    def required_permissions(self) -> tuple[str, ...]:
        return ("apigateway:GET",)

    def collect(self, scope: ScanScope) -> CollectionResult:
        issues: list[EvaluationIssue] = []
        resources: list[Resource] = []
        account_id = self._sm.get_account_id()

        for region in scope.regions:
            apigw = self._sm.client("apigateway", region_name=region)
            apis: list[dict[str, Any]] = []
            try:
                paginator = apigw.get_paginator("get_rest_apis")
                for page in paginator.paginate():
                    apis.extend(a for a in (page.get("items") or []) if isinstance(a, dict))
            except ClientError as exc:
                reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
                issues.append(
                    EvaluationIssue(
                        collector="aws.apigateway",
                        reason=reason,
                        message=f"apigateway:GetRestApis({region}): {msg}",
                        raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                    )
                )
                continue

            for api in apis:
                api_id = str(api.get("id") or "")
                if not api_id:
                    continue
                api_name = str(api.get("name") or api_id)
                ep_types = [
                    str(t).upper()
                    for t in ((api.get("endpointConfiguration") or {}).get("types") or [])
                ]
                is_public = "PRIVATE" not in ep_types
                try:
                    stages_resp = self._sm.call(apigw.get_stages, restApiId=api_id)
                    stages = stages_resp.get("item") or []
                except ClientError as exc:
                    reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
                    uid = Resource.make_uid(
                        provider=ProviderType.AWS,
                        account_id=account_id,
                        region=region,
                        service="apigateway",
                        native_id=api_id,
                    )
                    issues.append(
                        EvaluationIssue(
                            collector="aws.apigateway",
                            reason=reason,
                            message=f"apigateway:GetStages({api_id}): {msg}",
                            resource_uid=uid,
                            raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                        )
                    )
                    continue

                for st in stages:
                    if not isinstance(st, dict):
                        continue
                    sname = str(st.get("stageName") or "prod")
                    native_id = f"{api_id}/{sname}"
                    stage_arn = f"arn:aws:apigateway:{region}::/restapis/{api_id}/stages/{sname}"
                    waf_acl_arn = str(st.get("webAclArn") or "")
                    access_log_dest = str(
                        (st.get("accessLogSettings") or {}).get("destinationArn") or ""
                    )
                    tags = _str_tags(st.get("tags") or api.get("tags"))
                    uid = Resource.make_uid(
                        provider=ProviderType.AWS,
                        account_id=account_id,
                        region=region,
                        service="apigateway",
                        native_id=native_id,
                    )
                    resources.append(
                        Resource(
                            uid=uid,
                            provider=ProviderType.AWS,
                            account_id=account_id,
                            region=region,
                            service="apigateway",
                            resource_type="aws_api_gateway_stage",
                            native_id=native_id,
                            name=f"{api_name}/{sname}",
                            tags=tags,
                            attributes={
                                "api_id": api_id,
                                "api_name": api_name,
                                "stage_name": sname,
                                "stage_arn": stage_arn,
                                "endpoint_types": ep_types or ["EDGE"],
                                "is_public": is_public,
                                "waf_acl_arn": waf_acl_arn,
                                "has_waf": bool(waf_acl_arn),
                                "access_logging_enabled": bool(access_log_dest),
                                "tracing_enabled": bool(st.get("tracingEnabled", False)),
                                "tags": tags,
                            },
                            context=ExposureContext(
                                exposure=(
                                    ExposureLevel.PUBLIC_INTERNET
                                    if is_public
                                    else ExposureLevel.VPC_INTERNAL
                                ),
                                internet_reachable=is_public,
                            ),
                        )
                    )

        return CollectionResult(resources=tuple(resources), evaluation_issues=tuple(issues))


class WAFv2Collector:
    """Collects regional AWS WAFv2 WebACL configuration and resource associations."""

    provider = ProviderType.AWS
    service = "wafv2"

    def __init__(self, session_manager: AWSSessionManager) -> None:
        self._sm = session_manager

    def required_permissions(self) -> tuple[str, ...]:
        return (
            "wafv2:ListWebACLs",
            "wafv2:GetWebACL",
            "wafv2:ListResourcesForWebACL",
        )

    def collect(self, scope: ScanScope) -> CollectionResult:
        issues: list[EvaluationIssue] = []
        resources: list[Resource] = []
        account_id = self._sm.get_account_id()

        for region in scope.regions:
            waf = self._sm.client("wafv2", region_name=region)
            summaries: list[dict[str, Any]] = []
            try:
                marker: str | None = None
                while True:
                    kwargs: dict[str, Any] = {"Scope": "REGIONAL", "Limit": 100}
                    if marker:
                        kwargs["NextMarker"] = marker
                    resp = self._sm.call(waf.list_web_acls, **kwargs)
                    summaries.extend(w for w in (resp.get("WebACLs") or []) if isinstance(w, dict))
                    next_marker = resp.get("NextMarker")
                    if isinstance(next_marker, str) and next_marker:
                        marker = next_marker
                    else:
                        break
            except ClientError as exc:
                reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
                issues.append(
                    EvaluationIssue(
                        collector="aws.wafv2",
                        reason=reason,
                        message=f"wafv2:ListWebACLs({region}): {msg}",
                        raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                    )
                )
                continue

            for summary in summaries:
                acl_name = str(summary.get("Name") or "")
                acl_id = str(summary.get("Id") or "")
                acl_arn = str(summary.get("ARN") or "")
                if not acl_name or not acl_id:
                    continue
                uid = Resource.make_uid(
                    provider=ProviderType.AWS,
                    account_id=account_id,
                    region=region,
                    service="wafv2",
                    native_id=acl_id,
                )
                rules_count = 0
                try:
                    detail = self._sm.call(
                        waf.get_web_acl, Name=acl_name, Scope="REGIONAL", Id=acl_id
                    )
                    acl_obj = detail.get("WebACL") or {}
                    rules_count = len(acl_obj.get("Rules") or [])
                    acl_arn = str(acl_obj.get("ARN") or acl_arn)
                except ClientError as exc:
                    reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
                    issues.append(
                        EvaluationIssue(
                            collector="aws.wafv2",
                            reason=reason,
                            message=f"wafv2:GetWebACL({acl_name}): {msg}",
                            resource_uid=uid,
                            raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                        )
                    )
                    continue

                assoc_arns: list[str] = []
                for rtype in ("APPLICATION_LOAD_BALANCER", "API_GATEWAY"):
                    try:
                        aresp = self._sm.call(
                            waf.list_resources_for_web_acl,
                            WebACLArn=acl_arn,
                            ResourceType=rtype,
                        )
                        assoc_arns.extend(str(a) for a in (aresp.get("ResourceArns") or []) if a)
                    except ClientError as exc:
                        reason, msg = classify_client_error(
                            exc, use_localstack=scope.use_localstack
                        )
                        issues.append(
                            EvaluationIssue(
                                collector="aws.wafv2",
                                reason=reason,
                                message=f"wafv2:ListResourcesForWebACL({acl_name}, {rtype}): {msg}",
                                resource_uid=uid,
                                raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                            )
                        )

                resources.append(
                    Resource(
                        uid=uid,
                        provider=ProviderType.AWS,
                        account_id=account_id,
                        region=region,
                        service="wafv2",
                        resource_type="aws_wafv2_web_acl",
                        native_id=acl_id,
                        name=acl_name,
                        attributes={
                            "web_acl_id": acl_id,
                            "web_acl_name": acl_name,
                            "web_acl_arn": acl_arn,
                            "scope": "REGIONAL",
                            "rules_count": rules_count,
                            "associated_resource_arns": assoc_arns,
                            "has_associations": len(assoc_arns) > 0,
                        },
                        context=ExposureContext(exposure=ExposureLevel.VPC_INTERNAL),
                    )
                )

        return CollectionResult(resources=tuple(resources), evaluation_issues=tuple(issues))


class Route53Collector:
    """Collects Route 53 hosted zones and DNS records metadata (no query logs)."""

    provider = ProviderType.AWS
    service = "route53"

    def __init__(self, session_manager: AWSSessionManager) -> None:
        self._sm = session_manager

    def required_permissions(self) -> tuple[str, ...]:
        return ("route53:ListHostedZones", "route53:ListResourceRecordSets")

    def collect(self, scope: ScanScope) -> CollectionResult:
        issues: list[EvaluationIssue] = []
        resources: list[Resource] = []
        account_id = self._sm.get_account_id()
        region = scope.regions[0] if scope.regions else "us-east-1"

        r53 = self._sm.client("route53", region_name=region)
        zones: list[dict[str, Any]] = []
        try:
            paginator = r53.get_paginator("list_hosted_zones")
            for page in paginator.paginate():
                zones.extend(z for z in (page.get("HostedZones") or []) if isinstance(z, dict))
        except ClientError as exc:
            reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
            issues.append(
                EvaluationIssue(
                    collector="aws.route53",
                    reason=reason,
                    message=f"route53:ListHostedZones: {msg}",
                    raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                )
            )
            return CollectionResult(resources=tuple(resources), evaluation_issues=tuple(issues))

        for zone in zones:
            raw_zid = str(zone.get("Id") or "")
            zid = raw_zid.split("/")[-1]
            zname = str(zone.get("Name") or zid).rstrip(".")
            is_priv = bool((zone.get("Config") or {}).get("PrivateZone", False))
            if not zid:
                continue
            try:
                rec_pag = r53.get_paginator("list_resource_record_sets")
                for page in rec_pag.paginate(HostedZoneId=zid):
                    for rec in page.get("ResourceRecordSets") or []:
                        if not isinstance(rec, dict):
                            continue
                        rtype = str(rec.get("Type") or "").upper()
                        if rtype not in {"CNAME", "A", "AAAA"}:
                            continue
                        rname = str(rec.get("Name") or "").rstrip(".")
                        targets = [
                            str(rr.get("Value") or "").rstrip(".")
                            for rr in (rec.get("ResourceRecords") or [])
                            if isinstance(rr, dict) and rr.get("Value")
                        ]
                        alias_dns = str((rec.get("AliasTarget") or {}).get("DNSName") or "").rstrip(
                            "."
                        )
                        if alias_dns:
                            targets.append(alias_dns)

                        potential_dangling = (
                            not is_priv
                            and rtype == "CNAME"
                            and any(
                                (
                                    "s3-website" in t.lower()
                                    or t.lower().endswith(_DANGLING_SUFFIXES)
                                )
                                for t in targets
                            )
                        )
                        native_id = f"{zid}/{rname}/{rtype}"
                        uid = Resource.make_uid(
                            provider=ProviderType.AWS,
                            account_id=account_id,
                            region="global",
                            service="route53",
                            native_id=native_id,
                        )
                        resources.append(
                            Resource(
                                uid=uid,
                                provider=ProviderType.AWS,
                                account_id=account_id,
                                region="global",
                                service="route53",
                                resource_type="aws_route53_record",
                                native_id=native_id,
                                name=rname,
                                attributes={
                                    "zone_id": zid,
                                    "zone_name": zname,
                                    "record_name": rname,
                                    "record_type": rtype,
                                    "is_private_zone": is_priv,
                                    "targets": targets,
                                    "alias_dns_name": alias_dns,
                                    "potential_dangling_target": potential_dangling,
                                },
                                context=ExposureContext(
                                    exposure=(
                                        ExposureLevel.VPC_INTERNAL
                                        if is_priv
                                        else ExposureLevel.PUBLIC_INTERNET
                                    ),
                                    internet_reachable=not is_priv,
                                ),
                            )
                        )
            except ClientError as exc:
                reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
                issues.append(
                    EvaluationIssue(
                        collector="aws.route53",
                        reason=reason,
                        message=f"route53:ListResourceRecordSets({zid}): {msg}",
                        resource_uid=Resource.make_uid(
                            provider=ProviderType.AWS,
                            account_id=account_id,
                            region="global",
                            service="route53",
                            native_id=zid,
                        ),
                        raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                    )
                )

        return CollectionResult(resources=tuple(resources), evaluation_issues=tuple(issues))


class SSMCollector:
    """Strictly metadata-only SSM Parameter Store collector (never calls GetParameter)."""

    provider = ProviderType.AWS
    service = "ssm"

    def __init__(self, session_manager: AWSSessionManager) -> None:
        self._sm = session_manager

    def required_permissions(self) -> tuple[str, ...]:
        return ("ssm:DescribeParameters",)

    def collect(self, scope: ScanScope) -> CollectionResult:
        issues: list[EvaluationIssue] = []
        resources: list[Resource] = []
        account_id = self._sm.get_account_id()

        for region in scope.regions:
            ssm = self._sm.client("ssm", region_name=region)
            try:
                paginator = ssm.get_paginator("describe_parameters")
                for page in paginator.paginate():
                    for param in page.get("Parameters") or []:
                        if not isinstance(param, dict):
                            continue
                        pname = str(param.get("Name") or "")
                        ptype = str(param.get("Type") or "String")
                        if not pname:
                            continue
                        is_secret_named = bool(_SECRET_PARAM_RE.search(pname))
                        plaintext_secret = is_secret_named and ptype != "SecureString"
                        uid = Resource.make_uid(
                            provider=ProviderType.AWS,
                            account_id=account_id,
                            region=region,
                            service="ssm",
                            native_id=pname,
                        )
                        resources.append(
                            Resource(
                                uid=uid,
                                provider=ProviderType.AWS,
                                account_id=account_id,
                                region=region,
                                service="ssm",
                                resource_type="aws_ssm_parameter",
                                native_id=pname,
                                name=pname,
                                attributes={
                                    "parameter_name": pname,
                                    "parameter_type": ptype,
                                    "key_id": str(param.get("KeyId") or ""),
                                    "is_secret_named": is_secret_named,
                                    "plaintext_secret_string": plaintext_secret,
                                },
                                context=ExposureContext(exposure=ExposureLevel.VPC_INTERNAL),
                            )
                        )
            except ClientError as exc:
                reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
                issues.append(
                    EvaluationIssue(
                        collector="aws.ssm",
                        reason=reason,
                        message=f"ssm:DescribeParameters({region}): {msg}",
                        raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                    )
                )

        return CollectionResult(resources=tuple(resources), evaluation_issues=tuple(issues))


class OrganizationsSCPCollector:
    """Honest, fail-loud AWS Organizations Service Control Policy (SCP) collector."""

    provider = ProviderType.AWS
    service = "organizations"

    def __init__(self, session_manager: AWSSessionManager) -> None:
        self._sm = session_manager

    def required_permissions(self) -> tuple[str, ...]:
        return (
            "organizations:ListPolicies",
            "organizations:DescribePolicy",
            "organizations:ListTargetsForPolicy",
        )

    def collect(self, scope: ScanScope) -> CollectionResult:
        issues: list[EvaluationIssue] = []
        resources: list[Resource] = []
        account_id = self._sm.get_account_id()
        region = scope.regions[0] if scope.regions else "us-east-1"

        org = self._sm.client("organizations", region_name=region)
        policies: list[dict[str, Any]] = []
        try:
            paginator = org.get_paginator("list_policies")
            for page in paginator.paginate(Filter="SERVICE_CONTROL_POLICY"):
                policies.extend(p for p in (page.get("Policies") or []) if isinstance(p, dict))
        except ClientError as exc:
            code = str(exc.response.get("Error", {}).get("Code", ""))
            if code in {"AWSOrganizationsNotInUseException", "OrganizationsNotInUseException"}:
                issues.append(
                    EvaluationIssue(
                        collector="aws.organizations",
                        reason=EvaluationReason.NOT_SUPPORTED,
                        message=(
                            "could not evaluate Organizations SCPs: account is not part of an "
                            "active AWS Organization."
                        ),
                        raw_error_code=code,
                    )
                )
            else:
                reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
                issues.append(
                    EvaluationIssue(
                        collector="aws.organizations",
                        reason=reason,
                        message=f"could not evaluate Organizations SCPs: {msg}",
                        raw_error_code=code,
                    )
                )
            return CollectionResult(resources=tuple(resources), evaluation_issues=tuple(issues))

        custom_deny_policies: list[str] = []
        conditional_scps: list[str] = []
        evaluated_count = 0

        for pol in policies:
            pid = str(pol.get("Id") or "")
            pname = str(pol.get("Name") or pid)
            if not pid or bool(pol.get("AwsManaged", False)):
                continue
            try:
                desc = self._sm.call(org.describe_policy, PolicyId=pid)
                raw_content = str((desc.get("Policy") or {}).get("Content") or "{}")
                doc = json.loads(raw_content)
                evaluated_count += 1
            except (ClientError, json.JSONDecodeError) as exc:
                issues.append(
                    EvaluationIssue(
                        collector="aws.organizations",
                        reason=EvaluationReason.ACCESS_DENIED
                        if isinstance(exc, ClientError)
                        else EvaluationReason.API_ERROR,
                        message=f"could not evaluate SCP '{pname}' ({pid}): {exc}",
                    )
                )
                continue

            stmts = doc.get("Statement") if isinstance(doc, dict) else []
            if not isinstance(stmts, list):
                stmts = []
            for st in stmts:
                if not isinstance(st, dict):
                    continue
                if str(st.get("Effect", "")).strip() == "Deny":
                    if st.get("Condition"):
                        conditional_scps.append(pname)
                    elif pname not in custom_deny_policies:
                        custom_deny_policies.append(pname)

        if conditional_scps:
            issues.append(
                EvaluationIssue(
                    collector="aws.organizations",
                    reason=EvaluationReason.NOT_SUPPORTED,
                    message=(
                        "could not evaluate conditional SCP(s) without IAM Policy Simulator: "
                        f"{', '.join(sorted(set(conditional_scps)))}"
                    ),
                )
            )

        uid = Resource.make_uid(
            provider=ProviderType.AWS,
            account_id=account_id,
            region="global",
            service="organizations",
            native_id="org-scp-posture",
        )
        resources.append(
            Resource(
                uid=uid,
                provider=ProviderType.AWS,
                account_id=account_id,
                region="global",
                service="organizations",
                resource_type="aws_organizations_scp_posture",
                native_id="org-scp-posture",
                name="AWS Organizations SCP Posture",
                attributes={
                    "scp_evaluated": True,
                    "custom_scp_count": evaluated_count,
                    "unconditional_deny_scps": custom_deny_policies,
                    "has_unconditional_deny_guardrails": len(custom_deny_policies) > 0,
                    "conditional_scps_unevaluated": sorted(set(conditional_scps)),
                },
                context=ExposureContext(exposure=ExposureLevel.VPC_INTERNAL),
            )
        )
        return CollectionResult(resources=tuple(resources), evaluation_issues=tuple(issues))
