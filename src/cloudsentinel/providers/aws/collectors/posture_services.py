"""Read-only AWS Config and GuardDuty posture service collectors."""

from __future__ import annotations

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


class ConfigCollector:
    """Collects AWS Config recorder presence and active recording status per region."""

    provider = ProviderType.AWS
    service = "config"

    def __init__(self, session_manager: AWSSessionManager) -> None:
        self._sm = session_manager

    def required_permissions(self) -> tuple[str, ...]:
        return (
            "config:DescribeConfigurationRecorders",
            "config:DescribeConfigurationRecorderStatus",
        )

    def collect(self, scope: ScanScope) -> CollectionResult:
        issues: list[EvaluationIssue] = []
        resources: list[Resource] = []
        account_id = self._sm.get_account_id()

        for region in scope.regions:
            cfg = self._sm.client("config", region_name=region)
            try:
                rec_resp = self._sm.call(cfg.describe_configuration_recorders)
                recorders = rec_resp.get("ConfigurationRecorders", [])
            except ClientError as exc:
                reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
                issues.append(
                    EvaluationIssue(
                        collector="aws.config",
                        reason=reason,
                        message=f"config:DescribeConfigurationRecorders({region}): {msg}",
                        raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                    )
                )
                continue

            status_by_name: dict[str, dict[str, Any]] = {}
            status_evaluated = True
            try:
                st_resp = self._sm.call(cfg.describe_configuration_recorder_status)
                for st in st_resp.get("ConfigurationRecordersStatus", []):
                    if isinstance(st, dict) and "name" in st:
                        status_by_name[str(st["name"])] = st
            except ClientError as exc:
                status_evaluated = False
                reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
                issues.append(
                    EvaluationIssue(
                        collector="aws.config",
                        reason=reason,
                        message=f"config:DescribeConfigurationRecorderStatus({region}): {msg}",
                        raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                    )
                )

            if not recorders:
                uid = Resource.make_uid(
                    provider=ProviderType.AWS,
                    account_id=account_id,
                    region=region,
                    service="config",
                    native_id="no-config-recorder",
                )
                resources.append(
                    Resource(
                        uid=uid,
                        provider=ProviderType.AWS,
                        account_id=account_id,
                        region=region,
                        service="config",
                        resource_type="aws_config_configuration_recorder",
                        native_id="no-config-recorder",
                        name=f"config-{region}",
                        attributes={
                            "recorder_count": 0,
                            "recording": False,
                            "all_supported": False,
                            "status_evaluated": True,
                        },
                        context=ExposureContext(
                            exposure=ExposureLevel.ISOLATED,
                            internet_reachable=False,
                        ),
                    )
                )
                continue

            any_active = any(
                bool(status_by_name.get(str(r.get("name", "")), {}).get("recording", False))
                for r in recorders
            )
            for rec in recorders:
                rname = str(rec.get("name", "default"))
                rgroup: dict[str, Any] = rec.get("recordingGroup") or {}
                st = status_by_name.get(rname, {})
                uid = Resource.make_uid(
                    provider=ProviderType.AWS,
                    account_id=account_id,
                    region=region,
                    service="config",
                    native_id=rname,
                )
                resources.append(
                    Resource(
                        uid=uid,
                        provider=ProviderType.AWS,
                        account_id=account_id,
                        region=region,
                        service="config",
                        resource_type="aws_config_configuration_recorder",
                        native_id=rname,
                        name=rname,
                        attributes={
                            "recorder_count": len(recorders),
                            "recording": bool(st.get("recording", False)),
                            "any_active_in_region": any_active,
                            "all_supported": bool(rgroup.get("allSupported", False)),
                            "include_global_resource_types": bool(
                                rgroup.get("includeGlobalResourceTypes", False)
                            ),
                            "status_evaluated": status_evaluated,
                        },
                        context=ExposureContext(
                            exposure=ExposureLevel.ISOLATED,
                            internet_reachable=False,
                        ),
                    )
                )

        return CollectionResult(resources=tuple(resources), evaluation_issues=tuple(issues))


class GuardDutyCollector:
    """Collects Amazon GuardDuty detector presence and status per region."""

    provider = ProviderType.AWS
    service = "guardduty"

    def __init__(self, session_manager: AWSSessionManager) -> None:
        self._sm = session_manager

    def required_permissions(self) -> tuple[str, ...]:
        return ("guardduty:ListDetectors", "guardduty:GetDetector")

    def collect(self, scope: ScanScope) -> CollectionResult:
        issues: list[EvaluationIssue] = []
        resources: list[Resource] = []
        account_id = self._sm.get_account_id()

        for region in scope.regions:
            gd = self._sm.client("guardduty", region_name=region)
            try:
                resp = self._sm.call(gd.list_detectors)
                detector_ids = list(resp.get("DetectorIds", []))
            except ClientError as exc:
                reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
                issues.append(
                    EvaluationIssue(
                        collector="aws.guardduty",
                        reason=reason,
                        message=f"guardduty:ListDetectors({region}): {msg}",
                        raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                    )
                )
                continue

            if not detector_ids:
                uid = Resource.make_uid(
                    provider=ProviderType.AWS,
                    account_id=account_id,
                    region=region,
                    service="guardduty",
                    native_id="no-guardduty-detector",
                )
                resources.append(
                    Resource(
                        uid=uid,
                        provider=ProviderType.AWS,
                        account_id=account_id,
                        region=region,
                        service="guardduty",
                        resource_type="aws_guardduty_detector",
                        native_id="no-guardduty-detector",
                        name=f"guardduty-{region}",
                        attributes={
                            "detector_count": 0,
                            "enabled": False,
                            "status": "MISSING",
                        },
                        context=ExposureContext(
                            exposure=ExposureLevel.ISOLATED,
                            internet_reachable=False,
                        ),
                    )
                )
                continue

            for det_id in detector_ids:
                uid = Resource.make_uid(
                    provider=ProviderType.AWS,
                    account_id=account_id,
                    region=region,
                    service="guardduty",
                    native_id=str(det_id),
                )
                try:
                    det = self._sm.call(gd.get_detector, DetectorId=str(det_id))
                    status = str(det.get("Status", "DISABLED"))
                    enabled = status.upper() == "ENABLED"
                    resources.append(
                        Resource(
                            uid=uid,
                            provider=ProviderType.AWS,
                            account_id=account_id,
                            region=region,
                            service="guardduty",
                            resource_type="aws_guardduty_detector",
                            native_id=str(det_id),
                            name=str(det_id),
                            attributes={
                                "detector_count": len(detector_ids),
                                "enabled": enabled,
                                "status": status,
                            },
                            context=ExposureContext(
                                exposure=ExposureLevel.ISOLATED,
                                internet_reachable=False,
                            ),
                        )
                    )
                except ClientError as exc:
                    reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
                    issues.append(
                        EvaluationIssue(
                            collector="aws.guardduty",
                            resource_uid=uid,
                            reason=reason,
                            message=f"guardduty:GetDetector({det_id}): {msg}",
                            raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                        )
                    )

        return CollectionResult(resources=tuple(resources), evaluation_issues=tuple(issues))
