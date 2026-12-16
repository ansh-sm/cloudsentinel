"""JSON reporter with account-ID redaction."""

from __future__ import annotations

import json
from typing import Any

from cloudsentinel.core.models import RemediationPlan, ScanResult
from cloudsentinel.core.sanitizers import redact_account_id, redact_mapping, redact_sensitive_text


def _redact_payload(obj: Any) -> Any:
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if k == "account_id" and isinstance(v, str):
                out[k] = redact_account_id(v)
            else:
                out[k] = _redact_payload(v)
        return out
    if isinstance(obj, list):
        return [_redact_payload(x) for x in obj]
    if isinstance(obj, str):
        return redact_sensitive_text(obj)
    return obj


class JsonReporter:
    """Renders ScanResult (and optional remediations) as redacted JSON."""

    format_name = "json"

    def render(
        self,
        result: ScanResult,
        remediations: dict[str, RemediationPlan] | None = None,
    ) -> str:
        payload: dict[str, Any] = result.model_dump(mode="json")
        if remediations is not None:
            payload["remediations"] = {
                fid: plan.model_dump(mode="json") for fid, plan in remediations.items()
            }
        return json.dumps(_redact_payload(redact_mapping(payload)), indent=2, sort_keys=True)
