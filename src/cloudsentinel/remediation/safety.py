"""Non-negotiable remediation safety rails, allow-lists, and structured audit log."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, cast

import hcl2
from pydantic import BaseModel, ConfigDict

from cloudsentinel.core.exceptions import CloudSentinelError
from cloudsentinel.core.sanitizers import redact_sensitive_text, sanitize_terminal_text
from cloudsentinel.iac.patcher import IaCPatchResult


class SafetyPolicyError(CloudSentinelError):
    """Raised when an action violates dry-run, allow-list, or approval guardrails."""


class RemediationAllowList(BaseModel):
    """Explicit opt-in allow-list gating any live or local write remediation."""

    model_config = ConfigDict(frozen=True)

    allowed_check_ids: tuple[str, ...] = ()
    allowed_resource_uids: tuple[str, ...] = ()
    require_approval_ref: bool = True

    def is_allowed(self, check_id: str, resource_uid: str) -> bool:
        """Fail closed unless check_id is explicitly allowed (and UID if restricted)."""
        if check_id not in self.allowed_check_ids:
            return False
        return not (self.allowed_resource_uids and resource_uid not in self.allowed_resource_uids)


AuditAction = Literal[
    "DRY_RUN_GENERATED",
    "PATCH_APPLIED_LOCAL",
    "PR_DRY_RUN",
    "PR_CREATED",
    "VERIFICATION_RUN",
    "GUARDRAIL_BLOCKED",
]


class RemediationAuditEvent(BaseModel):
    """Structured audit log entry with redacted resource IDs and zero secrets."""

    model_config = ConfigDict(frozen=True)

    timestamp: datetime
    action: AuditAction
    finding_id: str
    check_id: str
    resource_uid: str
    actor: str
    approval_ref: str | None = None
    outcome: str
    detail: str


class RemediationAuditLogger:
    """Appends structured JSONL audit records and maintains an in-memory log."""

    def __init__(self, log_path: Path | None = None) -> None:
        self._log_path = log_path
        self._events: list[RemediationAuditEvent] = []

    @property
    def events(self) -> tuple[RemediationAuditEvent, ...]:
        """Return immutable snapshot of recorded audit events."""
        return tuple(self._events)

    def record(
        self,
        *,
        action: AuditAction,
        finding_id: str,
        check_id: str,
        resource_uid: str,
        actor: str,
        approval_ref: str | None,
        outcome: str,
        detail: str,
    ) -> RemediationAuditEvent:
        """Sanitize, redact, record in memory, and optionally append JSONL audit entry."""
        event = RemediationAuditEvent(
            timestamp=datetime.now(UTC),
            action=action,
            finding_id=sanitize_terminal_text(finding_id),
            check_id=sanitize_terminal_text(check_id),
            resource_uid=redact_sensitive_text(sanitize_terminal_text(resource_uid)),
            actor=sanitize_terminal_text(redact_sensitive_text(actor)),
            approval_ref=(
                sanitize_terminal_text(redact_sensitive_text(approval_ref))
                if approval_ref
                else None
            ),
            outcome=sanitize_terminal_text(outcome),
            detail=sanitize_terminal_text(redact_sensitive_text(detail)),
        )
        self._events.append(event)
        if self._log_path is not None:
            self._log_path.parent.mkdir(parents=True, exist_ok=True)
            with self._log_path.open("a", encoding="utf-8") as fh:
                fh.write(event.model_dump_json() + "\n")
        return event


_APPROVAL_REF_RE = re.compile(r"^[A-Za-z0-9_.:/#-]{3,64}$")


class SafePatchExecutor:
    """Applies IaC unified patches only under explicit apply + allow-list + approval gates."""

    def __init__(
        self,
        *,
        allow_list: RemediationAllowList | None = None,
        audit_logger: RemediationAuditLogger | None = None,
    ) -> None:
        self._allow_list = allow_list or RemediationAllowList()
        self._audit = audit_logger or RemediationAuditLogger()

    @property
    def audit_logger(self) -> RemediationAuditLogger:
        """Expose underlying audit logger for inspection."""
        return self._audit

    def apply_patch(
        self,
        repo_dir: Path,
        patch: IaCPatchResult,
        resource_uid: str,
        *,
        apply: bool = False,
        actor: str = "cli-user",
        approval_ref: str | None = None,
    ) -> bool:
        """Apply `patch.patched_code` cleanly when safety rails allow; dry-run by default."""
        if not apply:
            self._audit.record(
                action="DRY_RUN_GENERATED",
                finding_id=patch.finding_id,
                check_id=patch.check_id,
                resource_uid=resource_uid,
                actor=actor,
                approval_ref=approval_ref,
                outcome="DRY_RUN",
                detail=f"Previewed patch for {patch.source_location.file_path}",
            )
            return False

        if not self._allow_list.is_allowed(patch.check_id, resource_uid):
            self._audit.record(
                action="GUARDRAIL_BLOCKED",
                finding_id=patch.finding_id,
                check_id=patch.check_id,
                resource_uid=resource_uid,
                actor=actor,
                approval_ref=approval_ref,
                outcome="DENIED",
                detail="Check or resource UID is not in explicit RemediationAllowList.",
            )
            redacted_uid = redact_sensitive_text(resource_uid)
            raise SafetyPolicyError(
                f"Refused to write patch: ({patch.check_id}, {redacted_uid}) "
                "is not permitted by RemediationAllowList."
            )

        if self._allow_list.require_approval_ref and (
            not approval_ref or not _APPROVAL_REF_RE.match(approval_ref.strip())
        ):
            self._audit.record(
                action="GUARDRAIL_BLOCKED",
                finding_id=patch.finding_id,
                check_id=patch.check_id,
                resource_uid=resource_uid,
                actor=actor,
                approval_ref=approval_ref,
                outcome="DENIED",
                detail="Missing or invalid approval reference (--approved-by).",
            )
            raise SafetyPolicyError(
                "Refused to write patch: valid --approved-by ticket/reviewer ref is required."
            )

        root_resolved = repo_dir.resolve()
        target_path = (root_resolved / patch.source_location.file_path).resolve()
        if not target_path.is_relative_to(root_resolved):
            self._audit.record(
                action="GUARDRAIL_BLOCKED",
                finding_id=patch.finding_id,
                check_id=patch.check_id,
                resource_uid=resource_uid,
                actor=actor,
                approval_ref=approval_ref,
                outcome="DENIED",
                detail="Path traversal outside repo root blocked.",
            )
            raise SafetyPolicyError(
                f"Blocked write outside repo root: {patch.source_location.file_path}"
            )

        try:
            cast(Any, hcl2).loads(patch.patched_code)
        except Exception as exc:
            self._audit.record(
                action="GUARDRAIL_BLOCKED",
                finding_id=patch.finding_id,
                check_id=patch.check_id,
                resource_uid=resource_uid,
                actor=actor,
                approval_ref=approval_ref,
                outcome="DENIED",
                detail=f"Patched HCL failed syntax check: {exc}",
            )
            raise SafetyPolicyError(f"Blocked invalid HCL write: {exc}") from exc

        target_path.write_text(patch.patched_code, encoding="utf-8")
        self._audit.record(
            action="PATCH_APPLIED_LOCAL",
            finding_id=patch.finding_id,
            check_id=patch.check_id,
            resource_uid=resource_uid,
            actor=actor,
            approval_ref=approval_ref,
            outcome="APPLIED",
            detail=(
                f"Updated {patch.source_location.file_path}:"
                f"{patch.source_location.start_line}-{patch.source_location.end_line} "
                f"({json.dumps(patch.target_address)})"
            ),
        )
        return True
