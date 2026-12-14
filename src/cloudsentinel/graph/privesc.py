"""IAM privilege-escalation pattern analyzer and unused high-privilege heuristics."""

from __future__ import annotations

import fnmatch
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict

from cloudsentinel.core.models import Confidence, Resource, Severity

_COMPUTE_PASSROLE_TRIGGERS: frozenset[str] = frozenset(
    {
        "ec2:runinstances",
        "lambda:createfunction",
        "ecs:runtask",
        "cloudformation:createstack",
        "glue:createdevendpoint",
    }
)

_ATTACH_ESCALATION_ACTIONS: frozenset[str] = frozenset(
    {
        "iam:attachuserpolicy",
        "iam:attachrolepolicy",
        "iam:attachgrouppolicy",
        "iam:putuserpolicy",
        "iam:putrolepolicy",
        "iam:putgrouppolicy",
    }
)

_POLICY_VERSION_ACTIONS: frozenset[str] = frozenset(
    {
        "iam:createpolicyversion",
        "iam:setdefaultpolicyversion",
    }
)

_CREDENTIAL_TAKEOVER_ACTIONS: frozenset[str] = frozenset(
    {
        "iam:createaccesskey",
        "iam:createloginprofile",
        "iam:updateloginprofile",
    }
)


class PrivescVector(BaseModel):
    """Detected IAM privilege-escalation pattern on a user or role."""

    model_config = ConfigDict(frozen=True)

    vector_id: str
    title: str
    severity: Severity
    confidence: Confidence
    matched_actions: tuple[str, ...]
    target_resources: tuple[str, ...] = ()
    mitre_attack: tuple[str, ...] = ("T1078.004", "T1098")
    caveat: str | None = None


class DormantPrivilegeAssessment(BaseModel):
    """Assessment of a dormant/unused high-privilege IAM user or role."""

    model_config = ConfigDict(frozen=True)

    resource_uid: str
    identity_name: str
    identity_type: str
    age_days: int
    days_since_last_used: int | None
    broad_privileges: tuple[str, ...]
    confidence: Confidence = Confidence.MEDIUM


def _as_list(val: Any) -> list[Any]:
    if isinstance(val, list):
        return val
    if val is None:
        return []
    return [val]


def extract_identity_policy_docs(resource: Resource) -> list[dict[str, Any]]:
    """Extract attached and inline IAM policy documents for an IAM user or role."""
    docs: list[dict[str, Any]] = []
    for key in ("attached_policies", "inline_policies"):
        for item in _as_list(resource.attributes.get(key)):
            if isinstance(item, dict) and isinstance(item.get("document"), dict):
                docs.append(item["document"])
    return docs


def _collect_effective_allows(
    docs: Sequence[dict[str, Any]],
) -> list[tuple[str, list[str], bool]]:
    """Return (action_pattern, resource_patterns, has_condition) tuples excluding denied actions."""
    denied_actions: set[str] = set()
    allows: list[tuple[str, list[str], bool]] = []

    for doc in docs:
        for stmt in _as_list(doc.get("Statement")):
            if not isinstance(stmt, dict):
                continue
            effect = str(stmt.get("Effect", "")).strip()
            actions = [str(a).strip().lower() for a in _as_list(stmt.get("Action"))]
            if (
                effect == "Deny"
                and not stmt.get("Condition")
                and "*" in _as_list(stmt.get("Resource"))
            ):
                denied_actions.update(actions)

    for doc in docs:
        for stmt in _as_list(doc.get("Statement")):
            if not isinstance(stmt, dict):
                continue
            if str(stmt.get("Effect", "")).strip() != "Allow":
                continue
            has_cond = bool(stmt.get("Condition"))
            resources = [str(r).strip() for r in _as_list(stmt.get("Resource"))]
            for act in _as_list(stmt.get("Action")):
                pat = str(act).strip().lower()
                if pat in denied_actions or "*:*" in denied_actions:
                    continue
                allows.append((pat, resources, has_cond))
    return allows


def _action_matches(
    allows: Sequence[tuple[str, list[str], bool]], target: str
) -> tuple[bool, list[str], bool]:
    """Return (matched, target_resources, all_conditioned)."""
    matched_res: list[str] = []
    conditioned_flags: list[bool] = []
    for pat, resources, has_cond in allows:
        norm_pat = "*" if pat == "*:*" else pat
        if fnmatch.fnmatch(target, norm_pat):
            matched_res.extend(resources)
            conditioned_flags.append(has_cond)
    if not conditioned_flags:
        return False, [], False
    return True, list(dict.fromkeys(matched_res)), all(conditioned_flags)


def analyze_identity_privesc(resource: Resource) -> tuple[PrivescVector, ...]:
    """Detect IAM privilege-escalation action patterns on an IAM user or role."""
    if resource.resource_type not in {"aws_iam_user", "aws_iam_role"}:
        return ()

    allows = _collect_effective_allows(extract_identity_policy_docs(resource))
    if not allows:
        return ()

    vectors: list[PrivescVector] = []

    # Check wildcard IAM admin first
    iam_star_ok, iam_star_res, iam_star_cond = _action_matches(allows, "iam:createpolicyversion")
    full_star_ok, full_star_res, full_star_cond = _action_matches(allows, "sts:assumerole")
    has_wildcard_iam = any(pat in {"*", "*:*", "iam:*"} and "*" in res for pat, res, _ in allows)
    if has_wildcard_iam and iam_star_ok and full_star_ok:
        conf = Confidence.MEDIUM if iam_star_cond and full_star_cond else Confidence.HIGH
        vectors.append(
            PrivescVector(
                vector_id="WILDCARD_IAM_ADMIN",
                title="Wildcard IAM administrative permissions (`iam:*` / `*:*`)",
                severity=Severity.CRITICAL,
                confidence=conf,
                matched_actions=("iam:*",),
                target_resources=tuple(iam_star_res or full_star_res),
                caveat="Restricted by policy Condition; verify condition strength."
                if conf == Confidence.MEDIUM
                else None,
            )
        )

    # 1. iam:PassRole + compute launch
    passrole_ok, passrole_res, passrole_cond = _action_matches(allows, "iam:passrole")
    if passrole_ok:
        matched_compute: list[str] = []
        compute_cond = True
        for trig in sorted(_COMPUTE_PASSROLE_TRIGGERS):
            t_ok, _, t_cond = _action_matches(allows, trig)
            if t_ok:
                matched_compute.append(trig)
                if not t_cond:
                    compute_cond = False
        if matched_compute:
            both_cond = passrole_cond and compute_cond
            conf = Confidence.MEDIUM if both_cond else Confidence.HIGH
            vectors.append(
                PrivescVector(
                    vector_id="PASSROLE_COMPUTE",
                    title="iam:PassRole combined with compute execution trigger",
                    severity=Severity.HIGH,
                    confidence=conf,
                    matched_actions=("iam:passrole", *matched_compute),
                    target_resources=tuple(passrole_res),
                    caveat="Policy statements contain Condition guardrails." if both_cond else None,
                )
            )

    # 2. Policy attachment / inline escalation
    attach_hits: list[str] = []
    attach_res: list[str] = []
    attach_cond = True
    for act in sorted(_ATTACH_ESCALATION_ACTIONS):
        ok, res, cond = _action_matches(allows, act)
        if ok:
            attach_hits.append(act)
            attach_res.extend(res)
            if not cond:
                attach_cond = False
    if attach_hits:
        conf = Confidence.MEDIUM if attach_cond else Confidence.HIGH
        vectors.append(
            PrivescVector(
                vector_id="ATTACH_POLICY_ABUSE",
                title="Direct IAM policy attachment/inline modification privilege",
                severity=Severity.CRITICAL,
                confidence=conf,
                matched_actions=tuple(attach_hits),
                target_resources=tuple(dict.fromkeys(attach_res)),
                caveat="Policy attachment restricted by Condition block." if attach_cond else None,
            )
        )

    # 3. CreatePolicyVersion / SetDefaultPolicyVersion
    pv_hits: list[str] = []
    pv_res: list[str] = []
    pv_cond = True
    for act in sorted(_POLICY_VERSION_ACTIONS):
        ok, res, cond = _action_matches(allows, act)
        if ok:
            pv_hits.append(act)
            pv_res.extend(res)
            if not cond:
                pv_cond = False
    if pv_hits:
        conf = Confidence.MEDIUM if pv_cond else Confidence.HIGH
        vectors.append(
            PrivescVector(
                vector_id="CREATE_POLICY_VERSION",
                title="Managed policy version rewrite privilege (Create/SetDefaultPolicyVersion)",
                severity=Severity.HIGH,
                confidence=conf,
                matched_actions=tuple(pv_hits),
                target_resources=tuple(dict.fromkeys(pv_res)),
                caveat="Restricted by policy Condition." if pv_cond else None,
            )
        )

    # 4. UpdateAssumeRolePolicy
    uarp_ok, uarp_res, uarp_cond = _action_matches(allows, "iam:updateassumerolepolicy")
    if uarp_ok:
        conf = Confidence.MEDIUM if uarp_cond else Confidence.HIGH
        vectors.append(
            PrivescVector(
                vector_id="UPDATE_ASSUME_ROLE_POLICY",
                title="Role trust policy rewrite privilege (iam:UpdateAssumeRolePolicy)",
                severity=Severity.HIGH,
                confidence=conf,
                matched_actions=("iam:updateassumerolepolicy",),
                target_resources=tuple(uarp_res),
                caveat="Restricted by policy Condition." if uarp_cond else None,
            )
        )

    # 5. Access key / Login profile takeover
    cred_hits: list[str] = []
    cred_res: list[str] = []
    cred_cond = True
    for act in sorted(_CREDENTIAL_TAKEOVER_ACTIONS):
        ok, res, cond = _action_matches(allows, act)
        if ok:
            cred_hits.append(act)
            cred_res.extend(res)
            if not cond:
                cred_cond = False
    if cred_hits:
        broad = any(r == "*" or r.endswith(":user/*") for r in cred_res)
        conf = Confidence.MEDIUM if (cred_cond or not broad) else Confidence.HIGH
        vectors.append(
            PrivescVector(
                vector_id="CREDENTIAL_TAKEOVER",
                title="IAM user credential creation/reset privilege",
                severity=Severity.HIGH if broad else Severity.MEDIUM,
                confidence=conf,
                matched_actions=tuple(cred_hits),
                target_resources=tuple(dict.fromkeys(cred_res)),
                caveat="Scoped resource ARN or Condition present."
                if conf == Confidence.MEDIUM
                else None,
            )
        )

    return tuple(vectors)


def role_trust_allows_account(role: Resource, account_id: str) -> bool:
    """Return True if an IAM role trust policy allows principals in account_id to assume it."""
    trust = role.attributes.get("assume_role_policy_document")
    if not isinstance(trust, dict):
        return False
    for stmt in _as_list(trust.get("Statement")):
        if not isinstance(stmt, dict) or str(stmt.get("Effect", "")).strip() != "Allow":
            continue
        actions = [str(a).lower() for a in _as_list(stmt.get("Action"))]
        if not any(a in {"sts:assumerole", "sts:*", "*"} for a in actions):
            continue
        principal = stmt.get("Principal")
        if principal == "*":
            return True
        if isinstance(principal, dict):
            aws_p = [str(x) for x in _as_list(principal.get("AWS"))]
            for p in aws_p:
                if p == "*" or f":{account_id}:" in p:
                    return True
    return False


def role_matches_resource_patterns(role: Resource, patterns: Sequence[str]) -> bool:
    """Check whether role ARN matches any IAM resource pattern (`*`, `role/*`, role ARN)."""
    role_arn = str(role.attributes.get("arn") or f"arn:aws:iam::{role.account_id}:role/{role.name}")
    return any(pat == "*" or fnmatch.fnmatch(role_arn, pat) for pat in patterns)


def _parse_iso(val: Any) -> datetime | None:
    if not isinstance(val, str) or not val.strip():
        return None
    try:
        dt = datetime.fromisoformat(val)
        return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
    except ValueError:
        return None


def analyze_unused_privileges(
    resource: Resource,
    *,
    min_age_days: int = 30,
    dormant_days: int = 90,
    now: datetime | None = None,
) -> DormantPrivilegeAssessment | None:
    """Detect dormant (>90d unused) IAM users or roles holding broad/escalation permissions."""
    if resource.resource_type not in {"aws_iam_user", "aws_iam_role"}:
        return None

    ref_now = now or datetime.now(UTC)
    created = _parse_iso(resource.attributes.get("create_date"))
    if created is None:
        return None
    age_days = max(0, int((ref_now - created).total_seconds() // 86400))
    if age_days < min_age_days:
        return None

    allows = _collect_effective_allows(extract_identity_policy_docs(resource))
    broad_privs: list[str] = []
    for pat, res, _ in allows:
        if pat in {"*", "*:*", "iam:*", "s3:*", "ec2:*", "kms:*"} and "*" in res:
            broad_privs.append(f"{pat} on {res}")
    if not broad_privs:
        vectors = analyze_identity_privesc(resource)
        for v in vectors:
            broad_privs.append(v.vector_id)
    if not broad_privs:
        return None

    used_dates: list[datetime] = []
    if resource.resource_type == "aws_iam_user":
        pw_used = _parse_iso(resource.attributes.get("password_last_used"))
        if pw_used is not None:
            used_dates.append(pw_used)
        for ak in _as_list(resource.attributes.get("access_keys")):
            if isinstance(ak, dict):
                lu = _parse_iso(ak.get("last_used_date"))
                if lu is not None:
                    used_dates.append(lu)
    else:
        ru = _parse_iso(resource.attributes.get("role_last_used_date"))
        if ru is not None:
            used_dates.append(ru)

    days_since_used: int | None = None
    if used_dates:
        latest = max(used_dates)
        days_since_used = max(0, int((ref_now - latest).total_seconds() // 86400))
        if days_since_used <= dormant_days:
            return None

    return DormantPrivilegeAssessment(
        resource_uid=resource.uid,
        identity_name=resource.name,
        identity_type=resource.resource_type,
        age_days=age_days,
        days_since_last_used=days_since_used,
        broad_privileges=tuple(dict.fromkeys(broad_privs)),
        confidence=Confidence.MEDIUM,
    )
