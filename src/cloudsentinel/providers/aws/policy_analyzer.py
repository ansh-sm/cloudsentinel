"""Standalone S3 bucket policy analyzer (independent of GetBucketPolicyStatus)."""

from __future__ import annotations

import ipaddress
import json
from typing import Any

from pydantic import BaseModel, ConfigDict

from cloudsentinel.core.models import Confidence

_RESTRICTIVE_CONDITION_KEYS = frozenset(
    {
        "aws:sourcevpc",
        "aws:sourcevpce",
        "aws:principalorgid",
        "aws:principalorgpaths",
        "aws:principalaccount",
        "aws:principalarn",
        "aws:sourceaccount",
        "aws:sourcearn",
        "aws:resourceaccount",
    }
)

_NON_RESTRICTIVE_CONDITION_KEYS = frozenset(
    {
        "aws:securetransport",
    }
)

_WEAK_OR_AMBIGUOUS_CONDITION_KEYS = frozenset(
    {
        "aws:referer",
        "aws:useragent",
        "s3:prefix",
        "s3:delimiter",
        "s3:max-keys",
    }
)

_STRING_OR_ARN_EQ_OPS = frozenset(
    {
        "stringequals",
        "stringequalsignorecase",
        "stringlike",
        "arnequals",
        "arnlike",
        "foranyvalue:stringequals",
        "foranyvalue:stringlike",
        "foranyvalue:arnequals",
        "forallvalues:stringequals",
    }
)


class StatementAssessment(BaseModel):
    """Assessment of a single S3 bucket policy statement."""

    model_config = ConfigDict(frozen=True)

    sid: str | None = None
    is_public: bool
    confidence: Confidence | None = None
    reason: str
    uncertain_conditions: tuple[str, ...] = ()


class PolicyAnalysisResult(BaseModel):
    """Result of evaluating an entire S3 bucket policy document."""

    model_config = ConfigDict(frozen=True)

    is_public: bool
    confidence: Confidence | None = None
    reason: str
    statement_assessments: tuple[StatementAssessment, ...] = ()
    uncertain_conditions: tuple[str, ...] = ()
    parse_error: str | None = None
    enforces_tls: bool = False
    oac_restricted: bool = False


def _statement_enforces_tls(stmt: dict[str, Any]) -> bool:
    """Return True if a Deny statement explicitly blocks aws:SecureTransport == false."""
    if str(stmt.get("Effect", "")).strip() != "Deny":
        return False
    if not _is_wildcard_principal(stmt.get("Principal")):
        return False
    actions = [str(a).lower() for a in _as_list(stmt.get("Action", []))]
    if not any(a in {"s3:*", "*"} for a in actions):
        return False
    cond = stmt.get("Condition")
    if not isinstance(cond, dict):
        return False
    for op, clauses in cond.items():
        if str(op).lower() != "bool" or not isinstance(clauses, dict):
            continue
        for key, val in clauses.items():
            if str(key).lower() == "aws:securetransport":
                vals = [str(v).strip().lower() for v in _as_list(val)]
                if "false" in vals:
                    return True
    return False


def _statement_uses_cloudfront_oac(stmt: dict[str, Any]) -> bool:
    principal = stmt.get("Principal")
    if not isinstance(principal, dict):
        return False
    svc = [str(v).strip().lower() for v in _as_list(principal.get("Service", []))]
    return "cloudfront.amazonaws.com" in svc


def _as_list(val: Any) -> list[Any]:
    if isinstance(val, list):
        return val
    return [val]


def _is_wildcard_principal(principal: Any) -> bool:
    """Return True if Principal grants access to anyone (`*` or `{"AWS": "*"}`)."""
    if principal == "*":
        return True
    if isinstance(principal, dict):
        for p_key in ("AWS", "Service", "Federated"):
            p_val = principal.get(p_key)
            if p_val is None:
                continue
            for item in _as_list(p_val):
                if isinstance(item, str) and item.strip() in {
                    "*",
                    "arn:aws:iam::*:root",
                    "arn:aws:iam::*:user/*",
                }:
                    return True
    return False


def _is_public_cidr(cidr: str) -> bool:
    """Return True if CIDR covers the entire IPv4 or IPv6 space (0.0.0.0/0 or ::/0)."""
    try:
        net = ipaddress.ip_network(cidr.strip(), strict=False)
        return net.prefixlen == 0
    except ValueError:
        return True


def _is_non_empty_non_wildcard(val: Any) -> bool:
    items = [str(v).strip() for v in _as_list(val) if str(v).strip()]
    if not items:
        return False
    return all(item != "*" for item in items)


def _evaluate_condition_block(
    condition: dict[str, Any],
) -> tuple[bool, Confidence | None, str, tuple[str, ...]]:
    """Evaluate an IAM Condition dict on a wildcard Allow statement.

    Returns: (is_public, confidence_if_public, reason, uncertain_condition_keys)
    """
    if not condition:
        return True, Confidence.HIGH, "Wildcard Allow without Condition", ()

    uncertain: list[str] = []
    saw_restrictive = False

    for raw_op, raw_clauses in condition.items():
        if not isinstance(raw_clauses, dict):
            uncertain.append(str(raw_op))
            continue

        op = str(raw_op).lower()
        for raw_key, raw_val in raw_clauses.items():
            key = str(raw_key).lower()

            if key in _NON_RESTRICTIVE_CONDITION_KEYS:
                continue

            if op in _STRING_OR_ARN_EQ_OPS and key in _RESTRICTIVE_CONDITION_KEYS:
                if _is_non_empty_non_wildcard(raw_val):
                    saw_restrictive = True
                    continue
                uncertain.append(f"{raw_op}:{raw_key}")
                continue

            if op == "ipaddress" and key == "aws:sourceip":
                cidrs = [str(v) for v in _as_list(raw_val)]
                if cidrs and not any(_is_public_cidr(c) for c in cidrs):
                    saw_restrictive = True
                    continue
                return (
                    True,
                    Confidence.HIGH,
                    "Wildcard Allow with 0.0.0.0/0 or ::/0 aws:SourceIp",
                    (),
                )

            if op == "notipaddress" and key == "aws:sourceip":
                return (
                    True,
                    Confidence.HIGH,
                    "Wildcard Allow with NotIpAddress permits all unexcluded public IPs",
                    (),
                )

            if key in _WEAK_OR_AMBIGUOUS_CONDITION_KEYS:
                uncertain.append(f"{raw_op}:{raw_key}")
                continue

            uncertain.append(f"{raw_op}:{raw_key}")

    if saw_restrictive and not uncertain:
        return (
            False,
            None,
            "Restricted by VPC, Organization, SourceArn, or non-public SourceIp condition",
            (),
        )

    if saw_restrictive and uncertain:
        return (
            False,
            None,
            "Restricted by core boundary condition alongside secondary conditions",
            tuple(uncertain),
        )

    if uncertain:
        return (
            True,
            Confidence.MEDIUM,
            "Wildcard Allow with ambiguous or weak Condition keys",
            tuple(uncertain),
        )

    # Only non-restrictive conditions (e.g., aws:SecureTransport = true)
    return (
        True,
        Confidence.HIGH,
        "Wildcard Allow restricted only by transport/non-identity condition",
        (),
    )


def analyze_bucket_policy(policy_raw: str | dict[str, Any] | None) -> PolicyAnalysisResult:
    """Analyze an S3 bucket policy document for public access without GetBucketPolicyStatus."""
    if policy_raw is None:
        return PolicyAnalysisResult(is_public=False, reason="No bucket policy attached")

    if isinstance(policy_raw, str):
        if not policy_raw.strip():
            return PolicyAnalysisResult(is_public=False, reason="Empty bucket policy")
        try:
            doc = json.loads(policy_raw)
        except json.JSONDecodeError as exc:
            return PolicyAnalysisResult(
                is_public=False,
                reason="Malformed bucket policy JSON",
                parse_error=str(exc),
            )
    else:
        doc = policy_raw

    if not isinstance(doc, dict):
        return PolicyAnalysisResult(
            is_public=False,
            reason="Bucket policy JSON root is not an object",
            parse_error="Expected JSON object",
        )

    raw_statements = doc.get("Statement", [])
    statements = raw_statements if isinstance(raw_statements, list) else [raw_statements]

    assessments: list[StatementAssessment] = []
    highest_confidence: Confidence | None = None
    all_uncertain: list[str] = []
    enforces_tls = False
    oac_restricted = False

    for stmt in statements:
        if not isinstance(stmt, dict):
            continue
        sid = str(stmt["Sid"]) if "Sid" in stmt else None
        effect = str(stmt.get("Effect", "")).strip()

        if effect != "Allow":
            if _statement_enforces_tls(stmt):
                enforces_tls = True
            assessments.append(
                StatementAssessment(
                    sid=sid,
                    is_public=False,
                    reason=f"Effect is {effect or 'missing'}, not Allow",
                )
            )
            continue

        if _statement_uses_cloudfront_oac(stmt):
            oac_restricted = True

        if "NotPrincipal" in stmt:
            assessments.append(
                StatementAssessment(
                    sid=sid,
                    is_public=True,
                    confidence=Confidence.MEDIUM,
                    reason="Allow uses NotPrincipal (broadly permissive unless strictly scoped)",
                    uncertain_conditions=("NotPrincipal",),
                )
            )
            all_uncertain.append("NotPrincipal")
            highest_confidence = highest_confidence or Confidence.MEDIUM
            continue

        principal = stmt.get("Principal")
        if not _is_wildcard_principal(principal):
            assessments.append(
                StatementAssessment(
                    sid=sid,
                    is_public=False,
                    reason="Principal is scoped (not wildcard '*')",
                )
            )
            continue

        condition = stmt.get("Condition")
        cond_dict = condition if isinstance(condition, dict) else {}
        stmt_public, stmt_conf, stmt_reason, stmt_uncertain = _evaluate_condition_block(cond_dict)

        if "NotAction" in stmt and "Action" not in stmt:
            not_action_reason = f"Allow uses NotAction with wildcard Principal ({stmt_reason})"
            stmt_uncertain = (*stmt_uncertain, "NotAction")
            stmt_reason = not_action_reason

        assessments.append(
            StatementAssessment(
                sid=sid,
                is_public=stmt_public,
                confidence=stmt_conf,
                reason=stmt_reason,
                uncertain_conditions=stmt_uncertain,
            )
        )
        all_uncertain.extend(stmt_uncertain)
        if (
            stmt_public
            and stmt_conf is not None
            and (stmt_conf == Confidence.HIGH or highest_confidence is None)
        ):
            highest_confidence = stmt_conf

    public_stmts = [a for a in assessments if a.is_public]
    if public_stmts:
        summary = "; ".join(a.reason for a in public_stmts)
        return PolicyAnalysisResult(
            is_public=True,
            confidence=highest_confidence or Confidence.MEDIUM,
            reason=summary,
            statement_assessments=tuple(assessments),
            uncertain_conditions=tuple(dict.fromkeys(all_uncertain)),
            enforces_tls=enforces_tls,
            oac_restricted=oac_restricted,
        )

    return PolicyAnalysisResult(
        is_public=False,
        reason="No public Allow statements detected",
        statement_assessments=tuple(assessments),
        uncertain_conditions=tuple(dict.fromkeys(all_uncertain)),
        enforces_tls=enforces_tls,
        oac_restricted=oac_restricted,
    )


analyze_resource_policy = analyze_bucket_policy
