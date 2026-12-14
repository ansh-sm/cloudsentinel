"""HTTPS-validated alert and ticketing integrations (dry-run by default)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import urllib.request
from collections.abc import Callable
from typing import Any
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict

from cloudsentinel.core.exceptions import CloudSentinelError
from cloudsentinel.core.models import Finding, ScanResult
from cloudsentinel.core.sanitizers import redact_sensitive_text, sanitize_terminal_text

HttpPostFn = Callable[[str, dict[str, str], bytes], tuple[int, dict[str, Any]]]


class NotificationOutcome(BaseModel):
    """Structured result from delivering (or dry-run previewing) an alert/ticket."""

    model_config = ConfigDict(frozen=True)

    channel: str
    dry_run: bool
    delivered: bool
    status_code: int | None = None
    target: str
    external_id: str | None = None
    payload: dict[str, Any] = {}


def _clean(text: str) -> str:
    return sanitize_terminal_text(redact_sensitive_text(text))


def _require_https_url(url: str) -> str:
    cleaned = url.strip()
    parsed = urlparse(cleaned)
    if parsed.scheme != "https" or not parsed.netloc:
        raise CloudSentinelError(f"Refused non-HTTPS webhook/API URL: {_clean(cleaned)}")
    return cleaned


def _default_post(url: str, headers: dict[str, str], body: bytes) -> tuple[int, dict[str, Any]]:
    _require_https_url(url)
    req = urllib.request.Request(  # noqa: S310 — validated https:// above
        url,
        data=body,
        method="POST",
        headers={"Content-Type": "application/json", **headers},
    )
    with urllib.request.urlopen(req, timeout=15) as resp:  # noqa: S310
        raw = resp.read().decode("utf-8").strip()
        parsed = json.loads(raw) if raw else {}
        return int(resp.status), parsed if isinstance(parsed, dict) else {"raw": parsed}


def _scan_digest(result: ScanResult, *, max_findings: int = 5) -> dict[str, Any]:
    ordered = sorted(
        result.findings,
        key=lambda f: f.risk.final_risk if f.risk is not None else 0.0,
        reverse=True,
    )
    top_findings = [
        {
            "finding_id": _clean(f.finding_id),
            "check_id": _clean(f.check_id),
            "severity": f.severity.value,
            "resource": _clean(f.resource.name),
            "title": _clean(f.title),
        }
        for f in ordered[:max_findings]
    ]
    return {
        "scan_id": _clean(result.scan_id),
        "target": _clean(result.target_label),
        "score": result.score.overall,
        "grade": result.score.grade,
        "findings_count": len(result.findings),
        "unevaluated_resources": result.score.unevaluated_resources,
        "top_findings": top_findings,
    }


def _send_json_payload(
    *,
    channel: str,
    url: str,
    headers: dict[str, str],
    payload: dict[str, Any],
    apply: bool,
    post_fn: HttpPostFn,
    external_id_key: str | None = None,
) -> NotificationOutcome:
    _require_https_url(url)
    redacted_url = f"{urlparse(url).scheme}://{urlparse(url).netloc}/***"
    if not apply:
        return NotificationOutcome(
            channel=channel,
            dry_run=True,
            delivered=False,
            target=redacted_url,
            payload=payload,
        )
    body = json.dumps(payload, sort_keys=True).encode("utf-8")
    status_code, resp = post_fn(url, headers, body)
    ext_id = str(resp[external_id_key]) if external_id_key and external_id_key in resp else None
    return NotificationOutcome(
        channel=channel,
        dry_run=False,
        delivered=200 <= status_code < 300,
        status_code=status_code,
        target=redacted_url,
        external_id=ext_id,
        payload=payload,
    )


class SlackNotifier:
    """Posts redacted CloudSentinel summaries to an HTTPS Slack Incoming Webhook."""

    def __init__(self, webhook_url: str, *, post_fn: HttpPostFn | None = None) -> None:
        self._url = _require_https_url(webhook_url)
        self._post = post_fn or _default_post

    def notify(self, result: ScanResult, *, apply: bool = False) -> NotificationOutcome:
        digest = _scan_digest(result)
        lines = [
            f"*CloudSentinel Alert* (`{digest['target']}`)",
            f"Score: *{digest['score']:.2f}/100 (Grade {digest['grade']})* | "
            f"Findings: *{digest['findings_count']}* | "
            f"Unevaluated: *{digest['unevaluated_resources']}*",
        ]
        for item in digest["top_findings"]:
            lines.append(
                f"• `{item['severity']}` `{item['check_id']}` on "
                f"`{item['resource']}`: {item['title']}"
            )
        payload = {"text": "\n".join(lines)}
        return _send_json_payload(
            channel="slack",
            url=self._url,
            headers={},
            payload=payload,
            apply=apply,
            post_fn=self._post,
        )


class TeamsNotifier:
    """Posts redacted summaries to an HTTPS Microsoft Teams Incoming Webhook."""

    def __init__(self, webhook_url: str, *, post_fn: HttpPostFn | None = None) -> None:
        self._url = _require_https_url(webhook_url)
        self._post = post_fn or _default_post

    def notify(self, result: ScanResult, *, apply: bool = False) -> NotificationOutcome:
        digest = _scan_digest(result)
        facts = [
            {"name": "Score", "value": f"{digest['score']:.2f}/100 (Grade {digest['grade']})"},
            {"name": "Findings", "value": str(digest["findings_count"])},
            {"name": "Unevaluated", "value": str(digest["unevaluated_resources"])},
        ]
        payload = {
            "@type": "MessageCard",
            "@context": "https://schema.org/extensions",
            "summary": f"CloudSentinel: {digest['target']} scored {digest['score']:.1f}/100",
            "title": f"CloudSentinel Posture Report — {digest['target']}",
            "sections": [{"facts": facts, "text": f"Scan ID: {digest['scan_id']}"}],
        }
        return _send_json_payload(
            channel="teams",
            url=self._url,
            headers={},
            payload=payload,
            apply=apply,
            post_fn=self._post,
        )


class WebhookNotifier:
    """Posts JSON scan digests to an HTTPS webhook with optional HMAC-SHA256 signature."""

    def __init__(
        self,
        url: str,
        *,
        secret: str | None = None,
        post_fn: HttpPostFn | None = None,
    ) -> None:
        self._url = _require_https_url(url)
        self._secret = secret
        self._post = post_fn or _default_post

    def sign_payload(self, body: bytes) -> str | None:
        if not self._secret:
            return None
        digest = hmac.new(self._secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
        return f"sha256={digest}"

    def notify(self, result: ScanResult, *, apply: bool = False) -> NotificationOutcome:
        payload = _scan_digest(result, max_findings=20)
        body = json.dumps(payload, sort_keys=True).encode("utf-8")
        headers: dict[str, str] = {}
        sig = self.sign_payload(body)
        if sig is not None:
            headers["X-CloudSentinel-Signature"] = sig
        return _send_json_payload(
            channel="webhook",
            url=self._url,
            headers=headers,
            payload=payload,
            apply=apply,
            post_fn=self._post,
        )


class JiraIssueClient:
    """Creates redacted Jira Cloud issues for CloudSentinel findings."""

    def __init__(
        self,
        *,
        base_url: str,
        project_key: str,
        email: str | None = None,
        api_token: str | None = None,
        post_fn: HttpPostFn | None = None,
    ) -> None:
        self._base_url = _require_https_url(base_url).rstrip("/")
        self._project_key = _clean(project_key)
        self._email = email
        self._api_token = api_token
        self._post = post_fn or _default_post

    def create_issue(
        self,
        finding: Finding,
        *,
        scan_id: str,
        apply: bool = False,
    ) -> NotificationOutcome:
        summary = _clean(
            f"[{finding.severity.value}] {finding.check_id} on {finding.resource.name}"
        )[:240]
        desc = _clean(
            f"Scan: {scan_id}\nFinding ID: {finding.finding_id}\n"
            f"Resource: {finding.resource.uid}\nRationale: {finding.metadata.rationale}"
        )
        payload: dict[str, Any] = {
            "fields": {
                "project": {"key": self._project_key},
                "summary": summary,
                "issuetype": {"name": "Task"},
                "description": {
                    "type": "doc",
                    "version": 1,
                    "content": [{"type": "paragraph", "content": [{"type": "text", "text": desc}]}],
                },
            }
        }
        headers: dict[str, str] = {}
        if apply:
            if not self._email or not self._api_token:
                raise CloudSentinelError("Jira email and API token are required when apply=True.")
            creds = base64.b64encode(f"{self._email}:{self._api_token}".encode()).decode("ascii")
            headers["Authorization"] = f"Basic {creds}"
        return _send_json_payload(
            channel="jira",
            url=f"{self._base_url}/rest/api/3/issue",
            headers=headers,
            payload=payload,
            apply=apply,
            post_fn=self._post,
            external_id_key="key",
        )


class GitHubIssueClient:
    """Opens redacted GitHub Issues for CloudSentinel findings."""

    def __init__(
        self,
        *,
        repo_slug: str,
        token: str | None = None,
        api_base: str = "https://api.github.com",
        post_fn: HttpPostFn | None = None,
    ) -> None:
        self._repo = repo_slug.strip("/")
        self._token = token
        self._api_base = _require_https_url(api_base).rstrip("/")
        self._post = post_fn or _default_post

    def create_issue(
        self,
        finding: Finding,
        *,
        scan_id: str,
        apply: bool = False,
    ) -> NotificationOutcome:
        payload: dict[str, Any] = {
            "title": _clean(
                f"[{finding.severity.value}] {finding.check_id}: {finding.resource.name}"
            )[:240],
            "body": (
                f"**Finding ID**: `{_clean(finding.finding_id)}`\n"
                f"**Check**: `{_clean(finding.check_id)}` ({finding.severity.value})\n"
                f"**Resource**: `{_clean(finding.resource.uid)}`\n"
                f"**Scan**: `{_clean(scan_id)}`\n\n"
                f"{_clean(finding.metadata.rationale)}\n"
            ),
            "labels": ["security", "cloudsentinel", finding.severity.value.lower()],
        }
        headers: dict[str, str] = {"Accept": "application/vnd.github+json"}
        if apply:
            if not self._token:
                raise CloudSentinelError("GitHub token is required when apply=True.")
            headers["Authorization"] = f"Bearer {self._token}"
        return _send_json_payload(
            channel="github-issue",
            url=f"{self._api_base}/repos/{self._repo}/issues",
            headers=headers,
            payload=payload,
            apply=apply,
            post_fn=self._post,
            external_id_key="number",
        )
