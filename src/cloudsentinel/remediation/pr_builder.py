"""Injection-safe GitHub PR & GitLab MR builder and API automation (dry-run by default)."""

from __future__ import annotations

import json
import urllib.request
from collections.abc import Callable, Sequence
from typing import Any, Literal
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict

from cloudsentinel.core.exceptions import CloudSentinelError
from cloudsentinel.core.models import RemediationPlan, ScanResult
from cloudsentinel.core.sanitizers import redact_sensitive_text, sanitize_terminal_text
from cloudsentinel.scoring.engine import RiskEngine

HttpPostFn = Callable[[str, dict[str, str], dict[str, Any]], dict[str, Any]]


class RemediationPrDraft(BaseModel):
    """Rendered PR/MR proposal with blast radius, rollback plan, and score delta."""

    model_config = ConfigDict(frozen=True)

    title: str
    branch_name: str
    base_branch: str
    body_markdown: str
    before_score: float
    estimated_after_score: float
    score_delta: float
    files_modified: tuple[str, ...] = ()
    combined_diff: str = ""
    dry_run: bool = True


class PrCreateResult(BaseModel):
    """Outcome of opening (or dry-run previewing) a GitHub PR or GitLab MR."""

    model_config = ConfigDict(frozen=True)

    provider: Literal["github", "gitlab"]
    dry_run: bool
    url: str | None = None
    number: int | None = None
    branch_name: str
    payload: dict[str, Any] = {}


def _md_escape(text: str) -> str:
    cleaned = sanitize_terminal_text(redact_sensitive_text(text))
    return (
        cleaned.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("|", "\\|")
        .replace("`", "\\`")
        .replace("\n", " ")
        .replace("\r", " ")
    )


def _default_https_post(
    url: str, headers: dict[str, str], payload: dict[str, Any]
) -> dict[str, Any]:
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise CloudSentinelError(f"Refused non-HTTPS PR API endpoint: {url}")
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(  # noqa: S310 — validated https:// above
        url,
        data=data,
        method="POST",
        headers={"Content-Type": "application/json", **headers},
    )
    with urllib.request.urlopen(req, timeout=15) as resp:  # noqa: S310
        return dict(json.loads(resp.read().decode("utf-8")))


def build_remediation_pr_draft(
    result: ScanResult,
    plans: Sequence[RemediationPlan],
    *,
    base_branch: str = "main",
    branch_name: str | None = None,
    scorer: RiskEngine | None = None,
) -> RemediationPrDraft:
    """Build an injection-safe PR/MR markdown draft with before/after score estimate."""
    risk_scorer = scorer or RiskEngine()
    fixed_ids = {p.finding_id for p in plans}
    remaining = [f for f in result.findings if f.finding_id not in fixed_ids]
    after_posture = risk_scorer.score_posture(
        remaining,
        evaluation_issues=result.evaluation_issues,
    )
    before = result.score.overall
    after = after_posture.overall
    delta = round(after - before, 2)

    branch = branch_name or f"cloudsentinel/remediate-{result.scan_id[:12]}"
    title = (
        f"security(iac): remediate {len(plans)} CloudSentinel finding(s) (+{delta:.2f} posture pts)"
    )

    files_modified = tuple(
        sorted({p.source_location.file_path for p in plans if p.source_location is not None})
    )
    diffs = [
        p.source_location.unified_diff.strip()
        for p in plans
        if p.source_location is not None and p.source_location.unified_diff
    ]
    combined_diff = redact_sensitive_text("\n\n".join(diffs))

    files_list = ", ".join(f"`{_md_escape(f)}`" for f in files_modified) or "Standalone templates"
    findings_by_id = {f.finding_id: f for f in result.findings}
    lines: list[str] = [
        "## CloudSentinel Automated Remediation Plan",
        "",
        f"- **Scan ID**: `{_md_escape(result.scan_id)}`",
        f"- **Estimated Posture Score Impact**: `{before:.2f}` (`Grade {result.score.grade}`) "
        f"-> `{after:.2f}` (`Grade {after_posture.grade}`) (**{delta:+.2f} pts**)",
        f"- **Targeted Files**: {files_list}",
        "",
        "### Fixes & Source Locations",
        "",
        "| Finding | Check | Resource | Mode | File:Lines | Blast Radius | Rollback Hint |",
        "|---|---|---|---|---|---|---|",
    ]
    for plan in plans:
        f_obj = findings_by_id.get(plan.finding_id)
        res_label = _md_escape(f_obj.resource.name) if f_obj is not None else "-"
        loc_str = (
            f"`{_md_escape(plan.source_location.file_path)}:"
            f"{plan.source_location.start_line}-{plan.source_location.end_line}`"
            if plan.source_location is not None
            else "standalone"
        )
        lines.append(
            f"| `{_md_escape(plan.finding_id)}` | `{_md_escape(plan.check_id)}` | "
            f"{res_label} | `{plan.mode.value}` | {loc_str} | "
            f"{_md_escape(plan.blast_radius)} | {_md_escape(plan.rollback_hint)} |"
        )

    cost_lines = [
        f"- `{_md_escape(p.check_id)}` (`{_md_escape(p.finding_id)}`): {_md_escape(p.cost_note)}"
        for p in plans
        if p.cost_note
    ]
    if cost_lines:
        lines.extend(["", "### Cost Notes", "", *cost_lines])

    if combined_diff:
        # Neutralize triple backticks inside diff block to prevent markdown fence breakout
        safe_diff = combined_diff.replace("```", "~~~")
        lines.extend(["", "### Unified IaC Patch", "", "```diff", safe_diff, "```"])

    return RemediationPrDraft(
        title=title,
        branch_name=branch,
        base_branch=base_branch,
        body_markdown="\n".join(lines).rstrip() + "\n",
        before_score=before,
        estimated_after_score=after,
        score_delta=delta,
        files_modified=files_modified,
        combined_diff=combined_diff,
        dry_run=True,
    )


class GitHubPrClient:
    """Opens GitHub Pull Requests for remediation drafts (strictly dry-run unless apply=True)."""

    def __init__(
        self,
        *,
        repo_slug: str,
        token: str | None = None,
        api_base: str = "https://api.github.com",
        post_fn: HttpPostFn | None = None,
    ) -> None:
        self._repo_slug = repo_slug.strip("/")
        self._token = token
        self._api_base = api_base.rstrip("/")
        self._post = post_fn or _default_https_post

    def create_pr(self, draft: RemediationPrDraft, *, apply: bool = False) -> PrCreateResult:
        payload = {
            "title": draft.title,
            "head": draft.branch_name,
            "base": draft.base_branch,
            "body": draft.body_markdown,
        }
        if not apply:
            return PrCreateResult(
                provider="github",
                dry_run=True,
                branch_name=draft.branch_name,
                payload=payload,
            )
        if not self._token:
            raise CloudSentinelError("GitHub token is required when apply=True.")
        url = f"{self._api_base}/repos/{self._repo_slug}/pulls"
        headers = {
            "Authorization": f"Bearer {self._token}",
            "Accept": "application/vnd.github+json",
        }
        resp = self._post(url, headers, payload)
        return PrCreateResult(
            provider="github",
            dry_run=False,
            url=str(resp.get("html_url", "")) or None,
            number=int(resp["number"]) if "number" in resp else None,
            branch_name=draft.branch_name,
            payload=payload,
        )


class GitLabMrClient:
    """Opens GitLab Merge Requests for remediation drafts (strictly dry-run unless apply=True)."""

    def __init__(
        self,
        *,
        project_id: str,
        token: str | None = None,
        api_base: str = "https://gitlab.com/api/v4",
        post_fn: HttpPostFn | None = None,
    ) -> None:
        self._project_id = project_id.strip("/")
        self._token = token
        self._api_base = api_base.rstrip("/")
        self._post = post_fn or _default_https_post

    def create_mr(self, draft: RemediationPrDraft, *, apply: bool = False) -> PrCreateResult:
        payload = {
            "title": draft.title,
            "source_branch": draft.branch_name,
            "target_branch": draft.base_branch,
            "description": draft.body_markdown,
        }
        if not apply:
            return PrCreateResult(
                provider="gitlab",
                dry_run=True,
                branch_name=draft.branch_name,
                payload=payload,
            )
        if not self._token:
            raise CloudSentinelError("GitLab token is required when apply=True.")
        url = f"{self._api_base}/projects/{self._project_id}/merge_requests"
        headers = {"PRIVATE-TOKEN": self._token}
        resp = self._post(url, headers, payload)
        return PrCreateResult(
            provider="gitlab",
            dry_run=False,
            url=str(resp.get("web_url", "")) or None,
            number=int(resp["iid"]) if "iid" in resp else None,
            branch_name=draft.branch_name,
            payload=payload,
        )
