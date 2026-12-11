"""Git-reviewable baseline and finding suppression config management."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import date
from pathlib import Path

import yaml

from cloudsentinel.core.config import SuppressionEntry
from cloudsentinel.core.exceptions import ConfigurationError
from cloudsentinel.core.models import Finding, FindingStatus, ScanResult


def load_suppression_entries(
    path: Path, *, today: date | None = None
) -> tuple[list[SuppressionEntry], list[SuppressionEntry]]:
    """Load suppressions YAML and split into (active, expired) entries."""
    if not path.exists():
        return [], []
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if raw is None:
        return [], []
    if not isinstance(raw, dict):
        raise ConfigurationError("Baseline/suppressions YAML must be a mapping")

    items = raw.get("suppressions", [])
    if not isinstance(items, list):
        raise ConfigurationError("'suppressions' must be a list")

    ref_date = today or date.today()
    active: list[SuppressionEntry] = []
    expired: list[SuppressionEntry] = []

    for item in items:
        entry = SuppressionEntry.model_validate(item)
        if entry.expires_on:
            exp = date.fromisoformat(entry.expires_on)
            if exp < ref_date:
                expired.append(entry)
                continue
        active.append(entry)

    return active, expired


def apply_suppressions(
    findings: Sequence[Finding],
    suppressions: Sequence[SuppressionEntry],
) -> tuple[Finding, ...]:
    """Mark findings matching active suppressions as SUPPRESSED."""
    suppressed_ids = {s.finding_id for s in suppressions}
    if not suppressed_ids:
        return tuple(findings)

    updated: list[Finding] = []
    for f in findings:
        if f.finding_id in suppressed_ids and f.status in {
            FindingStatus.OPEN,
            FindingStatus.REGRESSED,
        }:
            updated.append(f.model_copy(update={"status": FindingStatus.SUPPRESSED}))
        else:
            updated.append(f)
    return tuple(updated)


def generate_baseline_yaml(
    result: ScanResult,
    *,
    owner: str,
    reason: str,
    expires_on: str | None = None,
) -> str:
    """Serialize all open findings in a ScanResult to a git-reviewable YAML baseline."""
    if expires_on is not None:
        date.fromisoformat(expires_on)  # validate ISO date

    entries = [
        {
            "finding_id": f.finding_id,
            "check_id": f.check_id,
            "resource": f.resource.name,
            "owner": owner,
            "reason": reason,
            **({"expires_on": expires_on} if expires_on else {}),
        }
        for f in result.findings
        if f.status in {FindingStatus.OPEN, FindingStatus.REGRESSED}
    ]
    return yaml.safe_dump({"suppressions": entries}, sort_keys=False)
