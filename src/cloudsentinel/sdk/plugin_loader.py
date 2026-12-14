"""Entry-point plugin discovery and validation for external CheckPlugin packages."""

from __future__ import annotations

import inspect
import re
from collections.abc import Callable, Iterable
from importlib import metadata as importlib_metadata
from typing import Any

from pydantic import BaseModel, ConfigDict

from cloudsentinel.core.interfaces import CheckPlugin
from cloudsentinel.core.models import CheckMetadata
from cloudsentinel.core.sanitizers import redact_sensitive_text, sanitize_terminal_text

PLUGIN_ENTRYPOINT_GROUP = "cloudsentinel.checks"
_CHECK_ID_RE = re.compile(r"^[A-Z0-9][A-Z0-9_-]{2,47}$")


class PluginLoadIssue(BaseModel):
    """Non-fatal diagnostic emitted when a third-party entry-point plugin fails to load."""

    model_config = ConfigDict(frozen=True)

    plugin_name: str
    reason: str
    error: str


class PluginDiscoveryResult(BaseModel):
    """Result of loading external CheckPlugin entry points."""

    model_config = ConfigDict(frozen=True, arbitrary_types_allowed=True)

    checks: tuple[CheckPlugin, ...] = ()
    issues: tuple[PluginLoadIssue, ...] = ()


def validate_plugin_check(
    candidate: object,
    *,
    reserved_ids: frozenset[str] = frozenset(),
) -> list[CheckPlugin]:
    """Instantiate (if class/factory) and validate one or more CheckPlugin objects."""
    resolved = candidate
    if inspect.isclass(resolved) or (callable(resolved) and not isinstance(resolved, CheckPlugin)):
        resolved = resolved()

    items: list[object] = list(resolved) if isinstance(resolved, (list, tuple)) else [resolved]
    validated: list[CheckPlugin] = []
    for item in items:
        if not isinstance(item, CheckPlugin):
            raise TypeError(f"Plugin object {item!r} does not implement CheckPlugin protocol.")
        meta = getattr(item, "metadata", None)
        if not isinstance(meta, CheckMetadata):
            raise TypeError(f"Plugin {item!r} metadata must be an instance of CheckMetadata.")
        if not _CHECK_ID_RE.match(meta.id):
            raise ValueError(f"Invalid plugin check ID '{meta.id}'.")
        if meta.id in reserved_ids:
            raise ValueError(f"Plugin check ID '{meta.id}' conflicts with an existing check ID.")
        if not meta.rationale.strip():
            raise ValueError(f"Plugin check '{meta.id}' must define non-empty rationale.")
        validated.append(item)
    return validated


def discover_entry_point_plugins(
    *,
    group: str = PLUGIN_ENTRYPOINT_GROUP,
    reserved_ids: frozenset[str] = frozenset(),
    entry_points_fn: Callable[[], Iterable[Any]] | None = None,
) -> PluginDiscoveryResult:
    """Discover installed pip check plugins via `importlib.metadata.entry_points`."""
    eps = (
        list(entry_points_fn())
        if entry_points_fn is not None
        else list(importlib_metadata.entry_points(group=group))
    )
    checks: list[CheckPlugin] = []
    issues: list[PluginLoadIssue] = []
    seen_ids = set(reserved_ids)

    for ep in sorted(eps, key=lambda item: str(getattr(item, "name", ""))):
        ep_name = sanitize_terminal_text(str(getattr(ep, "name", "unknown")))
        try:
            loaded_obj = ep.load()
            for chk in validate_plugin_check(loaded_obj, reserved_ids=frozenset(seen_ids)):
                seen_ids.add(chk.metadata.id)
                checks.append(chk)
        except Exception as exc:
            issues.append(
                PluginLoadIssue(
                    plugin_name=ep_name,
                    reason="plugin_load_failed",
                    error=redact_sensitive_text(sanitize_terminal_text(str(exc))),
                )
            )

    return PluginDiscoveryResult(checks=tuple(checks), issues=tuple(issues))
