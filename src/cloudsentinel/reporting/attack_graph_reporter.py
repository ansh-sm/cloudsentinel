"""Mermaid, JSON, and zero-CDN interactive HTML attack-path graph exporter."""

from __future__ import annotations

import hashlib
import json
from importlib import resources as pkg_resources
from typing import Any

from jinja2 import BaseLoader, Environment, StrictUndefined, TemplateNotFound

from cloudsentinel.core.models import AttackGraphSummary, ScanResult
from cloudsentinel.core.sanitizers import redact_sensitive_text, sanitize_terminal_text


class _AttackGraphTemplateLoader(BaseLoader):
    def get_source(self, environment: Environment, template: str) -> tuple[str, str, Any]:
        del environment
        try:
            ref = pkg_resources.files("cloudsentinel.reporting.templates").joinpath(template)
            source = ref.read_text(encoding="utf-8")
        except (FileNotFoundError, OSError) as exc:
            raise TemplateNotFound(template) from exc
        return source, template, lambda: True


def _mermaid_id(node_id: str) -> str:
    digest = hashlib.sha256(node_id.encode("utf-8")).hexdigest()[:10]
    return f"n_{digest}"


def _mermaid_label(text: str) -> str:
    cleaned = sanitize_terminal_text(redact_sensitive_text(text))
    for ch in ('"', "'", "`", "[", "]", "(", ")", "{", "}", "<", ">", ";", "\n", "\r"):
        cleaned = cleaned.replace(ch, " ")
    return " ".join(cleaned.split())


class AttackGraphReporter:
    """Exports ScanResult.attack_graph as JSON, Mermaid flowchart, or interactive HTML."""

    def __init__(self) -> None:
        self._env = Environment(
            loader=_AttackGraphTemplateLoader(),
            autoescape=True,
            undefined=StrictUndefined,
        )

    def _build_payload(self, result: ScanResult) -> dict[str, Any]:
        graph: AttackGraphSummary | None = result.attack_graph
        if graph is None:
            return {
                "scan_id": result.scan_id,
                "target_label": redact_sensitive_text(result.target_label),
                "node_count": 0,
                "edge_count": 0,
                "toxic_combinations_count": 0,
                "privesc_paths_count": 0,
                "nodes": [],
                "edges": [],
                "paths": [],
            }
        raw = graph.model_dump(mode="json")
        # Redact every string field cleanly via JSON round-trip
        redacted = json.loads(redact_sensitive_text(json.dumps(raw, sort_keys=True)))
        return {
            "scan_id": result.scan_id,
            "target_label": redact_sensitive_text(result.target_label),
            **redacted,
        }

    def render_json(self, result: ScanResult) -> str:
        """Render the attack graph and detected chains as redacted JSON."""
        return json.dumps(self._build_payload(result), indent=2, sort_keys=True)

    def render_mermaid(self, result: ScanResult) -> str:
        """Render detected attack-path chains as an injection-safe Mermaid flowchart."""
        payload = self._build_payload(result)
        lines = [
            "flowchart LR",
            f"  %% CloudSentinel Attack Graph ({_mermaid_label(str(payload['target_label']))})",
        ]
        declared_nodes: set[str] = set()
        emitted_edges: set[tuple[str, str, str]] = set()

        for path in payload["paths"]:
            for node in path.get("nodes", []):
                mid = _mermaid_id(str(node["node_id"]))
                if mid not in declared_nodes:
                    declared_nodes.add(mid)
                    lbl = _mermaid_label(str(node["label"]))
                    lines.append(f'  {mid}["{lbl}"]')
            for edge in path.get("edges", []):
                src = _mermaid_id(str(edge["source_id"]))
                dst = _mermaid_id(str(edge["target_id"]))
                rel = _mermaid_label(str(edge["relation"]))
                sig = (src, dst, rel)
                if sig not in emitted_edges:
                    emitted_edges.add(sig)
                    lines.append(f'  {src} -->|"{rel}"| {dst}')

        if not declared_nodes:
            lines.append('  clean["No toxic combinations or IAM privilege-escalation paths"]')

        return "\n".join(lines).rstrip() + "\n"

    def render_html(self, result: ScanResult) -> str:
        """Render a self-contained, zero-CDN, XSS-safe interactive attack-path HTML viewer."""
        payload = self._build_payload(result)
        # Escape `<`, `>`, `&` inside inline JSON so `</script>` breakout is impossible
        safe_json = (
            json.dumps(payload, sort_keys=True)
            .replace("<", "\\u003c")
            .replace(">", "\\u003e")
            .replace("&", "\\u0026")
        )
        template = self._env.get_template("attack_graph.html.j2")
        return template.render(**payload, graph_json_safe=safe_json)
