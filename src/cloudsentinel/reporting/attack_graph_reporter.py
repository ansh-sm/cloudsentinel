"""Mermaid, JSON, and zero-CDN interactive HTML attack-path graph exporter."""

from __future__ import annotations

import hashlib
import json
import re
from importlib import resources as pkg_resources
from typing import Any

from jinja2 import BaseLoader, Environment, StrictUndefined, TemplateNotFound

from cloudsentinel.core.models import AttackGraphSummary, ScanResult
from cloudsentinel.core.sanitizers import redact_sensitive_text, sanitize_terminal_text
from cloudsentinel.graph import analyze_attack_path_leverage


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


def _cypher_str(text: str) -> str:
    cleaned = sanitize_terminal_text(redact_sensitive_text(text))
    cleaned = cleaned.replace("\\", "\\\\").replace("'", "\\'")
    cleaned = cleaned.replace("\n", " ").replace("\r", " ")
    return cleaned


def _cypher_ident(raw: str, default: str = "RELATES_TO") -> str:
    safe = re.sub(r"[^A-Za-z0-9_]", "_", raw.strip())
    return safe or default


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
                "chokepoint_leverage": [],
            }
        raw = graph.model_dump(mode="json")
        raw["chokepoint_leverage"] = [
            item.model_dump(mode="json") for item in analyze_attack_path_leverage(graph)
        ]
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

    def render_cypher(self, result: ScanResult) -> str:
        """Render the attack graph as injection-safe idempotent Neo4j Cypher MERGE statements."""
        payload = self._build_payload(result)
        target_lbl = _cypher_str(str(payload["target_label"]))
        lines = [
            f"// CloudSentinel Neo4j Cypher Export (scan_id={_cypher_str(result.scan_id)})",
            f"// Target: {target_lbl}",
        ]
        declared_nodes: set[str] = set()
        emitted_edges: set[tuple[str, str, str]] = set()

        for node in payload["nodes"]:
            nid = str(node["node_id"])
            var = _mermaid_id(nid)
            if var in declared_nodes:
                continue
            declared_nodes.add(var)
            ntype = _cypher_ident(str(node.get("node_type", "Resource")).title(), "Resource")
            lbl = _cypher_str(str(node.get("label", nid)))
            sev = _cypher_str(str(node.get("severity", "INFO")))
            lines.append(
                f"MERGE ({var}:CloudSentinelNode:{ntype} {{uid: '{_cypher_str(nid)}'}})\n"
                f"  SET {var}.label = '{lbl}', {var}.severity = '{sev}', "
                f"{var}.node_type = '{_cypher_str(str(node.get('node_type', 'resource')))}';"
            )

        for edge in payload["edges"]:
            src = _mermaid_id(str(edge["source_id"]))
            dst = _mermaid_id(str(edge["target_id"]))
            if src not in declared_nodes or dst not in declared_nodes:
                continue
            rel = _cypher_ident(str(edge.get("relation", "RELATES_TO")).upper())
            sig = (src, rel, dst)
            if sig in emitted_edges:
                continue
            emitted_edges.add(sig)
            ev = _cypher_str(str(edge.get("evidence", "")))
            lines.append(f"MERGE ({src})-[:{rel} {{evidence: '{ev}'}}]->({dst});")

        if not declared_nodes:
            lines.append("// No nodes or attack paths present in scan result.")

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
