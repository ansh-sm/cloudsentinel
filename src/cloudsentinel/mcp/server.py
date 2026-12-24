"""Strictly read-only MCP stdio (JSON-RPC 2.0) server exposing posture & fix inspection."""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any, TextIO

from cloudsentinel import __version__
from cloudsentinel.core.models import (
    AttackPath,
    Finding,
    FindingStatus,
    ProviderType,
    RemediationFormat,
    Resource,
    ScanResult,
    Severity,
)
from cloudsentinel.core.sanitizers import (
    redact_mapping,
    redact_sensitive_text,
    sanitize_terminal_text,
)
from cloudsentinel.graph import analyze_attack_path_leverage
from cloudsentinel.remediation import (
    KubernetesRemediationGenerator,
    TerraformRemediationGenerator,
)
from cloudsentinel.storage import SQLiteScanRepository

MCP_PROTOCOL_VERSION = "2024-11-05"
_MAX_JSON_BYTES = 50 * 1024 * 1024  # 50 MiB cap against DoS on scan JSON load
_MAX_FIELD_CHARS = 16_000
_MAX_REQUEST_LINE_BYTES = 1 * 1024 * 1024

READ_ONLY_TOOL_NAMES: frozenset[str] = frozenset(
    {"get_score", "list_findings", "get_fix", "explain_attack_path"}
)

_READONLY_ANNOTATIONS = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}


_CODE_KEYS: frozenset[str] = frozenset({"code", "import_block", "unified_diff"})


def sanitize_mcp_payload(data: Any, *, preserve_newlines: bool = False) -> Any:
    """Redact credentials/account IDs and strip ANSI/control chars from MCP tool outputs."""
    redacted = redact_mapping(data)
    if isinstance(redacted, dict):
        return {
            str(k): sanitize_mcp_payload(v, preserve_newlines=(str(k) in _CODE_KEYS))
            for k, v in redacted.items()
        }
    if isinstance(redacted, list):
        return [
            sanitize_mcp_payload(item, preserve_newlines=preserve_newlines) for item in redacted
        ]
    if isinstance(redacted, str):
        cleaned = (
            redact_sensitive_text(redacted).replace("\x00", "")
            if preserve_newlines
            else sanitize_terminal_text(redacted)
        )
        if len(cleaned) > _MAX_FIELD_CHARS:
            return cleaned[:_MAX_FIELD_CHARS] + "\n...[truncated]"
        return cleaned
    return redacted


def load_scan_result_for_mcp(
    *,
    db_path: Path | None = None,
    from_json: Path | None = None,
    scan_id: str | None = None,
) -> ScanResult:
    """Load an immutable, already-completed ScanResult from SQLite or exported JSON."""
    if from_json is not None:
        resolved = from_json.resolve()
        if not resolved.is_file():
            raise FileNotFoundError(f"Scan JSON file not found: {resolved}")
        size = resolved.stat().st_size
        if size > _MAX_JSON_BYTES:
            raise ValueError(f"Scan JSON exceeds {_MAX_JSON_BYTES} byte limit ({size} bytes).")
        raw_text = resolved.read_text(encoding="utf-8")
        return ScanResult.model_validate_json(raw_text)

    if db_path is not None:
        resolved_db = db_path.resolve()
        if not resolved_db.is_file():
            raise FileNotFoundError(f"Scan SQLite database not found: {resolved_db}")
        repo = SQLiteScanRepository(resolved_db)
        loaded = repo.get_scan(scan_id) if scan_id else repo.get_latest()
        if loaded is None:
            raise LookupError("No matching CloudSentinel scan found in database.")
        return loaded

    raise ValueError("Provide either --from-json or --db containing a recorded scan.")


def _finding_summary(f: Finding) -> dict[str, Any]:
    return {
        "finding_id": f.finding_id,
        "check_id": f.check_id,
        "title": f.title,
        "severity": f.severity.value,
        "confidence": f.confidence.value,
        "status": f.status.value,
        "resource": {
            "uid": f.resource.uid,
            "name": f.resource.name,
            "service": f.resource.service,
            "region": f.resource.region,
            "resource_type": f.resource.resource_type,
        },
        "risk_score": round(f.risk.final_risk, 2) if f.risk is not None else 0.0,
        "compliance": [
            f"{framework}:{control_id}"
            for framework, controls in sorted(f.metadata.compliance.items())
            for control_id in controls
        ],
    }


def _explain_single_path(path: AttackPath) -> dict[str, Any]:
    hop_steps: list[dict[str, str]] = []
    for idx, edge in enumerate(path.edges):
        src = path.nodes[idx] if idx < len(path.nodes) else None
        dst = path.nodes[idx + 1] if idx + 1 < len(path.nodes) else None
        hop_steps.append(
            {
                "step": str(idx + 1),
                "from": src.label if src is not None else edge.source_id,
                "relation": edge.relation,
                "to": dst.label if dst is not None else edge.target_id,
                "evidence": edge.evidence,
            }
        )
    chain_summary = " -> ".join(node.label for node in path.nodes)
    return {
        "path_id": path.path_id,
        "category": path.category,
        "title": path.title,
        "severity": path.severity.value,
        "confidence": path.confidence.value,
        "risk_score": path.risk_score,
        "mitre_attack": list(path.mitre_attack),
        "remediation_priority": path.remediation_priority,
        "chain": chain_summary,
        "hops": hop_steps,
        "narrative": (
            f"[{path.severity.value} | confidence={path.confidence.value} | "
            f"risk={path.risk_score}] Path {path.path_id} traverses {len(path.edges)} "
            f"hop(s): {chain_summary}. Recommended priority: {path.remediation_priority}"
        ),
    }


class CloudSentinelMcpServer:
    """Read-only JSON-RPC 2.0 stdio server adhering to MCP tool semantics."""

    def __init__(self, scan_result: ScanResult) -> None:
        self._scan = scan_result
        self._tf_gen = TerraformRemediationGenerator()
        self._k8s_gen = KubernetesRemediationGenerator()
        self._handlers: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
            "get_score": self._tool_get_score,
            "list_findings": self._tool_list_findings,
            "get_fix": self._tool_get_fix,
            "explain_attack_path": self._tool_explain_attack_path,
        }

    def tool_definitions(self) -> list[dict[str, Any]]:
        """Return MCP `tools/list` descriptors strictly pinned to read-only tools."""
        return [
            {
                "name": "get_score",
                "description": (
                    "Read-only summary of posture score (0-100), grade, evaluated/unevaluated "
                    "resource coverage, subscores, and top-3 marginal-gain fixes."
                ),
                "annotations": dict(_READONLY_ANNOTATIONS),
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": False,
                },
            },
            {
                "name": "list_findings",
                "description": (
                    "Filter and paginate read-only security findings from the loaded scan."
                ),
                "annotations": dict(_READONLY_ANNOTATIONS),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "severity": {
                            "type": "string",
                            "enum": [s.value for s in Severity],
                        },
                        "service": {"type": "string"},
                        "status": {
                            "type": "string",
                            "enum": [st.value for st in FindingStatus],
                        },
                        "check_id": {"type": "string"},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
                        "offset": {"type": "integer", "minimum": 0, "default": 0},
                    },
                    "additionalProperties": False,
                },
            },
            {
                "name": "get_fix",
                "description": (
                    "Generate a read-only Terraform (>=1.5) or Kubernetes YAML remediation "
                    "snippet with blast-radius notes and rollback hints for a given finding_id. "
                    "Never mutates live infrastructure or workspace files."
                ),
                "annotations": dict(_READONLY_ANNOTATIONS),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "finding_id": {"type": "string", "minLength": 1},
                        "format": {
                            "type": "string",
                            "enum": ["terraform", "opentofu", "cloudformation", "awscli"],
                            "default": "terraform",
                        },
                    },
                    "required": ["finding_id"],
                    "additionalProperties": False,
                },
            },
            {
                "name": "explain_attack_path",
                "description": (
                    "Read-only explanation of exploitable multi-hop attack paths, MITRE ATT&CK "
                    "techniques, per-hop evidence, and highest-leverage chokepoints."
                ),
                "annotations": dict(_READONLY_ANNOTATIONS),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path_id": {"type": "string"},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 10},
                    },
                    "additionalProperties": False,
                },
            },
        ]

    def _tool_get_score(self, args: dict[str, Any]) -> dict[str, Any]:
        del args
        s = self._scan.score
        return {
            "scan_id": self._scan.scan_id,
            "scanner_version": self._scan.scanner_version,
            "provider": self._scan.provider.value,
            "target_label": self._scan.target_label,
            "completed_at": self._scan.completed_at.isoformat(),
            "overall": s.overall,
            "grade": s.grade,
            "resources_scanned": self._scan.resources_scanned,
            "evaluated_resources": s.evaluated_resources,
            "unevaluated_resources": s.unevaluated_resources,
            "coverage_pct": s.coverage_pct,
            "by_service": s.by_service,
            "by_category": s.by_category,
            "top_fixes": [fx.model_dump(mode="json") for fx in s.top_fixes],
            "evaluation_issues_count": len(self._scan.evaluation_issues),
            "evaluation_issues": [
                {
                    "collector": iss.collector,
                    "reason": iss.reason.value,
                    "message": iss.message,
                    "resource_uid": iss.resource_uid,
                }
                for iss in self._scan.evaluation_issues[:25]
            ],
            "integrity_hash": self._scan.integrity_hash,
        }

    def _tool_list_findings(self, args: dict[str, Any]) -> dict[str, Any]:
        sev_raw = args.get("severity")
        status_raw = args.get("status")
        service_raw = args.get("service")
        check_id_raw = args.get("check_id")
        limit = int(args.get("limit", 50))
        offset = int(args.get("offset", 0))
        if limit < 1 or limit > 200:
            raise ValueError("limit must be between 1 and 200.")
        if offset < 0:
            raise ValueError("offset must be >= 0.")

        sev_filter = Severity(str(sev_raw).upper()) if sev_raw else None
        status_filter = FindingStatus(str(status_raw).upper()) if status_raw else None
        service_filter = str(service_raw).strip().lower() if service_raw else None
        check_filter = str(check_id_raw).strip().upper() if check_id_raw else None

        filtered = [
            f
            for f in self._scan.findings
            if (sev_filter is None or f.severity == sev_filter)
            and (status_filter is None or f.status == status_filter)
            and (service_filter is None or f.resource.service.lower() == service_filter)
            and (check_filter is None or f.check_id.upper() == check_filter)
        ]
        page = [_finding_summary(f) for f in filtered[offset : offset + limit]]
        return {
            "scan_id": self._scan.scan_id,
            "total": len(filtered),
            "limit": limit,
            "offset": offset,
            "items": page,
        }

    def _tool_get_fix(self, args: dict[str, Any]) -> dict[str, Any]:
        finding_id = str(args.get("finding_id", "")).strip()
        if not finding_id:
            raise ValueError("finding_id is required.")
        fmt_raw = str(args.get("format", "terraform")).strip().lower()
        target_fmt = RemediationFormat(fmt_raw)
        finding = next((f for f in self._scan.findings if f.finding_id == finding_id), None)
        if finding is None:
            raise LookupError(f"Finding '{finding_id}' not found in loaded scan.")

        raw_facts = dict(finding.evidence[0].raw_facts) if finding.evidence else {}
        remediation = None
        if finding.resource.provider == ProviderType.KUBERNETES:
            if self._k8s_gen.supports(finding.check_id, RemediationFormat.KUBERNETES_YAML):
                attrs = {
                    k: raw_facts[k]
                    for k in ("file_path", "start_line", "end_line", "kind", "name", "namespace")
                    if k in raw_facts
                }
                synthetic = Resource(
                    uid=finding.resource.uid,
                    provider=finding.resource.provider,
                    account_id=finding.resource.account_id,
                    region=finding.resource.region,
                    service=finding.resource.service,
                    resource_type=finding.resource.resource_type,
                    native_id=finding.resource.native_id,
                    name=finding.resource.name,
                    attributes=attrs,
                )
                remediation = self._k8s_gen.generate(finding, synthetic)
        elif self._tf_gen.supports(finding.check_id, target_fmt):
            synthetic = Resource(
                uid=finding.resource.uid,
                provider=finding.resource.provider,
                account_id=finding.resource.account_id,
                region=finding.resource.region,
                service=finding.resource.service,
                resource_type=finding.resource.resource_type,
                native_id=finding.resource.native_id,
                name=finding.resource.name,
                attributes=raw_facts,
            )
            remediation = self._tf_gen.generate(finding, synthetic, fmt=target_fmt)

        return {
            "scan_id": self._scan.scan_id,
            "finding": _finding_summary(finding),
            "remediation": (
                remediation.model_dump(mode="json") if remediation is not None else None
            ),
        }

    def _tool_explain_attack_path(self, args: dict[str, Any]) -> dict[str, Any]:
        graph = self._scan.attack_graph
        if graph is None:
            return {
                "scan_id": self._scan.scan_id,
                "node_count": 0,
                "edge_count": 0,
                "paths": [],
                "chokepoint_leverage": [],
            }

        path_id = str(args.get("path_id", "")).strip() or None
        limit = int(args.get("limit", 10))
        if limit < 1 or limit > 50:
            raise ValueError("limit must be between 1 and 50.")

        if path_id is not None:
            match = next((p for p in graph.paths if p.path_id == path_id), None)
            if match is None:
                raise LookupError(f"Attack path '{path_id}' not found in loaded scan.")
            selected = [match]
        else:
            selected = list(graph.paths[:limit])

        chokepoints = [item.model_dump(mode="json") for item in analyze_attack_path_leverage(graph)]
        return {
            "scan_id": self._scan.scan_id,
            "node_count": graph.node_count,
            "edge_count": graph.edge_count,
            "toxic_combinations_count": graph.toxic_combinations_count,
            "privesc_paths_count": graph.privesc_paths_count,
            "paths": [_explain_single_path(p) for p in selected],
            "chokepoint_leverage": chokepoints[:10],
        }

    def handle_request(self, request: dict[str, Any]) -> dict[str, Any] | None:
        """Process one parsed JSON-RPC 2.0 request and return response (or None for notify)."""
        req_id = request.get("id")
        method = request.get("method")
        params = request.get("params") or {}
        if not isinstance(method, str):
            return self._error(req_id, -32600, "Invalid Request: missing string method.")
        if not isinstance(params, dict):
            return self._error(req_id, -32602, "Invalid params: expected JSON object.")

        # JSON-RPC notifications (no "id") receive no response per spec
        if method == "notifications/initialized" and req_id is None:
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {
                        "name": "cloudsentinel-readonly-mcp",
                        "version": __version__,
                    },
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": self.tool_definitions()},
            }

        if method == "tools/call":
            name = params.get("name")
            raw_args = params.get("arguments") or {}
            if not isinstance(name, str) or name not in READ_ONLY_TOOL_NAMES:
                return self._error(
                    req_id,
                    -32602,
                    f"Unknown or non-read-only tool requested: '{name}'.",
                )
            if not isinstance(raw_args, dict):
                return self._error(req_id, -32602, "Tool arguments must be a JSON object.")
            handler = self._handlers[name]
            try:
                payload = sanitize_mcp_payload(handler(raw_args))
            except (LookupError, ValueError) as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "isError": True,
                        "content": [
                            {
                                "type": "text",
                                "text": sanitize_terminal_text(redact_sensitive_text(str(exc))),
                            }
                        ],
                    },
                }
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "isError": False,
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(payload, indent=2, sort_keys=True),
                        }
                    ],
                },
            }

        if req_id is None:
            return None
        return self._error(req_id, -32601, f"Method '{method}' not supported.")

    @staticmethod
    def _error(req_id: Any, code: int, message: str) -> dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": code, "message": sanitize_terminal_text(message)},
        }

    def serve_stdio(
        self,
        *,
        stdin: TextIO | None = None,
        stdout: TextIO | None = None,
    ) -> None:
        """Serve newline-delimited JSON-RPC 2.0 MCP requests over stdio until EOF."""
        in_stream = stdin or sys.stdin
        out_stream = stdout or sys.stdout
        for raw_line in in_stream:
            line = raw_line.strip()
            if not line:
                continue
            if len(line.encode("utf-8")) > _MAX_REQUEST_LINE_BYTES:
                resp = self._error(None, -32600, "JSON-RPC request line exceeds size cap.")
                out_stream.write(json.dumps(resp) + "\n")
                out_stream.flush()
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                resp = self._error(None, -32700, "Parse error: malformed JSON.")
                out_stream.write(json.dumps(resp) + "\n")
                out_stream.flush()
                continue
            if not isinstance(msg, dict):
                resp = self._error(None, -32600, "Invalid Request: expected JSON object.")
                out_stream.write(json.dumps(resp) + "\n")
                out_stream.flush()
                continue
            out = self.handle_request(msg)
            if out is not None:
                out_stream.write(json.dumps(out) + "\n")
                out_stream.flush()
