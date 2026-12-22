# ADR-0016: Strictly Read-Only MCP Stdio Server (`sentinel mcp serve`)

- **Status:** Accepted
- **Date:** 2026-12-23
- **Milestone:** Section B.5 (`v1.7.0`)

## Context
Security engineers and DevOps teams want AI coding assistants and IDE agents to query CloudSentinel posture scores, inspect findings, generate non-destructive remediation snippets, and trace multi-hop attack paths directly inside their editor without adding third-party MCP SDK dependencies (and their transitive CVE surface) or risking unintended cloud/filesystem mutations.

## Decision
1. **Zero-Dependency JSON-RPC 2.0 Stdio Server (`src/cloudsentinel/mcp/server.py`)**: Implement MCP `2024-11-05` stdio transport directly over Pydantic models and the Python standard library, keeping runtime dependencies and `pip-audit` CVE exposure unchanged.
2. **Strict Read-Only Surface (`READ_ONLY_TOOL_NAMES`)**: Expose only `get_score`, `list_findings`, `get_fix`, and `explain_attack_path`—all annotated with `readOnlyHint=true` and `destructiveHint=false`. No live scan triggers, `--apply` execution, file writes, or outbound webhooks are registered or reachable.
3. **Immutable Snapshot Backing (`--db` / `--from-json`)**: Operate strictly on persisted SQLite scan results (`SQLiteScanRepository`) or size-capped (`<= 50 MiB`) exported JSON scan payloads.
4. **Sanitization & Indirect Prompt-Injection Defense (`sanitize_mcp_payload`)**: Recursively mask 12-digit AWS account IDs and `AKIA`/`ASIA` credentials, strip ANSI/control characters, flatten newlines in untrusted metadata fields, cap field lengths (`16,000` chars), and send all startup diagnostics strictly to `stderr`.

## Consequences
- Compatible with any MCP-capable client supporting stdio transport with zero extra packages.
- Cannot run live scans or apply fixes on behalf of a prompt—eliminating tool-poisoning and accidental prod mutation blast radius by design.
