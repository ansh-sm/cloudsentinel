# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities privately rather than opening a public GitHub issue.

- Email: `security@cloudsentinel.example` (replace with maintainer security alias before public release)
- Include steps to reproduce, affected version, and potential impact.

## Tool Security Guarantees

- **Read-only scanner**: CloudSentinel never requires write permissions to scan an account (`docs/iam-policy.json`).
- **Untrusted account metadata**: Resource names, tags, and bucket policies from scanned accounts are treated as untrusted input and sanitized before rendering into HCL, HTML, Markdown, or terminal logs.
- **No silent auto-apply**: Remediation commands output code, diffs, and preflight warnings; they never mutate infrastructure without explicit opt-in and verification.
