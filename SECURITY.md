# Security Policy

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately using **GitHub Private Vulnerability Reporting** (`Security` -> `Advisories` -> `Report a vulnerability` in `ansh-sm/cloudsentinel`).

Please include:
- Steps to reproduce and affected version or commit SHA
- Potential impact (for example: path traversal, report XSS, HCL/YAML injection, credential leakage, or unintended mutation)
- Any suggested fix or mitigation

We aim to acknowledge private reports within **72 hours** and provide a remediation timeline for confirmed issues.

## Tool Security Guarantees

- **Read-only scanner**: CloudSentinel never requires write permissions to scan an account (`docs/iam-policy.json`) or Kubernetes manifests.
- **Offline Helm/Kustomize rendering**: Local directory rendering runs with `shell=False`, symlink/size guards, and no remote chart/base fetching.
- **Untrusted metadata sanitization**: Resource names, tags, bucket policies, and manifest values are treated as untrusted input and sanitized before rendering into HCL, YAML, HTML, Markdown, SARIF, or terminal logs.
- **No silent auto-apply**: Remediation commands emit code, diffs, and preflight warnings; they never mutate infrastructure without explicit opt-in and verification.
- **Fork PR CI safety**: All CI and CodeQL workflows trigger on `pull_request` (never `pull_request_target`) with least-privilege tokens (`contents: read`).
