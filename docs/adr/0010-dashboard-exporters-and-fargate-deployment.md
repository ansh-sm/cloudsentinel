# ADR-0010: Zero-CDN Dashboard, HTTPS-Only Notifications, and Fargate Deployment

- **Status**: Accepted
- **Date**: 2026-12-14

## Context

Shipping a browser UI, outbound alert/ticketing clients, metrics scraping, and customer-account Terraform deployment expands CloudSentinel's attack surface across XSS, credential exposure, SSRF/plain-HTTP leakage, and IAM over-privileging in deployed scanners.

## Decision

1. **Authenticated Zero-CDN Web Dashboard (`GET /`)**: Render the multi-tab UI (`dashboard.html.j2`) from a single Jinja2 bundle using inline SVG graphics, strict `autoescape=True`, `<`/`>`/`&` -> `\u003c`/`\u003e`/`\u0026` JSON payload escaping, DOM `textContent` assignment, and mandatory `Depends(auth_dep)` API-key gating (matching `/v1/*`).
2. **Dry-run HTTPS-only notifiers & redacted Prometheus `/metrics`**: Slack, Teams, HMAC-signed Webhooks, Jira, and GitHub Issues default to `apply=False`, enforce `https://`, reject credentials via CLI flags in favor of `CLOUDSENTINEL_*` environment variables, and sanitize all account IDs (`********9012`) before rendering payloads or Prometheus labels.
3. **Least-privilege non-root ECS Fargate module (`deploy/terraform/aws-scanner`)**: Deploy the scheduled scanner in private subnets without public IP assignment (`assign_public_ip = false`), `readonlyRootFilesystem = true`, UID `10001:10001`, CMK-encrypted logs (`365`-day retention), resource-scoped read-only IAM ARNs (`101/101` Checkov checks passing with zero skips), and optional external S3 bucket output.

## Consequences

- Security teams can operate the dashboard and Prometheus endpoint behind air-gapped or private networks with zero CDN fetches.
- Deployers get a Checkov-clean (`0` skipped checks) Terraform starter validated directly in CI on every PR.
