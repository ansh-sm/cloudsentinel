# ADR-0015: Isolated Sandbox Verified Remediation (`sentinel fix --verify`)

## Status
Accepted

## Context
Generated fixes must prove two things before engineers trust them: (1) applying the fix actually closes the target finding, and (2) applying it introduces zero regressions on neighboring controls — without ever risking a live AWS account or production Kubernetes cluster.

## Options Considered
1. **Prompt users to run `--apply` against their working repo and live account, then run `sentinel verify`**: leaves rollback and isolation risk on the engineer's live state.
2. **Add an isolated sandbox verification loop (`sentinel fix --verify`)**:
   - Fail-closed sandbox guardrails (`assert_sandbox_only_aws`, `assert_sandbox_only_k8s_context`): refuse `--aws` or non-loopback endpoints for AWS and refuse non-local contexts (`kind-*`, `k3d-*`, `minikube`, `docker-desktop`, `rancher-desktop`, `colima`) for Kubernetes.
   - Clone/stage fixes in a temporary sandbox directory (`tempfile.TemporaryDirectory`), leaving source manifests untouched.
   - Validate via `kubeconform -strict` / `kubectl apply --dry-run=server` (Kubernetes when available/requested) or `terraform fmt -check` + LocalStack/Moto sandbox applier (AWS).
   - Re-scan **only** the affected resources/services and verify BOTH `fixed_count == len(findings)` AND `regressions_count == 0`.

## Decision
Adopted Option 2 (`src/cloudsentinel/remediation/sandbox.py` and `--verify` flag on `sentinel fix`).

## Consequences
- Positive: Closed-loop proof of fix closure and zero regressions inside an ephemeral sandbox; production accounts and clusters are structurally unreachable via `--verify`.
- Tradeoff: Full schema/`--dry-run=server` Kubernetes checks require `kubeconform` or a local `kind` cluster; when omitted locally, offline collector/check re-evaluation still runs and reports skipped binary checks transparently.
