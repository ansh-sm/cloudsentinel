# Live Kubernetes Cluster Scanning (`--provider k8s-cluster`)

CloudSentinel scans live Kubernetes API servers using **strictly read-only HTTP `GET` requests** and **never executes `kubeconfig` `user.exec` plugins** (`ADR-0018`).

Instead of executing arbitrary binaries referenced by a `kubeconfig`, pass a short-lived bearer token explicitly via `CLOUDSENTINEL_K8S_TOKEN` (or `--token-env`) or `--token-stdin`. When a bearer token is supplied, CloudSentinel uses it directly and ignores any `user.exec` block safely.

## Safe Token Generation One-Liners

### Amazon EKS
```bash
aws eks get-token --cluster-name <CLUSTER_NAME> --region <REGION> \
  | jq -r '.status.token' \
  | sentinel scan --provider k8s-cluster --kubeconfig ~/.kube/config --token-stdin
```

### Google GKE
```bash
CLOUDSENTINEL_K8S_TOKEN="$(gcloud auth print-access-token)" \
  sentinel scan --provider k8s-cluster --kubeconfig ~/.kube/config
```

### Azure AKS (or any cluster via `kubectl create token`)
```bash
# Short-lived (10-minute) read-only ServiceAccount token:
kubectl -n default create token cloudsentinel-readonly --duration=10m \
  | sentinel scan --provider k8s-cluster --kubeconfig ~/.kube/config --token-stdin
```

## Security Guarantees
- **Zero command execution**: `user.exec` blocks without an explicit `--token-env` / `--token-stdin` token fail closed (`EvaluationReason.NOT_SUPPORTED`).
- **Strict TLS verification**: Plaintext `http://` endpoints and `insecure-skip-tls-verify: true` are rejected fail-closed.
- **No token persistence**: Bearer tokens are scrubbed from `EvaluationIssue` messages and never written to `ScanResult` JSON, SQLite, or logs.

## Kubernetes checks

Live cluster scans evaluate the Kubernetes checks in the check catalogue. The full, generated list with severities and remediation guidance lives in [CHECKS.md](CHECKS.md); the Kubernetes checks are:

| Check | What it flags |
| --- | --- |
| `CS-K8S-001` | Privileged containers |
| `CS-K8S-002` | Containers running as root |
| `CS-K8S-003` | Host network, PID or IPC sharing |
| `CS-K8S-004` | Missing resource limits |
| `CS-K8S-005` | `:latest` or untagged images |
| `CS-K8S-006` | `cluster-admin` bindings |
| `CS-K8S-007` | Default service account use |
| `CS-K8S-008` | Namespaces without a default-deny NetworkPolicy |
| `CS-K8S-009` | Secrets in environment variables |
| `CS-K8S-010` | Privilege escalation allowed |
| `CS-K8S-011` | Writable root filesystem |
| `CS-K8S-012` | HostPath volumes |
| `CS-K8S-013` | Missing liveness or readiness probes |
| `CS-K8S-014` | Missing image pull policy |
| `CS-K8S-015` | Missing pod security labels |
| `CS-K8S-016` | Public LoadBalancer services |
| `CS-K8S-017` | Ingress without TLS |
| `CS-K8S-018` | Secrets in plaintext |
| `CS-K8S-019` | Wildcard RBAC permissions |
| `CS-K8S-020` | Missing seccomp profile |

## Scanning over the HTTP API

Kubernetes manifests can also be scanned through the HTTP API. Start the API server, then send a `POST` request to `/v1/scan` with the `kubernetes` provider and a manifest path:

```bash
curl -X POST http://localhost:8000/v1/scan \
  -H 'Content-Type: application/json' \
  -d '{"provider": "kubernetes", "manifest_path": "k8s/", "cluster_name": "prod"}'
```

The request body accepts:

| Field | Type | Notes |
| --- | --- | --- |
| `provider` | string | Provider to scan. Use `kubernetes` for manifest scans. Defaults to `aws`. |
| `manifest_path` | string | Path to a manifest file or directory. Required for the `kubernetes` provider. |
| `cluster_name` | string | Name used to label the scanned cluster. Defaults to `manifest-cluster`. |
| `regions` | array of strings | Cloud regions for cloud providers. Defaults to `["us-east-1"]`. Not used for Kubernetes. |
| `services` | array of strings | Optional list of services to scan for cloud providers. Not used for Kubernetes. |
| `use_aws` | boolean | Whether to use live AWS APIs for cloud scans. Defaults to `false`. Not used for Kubernetes. |

The scan runs as a background job. The response includes a job ID that can be polled for status and results, and invalid requests, such as a missing `manifest_path` for the `kubernetes` provider, return an error response describing the problem instead of starting a job.

Note that this endpoint scans manifests. Live cluster scanning with a kubeconfig and bearer token is currently available through the CLI, as described at the top of this page.
