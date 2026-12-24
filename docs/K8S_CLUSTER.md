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
