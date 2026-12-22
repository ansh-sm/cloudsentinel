# Cross-Layer Kubernetes → AWS Security Lab (`INTENTIONALLY INSECURE`)

> **WARNING**: Manifests in `irsa-vulnerable.yaml` are **INTENTIONALLY INSECURE** for demonstrating end-to-end EKS IRSA attack chains (`Internet -> Ingress -> Privileged Pod -> ServiceAccount -> IAM Role -> S3 Bucket / Secrets Manager`) and verifying CloudSentinel remediation leverage. Never deploy `irsa-vulnerable.yaml` to a real cluster.

## Run Zero-Cost Sandbox Demo

```bash
uv run python scripts/demo_cross_layer.py
```

This provisions the paired AWS IAM Role (`checkout-irsa-role`), sensitive S3 bucket (`cs-cross-layer-pii-vault`), and Secrets Manager secret (`prod/payments/api-key`) inside in-process `moto`, correlates them with `manifests/irsa-vulnerable.yaml`, ranks the highest-leverage chokepoint ("fix one hop, kill N paths"), and re-scans against `manifests/irsa-hardened.yaml` to prove path elimination.
