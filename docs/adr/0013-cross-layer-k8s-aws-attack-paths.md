# ADR-0013: Cross-Layer Kubernetes to AWS Attack Paths (IRSA & EKS Pod Identity)

## Status
Accepted

## Context
Cloud-native breaches routinely cross control-plane boundaries: an exposed Kubernetes `Ingress`/`Service` routes traffic to a workload running as root or mounting a `ServiceAccount` token, which exchanges OIDC/Pod Identity credentials for an AWS IAM Role via IRSA (`eks.amazonaws.com/role-arn`) or EKS Pod Identity (`pods.eks.amazonaws.com`), reaching S3 buckets, Secrets Manager secrets, RDS databases, or IAM privilege escalation. Scanning AWS and Kubernetes in isolation hides these chains.

## Options Considered
1. **Treat Kubernetes and AWS graphs strictly separately**: misses cross-boundary lateral movement entirely.
2. **Trust `eks.amazonaws.com/role-arn` annotations blindly at `HIGH` confidence**: generates noisy false positives when AWS IAM trust policies reject the workload or when `automountServiceAccountToken: false` disables projected tokens.
3. **Correlate both sides with per-hop evidence, token-mount modeling, and chokepoint leverage**:
   - Link `Workload -> ServiceAccount` only when both PodSpec and ServiceAccount permit `automountServiceAccountToken`.
   - Evaluate AWS IAM Role `AssumeRolePolicyDocument` statements for OIDC `:sub` conditions (`system:serviceaccount:<ns>:<sa>`, namespace/global wildcards) and `pods.eks.amazonaws.com` Pod Identity trusts.
   - Assign `HIGH` confidence when both manifest binding and trust policy agree, and `MEDIUM` confidence when manifest annotations declare a role without correlated AWS IAM trust data (or wildcard-only inference).
   - Rank chokepoints (`analyze_attack_path_leverage`) by how many attack paths break if a single hop is remediated.

## Decision
Adopted Option 3 in `src/cloudsentinel/graph/cross_layer.py` and `AttackGraphBuilder.build()`, keeping the fast Kubernetes-only path when neither AWS resources nor IRSA/Pod Identity role annotations exist.

## Consequences
- Positive: Surfaces end-to-end `Internet -> K8s Ingress -> Pod -> ServiceAccount -> AWS IAM Role -> S3/Secrets/RDS/Admin` chains with transparent evidence per edge.
- Positive: Fixing `automountServiceAccountToken: false` or tightening the IAM `:sub` trust immediately removes the edge and breaks downstream paths.
- Tradeoff: Static Pod Identity Associations created strictly out-of-band via EKS API (without manifest annotation or cluster state) are inferred only when trust conditions expose the service account or role ARN.
