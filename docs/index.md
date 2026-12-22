# CloudSentinel Documentation

**CloudSentinel** is an open-source, strictly read-only AWS & Kubernetes Cloud Security Posture Scanner and **Terraform (`>= 1.5`) / Kubernetes YAML Remediation Engine**.

> `SCAN -> MODEL RISK -> SCORE 0-100 -> GENERATE THE FIX -> MAP IT TO THE EXACT FILE AND LINE OF INFRASTRUCTURE CODE.`

## Highlights

- **Read-Only Collection (`15` AWS Services + Kubernetes)**: Concurrent collectors with `AccessDenied` / emulator `EvaluationIssue` coverage tracking (`ADR-0001`), standalone S3 bucket policy analyzer, and offline Helm / Kustomize / `terraform show -json` support.
- **Risk Scoring (`0–100`, Grade `A–F`) & Attack Paths**: Confidence-weighted posture scoring ([SCORING.md](SCORING.md)), top-3 greedy fix ranking, multi-hop NetworkX attack graphs + cross-layer K8s -> AWS IRSA correlation ([ADR-0013](adr/0013-cross-layer-k8s-aws-attack-paths.md)).
- **Measured Accuracy & `10,000+` Resource Scale**: Published clean-room Goat corpus benchmarks, `1.00` precision/recall ground-truth suite, `100.0%` AST mutant kill rate, and `10,000+` resource scale benchmarks in [ACCURACY.md](ACCURACY.md).
- **MCP Integration**: Strictly read-only JSON-RPC 2.0 stdio server (`sentinel mcp serve`, [ADR-0016](adr/0016-readonly-mcp-server.md)) with account/secret/control-char sanitization ([THREAT_MODEL.md](THREAT_MODEL.md)).
