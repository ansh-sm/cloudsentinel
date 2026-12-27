# CloudSentinel Documentation

**CloudSentinel** is an open-source, strictly read-only AWS & Kubernetes Cloud Security Posture Scanner and **Terraform (`>= 1.5`) / Kubernetes YAML Remediation Engine**.

> `SCAN -> MODEL RISK -> SCORE 0-100 -> GENERATE THE FIX -> MAP IT TO THE EXACT FILE AND LINE OF INFRASTRUCTURE CODE.`

## Highlights

- **Read-Only Collection (`15` AWS Services + Kubernetes)**: Concurrent collectors with `AccessDenied` / emulator `EvaluationIssue` coverage tracking (`ADR-0001`), standalone S3 bucket policy analyzer, and offline Helm / Kustomize / `terraform show -json` support.
- **Risk Scoring (`0–100`, Grade `A–F`) & Attack Paths**: Confidence-weighted posture scoring ([SCORING.md](SCORING.md)), top-3 greedy fix ranking, multi-hop NetworkX attack graphs + cross-layer K8s -> AWS IRSA correlation ([ADR-0013](adr/0013-cross-layer-k8s-aws-attack-paths.md)).
- **Goat-Style Labs, Mutation Scope & `10,000+` Resource Scale**: Clean-room Goat-style scenario scans, self-authored lab reproduction ground-truth checks (`1.00` expected on self-authored fixtures), `41`-mutant AST coverage (`policy_analyzer.py`, `scoring/engine.py`, `ebs_encryption.py`, `s3_public_access.py`, `ec2_sg_open_ports.py`), and `10,000+` resource scale benchmarks in [ACCURACY.md](ACCURACY.md).
- **MCP Integration**: Strictly read-only JSON-RPC 2.0 stdio server (`sentinel mcp serve`, [ADR-0016](adr/0016-readonly-mcp-server.md)) with account/secret/control-char sanitization ([THREAT_MODEL.md](THREAT_MODEL.md)).
