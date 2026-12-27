# CloudSentinel Launch Post Draft

**Title:** Show HN / Launch: CloudSentinel — Read-Only AWS & K8s Posture Scanner That Maps Risk to Exact `file:line` Terraform Fixes

Most cloud security tools stop at a list of red badges. If you run a startup or platform team without a dedicated AppSec group, you don't need 400 noisy alerts—you need to know **which misconfigurations connect the internet to your data**, **what happens if you change them**, and **the Terraform patch to fix them**.

That is why we built **CloudSentinel** (MIT, Python 3.11+):

```
SCAN (read-only) -> MODEL RISK -> SCORE 0-100 -> GENERATE THE FIX -> MAP TO EXACT file:line OF HCL
```

### How CloudSentinel Compares (Focus & Tradeoffs vs. Prowler / Checkov)

Prowler (`500+` AWS checks, broad multi-cloud runtime coverage) and Checkov (deep multi-cloud IaC linting across Terraform, CloudFormation, Bicep, and Kubernetes) have much larger check catalogs and mature production adoption. CloudSentinel focuses on a narrower, remediation-first workflow:

| Area | Prowler | Checkov | CloudSentinel |
|---|---|---|---|
| **Check Breadth** | `500+` AWS checks, multi-cloud runtime | `1,000+` multi-cloud IaC policies | `65` focused checks (`50` AWS, `7` K8s, `4` Azure, `4` GCP) |
| **Live Runtime + IaC** | Live runtime (AWS/Azure/GCP/K8s) | IaC & plan static analysis | Live AWS/K8s + `terraform show -json` + HCL2 AST |
| **Scoring & Coverage** | Pass/Fail counts | Pass/Fail counts | Confidence-weighted `0-100` score + explicit `N unevaluated` count |
| **Cross-Layer Attack Paths** | Separate service checks | No | NetworkX graph (`K8s -> IRSA -> IAM -> S3`) + chokepoint leverage |
| **Remediation Output** | Guidance links | Policy suggestions | `file:line` HCL diff, `import {}`, cost + blast-radius + rollback notes |
| **Sandbox Verification (`--verify`)** | No | No | Re-scans affected resources in LocalStack/Moto/`kind` dry-run |

### Safety & Fail-Loud Guarantees

- **Strictly Read-Only**: Verified by `botocore` API spy tests—collectors never call mutating AWS APIs. `ssm:DescribeParameters` never fetches secret values; `APIGatewayCollector` discards stage `variables`.
- **Fail-Loud, Never Fail-Silent**: `AccessDenied`, throttling, or emulator gaps become `EvaluationIssue` records counted in `unevaluated_resources` next to every score—never silent passes.
- **No Auto-Apply by Default**: Remediation outputs dry-run diffs/PRs unless explicitly gated with `--apply`, an allow-list, and an audit log.

### Validation Status & Honest Limitations

- **Validation status**: **Not yet validated on live AWS.** CloudSentinel has been verified against Moto, LocalStack Community `3.8.1`, synthetic fixtures schema-validated via `botocore.stub.Stubber`, and our own lab reproductions of Goat-style scenarios. Community members with a sandbox AWS account can run our read-only [Real-AWS Test Kit](REAL_AWS_TEST_KIT.md) and share sanitized reports in [Issue #129](https://github.com/ansh-sm/cloudsentinel/issues/129).
- **Benchmark & mutation scope**: Ground-truth precision/recall (`1.00` F1 in `docs/ACCURACY.md`) uses our own lab reproductions of Goat-style scenarios (`1.00` is expected for self-authored labs). AST mutation testing (`41/41` killed) covers `policy_analyzer.py`, `scoring/engine.py`, `ebs_encryption.py`, `s3_public_access.py`, and `ec2_sg_open_ports.py`.
- **Azure & GCP are snapshot-only**: `--provider azure` and `--provider gcp` inspect offline JSON exports to avoid bundling heavyweight cloud SDKs.

### Try It in 3 Commands (Zero AWS Account Needed)

```bash
pip install cloudsentinel   # once published to PyPI
sentinel scan --provider gcp --snapshot lab/gcp/vulnerable.json --format json
sentinel scan --provider kubernetes --manifests lab/k8s/vulnerable.yaml
```
