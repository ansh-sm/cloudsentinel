# CloudSentinel Launch Post Draft

**Title:** Show HN / Launch: CloudSentinel — Read-Only AWS & K8s Posture Scanner That Maps Risk to Exact `file:line` Terraform Fixes

Most cloud security tools stop at a list of red badges. If you run a startup or platform team without a dedicated AppSec group, you don't need 400 noisy alerts—you need to know **which 3 misconfigurations actually connect the internet to your data**, **what happens if you change them**, and **the exact Terraform patch to fix them**.

That is why we built **CloudSentinel** (MIT, Python 3.11+):

```
SCAN (read-only) -> MODEL RISK -> SCORE 0-100 -> GENERATE THE FIX -> MAP TO EXACT file:line OF HCL
```

### What CloudSentinel Does Differently (vs. Prowler / Checkov)

| Capability | Prowler | Checkov | CloudSentinel |
|---|---|---|---|
| Live AWS / K8s Runtime Posture | Yes | No (IaC/plan only) | Yes (25 AWS services + live K8s `GET`-only) |
| IaC Static / Plan Scanning | Limited | Yes | Yes (`terraform show -json` + HCL2 AST) |
| **Confidence-Weighted 0-100 Score + Coverage %** | Pass/Fail counts | Pass/Fail counts | `exposure x sensitivity x privilege x exploitability` + explicit `N unevaluated` |
| **Cross-Layer Attack Paths (`K8s -> IRSA -> IAM -> S3`)** | Separate | No | Unified NetworkX graph + chokepoint leverage ("fix 1 hop, kill N paths") |
| **Exact `file:line` HCL Patch + `import {}` + Cost/Blast Radius** | Guidance links | Suggestions | Unified diff, Terraform `>=1.5` `import {}`, AWS CLI, CloudFormation, cost + rollback notes |
| **Post-Fix Sandbox Verification (`--verify`)** | No | No | Re-scans affected resources in LocalStack/Moto/`kind` dry-run to prove closure |

### Safety & Fail-Loud Guarantees

- **Strictly Read-Only**: Verified by `botocore` API spy tests—collectors never call mutating AWS APIs. `ssm:DescribeParameters` never fetches secret values; `APIGatewayCollector` discards stage `variables`.
- **Fail-Loud, Never Fail-Silent**: `AccessDenied`, throttling, or emulator gaps become `EvaluationIssue` records counted in `unevaluated_resources` next to every score—never silent passes.
- **No Auto-Apply by Default**: Remediation outputs dry-run diffs/PRs unless explicitly gated with `--apply`, an allow-list, and an audit log.

### Honest Limitations (Today)

- **Not yet validated on a live production AWS account**: Verified extensively against Moto, LocalStack Community `3.8.1`, `botocore.stub.Stubber` schema-validated synthetic fixtures, and CloudGoat / Kubernetes Goat / TerraGoat labs. (Our [Real-AWS Test Kit](REAL_AWS_TEST_KIT.md) is ready for community runs.)
- **Azure & GCP are snapshot-only**: `--provider azure` and `--provider gcp` inspect offline JSON exports to avoid bundling heavyweight cloud SDKs.
- **Check breadth**: `65` high-signal checks (`50` AWS, `7` K8s, `4` Azure, `4` GCP) prioritizing precision (`1.00` F1 on Goat ground-truth controls) over raw check count.

### Try It in 3 Commands (Zero AWS Account Needed)

```bash
pip install cloudsentinel   # after PyPI release
sentinel scan --provider gcp --snapshot lab/gcp/vulnerable.json --format json
sentinel scan --provider kubernetes --manifests lab/k8s/vulnerable.yaml
```
