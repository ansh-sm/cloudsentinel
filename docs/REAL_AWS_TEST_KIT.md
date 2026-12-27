# CloudSentinel Real-AWS Test Kit (Owner-Run Only)

Use this kit to validate CloudSentinel against a **real AWS account you own**. CloudSentinel performs **strictly read-only** `Get*` / `List*` / `Describe*` API calls and never mutates AWS resources.

---

## 1. Provision the Least-Privilege Read-Only Role

The standalone Terraform (`>= 1.5`) module in `deploy/terraform/aws-readonly-role/` creates **only** a read-only IAM role (`CloudSentinelReadOnly`) backed directly by `docs/iam-policy.json`.

> **IAM Honesty Note**: `ssm:DescribeParameters`, `wafv2:GetWebACL`, and `route53:ListResourceRecordSets` enforce metadata-only boundaries **via IAM** (`GetParameter*`, `GetSampledRequests`, and `ListQueryLoggingConfigs` are omitted). By contrast, `apigateway:GET` on `/restapis*` can technically read stage `variables` and exports at the IAM level, so metadata-only isolation for API Gateway is **enforced by scanner behavior** (`APIGatewayCollector` calls only `GetRestApis` and `GetStages` and discards `variables`; see `docs/adr/0020-v110-aws-perimeter-ssm-scp.md`).

```bash
cd deploy/terraform/aws-readonly-role
terraform init
terraform apply \
  -var='trusted_principal_arns=["arn:aws:iam::<YOUR_ACCOUNT_ID>:user/<YOUR_USER>"]' \
  -var='require_mfa=true'
```

*(Optionally add `-var='external_id=<RANDOM_SECRET>'` if testing cross-account `sts:AssumeRole`.)*

---

## 2. Run a Read-Only Real-AWS Scan

Assuming your AWS CLI session is authenticated (or assuming `CloudSentinelReadOnly`):

```bash
# Full 20-service read-only scan across your primary region(s)
uv run sentinel scan \
  --aws \
  --all-services \
  --region us-east-1 \
  --format json \
  --out real-scan.json

# View score, service coverage ("covers X/20 services, N unevaluated"), and top-3 fixes
uv run sentinel score --from-json real-scan.json

# Generate standalone self-contained HTML + SARIF reports (zero external CDNs)
uv run sentinel report --from-json real-scan.json --format html --out real-report.html
uv run sentinel report --from-json real-scan.json --format sarif --out real-report.sarif

# Inspect dry-run Terraform (>= 1.5) remediation for the top finding
TOP_ID=$(jq -r '.score.top_fixes[0].finding_id // empty' real-scan.json)
[ -n "$TOP_ID" ] && uv run sentinel fix --finding "$TOP_ID" --from-json real-scan.json
```

---

## 3. Sanitize Output Before Sharing Any Excerpt

Never share raw `real-scan.json` outside your team. Run CloudSentinel's redaction check first to mask 12-digit AWS account IDs (`********1234`) and any `AKIA`/`ASIA` key patterns:

```bash
uv run python -c "
from pathlib import Path
from cloudsentinel.core.sanitizers import redact_sensitive_text
raw = Path('real-scan.json').read_text(encoding='utf-8')
Path('real-scan.redacted.json').write_text(redact_sensitive_text(raw), encoding='utf-8')
print('Wrote real-scan.redacted.json')
"
```

---

## 4. Inspection Checklist

- [ ] **No mutations**: Confirm CloudTrail shows only `Get*` / `List*` / `Describe*` calls from CloudSentinel.
- [ ] **Coverage & Fail-Loud**: Verify `covers X/20 services, N unevaluated` matches expectations and any denied APIs appear in `evaluation_issues` (never silently marked compliant).
- [ ] **False-Positive Calibration**: Check whether intentional patterns (dev tags, CloudFront OAC, VPC-restricted S3, port 80/443 SGs) are either quiet or downgraded to `MEDIUM`/`LOW` confidence.
- [ ] **Fix Quality**: Inspect generated Terraform `import {}` IDs, blast-radius notes, and rollback hints against real resource ARNs/names.
- [ ] **Runtime & Throttling**: Note scan duration, resource count, and whether any service hit API throttling.

---

## 5. Surprise / Edge-Case Report Template

Copy and fill this out if you hit any unexpected behavior on real AWS:

```markdown
### Real-AWS Test Report
- **CloudSentinel version**: `v1.9.0`
- **Regions / Services scanned**: e.g. `us-east-1, us-west-2` (`--all-services`)
- **Resources scanned / Coverage**: e.g. `142 resources | covers 14/20 services, 0 unevaluated`
- **Score & Grade**: e.g. `78.40/100 (Grade C)`
- **EvaluationIssues encountered** (redact account IDs):
  - `<collector>: <reason> - <message>`
- **False Positives observed** (check ID + why it should be quiet/lowered):
  - `<CS-AWS-...>`:
- **False Negatives / Missed Misconfigs**:
  - `<description>`
- **Generated Terraform (`sentinel fix`) issues** (invalid import ID, missing attribute, etc.):
  - `<check_id>`:
```

## 6. Clean Up (When Done)

```bash
cd deploy/terraform/aws-readonly-role
terraform destroy
```
