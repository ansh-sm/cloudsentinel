# Sample `/lab` Before / After Scan

Reproduced against the paired vulnerable and compliant `/lab` architecture (`lab/main.tf`) using `uv run python scripts/demo_before_after.py --moto`:

```text
=== BEFORE REMEDIATION ===
Score: 25.57/100 (Grade F) | Findings: 5 | Unevaluated: 0
  - csf-52b54c5543866b93 | CS-AWS-S3-001  | CRITICAL (HIGH)   | risk=77.62 | cs-lab-vuln-public-data
  - csf-dd6a7ffc84b0e609 | CS-AWS-IAM-001 | HIGH (HIGH)       | risk=53.91 | cs-lab-alice-no-mfa
  - csf-fe2fb0ec9dbf2003 | CS-AWS-EC2-001 | HIGH (HIGH)       | risk=42.19 | cs-lab-vuln-open-sg
  - csf-3dd597c09f5ad08a | CS-AWS-EBS-001 | MEDIUM (MEDIUM)   | risk=3.16  | vol-33782724154c1f60b
  - csf-5049a9221af54317 | CS-AWS-EBS-001 | MEDIUM (HIGH)     | risk=4.86  | snap-62d8537474c09e046
Top 3 Fixes by Marginal Score Gain:
  * csf-52b54c5543866b93 (CS-AWS-S3-001 on cs-lab-vuln-public-data) -> +20.48 pts
  * csf-dd6a7ffc84b0e609 (CS-AWS-IAM-001 on cs-lab-alice-no-mfa)    -> +13.05 pts
  * csf-fe2fb0ec9dbf2003 (CS-AWS-EC2-001 on cs-lab-vuln-open-sg)     -> +9.74 pts
Generated 5 Terraform (>=1.5) remediation plans with blast-radius notes.

=== AFTER APPLYING GENERATED FIXES ===
Score: 100.00/100 (Grade A) | Findings: 0 | Unevaluated: 0
```

All five compliant counterpart resources (`cs-lab-compliant-private-data`, `cs-lab-bob-with-mfa`, `cs-lab-compliant-locked-sg` with port `443`, `comp_vol`, `comp_snap`) produced zero findings before and after remediation under `CORE_AWS_CHECKS`.

Running the **full `35`-check expanded catalog** against the same unhardened Moto `/lab` yields `18` findings (`6.55/100`, Grade `F`), additionally surfacing missing CloudTrail multi-region logging, AWS Root MFA, KMS rotation, VPC Flow Logs, unrestricted default NACLs, and S3 bucket default SSE/versioning/access logging/TLS policies across the starter stack (`docs/COMPARISON.md`).
