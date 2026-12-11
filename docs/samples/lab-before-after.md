# Sample `/lab` Before / After Scan

Reproduced with `uv run python scripts/demo_before_after.py --moto` (mirroring the `lab/main.tf` vulnerable + compliant stack):

```text
=== BEFORE REMEDIATION ===
Score: 25.57/100 (Grade F) | Findings: 5 | Unevaluated: 0
  - csf-52b54c5543866b93 | CS-AWS-S3-001  | CRITICAL (HIGH)   | risk=77.62 | cs-lab-vuln-public-data
  - csf-dd6a7ffc84b0e609 | CS-AWS-IAM-001 | HIGH (HIGH)       | risk=53.91 | cs-lab-alice-no-mfa
  - csf-c6ca006df605dc93 | CS-AWS-EC2-001 | HIGH (HIGH)       | risk=42.19 | cs-lab-vuln-open-sg
  - csf-5b826e198a9b43de | CS-AWS-EBS-001 | MEDIUM (MEDIUM)   | risk=3.16  | vol-91d5d5f3a89d40383
  - csf-182f5f8f4ae3bb76 | CS-AWS-EBS-001 | MEDIUM (HIGH)     | risk=4.86  | snap-100582cc6e539f327
Top 3 Fixes by Marginal Score Gain:
  * csf-52b54c5543866b93 (CS-AWS-S3-001 on cs-lab-vuln-public-data) -> +20.48 pts
  * csf-dd6a7ffc84b0e609 (CS-AWS-IAM-001 on cs-lab-alice-no-mfa)    -> +13.05 pts
  * csf-c6ca006df605dc93 (CS-AWS-EC2-001 on cs-lab-vuln-open-sg)     -> +9.74 pts
Generated 5 Terraform (>=1.5) remediation plans with blast-radius notes.

=== AFTER APPLYING GENERATED FIXES ===
Score: 100.00/100 (Grade A) | Findings: 0 | Unevaluated: 0
```

All five compliant counterpart resources (`cs-lab-compliant-private-data`, `cs-lab-bob-with-mfa`, `cs-lab-compliant-locked-sg` with port `443`, `cs-lab-compliant-encrypted-vol`, `cs-lab-compliant-encrypted-snap`) produced zero findings before and after remediation.
