# Honest Comparison: CloudSentinel vs. Checkov, Prowler, and ScoutSuite

Rather than claiming CloudSentinel replaces mature multi-cloud scanners everywhere, this page documents **measured `/lab` benchmark results** alongside where each tool is stronger or weaker.

## Empirically Benchmarked on `/lab`

Both runtime tools were executed against the identical `/lab` fixture resources (`cs-lab-vuln-public-data`, `cs-lab-compliant-private-data`, `cs-lab-alice-no-mfa`, `cs-lab-bob-with-mfa`, `cs-lab-vuln-open-sg` with ports `22/3389/5432`, `cs-lab-compliant-locked-sg` with port `443` + `10.0.0.0/16` SSH, plus encrypted/unencrypted EBS volume & snapshot pairs); Checkov was executed directly against `lab/`.

| Metric / Capability | **CloudSentinel `v1.1.0`** | **Prowler `5.55.0`** | **Checkov `3.4.15`** | **ScoutSuite** *(design comparison)* |
|---|---|---|---|---|
| **Scope tested** | Moto `/lab` (Core 4 checks + Full 35 checks) & `lab/` HCL | `prowler aws -s s3 iam ec2 -f us-east-1 -M json-ocsf` in Linux Docker (`python:3.12-slim`) over Moto `/lab` | `checkov -d lab --framework terraform --compact` directly on `lab/main.tf` | Architecture / feature comparison only *(not executed against `/lab`)* |
| **Total checks run** | `4` core / `35` built-in | `153` checks across `s3`, `iam`, `ec2` (`31.1s`) | `68` Terraform resource checks | Multi-service AWS API collector |
| **Findings emitted** | **Core:** `5` (`25.57/100 Grade F` -> **`100.00/100 Grade A`** after fixes)<br>**All 35:** `18` (`6.55/100 Grade F`) | **`2,815` OCSF events:** `1,414 FAIL` (`35` check types, `50.23%`), `1,401 PASS` (`21` check types, `49.77%`) | `38 FAILED`, `30 PASSED`, `0 SKIPPED` | Static HTML report per resource service |
| **Signal-to-noise on `/lab`** | `0` false positives on compliant virtual MFA, port `443`, and private subnet/locked SG; owned snapshots scoped via `OwnerIds=["self"]` | Flagged **`1,366` unowned Moto public snapshots** (`ec2_ebs_snapshots_encrypted`), virtual-MFA user `cs-lab-bob-with-mfa` (`iam_user_hardware_mfa_enabled`), and `s3_bucket_acl_prohibited` / `object_lock` / `replication` / `kms_encryption` on compliant private bucket | Flagged `CKV_AWS_382` (default egress) and S3 optional controls (`CKV_AWS_144` replication, `CKV_AWS_145` KMS) alongside real public S3/SG/IAM issues | Binary pass/flag without exposure weighting |
| **Confidence & exposure weighting** | `risk = severity × exposure × data_sensitivity × privilege × exploitability / controls` + `HIGH/MEDIUM/LOW` confidence | Flat per-check severity (`Critical/High/Medium/Low`), binary PASS/FAIL | Static IaC pass/fail | Flat flagged count |
| **Attack paths & IAM PrivEsc** | NetworkX multi-hop toxic chains + IAM PrivEsc + Mermaid / interactive SVG HTML / Neo4j Cypher | Not built into OSS CLI scan (`json-ocsf` / HTML only) | Graph checks exist on HCL (`CKV2_AWS_*`), not live runtime state | Not modeled |
| **Terraform `>= 1.5` remediation** | **Yes — every check emits validated HCL** (`import {}` or `file:line` unified diff), blast-radius & rollback notes, dry-run by default | Remediation text/CLI docs only; no Terraform `import {}` or HCL AST diffs | Flags IaC violations statically; no runtime `import {}` generation or post-apply cloud verification loop | None |
| **Runtime drift & verification** | Compares live AWS vs `lab/` HCL (`CODE_DRIFT`, `UNMANAGED_LIVE`, `ORPHANED_CODE`) + `sentinel verify` | Runtime-only (no Terraform HCL mapping) | Static IaC-only (cannot see console clickops changes or `iam:EnableMFADevice` state) | Runtime-only |
| **OS portability note** | Tested on Windows 11, Linux CI, LocalStack `3.8.1`, and Moto | Crashed on default Windows (`MAX_PATH=260`) on a `275`-char metadata JSON path; executed inside Linux container | Runs cleanly cross-platform on Python `3.12` | Cross-platform Python CLI |

---

## What We Do Differently

1. **Closing the loop (`Scan -> Risk -> Fix -> Exact HCL line -> Verify`)**: Instead of dumping 1,400+ unranked OCSF rows, CloudSentinel scores risk with confidence and exposure, surfaces the **Top 3 fixes that raise posture score the most**, maps live AWS resources back to `file:line` in Terraform, and re-verifies closure after changes land.
2. **Fail-loud read-only integrity**: `AccessDenied` or LocalStack Community gaps become structured `EvaluationIssue` entries counted next to the score—never silent passes.
3. **Untrusted-input safety**: Hostile S3 bucket names, tags, and EC2 descriptions are sanitized before entering Terraform HCL, Markdown code fences, Neo4j Cypher, SARIF, OCSF, ASFF, or HTML/SVG views.

## Where Checkov & Prowler Are Better Today (Honest Assessment)

- **Choose Checkov** alongside CloudSentinel in CI when you need **1,000+ pre-merge IaC policies** across Terraform, Kubernetes YAML, Helm, Dockerfile, Bicep, and CloudFormation before resources ever reach AWS.
- **Choose Prowler** when you need **multi-cloud compliance coverage today** across Azure, GCP, Kubernetes, M365, GitHub, and **500+ AWS checks** mapped to HIPAA, GDPR, FedRAMP, and DORA out of the box.
- **CloudSentinel (`v1.1.0`) currently covers AWS runtime + Terraform HCL/tfstate (`35` checks across `15` services)**; core domain models are provider-agnostic (`ADR-0005`), while Azure/GCP collectors are intentionally deferred until AWS remediation quality is battle-hardened.

## Reproducing These Numbers

```powershell
# CloudSentinel /lab demo (in-process Moto, zero AWS cost)
uv run python scripts/demo_before_after.py --moto

# Checkov static scan of /lab Terraform
uv run --with checkov checkov -d lab --framework terraform --compact
```
