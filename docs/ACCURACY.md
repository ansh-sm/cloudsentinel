# Measured Accuracy, Mutation Testing & 10k+ Scale Benchmarks

This document publishes CloudSentinel detection results on Goat-style scenarios, self-authored ground-truth precision/recall checks, AST mutation-testing coverage, and 10,000-resource scale benchmarks.

> **Scope & Honesty Note:** External Goat repositories were scanned cleanly via read-only temporary clones (`deleted after measurement`) solely to observe parser, collector, and check behavior (**no third-party Goat code is vendored**). Ground-truth precision/recall benchmarks (`scripts/evaluate_accuracy.py`) use **our own lab reproductions of Goat-style scenarios**—**`1.00` scores are expected for self-authored labs** and do not represent independent third-party recall measurement.

---

## 1. External Benchmark Suites (Goat Corpus)

| Benchmark | License | Scope Scanned | Parser / Resources | Findings | Posture Score | Coverage | Attack Paths |
|---|---|---|---|---:|---:|---:|---:|
| [Kubernetes Goat](https://github.com/madhuakula/kubernetes-goat) | `MIT` | `scenarios/` manifests via `run_kubernetes_scan()` | `29` K8s workloads/services | `65` | `8.43 / 100` | `100.0%` (`0` unevaluated, `1` `EvaluationIssue`) | `12` |
| [TerraGoat](https://github.com/bridgecrewio/terragoat) | `Apache-2.0` | `terraform/aws` (`64` HCL blocks, `0` parse issues) via `run_tfplan_scan()` | `20` mapped primary resources | `35` | `16.58 / 100` | `95.0%` | `1` |
| [CloudGoat](https://github.com/RhinoSecurityLabs/cloudgoat) | `BSD-3-Clause` | `cloudgoat/scenarios/aws` (`767` HCL blocks, `0` parse issues) via `run_tfplan_scan()` | `206` mapped primary resources | `135` | `16.01 / 100` | `80.6%` | `—` |

### Observed Breakdown by Check

- **Kubernetes Goat (`65` findings):** `CS-K8S-001` (`14`), `CS-K8S-002` (`14`), `CS-K8S-003` (`6`), `CS-K8S-004` (`2`), `CS-K8S-005` (`1`), `CS-K8S-006` (`14`), `CS-K8S-007` (`14`).
- **TerraGoat AWS (`35` findings):** `CS-AWS-EBS-001` (`2`), `CS-AWS-EC2-001` (`1`), `CS-AWS-EC2-002` (`2`), `CS-AWS-ECR-001` (`1`), `CS-AWS-KMS-001` (`1`), `CS-AWS-RDS-001`..`004` (`1` each), `CS-AWS-S3-002`..`005` (`6` each).
- **CloudGoat AWS (`135` findings):** `CS-AWS-EC2-001` (`16`), `CS-AWS-EC2-002` (`19`), `CS-AWS-ECR-001` (`1`), `CS-AWS-RDS-002` (`4`), `CS-AWS-RDS-003` (`6`), `CS-AWS-RDS-004` (`6`), `CS-AWS-S3-002`..`005` (`19` each), `CS-AWS-SECRETS-001` (`7`).

### Honest Gaps Observed on Raw HCL Repositories
- Without running `terraform init && terraform plan && terraform show -json`, cross-resource HCL attribute interpolations (such as `aws_s3_bucket.logs.id` or `var.*` overrides) remain symbolic strings rather than resolved values. This directly motivates using `TerraformPlanCollector` (`sentinel scan --provider tfplan`) in CI pipelines before `apply`.

---

## 2. Ground-Truth Precision, Recall & F1 (Self-Authored Lab Reproductions)

`scripts/evaluate_accuracy.py` evaluates **our own lab reproductions of Goat-style scenarios** pairing vulnerable fixtures with hardened compliant and false-positive-avoidance controls (e.g., port `443` ingress excluded by default, OAC-restricted S3 policies, non-root `securityContext`, and disabled `automountServiceAccountToken`). Because these fixtures are self-authored against our check definitions, **`1.00` Precision/Recall/F1 is expected**:

| Check ID | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| `CS-AWS-EBS-001` | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| `CS-AWS-EC2-001` | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| `CS-AWS-KMS-001` | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| `CS-AWS-RDS-001` | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| `CS-AWS-RDS-002` | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| `CS-AWS-RDS-003` | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| `CS-AWS-RDS-004` | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| `CS-AWS-S3-001` | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| `CS-AWS-S3-002` | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| `CS-AWS-S3-003` | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| `CS-AWS-S3-004` | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| `CS-AWS-S3-005` | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| `CS-K8S-001` | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| `CS-K8S-002` | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| `CS-K8S-003` | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| `CS-K8S-005` | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| `CS-K8S-006` | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| `CS-K8S-007` | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |

---

## 3. Mutation Testing (`scripts/mutation_test.py`)

Because `mutmut` relies on POSIX `fork`/`fcntl`, CloudSentinel includes a deterministic, cross-platform Python AST single-site mutator (`Eq <-> NotEq` and boolean literal inversion) covering core evaluation and scoring logic:

- **Modules Mutated (`41` AST mutants total):** `src/cloudsentinel/providers/aws/policy_analyzer.py`, `src/cloudsentinel/scoring/engine.py`, `src/cloudsentinel/checks/aws/ebs_encryption.py`, `src/cloudsentinel/checks/aws/s3_public_access.py`, and `src/cloudsentinel/checks/aws/ec2_sg_open_ports.py`
- **Measured Result:** `41` mutants generated across those `5` core modules, **`41` killed (`100.0%` mutation score)**, `0` survived. (Other collectors and YAML checks are not covered by this `41`-mutant run.)
- **Linux `mutmut` Usage:** On Linux hosts, full `mutmut` runs can target `src/cloudsentinel/scoring/engine.py` and `src/cloudsentinel/providers/aws/policy_analyzer.py` via `pytest -m "not integration"`.

---

## 4. 10,000+ Resource Scale Benchmark (`scripts/benchmark_scale.py`)

Using a mixed fleet of `10,000` synthetic AWS (`aws_s3_bucket`, `aws_security_group`, `aws_ebs_volume`, `aws_ec2_instance`) and Kubernetes (`k8s_deployment`) resources with `O(F log F)` incremental marginal-fix scoring (`RiskEngine.score_posture`) and `O(V + E)` graph reachability filtering (`AttackGraphBuilder` / `extract_cross_layer_paths`):

| Metric | Measured (`10,000` Resources) | CI Budget (`tests/unit/test_accuracy_mutation_and_scale.py`) |
|---|---:|---|
| Resources Evaluated | `10,000` | `>= 10,000` |
| Findings Emitted | `8,034` (`100.0%` coverage) | `> 0` |
| Check Evaluation Time | `0.372 s` | `—` |
| Risk Scoring Time | `0.286 s` | `—` |
| Attack Graph Time (`6,402` nodes, `2,067` edges) | `0.326 s` | `—` |
| **Total End-to-End Pipeline** | **`0.984 s`** | **`<= 10.0 s`** |
| **Throughput** | **`10,161.6 resources/s`** | **`>= 1,000.0 resources/s`** |

Reproduce locally:
```bash
uv run python scripts/evaluate_accuracy.py
uv run python scripts/mutation_test.py
uv run python scripts/benchmark_scale.py
```
