# CloudSentinel Architecture

## Core Design Principles

1. **Provider-Agnostic Core (`src/cloudsentinel/core/`)**: Zero cloud-SDK imports (`boto3` never appears inside `core/`). All providers map API responses into canonical `Resource` and `Evidence` objects.
2. **Strictly Read-Only Scanning**: Collectors only invoke read/describe/list/get APIs (`docs/iam-policy.json`). Denied calls emit structured `EvaluationIssue` records instead of crashing scans.
3. **Remediation-First Output**: Every check pairs with parameterized Jinja2 fix templates targeting Terraform `>= 1.5` (required for native `import {}` blocks), with mandatory `blast_radius`, `rollback_hint`, and preflight impact checks.
4. **Untrusted Metadata Defense**: All strings originating from cloud accounts (resource names, tags, policies) pass through `core/sanitizers.py` before rendering HCL, Markdown, or HTML.

## Pipeline

```text
[CloudProvider Collectors] ---> [Canonical Resource Graph / Context]
                                        |
                                        v
[YAML Rules + Python CheckPlugins] ---> [Findings + EvaluationIssues]
                                        |
                    +-------------------+-------------------+
                    |                                       |
                    v                                       v
           [RiskScorer v1]                        [RemediationEngine]
      (0-100, Grade, Top-3 Fixes)          (Preflight + TF>=1.5 + Import + Hints)
                    |                                       |
                    +-------------------+-------------------+
                                        |
                                        v
                            [Reporters (CLI / JSON / ...)]
```
