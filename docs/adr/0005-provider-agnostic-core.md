# ADR-0005: Provider-Agnostic Core Domain Model

## Status
Accepted

## Context
Hard-coding `boto3` types or ARN parsing throughout scoring, reporting, and remediation blocks multi-cloud (Azure/GCP/Kubernetes) expansion.

## Decision
`src/cloudsentinel/core/` contains zero cloud SDK imports. All collectors normalize provider objects into canonical `Resource`, `Evidence`, `Finding`, and `RemediationPlan` Pydantic v2 models.

## Consequences
- Adding new providers only requires implementing `CloudCollector` and provider-specific checks/templates.
