# ADR-0001: Strictly Read-Only Scanner Core

## Status
Accepted

## Context
Security tools often lose user trust when scanning requires overly broad permissions or performs implicit mutations.

## Decision
CloudSentinel's core scanner, CLI `scan`/`score` commands, and `docs/iam-policy.json` are strictly read-only (`Get*`, `List*`, `Describe*` only). Collectors handle `AccessDenied` gracefully as `EvaluationIssue` records rather than crashing.

## Consequences
- Safe to deploy in production AWS accounts from day one.
- Write permissions remain physically decoupled from scanning.
