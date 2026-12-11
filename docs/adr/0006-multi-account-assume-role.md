# ADR-0006: Multi-Account Read-Only Assumption and Partial-Failure Isolation

## Status
Accepted

## Context
Scanning an AWS Organization with dozens or hundreds of accounts must never require static long-lived IAM credentials per account, must defend against confused-deputy attacks, must not silently mark an unreachable account compliant when `sts:AssumeRole` fails in one member account, and must support resuming long-running scans after interruption without leaking raw account IDs to disk.

## Decision
1. Hub-and-spoke short-lived (`DurationSeconds=900`) `sts:AssumeRole` sessions spawned by `AWSSessionManager.assume_account_session` with optional `ExternalId` and a shared `TokenBucketRateLimiter` across worker threads.
2. Organization discovery uses strictly read-only `organizations:ListAccounts` filtered to `Status == "ACTIVE"`; standalone/denied accounts emit an `EvaluationIssue(collector="aws.organizations", ...)` and fall back to the caller account.
3. Per-account `AssumeRole` failures emit `EvaluationIssue(collector="aws.sts", reason=ACCESS_DENIED, ...)` so `PostureScore.unevaluated_resources` reflects gaps loudly instead of crashing or silent-passing.
4. Resumable `--checkpoint` files key completed accounts by SHA-256 digest of the account ID so raw 12-digit AWS account IDs are never persisted unredacted on disk.

## Consequences
- Member accounts only need one minimal read-only IAM role trusting the scanner principal + `sts:ExternalId`.
- Multi-account scores surface unreachable member accounts prominently alongside findings.
