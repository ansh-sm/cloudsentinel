# ADR-0007: Compliance Control Denominator Honesty and Partial Mapping Labels

## Status
Accepted

## Context
Security posture scanners frequently inflate compliance percentages by counting `AccessDenied` / failed API checks as "passed", or claiming 100% satisfaction of multi-faceted organizational controls (such as SOC 2 `CC6.1` or ISO 27001 `A.8.24`) from a single technical check.

## Decision
1. **Honest `ControlStatus` model**: Each mapped `(framework, control_id, check_id)` resolves to `PASS`, `FAIL`, `SUPPRESSED`, `NOT_EVALUATED`, or `NOT_APPLICABLE`.
2. **Strict denominator**: Framework `compliance_pct` is calculated as `passed / (passed + failed + not_evaluated) * 100`. `NOT_EVALUATED` controls (blocked by `AccessDenied` or emulator limitations) remain in the denominator so missing visibility lowers compliance scores rather than passing silently. `NOT_APPLICABLE` (zero matching resources in scope) is excluded so empty services neither inflate nor penalize scores.
3. **Explicit `(partial)` labels**: Technical checks that satisfy only part of a governance/process control carry `(partial)` in control IDs, counted via `partial_mapping_count` and highlighted in exported auditor evidence packages alongside both scan SHA-256 and evidence-ledger SHA-256 hashes.

## Consequences
- Auditors receive transparent control-by-control evidence traces (`JSON`, `Markdown`, zero-CDN `HTML`) with zero unverified compliance claims.
