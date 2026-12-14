# ADR-0008: Bounded Attack-Path Graph Modeling and Static HTML Rendering

## Status
Accepted

## Context
Flat finding lists obscure how low/medium findings chain together (e.g., open SSH + IMDSv1 + IAM role with `s3:*`), while naive recursive graph searches can blow up on dense VPCs and third-party JS graph CDNs violate offline/air-gapped security requirements.

## Decision
1. **Bounded NetworkX traversal**: `AttackGraphBuilder` constructs an explicit directed reachability/trust graph (`internet -> SG -> EC2 -> Role -> S3`, `User -> PassRole/AssumeRole -> Role -> S3/Admin`) and bounds `nx.all_simple_paths` with `cutoff=6` (or `cutoff=4` for lateral IAM chains).
2. **Evidence-backed IAM PrivEsc heuristics**: Escalation edges require explicit `Allow` combinations minus unconditioned `Deny` rules; statements constrained by `Condition` lower confidence to `MEDIUM`. Dormant high-privilege findings remain `MEDIUM` confidence because IAM `LastUsed` metadata lacks per-action CloudTrail granularity.
3. **Zero-CDN interactive HTML viewer**: Renders chains using pure inline SVG + DOM `textContent` APIs and embeds payload JSON with `<`/`>`/`&` unicode-escaped (`\u003c`) inside `<script type="application/json">` so hostile AWS tags cannot inject HTML or break out of script tags.

## Consequences
- Air-gapped auditors and engineers can inspect attack chains safely offline with zero external CDN dependencies or XSS risk.
