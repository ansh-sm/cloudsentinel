# ADR-0002: Hybrid Plugin Check Architecture (YAML + Python Protocols)

## Status
Accepted

## Context
Pure-Python checks create boilerplate for simple attribute rules; pure-YAML rules fail on cross-API logic (e.g., correlating S3 bucket policy, ACL, bucket-level PAB, and account-level PAB).

## Decision
Checks implement a structural `CheckPlugin` `Protocol`. Simple checks compile from declarative YAML; multi-fact checks implement `CheckPlugin` in Python. Third-party plugins register via `cloudsentinel.checks` entry points.

## Consequences
- Clean separation between check metadata (compliance, MITRE, false-positive cases) and evaluation logic.
