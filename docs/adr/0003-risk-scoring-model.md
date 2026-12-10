# ADR-0003: Bounded Exponential Posture Scoring with Confidence Weighting

## Status
Accepted

## Context
Flat severity counts collapse small accounts to 0/100; resource-count division rewards creating dummy compliant resources.

## Decision
Per-finding risk incorporates `confidence_factor` (`HIGH=1.0`, `MEDIUM=0.65`, `LOW=0.35`) alongside severity, exposure, sensitivity, privilege, exploitability, and compensating controls. Account score aggregates check-domain penalties with exponential saturation, verified via `hypothesis`.

## Consequences
- Reduced-confidence findings contribute proportionally less to risk and top-3 fix ranking.
- Score satisfies boundedness, monotonicity, and dilution resistance.
