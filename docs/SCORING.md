# Risk Intelligence & Posture Scoring Model (`v1`)

CloudSentinel separates **per-finding risk** (how dangerous an individual exposure is) from **account posture score** (overall 0–100 health). This prevents both score collapse (hitting `0/100` after 3 findings) and denominator gaming (creating 100 empty compliant buckets to dilute an active critical exposure).

---

## 1. Per-Finding Risk Formula

Every evaluated finding computes a bounded risk score in `[0.0, 100.0]`:

```text
raw_risk = base_severity
           * exposure
           * data_sensitivity
           * privilege
           * exploitability
           * confidence_factor
           * (1.0 - compensating_reduction)

finding_risk = clamp(raw_risk, 0.0, 100.0)
```

### Factor Definitions (Default YAML Weights)

| Factor | Range / Values | Purpose |
|---|---|---|
| `base_severity` | `CRITICAL=40`, `HIGH=25`, `MEDIUM=12`, `LOW=5`, `INFO=1` | Baseline severity of the misconfiguration class. |
| `exposure` | `PUBLIC_INTERNET=1.5`, `VPC_INTERNAL=1.0`, `ISOLATED=0.6`, `UNKNOWN=1.0` | Network or identity reachability. |
| `data_sensitivity` | `RESTRICTED=1.3`, `CONFIDENTIAL=1.15`, `INTERNAL=1.0`, `PUBLIC=0.7`, `UNKNOWN=1.0` | Sensitivity inferred from tags/classification. |
| `privilege` | `ADMIN=1.4`, `WRITE=1.15`, `READ=1.0`, `NONE=0.9` | Privilege scope reachable via the resource/identity. |
| `exploitability` | `TRIVIAL=1.25`, `MODERATE=1.0`, `COMPLEX=0.75` | Ease of exploitation in typical configurations. |
| `confidence_factor` | `HIGH=1.0`, `MEDIUM=0.65`, `LOW=0.35` | **Confidence weighting**: reduced-confidence findings (e.g., potential static-website bucket or incomplete context) count proportionally less toward risk and posture penalty. |
| `compensating_reduction` | `[0.0, 0.75]` | Sum of verified compensating controls (capped at `0.75`, e.g., KMS CMK + TLS policy). |

---

## 2. Account Posture Score (`0–100`)

To guarantee monotonicity and resist denominator gaming, posture scoring aggregates penalties across **unique `(service, check_id)` domains** using bounded diminishing-return saturation rather than dividing by total resource count:

1. For each check `c` with active `OPEN`/`REGRESSED` findings `F_c`:
   - Take the maximum finding risk `max_r = max(f.risk.final_risk for f in F_c)`.
   - Add a diminishing tail for additional affected resources: `tail = sum(0.25 * f.risk.final_risk for remaining findings)` compressed via `1 - exp(-tail / K)`.
   - Check penalty `P_c = min(MAX_CHECK_PENALTY, alpha * max_r + beta * compressed_tail)`.
2. Aggregate check penalties across evaluated checks (normalizing only by **check weight capacity**, not raw resource count):
   ```text
   posture_score = round(100.0 * exp(-total_penalty / SCALE_FACTOR), 2)
   ```
3. **Grade mapping**:
   - `A`: `>= 90`
   - `B`: `80 – 89.99`
   - `C`: `70 – 79.99`
   - `D`: `60 – 69.99`
   - `F`: `< 60`

---

## 3. Worked Example

Suppose an account has 2 findings:
1. Public S3 bucket (`CRITICAL=40`), `PUBLIC_INTERNET=1.5`, `CONFIDENTIAL=1.15`, `READ=1.0`, `TRIVIAL=1.25`, `HIGH` confidence (`1.0`), no compensating controls (`0.0`):
   - `raw_risk = 40 * 1.5 * 1.15 * 1.0 * 1.25 * 1.0 * 1.0 = 86.25`
2. Security group with SSH (`22/tcp`) open to `0.0.0.0/0` on an unattached SG (`HIGH=25`), `PUBLIC_INTERNET=1.5`, `INTERNAL=1.0`, `NONE=0.9`, `MODERATE=1.0`, `MEDIUM` confidence (`0.65`, unattached SG), no compensating controls:
   - `raw_risk = 25 * 1.5 * 1.0 * 0.9 * 1.0 * 0.65 * 1.0 = 21.94`

Because the unattached SG carries `MEDIUM` confidence (`0.65`), fixing the active public S3 bucket yields a significantly larger marginal posture score increase than deleting the unattached SG rule.

---

## 4. Mathematical Invariants (Verified via Hypothesis)

1. **Boundedness**: `0.0 <= posture_score <= 100.0` and `0.0 <= finding_risk <= 100.0` for all valid inputs.
2. **Monotonicity**: Resolving/suppressing any finding never lowers `posture_score`.
3. **Confidence Monotonicity**: Lowering a finding's confidence (`HIGH -> MEDIUM -> LOW`) never increases `finding_risk` or lowers `posture_score`.
4. **Dilution Resistance**: Adding `N` compliant resources produces zero increase in `posture_score` while existing findings remain open.

---

## 5. Known Limitations

- `v1` does not yet perform full multi-hop graph reachability (added in M4); `exposure` relies on single-resource and direct-attachment context.
- `data_sensitivity` defaults to `UNKNOWN (1.0)` when tags/classification metadata are absent.
