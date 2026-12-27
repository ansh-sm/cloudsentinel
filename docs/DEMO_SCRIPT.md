# CloudSentinel Demo GIF Script (~30 seconds)

Use [Charm VHS](https://github.com/charmbracelet/vhs) or `asciinema` against the local `/lab` fixtures (zero real AWS credentials needed):

## Scene 1 — Scan & Score (0–10s)
```bash
sentinel scan --provider kubernetes --manifests lab/k8s/vulnerable.yaml --out /tmp/scan.json
sentinel score --from-json /tmp/scan.json
```
*Shows:* `0-100` score, grade, `covers X/Y, N unevaluated` coverage banner, and **Top 3 Fixes by Marginal Score Gain**.

## Scene 2 — Cross-Layer Attack Path Chokepoint (10–20s)
```bash
sentinel scan --provider cross-layer --manifests lab/cross-layer/k8s.yaml --aws-snapshot lab/cross-layer/aws.json --out /tmp/xl.json
sentinel attack-paths --from-json /tmp/xl.json --format mermaid
```
*Shows:* `Internet -> Ingress -> Privileged Pod -> IRSA Role -> s3:* -> Sensitive Bucket` and the chokepoint note (*"Fix 1 hop, kill N paths"*).

## Scene 3 — Exact Fix with Blast Radius, Cost Note & Rollback (20–30s)
```bash
sentinel fix --finding <TOP_FINDING_ID> --from-json /tmp/scan.json
```
*Shows:* Ready-to-apply Terraform `>= 1.5` (`import {}`) or Kubernetes YAML patch with **Blast Radius**, **Cost Note**, and **Rollback Hint**.
