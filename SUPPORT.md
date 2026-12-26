# Support

Start with the README quickstart and the guides in `docs/`. For a safe first run, use the Moto demo or the LocalStack lab before scanning a real account.

## Opening an issue

Include:

- Your CloudSentinel, Python and Terraform versions.
- The provider you scanned: AWS, Azure snapshot, GCP snapshot or Kubernetes.
- The exact `sentinel` command you ran.
- The check IDs involved, such as `CS-K8S-001`, if the report shows them.
- A redacted example or lab input that reproduces the problem.

Never paste cloud credentials, kubeconfig secrets, account IDs you want kept private, or unredacted scan output from a real account.

## False positives

Say which check fired, what the resource is for, and which compensating control you believe the scanner missed.

## Security reports

Do not open a public issue for a vulnerability in CloudSentinel itself. Follow `SECURITY.md` instead.
