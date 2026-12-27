# Frequently asked questions

## What is CloudSentinel?

CloudSentinel is an open-source, strictly read-only AWS and Kubernetes cloud security posture scanner, with a Terraform and YAML remediation engine. It scans, models risk, scores it from 0 to 100, generates a fix, and maps that fix to the file and line of infrastructure code.

## Does it change my cloud account?

Scanning is read-only. Remediation is generated as code for you to review, and `sentinel fix` never mutates a live cloud account. Patching local Terraform files requires explicit apply gates, as described in the [README](README.md).

## How do I try it without an AWS account?

Use the quickstart in the README. It runs locally against an in-process AWS sandbox with moto, or against the lab stack in LocalStack Community, at zero AWS cost.

## Has it been validated on a live production AWS account?

Not yet. The README is explicit that validation so far covers moto, LocalStack Community, replay fixtures and benchmark labs. To run a read-only evaluation on an account you own, see [docs/REAL_AWS_TEST_KIT.md](docs/REAL_AWS_TEST_KIT.md).

## Which providers are supported?

AWS supports live API scanning across 20 services. Azure and GCP operate on offline JSON snapshot exports, and Kubernetes supports manifest scanning plus a read-only live cluster mode. See [docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md) for the current limits.

## Where is the check catalogue?

The built-in checks are listed in [docs/CHECKS.md](docs/CHECKS.md). Third-party checks can be added through the plugin SDK described in [docs/PLUGIN_GUIDE.md](docs/PLUGIN_GUIDE.md).

## How does scoring work?

Scores run from 0 to 100 with A to F grades, based on severity, exposure, data sensitivity, privilege and exploitability, mitigated by compensating controls. See [docs/SCORING.md](docs/SCORING.md).

## How do I report a security issue or contribute?

Follow [SECURITY.md](SECURITY.md) for vulnerability reporting, and [CONTRIBUTING.md](CONTRIBUTING.md) for contributions. Please never include real credentials, account IDs or private hostnames in an issue.
