# Troubleshooting

This page covers the problems people most often hit when running CloudSentinel locally or in the lab. For the architecture and commands, see the [README](../README.md).

## The dashboard does not load

Start the stack with Docker Compose from the repository root:

```bash
docker compose up --build
```

Then open `http://localhost:3000`. If the page does not load, check that Docker is running, that port 3000 is free and that the containers stayed up rather than restarting. Include the container logs, with secrets removed, when you report it.

## The lab attack does not produce alerts

Run the one command lab from the README:

```bash
python3 lab/run_lab.py --all
```

It seeds a local database and replays the bundled incidents. If no alerts appear, note which step failed, whether the database was seeded and whether the dashboard shows any events at all. The lab is fully offline and touches no cloud account, so a failure here is a local setup problem rather than a cloud permissions problem.

## AWS or GCP events are missing

CloudSentinel reads AWS CloudTrail, GCP audit logs and Azure Activity Log into one schema. Check these first:

- The credentials used by the collector can read the log source you configured.
- The events fall inside the time window you are viewing. Check the timeline filter before assuming ingestion failed.
- The source is enabled. A disabled connector produces no events and no error.

Never paste cloud credentials, account IDs you consider private or raw log contents with secrets into an issue. A redacted sample event is enough.

## An alert looks like a false positive

Detection rules live in `src/cloudsentinel/detection/rules/` and the AI correlator adds its own signal. Note the rule name, the event type and why the behaviour is expected in your environment. If the AI correlator raised the alert, say so, and include the confidence shown in the dashboard.

## The AI correlator does not respond

The correlator is an optional layer on top of the rule based detection. Check whether rule based alerts still appear. If they do, ingestion and detection are working and the problem is limited to the AI layer. Note how CloudSentinel was started and include the relevant log lines with secrets removed.

## Still stuck

Open an issue with your operating system, Docker version, the CloudSentinel commit, how you started it, what you expected, what happened instead and the steps that reproduce it. For security problems, follow [SECURITY.md](../SECURITY.md). To contribute, read [CONTRIBUTING.md](../CONTRIBUTING.md).
