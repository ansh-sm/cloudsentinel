"""Measured precision, recall, F1, and false-positive evaluation per CloudSentinel check."""

from __future__ import annotations

import json
import tempfile
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from cloudsentinel.checks.aws import load_all_aws_checks
from cloudsentinel.checks.kubernetes import load_all_kubernetes_checks
from cloudsentinel.checks.registry import evaluate_checks
from cloudsentinel.providers.kubernetes import KubernetesManifestCollector
from cloudsentinel.providers.tfplan import TerraformPlanCollector


@dataclass(frozen=True)
class LabeledScenario:
    """Labeled ground-truth fixture for measuring per-check precision and recall."""

    name: str
    kind: str  # "tfplan" or "k8s"
    payload: str
    expected_checks: frozenset[str]


def _labeled_corpus() -> list[LabeledScenario]:
    return [
        # --- AWS Terraform Plan Ground Truth ---
        LabeledScenario(
            name="s3-public-acl-no-pab",
            kind="tfplan",
            payload=json.dumps(
                {
                    "format_version": "1.2",
                    "planned_values": {
                        "root_module": {
                            "resources": [
                                {
                                    "address": "aws_s3_bucket.pub",
                                    "type": "aws_s3_bucket",
                                    "name": "pub",
                                    "values": {"bucket": "gt-pub", "acl": "public-read"},
                                }
                            ]
                        }
                    },
                }
            ),
            expected_checks=frozenset(
                {
                    "CS-AWS-S3-001",
                    "CS-AWS-S3-002",
                    "CS-AWS-S3-003",
                    "CS-AWS-S3-004",
                    "CS-AWS-S3-005",
                }
            ),
        ),
        LabeledScenario(
            name="s3-fully-hardened-negative",
            kind="tfplan",
            payload=json.dumps(
                {
                    "format_version": "1.2",
                    "planned_values": {
                        "root_module": {
                            "resources": [
                                {
                                    "address": "aws_s3_bucket.priv",
                                    "type": "aws_s3_bucket",
                                    "name": "priv",
                                    "values": {"bucket": "gt-priv", "acl": "private"},
                                },
                                {
                                    "address": "aws_s3_bucket_public_access_block.priv",
                                    "type": "aws_s3_bucket_public_access_block",
                                    "name": "priv",
                                    "values": {
                                        "bucket": "gt-priv",
                                        "block_public_acls": True,
                                        "block_public_policy": True,
                                        "ignore_public_acls": True,
                                        "restrict_public_buckets": True,
                                    },
                                },
                                {
                                    "address": (
                                        "aws_s3_bucket_server_side_encryption_configuration.priv"
                                    ),
                                    "type": "aws_s3_bucket_server_side_encryption_configuration",
                                    "name": "priv",
                                    "values": {
                                        "bucket": "gt-priv",
                                        "rule": [
                                            {
                                                "apply_server_side_encryption_by_default": {
                                                    "sse_algorithm": "AES256"
                                                }
                                            }
                                        ],
                                    },
                                },
                                {
                                    "address": "aws_s3_bucket_versioning.priv",
                                    "type": "aws_s3_bucket_versioning",
                                    "name": "priv",
                                    "values": {
                                        "bucket": "gt-priv",
                                        "versioning_configuration": [{"status": "Enabled"}],
                                    },
                                },
                                {
                                    "address": "aws_s3_bucket_logging.priv",
                                    "type": "aws_s3_bucket_logging",
                                    "name": "priv",
                                    "values": {"bucket": "gt-priv", "target_bucket": "logs"},
                                },
                                {
                                    "address": "aws_s3_bucket_policy.priv",
                                    "type": "aws_s3_bucket_policy",
                                    "name": "priv",
                                    "values": {
                                        "bucket": "gt-priv",
                                        "policy": json.dumps(
                                            {
                                                "Statement": [
                                                    {
                                                        "Effect": "Deny",
                                                        "Principal": "*",
                                                        "Action": "s3:*",
                                                        "Resource": "arn:aws:s3:::gt-priv/*",
                                                        "Condition": {
                                                            "Bool": {"aws:SecureTransport": "false"}
                                                        },
                                                    }
                                                ]
                                            }
                                        ),
                                    },
                                },
                            ]
                        }
                    },
                }
            ),
            expected_checks=frozenset(),
        ),
        LabeledScenario(
            name="sg-http-https-only-negative",
            kind="tfplan",
            payload=json.dumps(
                {
                    "format_version": "1.2",
                    "planned_values": {
                        "root_module": {
                            "resources": [
                                {
                                    "address": "aws_security_group.web",
                                    "type": "aws_security_group",
                                    "name": "web",
                                    "values": {
                                        "id": "sg-web",
                                        "name": "web",
                                        "ingress": [
                                            {
                                                "from_port": 80,
                                                "to_port": 80,
                                                "protocol": "tcp",
                                                "cidr_blocks": ["0.0.0.0/0"],
                                            },
                                            {
                                                "from_port": 443,
                                                "to_port": 443,
                                                "protocol": "tcp",
                                                "cidr_blocks": ["0.0.0.0/0"],
                                            },
                                        ],
                                    },
                                }
                            ]
                        }
                    },
                }
            ),
            expected_checks=frozenset(),
        ),
        LabeledScenario(
            name="sg-open-ssh-positive",
            kind="tfplan",
            payload=json.dumps(
                {
                    "format_version": "1.2",
                    "planned_values": {
                        "root_module": {
                            "resources": [
                                {
                                    "address": "aws_security_group.ssh",
                                    "type": "aws_security_group",
                                    "name": "ssh",
                                    "values": {
                                        "id": "sg-ssh",
                                        "name": "ssh",
                                        "ingress": [
                                            {
                                                "from_port": 22,
                                                "to_port": 22,
                                                "protocol": "tcp",
                                                "cidr_blocks": ["0.0.0.0/0"],
                                            }
                                        ],
                                    },
                                }
                            ]
                        }
                    },
                }
            ),
            expected_checks=frozenset({"CS-AWS-EC2-001"}),
        ),
        LabeledScenario(
            name="ebs-unencrypted-vs-encrypted",
            kind="tfplan",
            payload=json.dumps(
                {
                    "format_version": "1.2",
                    "planned_values": {
                        "root_module": {
                            "resources": [
                                {
                                    "address": "aws_ebs_volume.bad",
                                    "type": "aws_ebs_volume",
                                    "name": "bad",
                                    "values": {"encrypted": False},
                                },
                                {
                                    "address": "aws_ebs_volume.good",
                                    "type": "aws_ebs_volume",
                                    "name": "good",
                                    "values": {"encrypted": True},
                                },
                            ]
                        }
                    },
                }
            ),
            expected_checks=frozenset({"CS-AWS-EBS-001"}),
        ),
        LabeledScenario(
            name="rds-public-unencrypted-nobackup",
            kind="tfplan",
            payload=json.dumps(
                {
                    "format_version": "1.2",
                    "planned_values": {
                        "root_module": {
                            "resources": [
                                {
                                    "address": "aws_db_instance.bad",
                                    "type": "aws_db_instance",
                                    "name": "bad",
                                    "values": {
                                        "identifier": "gt-db",
                                        "engine": "postgres",
                                        "publicly_accessible": True,
                                        "storage_encrypted": False,
                                        "backup_retention_period": 0,
                                        "deletion_protection": False,
                                    },
                                }
                            ]
                        }
                    },
                }
            ),
            expected_checks=frozenset(
                {"CS-AWS-RDS-001", "CS-AWS-RDS-002", "CS-AWS-RDS-003", "CS-AWS-RDS-004"}
            ),
        ),
        LabeledScenario(
            name="kms-rotation-disabled",
            kind="tfplan",
            payload=json.dumps(
                {
                    "format_version": "1.2",
                    "planned_values": {
                        "root_module": {
                            "resources": [
                                {
                                    "address": "aws_kms_key.bad",
                                    "type": "aws_kms_key",
                                    "name": "bad",
                                    "values": {"enable_key_rotation": False},
                                }
                            ]
                        }
                    },
                }
            ),
            expected_checks=frozenset({"CS-AWS-KMS-001"}),
        ),
        # --- Kubernetes Ground Truth ---
        LabeledScenario(
            name="k8s-hardened-negative",
            kind="k8s",
            payload="""apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: deny
  namespace: prod
spec:
  podSelector: {}
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: safe-app
  namespace: prod
spec:
  template:
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
      containers:
        - name: app
          image: ghcr.io/acme/app:1.2.0
          securityContext:
            privileged: false
            allowPrivilegeEscalation: false
            runAsNonRoot: true
            runAsUser: 10001
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          resources:
            limits:
              cpu: "200m"
              memory: "128Mi"
""",
            expected_checks=frozenset(),
        ),
        LabeledScenario(
            name="k8s-privileged-host-latest-token",
            kind="k8s",
            payload="""apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: open
  namespace: app
spec:
  rules:
    - host: open.example.com
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: bad-app
  namespace: app
spec:
  template:
    spec:
      hostNetwork: true
      containers:
        - name: app
          image: nginx:latest
          securityContext:
            privileged: true
            runAsUser: 0
""",
            expected_checks=frozenset(
                {
                    "CS-K8S-001",
                    "CS-K8S-002",
                    "CS-K8S-003",
                    "CS-K8S-005",
                    "CS-K8S-006",
                    "CS-K8S-007",
                    "CS-K8S-009",
                }
            ),
        ),
    ]


def evaluate_ground_truth() -> dict[str, dict[str, float | int]]:
    """Evaluate precision, recall, and F1 per check across the labeled ground-truth suite."""
    aws_checks = load_all_aws_checks()
    k8s_checks = load_all_kubernetes_checks()

    tp: dict[str, int] = defaultdict(int)
    fp: dict[str, int] = defaultdict(int)
    fn: dict[str, int] = defaultdict(int)

    with tempfile.TemporaryDirectory(prefix="cs-accuracy-") as tmp:
        root = Path(tmp)
        for idx, case in enumerate(_labeled_corpus()):
            if case.kind == "tfplan":
                fpath = root / f"case_{idx}.json"
                fpath.write_text(case.payload, encoding="utf-8")
                col = TerraformPlanCollector(fpath).collect()
                actual = {f.check_id for f in evaluate_checks(col.resources, aws_checks)}
            else:
                fpath = root / f"case_{idx}.yaml"
                fpath.write_text(case.payload, encoding="utf-8")
                col = KubernetesManifestCollector(fpath).collect()
                actual = {f.check_id for f in evaluate_checks(col.resources, k8s_checks)}

            for cid in actual & case.expected_checks:
                tp[cid] += 1
            for cid in actual - case.expected_checks:
                fp[cid] += 1
            for cid in case.expected_checks - actual:
                fn[cid] += 1

    all_ids = sorted(set(tp) | set(fp) | set(fn))
    metrics: dict[str, dict[str, float | int]] = {}
    for cid in all_ids:
        t_pos = tp[cid]
        f_pos = fp[cid]
        f_neg = fn[cid]
        prec = round(t_pos / (t_pos + f_pos), 4) if (t_pos + f_pos) else 1.0
        rec = round(t_pos / (t_pos + f_neg), 4) if (t_pos + f_neg) else 1.0
        f1 = round((2 * prec * rec) / (prec + rec), 4) if (prec + rec) else 0.0
        metrics[cid] = {
            "tp": t_pos,
            "fp": f_pos,
            "fn": f_neg,
            "precision": prec,
            "recall": rec,
            "f1": f1,
        }
    return metrics


if __name__ == "__main__":
    print(json.dumps(evaluate_ground_truth(), indent=2, sort_keys=True))
