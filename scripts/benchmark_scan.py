"""Deterministic Moto scan benchmark measuring resources/sec and API call count."""

from __future__ import annotations

import time
from typing import Any
from unittest.mock import patch

import boto3
import botocore.client
from moto import mock_aws

from cloudsentinel.core.config import ScanScope
from cloudsentinel.providers.aws.session import AWSSessionManager
from cloudsentinel.scan_runner import run_aws_scan


def run_benchmark(
    *, bucket_count: int = 20, sg_count: int = 15, user_count: int = 15
) -> dict[str, Any]:
    """Run a synthetic Moto scan across ~50 resources and return timing + API metrics."""
    orig_make_api_call = botocore.client.BaseClient._make_api_call
    api_calls = 0

    def _counting_call(self_client: Any, op_name: str, api_params: Any) -> Any:
        nonlocal api_calls
        api_calls += 1
        return orig_make_api_call(self_client, op_name, api_params)

    with mock_aws(), patch.object(botocore.client.BaseClient, "_make_api_call", new=_counting_call):
        session = boto3.Session(region_name="us-east-1")
        s3 = session.client("s3")
        ec2 = session.client("ec2")
        iam = session.client("iam")

        for i in range(bucket_count):
            name = f"bench-bucket-{i:03d}"
            s3.create_bucket(Bucket=name)
            if i % 2 == 0:
                s3.put_public_access_block(
                    Bucket=name,
                    PublicAccessBlockConfiguration={
                        "BlockPublicAcls": True,
                        "IgnorePublicAcls": True,
                        "BlockPublicPolicy": True,
                        "RestrictPublicBuckets": True,
                    },
                )

        for i in range(sg_count):
            ec2.create_security_group(GroupName=f"bench-sg-{i:03d}", Description="Benchmark SG")

        for i in range(user_count):
            iam.create_user(UserName=f"bench-user-{i:03d}")

        # Reset counter to measure strictly scan execution calls (not fixture setup)
        api_calls = 0
        scope = ScanScope(
            regions=("us-east-1",),
            services=("s3", "ec2", "iam", "ebs"),
            use_localstack=False,
            endpoint_url=None,
        )
        sm = AWSSessionManager(scope, session=session)
        t0 = time.perf_counter()
        result, _ = run_aws_scan(scope, session_manager=sm)
        elapsed = max(0.001, time.perf_counter() - t0)

    rps = round(result.resources_scanned / elapsed, 2)
    return {
        "resources_scanned": result.resources_scanned,
        "findings": len(result.findings),
        "elapsed_seconds": round(elapsed, 3),
        "resources_per_second": rps,
        "api_calls": api_calls,
    }


def main() -> None:
    metrics = run_benchmark()
    print(metrics)


if __name__ == "__main__":
    main()
