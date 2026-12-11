"""AWS read-only resource collectors."""

from cloudsentinel.providers.aws.collectors.cloudtrail import CloudTrailCollector
from cloudsentinel.providers.aws.collectors.ebs import EBSCollector
from cloudsentinel.providers.aws.collectors.ec2 import EC2Collector
from cloudsentinel.providers.aws.collectors.iam import IAMCollector
from cloudsentinel.providers.aws.collectors.kms import KMSCollector
from cloudsentinel.providers.aws.collectors.s3 import S3Collector

__all__ = [
    "CloudTrailCollector",
    "EBSCollector",
    "EC2Collector",
    "IAMCollector",
    "KMSCollector",
    "S3Collector",
]
