"""AWS read-only resource collectors."""

from cloudsentinel.providers.aws.collectors.ebs import EBSCollector
from cloudsentinel.providers.aws.collectors.ec2 import EC2Collector
from cloudsentinel.providers.aws.collectors.iam import IAMCollector
from cloudsentinel.providers.aws.collectors.s3 import S3Collector

__all__ = ["EBSCollector", "EC2Collector", "IAMCollector", "S3Collector"]
