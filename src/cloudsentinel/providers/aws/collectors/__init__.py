"""AWS read-only resource collectors."""

from cloudsentinel.providers.aws.collectors.cloud_services_m15 import (
    CloudFrontCollector,
    CloudWatchLogsCollector,
    DynamoDBCollector,
)
from cloudsentinel.providers.aws.collectors.cloudtrail import CloudTrailCollector
from cloudsentinel.providers.aws.collectors.ebs import EBSCollector
from cloudsentinel.providers.aws.collectors.ec2 import EC2Collector
from cloudsentinel.providers.aws.collectors.ecs_eks import ECSCollector, EKSCollector
from cloudsentinel.providers.aws.collectors.elb_ecr import ECRCollector, ELBv2Collector
from cloudsentinel.providers.aws.collectors.iam import IAMCollector
from cloudsentinel.providers.aws.collectors.kms import KMSCollector
from cloudsentinel.providers.aws.collectors.lambda_func import LambdaCollector
from cloudsentinel.providers.aws.collectors.messaging import SNSCollector, SQSCollector
from cloudsentinel.providers.aws.collectors.perimeter_ssm_scp import (
    APIGatewayCollector,
    OrganizationsSCPCollector,
    Route53Collector,
    SSMCollector,
    WAFv2Collector,
)
from cloudsentinel.providers.aws.collectors.posture_services import (
    ConfigCollector,
    GuardDutyCollector,
)
from cloudsentinel.providers.aws.collectors.rds import RDSCollector
from cloudsentinel.providers.aws.collectors.s3 import S3Collector
from cloudsentinel.providers.aws.collectors.secretsmanager import SecretsManagerCollector

__all__ = [
    "APIGatewayCollector",
    "CloudFrontCollector",
    "CloudTrailCollector",
    "CloudWatchLogsCollector",
    "ConfigCollector",
    "DynamoDBCollector",
    "EBSCollector",
    "EC2Collector",
    "ECRCollector",
    "ECSCollector",
    "EKSCollector",
    "ELBv2Collector",
    "GuardDutyCollector",
    "IAMCollector",
    "KMSCollector",
    "LambdaCollector",
    "OrganizationsSCPCollector",
    "RDSCollector",
    "Route53Collector",
    "S3Collector",
    "SNSCollector",
    "SQSCollector",
    "SSMCollector",
    "SecretsManagerCollector",
    "WAFv2Collector",
]
