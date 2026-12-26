data "aws_caller_identity" "current" {}

data "aws_region" "current" {}

# -----------------------------------------------------------------------------
# Customer-Managed KMS Key (Encrypted CloudWatch Logs)
# -----------------------------------------------------------------------------

data "aws_iam_policy_document" "kms_policy" {
  statement {
    sid    = "AllowAccountRootRead"
    effect = "Allow"
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"]
    }
    actions = [
      "kms:DescribeKey",
      "kms:GetKeyPolicy",
      "kms:GetKeyRotationStatus",
      "kms:ListResourceTags",
    ]
    resources = [
      "arn:aws:kms:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:key/*",
    ]
    condition {
      test     = "StringEquals"
      variable = "aws:PrincipalAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }

  statement {
    sid    = "AllowCloudWatchLogsEncryption"
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["logs.${data.aws_region.current.name}.amazonaws.com"]
    }
    actions = [
      "kms:Encrypt",
      "kms:Decrypt",
      "kms:ReEncryptFrom",
      "kms:ReEncryptTo",
      "kms:GenerateDataKey",
      "kms:DescribeKey",
    ]
    resources = [
      "arn:aws:kms:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:key/*",
    ]
    condition {
      test     = "ArnEquals"
      variable = "kms:EncryptionContext:aws:logs:arn"
      values = [
        "arn:aws:logs:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:log-group:/aws/ecs/${var.name_prefix}",
      ]
    }
  }
}

resource "aws_kms_key" "scanner" {
  description             = "CloudSentinel scanner KMS key for encrypted CloudWatch Logs"
  enable_key_rotation     = true
  deletion_window_in_days = var.kms_key_deletion_window_days
  policy                  = data.aws_iam_policy_document.kms_policy.json
}

resource "aws_kms_alias" "scanner" {
  name          = "alias/${var.name_prefix}"
  target_key_id = aws_kms_key.scanner.key_id
}

# -----------------------------------------------------------------------------
# Least-Privilege Read-Only Scanner IAM Role (Resource-Scoped Where Possible)
# -----------------------------------------------------------------------------

data "aws_iam_policy_document" "ecs_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }
}

resource "aws_iam_role" "scanner_task" {
  name               = "${var.name_prefix}-task-role"
  assume_role_policy = data.aws_iam_policy_document.ecs_assume.json
}

data "aws_iam_policy_document" "scanner_permissions" {
  statement {
    sid    = "CloudSentinelGlobalListDescribe"
    effect = "Allow"
    actions = [
      "ec2:DescribeEbsEncryptionByDefault",
      "ec2:DescribeFlowLogs",
      "ec2:DescribeInstances",
      "ec2:DescribeNetworkAcls",
      "ec2:DescribeNetworkInterfaces",
      "ec2:DescribeRegions",
      "ec2:DescribeSecurityGroups",
      "ec2:DescribeSnapshots",
      "ec2:DescribeVolumes",
      "ec2:DescribeVpcs",
      "config:DescribeConfigurationRecorders",
      "config:DescribeConfigurationRecorderStatus",
      "cloudfront:ListDistributions",
      "dynamodb:ListTables",
      "ecs:ListTaskDefinitions",
      "eks:ListClusters",
      "elasticloadbalancing:DescribeLoadBalancers",
      "guardduty:ListDetectors",
      "iam:GetAccountPasswordPolicy",
      "iam:GetAccountSummary",
      "iam:ListInstanceProfiles",
      "iam:ListRoles",
      "iam:ListUsers",
      "kms:ListKeys",
      "lambda:ListFunctions",
      "logs:DescribeLogGroups",
      "organizations:ListAccounts",
      "organizations:ListPolicies",
      "route53:ListHostedZones",
      "s3:GetAccountPublicAccessBlock",
      "s3:ListAllMyBuckets",
      "secretsmanager:ListSecrets",
      "sns:ListTopics",
      "sqs:ListQueues",
      "ssm:DescribeParameters",
      "sts:GetCallerIdentity",
      "wafv2:ListWebACLs",
    ]
    resources = ["*"]
  }

  statement {
    sid    = "CloudSentinelResourceScopedS3"
    effect = "Allow"
    actions = [
      "s3:GetBucketAcl",
      "s3:GetBucketEncryption",
      "s3:GetBucketLocation",
      "s3:GetBucketLogging",
      "s3:GetBucketPolicy",
      "s3:GetBucketPublicAccessBlock",
      "s3:GetBucketTagging",
      "s3:GetBucketVersioning",
    ]
    resources = ["arn:aws:s3:::*"]
  }

  statement {
    sid    = "CloudSentinelResourceScopedIAM"
    effect = "Allow"
    actions = [
      "iam:GetLoginProfile",
      "iam:GetPolicy",
      "iam:GetPolicyVersion",
      "iam:ListAccessKeys",
      "iam:ListAttachedRolePolicies",
      "iam:ListAttachedUserPolicies",
      "iam:ListMFADevices",
      "iam:ListRolePolicies",
      "iam:ListUserPolicies",
    ]
    resources = [
      "arn:aws:iam::*:user/*",
      "arn:aws:iam::*:role/*",
      "arn:aws:iam::*:policy/*",
    ]
  }

  statement {
    sid    = "CloudSentinelResourceScopedKMSAndCloudTrail"
    effect = "Allow"
    actions = [
      "apigateway:GET",
      "cloudtrail:DescribeTrails",
      "cloudtrail:GetTrailStatus",
      "dynamodb:DescribeContinuousBackups",
      "dynamodb:DescribeTable",
      "ecr:DescribeRepositories",
      "ecr:GetRepositoryPolicy",
      "ecs:DescribeTaskDefinition",
      "eks:DescribeCluster",
      "elasticloadbalancing:DescribeListeners",
      "guardduty:GetDetector",
      "kms:DescribeKey",
      "kms:GetKeyRotationStatus",
      "kms:ListResourceTags",
      "lambda:GetFunctionUrlConfig",
      "organizations:DescribePolicy",
      "organizations:ListTargetsForPolicy",
      "rds:DescribeDBInstances",
      "route53:ListResourceRecordSets",
      "sns:GetTopicAttributes",
      "sqs:GetQueueAttributes",
      "wafv2:GetWebACL",
      "wafv2:ListResourcesForWebACL",
    ]
    resources = [
      "arn:aws:apigateway:*::/restapis*",
      "arn:aws:kms:*:*:key/*",
      "arn:aws:cloudtrail:*:*:trail/*",
      "arn:aws:dynamodb:*:*:table/*",
      "arn:aws:ecr:*:*:repository/*",
      "arn:aws:ecs:*:*:task-definition/*",
      "arn:aws:eks:*:*:cluster/*",
      "arn:aws:elasticloadbalancing:*:*:loadbalancer/*",
      "arn:aws:elasticloadbalancing:*:*:listener/*",
      "arn:aws:guardduty:*:*:detector/*",
      "arn:aws:lambda:*:*:function:*",
      "arn:aws:organizations::*:policy/*",
      "arn:aws:rds:*:*:db:*",
      "arn:aws:route53:::hostedzone/*",
      "arn:aws:sns:*:*:*",
      "arn:aws:sqs:*:*:*",
      "arn:aws:wafv2:*:*:regional/webacl/*/*",
    ]
  }

  statement {
    sid     = "AllowAssumeReadOnlyOrgRole"
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    resources = [
      "arn:aws:iam::*:role/${var.organization_role_name}",
    ]
  }

  dynamic "statement" {
    for_each = var.reports_bucket_arn != null ? [var.reports_bucket_arn] : []
    content {
      sid       = "AllowUploadScanReportsToExternalBucket"
      effect    = "Allow"
      actions   = ["s3:PutObject"]
      resources = ["${statement.value}/*"]
    }
  }
}

resource "aws_iam_role_policy" "scanner_task" {
  name   = "${var.name_prefix}-readonly"
  role   = aws_iam_role.scanner_task.id
  policy = data.aws_iam_policy_document.scanner_permissions.json
}

resource "aws_iam_role" "ecs_execution" {
  name               = "${var.name_prefix}-exec-role"
  assume_role_policy = data.aws_iam_policy_document.ecs_assume.json
}

data "aws_iam_policy_document" "ecs_execution_logs" {
  statement {
    sid    = "AllowWriteScannerLogs"
    effect = "Allow"
    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents",
    ]
    resources = [
      "${aws_cloudwatch_log_group.scanner.arn}:*",
    ]
  }
}

resource "aws_iam_role_policy" "ecs_execution" {
  name   = "${var.name_prefix}-exec-logs"
  role   = aws_iam_role.ecs_execution.id
  policy = data.aws_iam_policy_document.ecs_execution_logs.json
}

# -----------------------------------------------------------------------------
# ECS Fargate Cluster, Non-Root Read-Only Task & EventBridge Schedule
# -----------------------------------------------------------------------------

resource "aws_cloudwatch_log_group" "scanner" {
  name              = "/aws/ecs/${var.name_prefix}"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.scanner.arn
}

resource "aws_ecs_cluster" "scanner" {
  name = var.name_prefix
  setting {
    name  = "containerInsights"
    value = "enabled"
  }
}

resource "aws_ecs_task_definition" "scanner" {
  family                   = var.name_prefix
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = "512"
  memory                   = "1024"
  execution_role_arn       = aws_iam_role.ecs_execution.arn
  task_role_arn            = aws_iam_role.scanner_task.arn

  container_definitions = jsonencode([
    {
      name                   = "cloudsentinel"
      image                  = var.container_image
      essential              = true
      readonlyRootFilesystem = true
      user                   = "10001:10001"
      command                = ["sentinel", "scan", "--aws", "--format", "json"]
      logConfiguration = {
        logDriver = "awslogs"
        options = {
          "awslogs-group"         = aws_cloudwatch_log_group.scanner.name
          "awslogs-region"        = data.aws_region.current.name
          "awslogs-stream-prefix" = "ecs"
        }
      }
    }
  ])
}

data "aws_iam_policy_document" "events_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }
}

resource "aws_iam_role" "events_invoke" {
  name               = "${var.name_prefix}-events-role"
  assume_role_policy = data.aws_iam_policy_document.events_assume.json
}

data "aws_iam_policy_document" "events_run_task" {
  statement {
    sid       = "AllowRunScheduledScannerTask"
    effect    = "Allow"
    actions   = ["ecs:RunTask"]
    resources = [aws_ecs_task_definition.scanner.arn]
  }

  statement {
    sid     = "AllowPassScannerRoles"
    effect  = "Allow"
    actions = ["iam:PassRole"]
    resources = [
      aws_iam_role.ecs_execution.arn,
      aws_iam_role.scanner_task.arn,
    ]
  }
}

resource "aws_iam_role_policy" "events_invoke" {
  name   = "${var.name_prefix}-events-runtask"
  role   = aws_iam_role.events_invoke.id
  policy = data.aws_iam_policy_document.events_run_task.json
}

resource "aws_cloudwatch_event_rule" "schedule" {
  name                = "${var.name_prefix}-schedule"
  description         = "Runs scheduled read-only CloudSentinel CSPM scans"
  schedule_expression = var.schedule_expression
}

resource "aws_cloudwatch_event_target" "ecs" {
  rule     = aws_cloudwatch_event_rule.schedule.name
  arn      = aws_ecs_cluster.scanner.arn
  role_arn = aws_iam_role.events_invoke.arn

  ecs_target {
    task_count          = 1
    task_definition_arn = aws_ecs_task_definition.scanner.arn
    launch_type         = "FARGATE"
    network_configuration {
      subnets          = var.subnet_ids
      security_groups  = var.security_group_ids
      assign_public_ip = false
    }
  }
}
