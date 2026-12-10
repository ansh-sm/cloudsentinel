# =============================================================================
# INTENTIONALLY INSECURE TERRAFORM STACK — DO NOT DEPLOY TO REAL AWS
# =============================================================================
# Provisions paired vulnerable AND compliant resources across M1 domains:
#   1. S3: public bucket (explicitly disabled PAB + public-read ACL + wildcard policy)
#          vs. compliant private bucket (explicitly enabled PAB + private ACL + TLS-only policy)
#   2. IAM: console user without MFA vs. console user with virtual MFA device
#   3. EC2/SG: SG open to 0.0.0.0/0 & ::/0 on sensitive ports (22, 3389, 5432)
#              vs. locked-down SG (10.0.0.0/16 on 22 + 0.0.0.0/0 on 443 only)
#   4. EBS: unencrypted volume & snapshot vs. encrypted volume & snapshot
# =============================================================================

resource "aws_vpc" "lab" {
  cidr_block = "10.0.0.0/16"

  tags = {
    Name = "cloudsentinel-lab-vpc"
  }
}

# -----------------------------------------------------------------------------
# 1. S3 Buckets (explicit PAB, ACLs, and policies on EVERY bucket)
# -----------------------------------------------------------------------------

resource "aws_s3_bucket" "vuln_public" {
  bucket        = "cs-lab-vuln-public-data"
  force_destroy = true

  tags = {
    Name               = "cs-lab-vuln-public-data"
    DataClassification = "confidential"
  }
}

resource "aws_s3_bucket_ownership_controls" "vuln_public" {
  bucket = aws_s3_bucket.vuln_public.id

  rule {
    object_ownership = "ObjectWriter"
  }
}

resource "aws_s3_bucket_public_access_block" "vuln_public" {
  bucket = aws_s3_bucket.vuln_public.id

  block_public_acls       = false
  ignore_public_acls      = false
  block_public_policy     = false
  restrict_public_buckets = false
}

resource "aws_s3_bucket_acl" "vuln_public" {
  depends_on = [
    aws_s3_bucket_ownership_controls.vuln_public,
    aws_s3_bucket_public_access_block.vuln_public,
  ]

  bucket = aws_s3_bucket.vuln_public.id
  acl    = "public-read"
}

resource "aws_s3_bucket_policy" "vuln_public" {
  depends_on = [aws_s3_bucket_public_access_block.vuln_public]
  bucket     = aws_s3_bucket.vuln_public.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "IntentionallyInsecurePublicRead"
        Effect    = "Allow"
        Principal = "*"
        Action    = "s3:GetObject"
        Resource  = "${aws_s3_bucket.vuln_public.arn}/*"
      }
    ]
  })
}

resource "aws_s3_bucket" "compliant_private" {
  bucket        = "cs-lab-compliant-private-data"
  force_destroy = true

  tags = {
    Name               = "cs-lab-compliant-private-data"
    DataClassification = "confidential"
  }
}

resource "aws_s3_bucket_ownership_controls" "compliant_private" {
  bucket = aws_s3_bucket.compliant_private.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_public_access_block" "compliant_private" {
  bucket = aws_s3_bucket.compliant_private.id

  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_acl" "compliant_private" {
  depends_on = [
    aws_s3_bucket_ownership_controls.compliant_private,
    aws_s3_bucket_public_access_block.compliant_private,
  ]

  bucket = aws_s3_bucket.compliant_private.id
  acl    = "private"
}

resource "aws_s3_bucket_policy" "compliant_private" {
  depends_on = [aws_s3_bucket_public_access_block.compliant_private]
  bucket     = aws_s3_bucket.compliant_private.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource = [
          aws_s3_bucket.compliant_private.arn,
          "${aws_s3_bucket.compliant_private.arn}/*",
        ]
        Condition = {
          Bool = {
            "aws:SecureTransport" = "false"
          }
        }
      }
    ]
  })
}

# -----------------------------------------------------------------------------
# 2. IAM Users (console access without MFA vs. console access with MFA)
# -----------------------------------------------------------------------------

resource "aws_iam_user" "vuln_no_mfa" {
  name = "cs-lab-alice-no-mfa"
}

resource "aws_iam_user_login_profile" "vuln_no_mfa" {
  user                    = aws_iam_user.vuln_no_mfa.name
  password_reset_required = false
}

resource "aws_iam_user" "compliant_with_mfa" {
  name = "cs-lab-bob-with-mfa"
}

resource "aws_iam_user_login_profile" "compliant_with_mfa" {
  user                    = aws_iam_user.compliant_with_mfa.name
  password_reset_required = false
}

# Note: LocalStack 3.8.1 does not implement iam:ListMFADeviceTags called by
# Terraform's aws_iam_virtual_mfa_device, nor does Terraform have an
# enable_mfa_device resource. lab/enable_lab_mfa.py creates and binds the
# virtual MFA device idempotently right after `terraform apply`.

# -----------------------------------------------------------------------------
# 3. EC2 Security Groups (open sensitive ports vs. locked-down + 443-only)
# -----------------------------------------------------------------------------

resource "aws_security_group" "vuln_open" {
  name        = "cs-lab-vuln-open-sg"
  description = "INTENTIONALLY INSECURE: exposes SSH, RDP, and Postgres to the internet"
  vpc_id      = aws_vpc.lab.id

  ingress {
    description = "Open SSH IPv4"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "Open RDP IPv4"
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description      = "Open PostgreSQL IPv6"
    from_port        = 5432
    to_port          = 5432
    protocol         = "tcp"
    ipv6_cidr_blocks = ["::/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name = "cs-lab-vuln-open-sg"
  }
}

resource "aws_security_group" "compliant_locked" {
  name        = "cs-lab-compliant-locked-sg"
  description = "Compliant SG: internal SSH only and public HTTPS (443)"
  vpc_id      = aws_vpc.lab.id

  ingress {
    description = "Internal VPC SSH only"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }

  ingress {
    description = "Public HTTPS (not a sensitive admin/DB port)"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name = "cs-lab-compliant-locked-sg"
  }
}

# -----------------------------------------------------------------------------
# 4. EBS Volumes & Snapshots (unencrypted vs. encrypted)
# -----------------------------------------------------------------------------

resource "aws_ebs_volume" "vuln_unencrypted" {
  availability_zone = "${var.aws_region}a"
  size              = 10
  encrypted         = false

  tags = {
    Name = "cs-lab-vuln-unencrypted-vol"
  }
}

resource "aws_ebs_snapshot" "vuln_unencrypted" {
  volume_id   = aws_ebs_volume.vuln_unencrypted.id
  description = "INTENTIONALLY INSECURE: unencrypted EBS snapshot"

  tags = {
    Name = "cs-lab-vuln-unencrypted-snap"
  }
}

resource "aws_ebs_volume" "compliant_encrypted" {
  availability_zone = "${var.aws_region}a"
  size              = 10
  encrypted         = true

  tags = {
    Name = "cs-lab-compliant-encrypted-vol"
  }
}

resource "aws_ebs_snapshot" "compliant_encrypted" {
  volume_id   = aws_ebs_volume.compliant_encrypted.id
  description = "Compliant encrypted EBS snapshot"

  tags = {
    Name = "cs-lab-compliant-encrypted-snap"
  }
}
