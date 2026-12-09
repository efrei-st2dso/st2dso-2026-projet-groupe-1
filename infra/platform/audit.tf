########################################################################
# Audit and compliance baseline.
# Provides the audit S3 bucket (private, encrypted, TLS-only, 90-day retention),
# the CloudTrail trail, AWS Config recorder and S3 compliance rules, and the
# Security Hub foundational standard that feed the alerting in monitoring.tf.
########################################################################

# Bucket storing CloudTrail and AWS Config delivery files.
resource "aws_s3_bucket" "audit" {
  bucket = local.trail_bucket
}

# Blocks every form of public access on the audit bucket.
resource "aws_s3_bucket_public_access_block" "audit" {
  bucket                  = aws_s3_bucket.audit.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

# Encrypts audit objects at rest with AES256.
resource "aws_s3_bucket_server_side_encryption_configuration" "audit" {
  bucket = aws_s3_bucket.audit.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# Expires audit objects after 90 days.
resource "aws_s3_bucket_lifecycle_configuration" "audit" {
  bucket = aws_s3_bucket.audit.id
  rule {
    id     = "retention-audit"
    status = "Enabled"
    filter {}
    expiration {
      days = 90
    }
  }
}

locals {
  trail_arn     = "arn:aws:cloudtrail:${local.region}:${local.account}:trail/portelune"
  config_source = "arn:aws:config:${local.region}:${local.account}:*"
}

# Enforces TLS and lets only CloudTrail and Config write to the audit bucket.
resource "aws_s3_bucket_policy" "audit" {
  bucket = aws_s3_bucket.audit.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Deny", Principal = "*", Action = "s3:*", Resource = [aws_s3_bucket.audit.arn, "${aws_s3_bucket.audit.arn}/*"],
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
      {
        Effect    = "Allow", Principal = { Service = "cloudtrail.amazonaws.com" }, Action = "s3:GetBucketAcl", Resource = aws_s3_bucket.audit.arn,
        Condition = { StringEquals = { "aws:SourceArn" = local.trail_arn } }
      },
      {
        Effect    = "Allow", Principal = { Service = "cloudtrail.amazonaws.com" }, Action = "s3:PutObject", Resource = "${aws_s3_bucket.audit.arn}/trail/AWSLogs/${local.account}/*",
        Condition = { StringEquals = { "aws:SourceArn" = local.trail_arn, "s3:x-amz-acl" = "bucket-owner-full-control" } }
      },
      {
        Effect    = "Allow", Principal = { Service = "config.amazonaws.com" }, Action = ["s3:GetBucketAcl", "s3:ListBucket"], Resource = aws_s3_bucket.audit.arn,
        Condition = { StringEquals = { "aws:SourceAccount" = local.account }, ArnLike = { "aws:SourceArn" = local.config_source } }
      },
      {
        Effect    = "Allow", Principal = { Service = "config.amazonaws.com" }, Action = "s3:PutObject", Resource = "${aws_s3_bucket.audit.arn}/config/AWSLogs/${local.account}/Config/*",
        Condition = { StringEquals = { "aws:SourceAccount" = local.account, "s3:x-amz-acl" = "bucket-owner-full-control" }, ArnLike = { "aws:SourceArn" = local.config_source } }
      },
    ]
  })
}

# Multi-region trail with log validation, covering management events and document-bucket objects.
resource "aws_cloudtrail" "audit" {
  name                          = "portelune"
  s3_bucket_name                = aws_s3_bucket.audit.id
  s3_key_prefix                 = "trail"
  include_global_service_events = true
  is_multi_region_trail         = true
  enable_log_file_validation    = true
  event_selector {
    include_management_events = true
    read_write_type           = "All"
    data_resource {
      type   = "AWS::S3::Object"
      values = ["arn:aws:s3:::${local.documents}/"]
    }
  }
  depends_on = [aws_s3_bucket_policy.audit]
}

# Role AWS Config assumes to record resource configurations.
resource "aws_iam_role" "config" {
  name = "portelune-config"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow", Action = "sts:AssumeRole", Principal = { Service = "config.amazonaws.com" },
      Condition = { StringEquals = { "aws:SourceAccount" = local.account }, ArnLike = { "aws:SourceArn" = local.config_source } }
    }]
  })
}

# Grants the Config role the AWS-managed read permissions it needs.
resource "aws_iam_role_policy_attachment" "config" {
  role       = aws_iam_role.config.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWS_ConfigRole"
}

# Records configuration changes of the project's key resource types.
resource "aws_config_configuration_recorder" "main" {
  name     = "portelune"
  role_arn = aws_iam_role.config.arn
  recording_group {
    all_supported                 = false
    include_global_resource_types = false
    resource_types                = ["AWS::S3::Bucket", "AWS::ECS::Cluster", "AWS::ECS::Service", "AWS::ECS::TaskDefinition", "AWS::DynamoDB::Table", "AWS::ECR::Repository"]
  }
  depends_on = [aws_iam_role_policy_attachment.config]
}

# Delivers Config snapshots and history to the audit bucket.
resource "aws_config_delivery_channel" "main" {
  name           = "portelune"
  s3_bucket_name = aws_s3_bucket.audit.id
  s3_key_prefix  = "config"
  depends_on     = [aws_config_configuration_recorder.main, aws_s3_bucket_policy.audit]
}

# Turns the Config recorder on.
resource "aws_config_configuration_recorder_status" "main" {
  name       = aws_config_configuration_recorder.main.name
  is_enabled = true
  depends_on = [aws_config_delivery_channel.main]
}

# Managed Config rules checking S3 public access, encryption and TLS on tagged buckets.
resource "aws_config_config_rule" "s3" {
  for_each = {
    public-block = "S3_BUCKET_LEVEL_PUBLIC_ACCESS_PROHIBITED"
    public-read  = "S3_BUCKET_PUBLIC_READ_PROHIBITED"
    public-write = "S3_BUCKET_PUBLIC_WRITE_PROHIBITED"
    encryption   = "S3_BUCKET_SERVER_SIDE_ENCRYPTION_ENABLED"
    tls          = "S3_BUCKET_SSL_REQUESTS_ONLY"
  }
  name = "portelune-s3-${each.key}"
  scope {
    tag_key   = "Project"
    tag_value = "Portelune"
  }
  source {
    owner             = "AWS"
    source_identifier = each.value
  }
  depends_on = [aws_config_configuration_recorder_status.main]
}

# Enables Security Hub without the default standards.
resource "aws_securityhub_account" "main" {
  enable_default_standards = false
}

# Subscribes to the AWS Foundational Security Best Practices standard.
resource "aws_securityhub_standards_subscription" "foundational" {
  standards_arn = "arn:aws:securityhub:${local.region}::standards/aws-foundational-security-best-practices/v/1.0.0"
  depends_on    = [aws_securityhub_account.main, aws_config_configuration_recorder_status.main]
}
