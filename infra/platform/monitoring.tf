resource "aws_kms_key" "alerts" {
  description         = "Chiffrement des notifications Portelune"
  enable_key_rotation = true
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Principal = { AWS = "arn:aws:iam::${local.account}:root" }, Action = "kms:*", Resource = "*" },
      { Effect = "Allow", Principal = { Service = ["cloudwatch.amazonaws.com", "events.amazonaws.com"] },
      Action = ["kms:GenerateDataKey*", "kms:Decrypt"], Resource = "*" },
    ]
  })
}

resource "aws_sns_topic" "alerts" {
  name              = "portelune-alerts"
  kms_master_key_id = aws_kms_key.alerts.arn
}

resource "aws_sns_topic_policy" "alerts" {
  arn = aws_sns_topic.alerts.arn
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "AccountAdministration", Effect = "Allow", Principal = { AWS = "arn:aws:iam::${local.account}:root" },
        Action   = ["sns:GetTopicAttributes", "sns:SetTopicAttributes", "sns:Subscribe", "sns:ListSubscriptionsByTopic", "sns:Publish", "sns:DeleteTopic"],
        Resource = aws_sns_topic.alerts.arn
      },
      { Sid = "CloudWatchAlarms", Effect = "Allow", Principal = { Service = "cloudwatch.amazonaws.com" }, Action = "SNS:Publish", Resource = aws_sns_topic.alerts.arn,
      Condition = { StringEquals = { "aws:SourceAccount" = local.account }, ArnLike = { "aws:SourceArn" = "arn:aws:cloudwatch:${local.region}:${local.account}:alarm:portelune-*" } } },
      { Sid = "EventBridgeRules", Effect = "Allow", Principal = { Service = "events.amazonaws.com" }, Action = "SNS:Publish", Resource = aws_sns_topic.alerts.arn },
    ]
  })
}

resource "aws_cloudwatch_log_metric_filter" "denied" {
  name           = "portelune-case-access-denied"
  pattern        = "{ ($.event = \"case_access_denied\") && ($.operation = \"read\") }"
  log_group_name = aws_cloudwatch_log_group.app.name
  metric_transformation {
    name      = "CrossAgentReadDenied"
    namespace = "Portelune"
    value     = "1"
  }
}

resource "aws_cloudwatch_log_metric_filter" "purge_failed" {
  name           = "portelune-purge-failed"
  pattern        = "{ $.event = \"purge_failed\" }"
  log_group_name = aws_cloudwatch_log_group.purge.name
  metric_transformation {
    name      = "PurgeFailed"
    namespace = "Portelune"
    value     = "1"
  }
}

resource "aws_cloudwatch_metric_alarm" "log_events" {
  for_each = {
    cross-agent-read = aws_cloudwatch_log_metric_filter.denied.metric_transformation[0].name
    purge-failed     = aws_cloudwatch_log_metric_filter.purge_failed.metric_transformation[0].name
  }
  alarm_name          = "portelune-${each.key}"
  namespace           = "Portelune"
  metric_name         = each.value
  statistic           = "Sum"
  period              = 60
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}

resource "aws_cloudwatch_metric_alarm" "purge_dlq" {
  alarm_name          = "portelune-purge-dlq"
  namespace           = "AWS/SQS"
  metric_name         = "ApproximateNumberOfMessagesVisible"
  dimensions          = { QueueName = aws_sqs_queue.scheduler_dlq.name }
  statistic           = "Maximum"
  period              = 60
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}

resource "aws_cloudwatch_event_rule" "inspector" {
  name = "portelune-image-critical"
  event_pattern = jsonencode({
    source        = ["aws.inspector2"]
    "detail-type" = ["Inspector2 Finding"]
    detail = {
      severity = ["CRITICAL"]
      status   = ["ACTIVE"]
      resources = {
        type    = ["AWS_ECR_CONTAINER_IMAGE"]
        details = { awsEcrContainerImage = { repositoryName = [aws_ecr_repository.app.name] } }
      }
    }
  })
}

resource "aws_cloudwatch_event_rule" "config" {
  name = "portelune-config-noncompliant"
  event_pattern = jsonencode({
    source        = ["aws.config"]
    "detail-type" = ["Config Rules Compliance Change"]
    detail = {
      configRuleName      = [for rule in aws_config_config_rule.s3 : rule.name]
      newEvaluationResult = { complianceType = ["NON_COMPLIANT"] }
    }
  })
}

resource "aws_cloudwatch_event_rule" "cspm" {
  name = "portelune-cspm-noncompliant"
  event_pattern = jsonencode({
    source        = ["aws.securityhub"]
    "detail-type" = ["Security Hub Findings - Imported"]
    detail = {
      findings = {
        ProductArn  = ["arn:aws:securityhub:${local.region}::product/aws/securityhub"]
        RecordState = ["ACTIVE"]
        Compliance  = { Status = ["FAILED"] }
        Workflow    = { Status = ["NEW"] }
        Resources   = { Id = ["arn:aws:s3:::${local.documents}"] }
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "alerts" {
  for_each = {
    inspector = aws_cloudwatch_event_rule.inspector.name
    config    = aws_cloudwatch_event_rule.config.name
    cspm      = aws_cloudwatch_event_rule.cspm.name
  }
  rule       = each.value
  arn        = aws_sns_topic.alerts.arn
  depends_on = [aws_sns_topic_policy.alerts]
}
