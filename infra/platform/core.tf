########################################################################
# Core platform foundations shared by the Portelune workload.
# Holds the ECR image registry, the KMS-encrypted session secret, the VPC and
# public subnets, the ECS cluster, log groups, and the scheduled purge job
# (EventBridge Scheduler + dead-letter queue). Also exports the values that
# the production stack and the CI pipeline consume.
########################################################################

# Immutable ECR repository that stores the Portelune container images.
resource "aws_ecr_repository" "app" {
  name                 = local.name
  image_tag_mutability = "IMMUTABLE"
  encryption_configuration {
    encryption_type = "AES256"
  }
}

# KMS key encrypting the session secret, with automatic rotation.
resource "aws_kms_key" "session" {
  description             = "Chiffrement de la cle de session Portelune"
  enable_key_rotation     = true
  deletion_window_in_days = 30
}

# Secret holding the web session signing key, injected into the app container.
resource "aws_secretsmanager_secret" "session" {
  name                    = "portelune/production/session"
  kms_key_id              = aws_kms_key.session.arn
  recovery_window_in_days = 30
}

# Dedicated VPC hosting the ECS tasks.
resource "aws_vpc" "app" {
  cidr_block           = "10.62.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = local.name }
}

# Internet gateway giving the public subnets outbound access.
resource "aws_internet_gateway" "app" {
  vpc_id = aws_vpc.app.id
}

# Two public subnets, one per availability zone.
resource "aws_subnet" "public" {
  for_each          = { a = "10.62.1.0/24", b = "10.62.2.0/24" }
  vpc_id            = aws_vpc.app.id
  cidr_block        = each.value
  availability_zone = "${local.region}${each.key}"
  tags              = { Name = "portelune-public-${each.key}" }
}

# Route table sending all outbound traffic through the internet gateway.
resource "aws_route_table" "public" {
  vpc_id = aws_vpc.app.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.app.id
  }
}

# Attaches the public route table to each public subnet.
resource "aws_route_table_association" "public" {
  for_each       = aws_subnet.public
  subnet_id      = each.value.id
  route_table_id = aws_route_table.public.id
}

# Security group for the purge task: no inbound, HTTPS-only outbound.
resource "aws_security_group" "purge" {
  name        = "portelune-purge"
  description = "Tache Fargate sans acces entrant"
  vpc_id      = aws_vpc.app.id
  egress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# ECS cluster running the web service and the purge task.
resource "aws_ecs_cluster" "app" {
  name = local.name
}

# Log group for the web application, kept 30 days.
resource "aws_cloudwatch_log_group" "app" {
  name              = "/portelune/app"
  retention_in_days = 30
}

# Log group for the purge task, kept 30 days.
resource "aws_cloudwatch_log_group" "purge" {
  name              = "/portelune/purge"
  retention_in_days = 30
}

# Dead-letter queue collecting purge runs the scheduler could not start.
resource "aws_sqs_queue" "scheduler_dlq" {
  name                      = "portelune-purge-dlq"
  sqs_managed_sse_enabled   = true
  message_retention_seconds = 1209600
}

# Schedule group scoping the purge schedule and its IAM trust.
resource "aws_scheduler_schedule_group" "purge" {
  name = "portelune"
}

# Runs the purge Fargate task every 15 minutes (enabled via var.enable_purge).
resource "aws_scheduler_schedule" "purge" {
  name                = "purge"
  group_name          = aws_scheduler_schedule_group.purge.name
  state               = var.enable_purge ? "ENABLED" : "DISABLED"
  schedule_expression = "rate(15 minutes)"
  flexible_time_window {
    mode = "OFF"
  }
  target {
    arn      = "arn:aws:scheduler:::aws-sdk:ecs:runTask"
    role_arn = aws_iam_role.scheduler.arn
    input = jsonencode({
      Cluster        = aws_ecs_cluster.app.arn
      TaskDefinition = "portelune-purge"
      LaunchType     = "FARGATE"
      Count          = 1
      NetworkConfiguration = {
        AwsvpcConfiguration = {
          AssignPublicIp = "ENABLED"
          Subnets        = values(aws_subnet.public)[*].id
          SecurityGroups = [aws_security_group.purge.id]
        }
      }
    })
    retry_policy {
      maximum_event_age_in_seconds = 600
      maximum_retry_attempts       = 2
    }
    dead_letter_config {
      arn = aws_sqs_queue.scheduler_dlq.arn
    }
  }
  depends_on = [aws_iam_role_policy.scheduler, aws_route_table_association.public]
}

output "session_secret_arn" {
  value = aws_secretsmanager_secret.session.arn
}
output "repository_url" {
  value = aws_ecr_repository.app.repository_url
}
output "subnet_ids" {
  value = values(aws_subnet.public)[*].id
}
output "alert_topic_arn" {
  value = aws_sns_topic.alerts.arn
}
