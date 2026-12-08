resource "aws_ecr_repository" "app" {
  name                 = local.name
  image_tag_mutability = "IMMUTABLE"
  encryption_configuration {
    encryption_type = "AES256"
  }
}

resource "aws_kms_key" "session" {
  description             = "Chiffrement de la cle de session Portelune"
  enable_key_rotation     = true
  deletion_window_in_days = 30
}

resource "aws_secretsmanager_secret" "session" {
  name                    = "portelune/production/session"
  kms_key_id              = aws_kms_key.session.arn
  recovery_window_in_days = 30
}

resource "aws_vpc" "app" {
  cidr_block           = "10.62.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = local.name }
}

resource "aws_internet_gateway" "app" {
  vpc_id = aws_vpc.app.id
}

resource "aws_subnet" "public" {
  for_each          = { a = "10.62.1.0/24", b = "10.62.2.0/24" }
  vpc_id            = aws_vpc.app.id
  cidr_block        = each.value
  availability_zone = "${local.region}${each.key}"
  tags              = { Name = "portelune-public-${each.key}" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.app.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.app.id
  }
}

resource "aws_route_table_association" "public" {
  for_each       = aws_subnet.public
  subnet_id      = each.value.id
  route_table_id = aws_route_table.public.id
}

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

resource "aws_ecs_cluster" "app" {
  name = local.name
}

resource "aws_cloudwatch_log_group" "app" {
  name              = "/portelune/app"
  retention_in_days = 30
}

resource "aws_cloudwatch_log_group" "purge" {
  name              = "/portelune/purge"
  retention_in_days = 30
}

resource "aws_sqs_queue" "scheduler_dlq" {
  name                      = "portelune-purge-dlq"
  sqs_managed_sse_enabled   = true
  message_retention_seconds = 1209600
}

resource "aws_scheduler_schedule_group" "purge" {
  name = "portelune"
}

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
