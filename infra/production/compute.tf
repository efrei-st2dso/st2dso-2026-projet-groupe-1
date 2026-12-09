########################################################################
# Compute layer of the production stack.
# Deploys the web application as an ECS Express Gateway service (autoscaled,
# health-checked, pinned to an ECR image digest) and the Fargate task
# definition used by the scheduled purge job.
########################################################################

# Public web service running the Portelune image, autoscaled between 1 and 2 tasks.
resource "aws_ecs_express_gateway_service" "app" {
  service_name            = "portelune"
  cluster                 = "portelune"
  execution_role_arn      = "${local.role_prefix}-execution"
  task_role_arn           = "${local.role_prefix}-app"
  infrastructure_role_arn = "${local.role_prefix}-express"
  cpu                     = "256"
  memory                  = "512"
  health_check_path       = "/health"
  wait_for_steady_state   = true

  network_configuration {
    subnets = var.subnet_ids
  }

  scaling_target {
    min_task_count            = 1
    max_task_count            = 2
    auto_scaling_metric       = "AVERAGE_CPU"
    auto_scaling_target_value = 60
  }

  primary_container {
    image          = var.image
    container_port = 8080
    aws_logs_configuration {
      log_group         = "/portelune/app"
      log_stream_prefix = "app"
    }
    dynamic "environment" {
      for_each = local.environment
      content {
        name  = environment.key
        value = environment.value
      }
    }
    secret {
      name       = "SESSION_KEY"
      value_from = var.session_secret_arn
    }
  }

  lifecycle {
    precondition {
      condition     = startswith(var.image, "${local.ecr_repository}@")
      error_message = "Le digest doit appartenir au registre du compte courant."
    }
  }
  depends_on = [
    aws_s3_bucket_public_access_block.documents,
    aws_s3_bucket_ownership_controls.documents,
    aws_s3_bucket_policy.documents,
    aws_s3_bucket_server_side_encryption_configuration.documents,
  ]
}

# Task definition for the scheduled purge job, running the same image read-only.
resource "aws_ecs_task_definition" "purge" {
  family                   = "portelune-purge"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 256
  memory                   = 512
  execution_role_arn       = "${local.role_prefix}-execution"
  task_role_arn            = "${local.role_prefix}-purge"
  runtime_platform {
    cpu_architecture        = "X86_64"
    operating_system_family = "LINUX"
  }
  container_definitions = jsonencode([{
    name                   = "purge"
    image                  = var.image
    essential              = true
    readonlyRootFilesystem = true
    command                = ["/srv/.venv/bin/python", "-m", "portelune.purge"]
    environment            = [for k, v in local.environment : { name = k, value = v }]
    logConfiguration = {
      logDriver = "awslogs"
      options = {
        awslogs-group         = "/portelune/purge"
        awslogs-region        = local.region
        awslogs-stream-prefix = "purge"
      }
    }
  }])
  depends_on = [aws_ecs_express_gateway_service.app]
}

output "url" {
  value = local.origin
}
output "service_arn" {
  value = aws_ecs_express_gateway_service.app.service_arn
}
output "user_pool_id" {
  value = aws_cognito_user_pool.agents.id
}
