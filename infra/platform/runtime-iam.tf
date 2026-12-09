########################################################################
# IAM for the runtime workloads.
# Defines the ECS task roles (app, purge, execution) with least-privilege
# policies, the policy restricting the session secret to the execution role,
# and the roles used by ECS Express Gateway and EventBridge Scheduler.
########################################################################

# Trust policy letting ECS tasks of this account assume the task roles.
data "aws_iam_policy_document" "tasks" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account]
    }
    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = ["${local.ecs_arn}:*"]
    }
  }
}

# Three task roles: app (runtime), purge (cleanup job) and execution (pull, log, inject secrets).
resource "aws_iam_role" "tasks" {
  for_each           = toset(["app", "purge", "execution"])
  name               = "portelune-ecs-${each.key}"
  assume_role_policy = data.aws_iam_policy_document.tasks.json
}

# App permissions: cases table, document objects and the auth parameter.
resource "aws_iam_role_policy" "app" {
  name = "cases-and-deposits"
  role = aws_iam_role.tasks["app"].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem"], Resource = local.table_arn },
      { Effect = "Allow", Action = "dynamodb:Query", Resource = "${local.table_arn}/index/by-owner" },
      { Effect = "Allow", Action = ["s3:PutObject", "s3:GetObject", "s3:DeleteObject"], Resource = "arn:aws:s3:::${local.documents}/cases/*" },
      { Effect = "Allow", Action = "ssm:GetParameter", Resource = local.auth_arn }
    ]
  })
}

# Purge permissions: query due cases and delete their documents and versions.
resource "aws_iam_role_policy" "purge" {
  name = "purge-due-documents"
  role = aws_iam_role.tasks["purge"].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "dynamodb:UpdateItem", Resource = local.table_arn },
      { Effect = "Allow", Action = "dynamodb:Query", Resource = "${local.table_arn}/index/by-purge" },
      { Effect = "Allow", Action = "s3:ListBucket", Resource = "arn:aws:s3:::${local.documents}", Condition = { StringLike = { "s3:prefix" = "cases/*" } } },
      { Effect = "Allow", Action = "s3:GetBucketVersioning", Resource = "arn:aws:s3:::${local.documents}" },
      { Effect = "Allow", Action = "s3:ListBucketVersions", Resource = "arn:aws:s3:::${local.documents}", Condition = { StringLike = { "s3:prefix" = "cases/*" } } },
      { Effect = "Allow", Action = ["s3:DeleteObject", "s3:DeleteObjectVersion"], Resource = "arn:aws:s3:::${local.documents}/cases/*" },
    ]
  })
}

# Execution permissions: pull the image, write logs, read and decrypt the session secret.
resource "aws_iam_role_policy" "execution" {
  name = "pull-log-and-inject"
  role = aws_iam_role.tasks["execution"].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "ecr:GetAuthorizationToken", Resource = "*" },
      { Effect = "Allow", Action = ["ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"], Resource = aws_ecr_repository.app.arn },
      { Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents"], Resource = ["${local.logs_arn}/app:*", "${local.logs_arn}/purge:*"] },
      { Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = aws_secretsmanager_secret.session.arn },
      { Effect = "Allow", Action = "kms:Decrypt", Resource = aws_kms_key.session.arn, Condition = {
        StringEquals = { "kms:ViaService" = "secretsmanager.${local.region}.amazonaws.com", "kms:EncryptionContext:SecretARN" = aws_secretsmanager_secret.session.arn }
      } },
    ]
  })
}

# Denies reading the session secret to everyone except the execution role.
resource "aws_secretsmanager_secret_policy" "session" {
  secret_arn          = aws_secretsmanager_secret.session.arn
  block_public_policy = true
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Deny", Principal = "*", Action = "secretsmanager:GetSecretValue",
      Resource  = aws_secretsmanager_secret.session.arn,
      Condition = { ArnNotEquals = { "aws:PrincipalArn" = aws_iam_role.tasks["execution"].arn } }
    }]
  })
}

# Infrastructure role assumed by ECS Express Gateway.
resource "aws_iam_role" "express" {
  name = "portelune-ecs-express"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "ecs.amazonaws.com" } }]
  })
}

# Attaches the AWS-managed Express Gateway infrastructure policy.
resource "aws_iam_role_policy_attachment" "express" {
  role       = aws_iam_role.express.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSInfrastructureRoleforExpressGatewayServices"
}

# Role EventBridge Scheduler assumes to launch the purge task.
resource "aws_iam_role" "scheduler" {
  name = "portelune-purge-scheduler"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow", Action = "sts:AssumeRole", Principal = { Service = "scheduler.amazonaws.com" },
      Condition = { StringEquals = { "aws:SourceAccount" = local.account, "aws:SourceArn" = aws_scheduler_schedule_group.purge.arn } }
    }]
  })
}

# Lets the scheduler run the purge task, pass its roles and write to the dead-letter queue.
resource "aws_iam_role_policy" "scheduler" {
  name = "run-purge"
  role = aws_iam_role.scheduler.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "ecs:RunTask", Resource = "${local.ecs_arn}:task-definition/portelune-purge:*",
      Condition = { ArnEquals = { "ecs:cluster" = aws_ecs_cluster.app.arn } } },
      { Effect = "Allow", Action = "iam:PassRole", Resource = [aws_iam_role.tasks["execution"].arn, aws_iam_role.tasks["purge"].arn],
      Condition = { StringEquals = { "iam:PassedToService" = "ecs-tasks.amazonaws.com" } } },
      { Effect = "Allow", Action = "sqs:SendMessage", Resource = aws_sqs_queue.scheduler_dlq.arn }
    ]
  })
}
