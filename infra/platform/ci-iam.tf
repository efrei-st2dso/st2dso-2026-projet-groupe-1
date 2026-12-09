########################################################################
# Permissions of the CI/CD pipeline roles.
# Attaches inline policies to the roles assumed by GitHub Actions: publish
# (push the image and SBOM), audit (read-only drift checks) and deploy
# (apply the production stack and tag running ECS tasks with their
# digest, SBOM, commit and pipeline run). Audit and deploy may also read
# the Slack webhook secret to send alerts.
########################################################################

locals {
  bucket_arn       = "arn:aws:s3:::${var.state_bucket}"
  doc_arn          = "arn:aws:s3:::${local.documents}"
  state_object     = "${local.bucket_arn}/production/terraform.tfstate"
  release          = "${local.bucket_arn}/production/release.json"
  sbom_objects     = "${local.bucket_arn}/production/sboms/*"
  lock             = "${local.state_object}.tflock"
  service_arn      = "${local.ecs_arn}:service/portelune/portelune"
  express_task_arn = "${local.ecs_arn}:task-definition/portelune-portelune:*"
  purge_task_arn   = "${local.ecs_arn}:task-definition/portelune-purge:*"
  cognito_pool     = "arn:aws:cognito-idp:${local.region}:${local.account}:userpool/*"
  ci_read = [
    { Effect = "Allow", Action = "s3:ListBucket", Resource = local.bucket_arn, Condition = { StringLike = { "s3:prefix" = ["production/*", "env:/"] } } },
    { Effect = "Allow", Action = "s3:GetObject", Resource = [local.state_object, local.release] },
    { Effect = "Allow", Action = ["s3:GetBucket*", "s3:GetAccelerateConfiguration", "s3:GetEncryptionConfiguration", "s3:GetLifecycleConfiguration", "s3:GetReplicationConfiguration", "s3:ListBucket"], Resource = local.doc_arn },
    { Effect = "Allow", Action = ["dynamodb:DescribeTable", "dynamodb:DescribeContinuousBackups", "dynamodb:DescribeTimeToLive", "dynamodb:ListTagsOfResource"], Resource = local.table_arn },
    { Effect = "Allow", Action = ["ecs:DescribeExpressGatewayService", "ecs:DescribeServices"], Resource = local.service_arn },
    { Effect = "Allow", Action = ["ecs:DescribeTaskDefinition", "ecs:DescribeServiceDeployments", "ecs:ListServiceDeployments"], Resource = "*" },
    { Effect = "Allow", Action = ["ecs:ListTasks", "ecs:DescribeTasks"], Resource = "*", Condition = { ArnEquals = { "ecs:cluster" = aws_ecs_cluster.app.arn } } },
    { Effect = "Allow", Action = "ecs:DescribeClusters", Resource = aws_ecs_cluster.app.arn },
    { Effect = "Allow", Action = "ecs:ListTagsForResource", Resource = [local.service_arn, local.express_task_arn, local.purge_task_arn] },
    { Effect = "Allow", Action = ["cognito-idp:DescribeUserPool", "cognito-idp:GetUserPoolMfaConfig", "cognito-idp:DescribeUserPoolClient", "cognito-idp:ListUserPoolClients", "cognito-idp:DescribeManagedLoginBranding", "cognito-idp:DescribeManagedLoginBrandingByClient", "cognito-idp:ListTagsForResource"], Resource = local.cognito_pool },
    { Effect = "Allow", Action = "cognito-idp:DescribeUserPoolDomain", Resource = "*" },
    { Effect = "Allow", Action = ["ssm:GetParameter", "ssm:ListTagsForResource"], Resource = local.auth_arn },
    { Effect = "Allow", Action = "ssm:DescribeParameters", Resource = "*" },
    { Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = aws_secretsmanager_secret.slack_webhook.arn },
    { Effect = "Allow", Action = "kms:Decrypt", Resource = aws_kms_key.ci.arn, Condition = { StringEquals = { "kms:ViaService" = "secretsmanager.${local.region}.amazonaws.com" } } },
  ]
}

# Publish role: push images to ECR and upload SBOMs to S3.
resource "aws_iam_role_policy" "publish" {
  name = "publish-portelune-image"
  role = "portelune-ci-publish"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "ecr:GetAuthorizationToken", Resource = "*" },
      { Effect = "Allow", Action = ["ecr:BatchCheckLayerAvailability", "ecr:InitiateLayerUpload", "ecr:UploadLayerPart", "ecr:CompleteLayerUpload", "ecr:PutImage", "ecr:DescribeImages", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"], Resource = aws_ecr_repository.app.arn },
      { Effect = "Allow", Action = "s3:PutObject", Resource = local.sbom_objects }
    ]
  })
}

# Audit role: read-only access used by the drift workflow.
resource "aws_iam_role_policy" "audit" {
  name = "read-portelune-infrastructure"
  role = "portelune-ci-audit"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = local.ci_read
  })
}

# Deploy role: apply the production stack and tag running tasks with release metadata.
resource "aws_iam_role_policy" "deploy" {
  name = "deploy-portelune-infrastructure"
  role = "portelune-ci-deploy"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(local.ci_read, [
      { Effect = "Allow", Action = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"], Resource = local.lock },
      { Effect = "Allow", Action = "s3:GetObject", Resource = local.sbom_objects },
      { Effect = "Allow", Action = "s3:PutObject", Resource = [local.state_object, local.release] },
      { Effect = "Allow", Action = ["s3:CreateBucket", "s3:PutBucketTagging", "s3:PutBucketPublicAccessBlock", "s3:PutEncryptionConfiguration", "s3:PutBucketOwnershipControls", "s3:PutBucketPolicy"], Resource = local.doc_arn },
      { Effect = "Allow", Action = ["dynamodb:CreateTable", "dynamodb:UpdateTable", "dynamodb:UpdateContinuousBackups", "dynamodb:TagResource", "dynamodb:UntagResource"], Resource = local.table_arn },
      { Effect = "Allow", Action = ["ecs:CreateExpressGatewayService", "ecs:UpdateExpressGatewayService"], Resource = local.service_arn },
      { Effect = "Allow", Action = "ecs:RegisterTaskDefinition", Resource = local.express_task_arn },
      { Effect = "Allow", Action = "ecs:RegisterTaskDefinition", Resource = local.purge_task_arn, Condition = { StringEquals = { "aws:RequestTag/Project" = "Portelune" } } },
      { Effect = "Allow", Action = "ecs:DeregisterTaskDefinition", Resource = "*" },
      { Effect = "Allow", Action = ["ecs:TagResource", "ecs:UntagResource"], Resource = [local.service_arn, local.express_task_arn, local.purge_task_arn] },
      {
        Effect   = "Allow"
        Action   = "ecs:TagResource"
        Resource = "${local.ecs_arn}:task/portelune/*"
        Condition = {
          StringLike = {
            "aws:RequestTag/ImageDigest" = "sha256:*"
            "aws:RequestTag/SBOMArn"     = "${local.bucket_arn}/production/sboms/sha256-*.cdx.json"
            "aws:RequestTag/GitCommit"   = "????????????????????????????????????????"
            "aws:RequestTag/PipelineRun" = "https://github.com/*/actions/runs/*/attempts/*"
          }
          "ForAllValues:StringEquals" = { "aws:TagKeys" = ["ImageDigest", "SBOMArn", "GitCommit", "PipelineRun"] }
        }
      },
      { Effect = "Allow", Action = "ecs:ListTagsForResource", Resource = "${local.ecs_arn}:task/portelune/*" },
      { Effect = "Allow", Action = "iam:PassRole", Resource = values(aws_iam_role.tasks)[*].arn, Condition = { StringEquals = { "iam:PassedToService" = "ecs-tasks.amazonaws.com" } } },
      { Effect = "Allow", Action = "iam:PassRole", Resource = [aws_iam_role.express.arn, aws_iam_role.tasks["execution"].arn, aws_iam_role.tasks["app"].arn], Condition = { StringEquals = { "iam:PassedToService" = "ecs.amazonaws.com" } } },
      { Effect = "Allow", Action = "cognito-idp:CreateUserPool", Resource = "*" },
      { Effect = "Allow", Action = ["cognito-idp:CreateUserPoolDomain", "cognito-idp:CreateUserPoolClient", "cognito-idp:UpdateUserPool", "cognito-idp:UpdateUserPoolClient", "cognito-idp:CreateManagedLoginBranding", "cognito-idp:UpdateManagedLoginBranding", "cognito-idp:TagResource", "cognito-idp:UntagResource", "cognito-idp:SetUserPoolMfaConfig"], Resource = local.cognito_pool },
      { Effect = "Allow", Action = ["ssm:PutParameter", "ssm:AddTagsToResource", "ssm:RemoveTagsFromResource"], Resource = local.auth_arn },
      { Effect = "Allow", Action = "ecr:DescribeImages", Resource = aws_ecr_repository.app.arn },
    ])
  })
}
