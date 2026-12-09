########################################################################
# Secrets used by the CI/CD pipeline itself (not by the application).
# Holds the Slack bot credentials (bot token and channel ID) the pipeline
# uses to alert people when the daily drift audit finds a change or a
# deployment fails.
# Terraform only creates the empty secret: an administrator sets the value
# by hand, and only the audit and deploy CI roles can read it.
########################################################################

# KMS key encrypting the CI secrets, with automatic rotation.
resource "aws_kms_key" "ci" {
  description             = "Chiffrement des secrets de la CI Portelune"
  enable_key_rotation     = true
  deletion_window_in_days = 30
}

# Slack bot token and channel ID used for pipeline alerts (value set by hand, never by Terraform).
resource "aws_secretsmanager_secret" "slack" {
  name                    = "portelune/ci/slack"
  kms_key_id              = aws_kms_key.ci.arn
  recovery_window_in_days = 30
}

# Denies reading the Slack credentials to everyone except the audit and deploy CI roles.
resource "aws_secretsmanager_secret_policy" "slack" {
  secret_arn          = aws_secretsmanager_secret.slack.arn
  block_public_policy = true
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Deny", Principal = "*", Action = "secretsmanager:GetSecretValue",
      Resource = aws_secretsmanager_secret.slack.arn,
      Condition = { ArnNotEquals = { "aws:PrincipalArn" = [
        "arn:aws:iam::${local.account}:role/portelune-ci-audit",
        "arn:aws:iam::${local.account}:role/portelune-ci-deploy",
      ] } }
    }]
  })
}
