########################################################################
# Authentication for the production stack.
# Creates the Cognito user pool for agents (admin-created users, mandatory
# MFA, strong passwords), its hosted-login domain and web client, and the SSM
# parameter that hands the resulting OIDC settings to the application.
########################################################################

locals {
  endpoint = one([for ingress in aws_ecs_express_gateway_service.app.ingress_paths : ingress.endpoint if lower(ingress.access_type) == "public"])
  origin   = "https://${trimsuffix(trimprefix(local.endpoint, "https://"), "/")}"
}

# User pool for agents: invite-only, MFA required, strong password policy.
resource "aws_cognito_user_pool" "agents" {
  name                     = "portelune-agents"
  deletion_protection      = "ACTIVE"
  user_pool_tier           = "ESSENTIALS"
  username_attributes      = ["email"]
  auto_verified_attributes = ["email"]

  admin_create_user_config {
    allow_admin_create_user_only = true
  }

  password_policy {
    minimum_length                   = 12
    require_lowercase                = true
    require_uppercase                = true
    require_numbers                  = true
    require_symbols                  = true
    temporary_password_validity_days = 7
  }

  mfa_configuration = "ON"
  software_token_mfa_configuration {
    enabled = true
  }
}

# Hosted login domain for the user pool.
resource "aws_cognito_user_pool_domain" "agents" {
  domain                = "portelune-${local.account}"
  user_pool_id          = aws_cognito_user_pool.agents.id
  managed_login_version = 2
}

# Public web client using the authorization-code flow with short-lived tokens.
resource "aws_cognito_user_pool_client" "web" {
  name                                 = "portelune-web"
  user_pool_id                         = aws_cognito_user_pool.agents.id
  generate_secret                      = false
  allowed_oauth_flows_user_pool_client = true
  allowed_oauth_flows                  = ["code"]
  allowed_oauth_scopes                 = ["openid"]
  supported_identity_providers         = ["COGNITO"]
  callback_urls                        = ["${local.origin}/auth/callback"]
  logout_urls                          = ["${local.origin}/"]
  explicit_auth_flows                  = ["ALLOW_REFRESH_TOKEN_AUTH"]
  enable_token_revocation              = true
  prevent_user_existence_errors        = "ENABLED"
  access_token_validity                = 15
  id_token_validity                    = 15
  token_validity_units {
    access_token = "minutes"
    id_token     = "minutes"
  }
}

# Default managed-login branding for the web client.
resource "aws_cognito_managed_login_branding" "web" {
  user_pool_id                = aws_cognito_user_pool.agents.id
  client_id                   = aws_cognito_user_pool_client.web.id
  use_cognito_provided_values = true
  depends_on                  = [aws_cognito_user_pool_domain.agents]
}

# Publishes OIDC client, origin, domain and issuer for the app to read at runtime.
resource "aws_ssm_parameter" "auth" {
  name = local.auth_path
  type = "String"
  value = jsonencode({
    client_id = aws_cognito_user_pool_client.web.id
    origin    = local.origin
    domain    = "https://${aws_cognito_user_pool_domain.agents.domain}.auth.${local.region}.amazoncognito.com"
    issuer    = "https://${aws_cognito_user_pool.agents.endpoint}"
  })
  depends_on = [aws_cognito_managed_login_branding.web]
}
