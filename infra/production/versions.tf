########################################################################
# Terraform and provider configuration for the production stack.
# Pins the Terraform and AWS provider versions, configures the S3 remote
# backend, sets default tags, and declares the deployment inputs (image digest,
# subnets, session secret) with their validation, plus shared local values.
########################################################################

terraform {
  required_version = "~> 1.17.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "6.75.0"
    }
  }
  backend "s3" {
    region       = "eu-west-3"
    key          = "production/terraform.tfstate"
    encrypt      = true
    use_lockfile = true
  }
}

provider "aws" {
  region = "eu-west-3"
  default_tags {
    tags = { Project = "Portelune" }
  }
}

# Current AWS account, used to build names and ARNs.
data "aws_caller_identity" "current" {}

variable "image" {
  type = string
  validation {
    condition     = can(regex("^[0-9]{12}\\.dkr\\.ecr\\.eu-west-3\\.amazonaws\\.com/portelune@sha256:[0-9a-f]{64}$", var.image))
    error_message = "Une image Portelune ECR eu-west-3 référencée par digest est obligatoire."
  }
}

variable "subnet_ids" {
  type = list(string)
  validation {
    condition     = length(distinct(var.subnet_ids)) >= 2
    error_message = "ECS Express exige deux sous-réseaux distincts."
  }
}

variable "session_secret_arn" {
  type = string
}

locals {
  account     = data.aws_caller_identity.current.account_id
  region      = "eu-west-3"
  documents   = "portelune-documents-${local.account}-${local.region}"
  docs_arn    = "arn:aws:s3:::${local.documents}"
  auth_path   = "/portelune/production/auth"
  role_prefix = "arn:aws:iam::${local.account}:role/portelune-ecs"
  environment = {
    AWS_REGION       = local.region
    AUTH_PARAMETER   = local.auth_path
    CASES_TABLE      = aws_dynamodb_table.cases.name
    DOCUMENTS_BUCKET = aws_s3_bucket.documents.bucket
  }
  ecr_repository = "${local.account}.dkr.ecr.${local.region}.amazonaws.com/portelune"
}
