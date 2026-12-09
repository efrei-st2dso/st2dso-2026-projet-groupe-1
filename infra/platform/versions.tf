########################################################################
# Terraform and provider configuration for the platform stack.
# Pins the Terraform and AWS provider versions, configures the S3 remote
# backend, sets default tags, and declares the shared inputs and local values
# (account, region, resource names and ARNs) used by the other platform files.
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
    key          = "platform/terraform.tfstate"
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

variable "state_bucket" {
  type = string
}

variable "enable_purge" {
  type    = bool
  default = false
}

locals {
  account      = data.aws_caller_identity.current.account_id
  region       = "eu-west-3"
  name         = "portelune"
  documents    = "portelune-documents-${local.account}-${local.region}"
  trail_bucket = "portelune-audit-${local.account}-${local.region}"
  table_arn    = "arn:aws:dynamodb:${local.region}:${local.account}:table/portelune-cases"
  ecs_arn      = "arn:aws:ecs:${local.region}:${local.account}"
  logs_arn     = "arn:aws:logs:${local.region}:${local.account}:log-group:/portelune"
  auth_path    = "/portelune/production/auth"
  auth_arn     = "arn:aws:ssm:${local.region}:${local.account}:parameter${local.auth_path}"
}
