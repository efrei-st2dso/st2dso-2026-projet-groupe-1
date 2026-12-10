package terraform_test

import rego.v1

import data.terraform

# Forme produite par le parseur hcl2 de conftest : chaque bloc est une liste.
bucket := {"resource": {
	"aws_s3_bucket": {"docs": [{"bucket": "b", "force_destroy": false}]},
	"aws_s3_bucket_public_access_block": {"docs": [{
		"bucket": "${aws_s3_bucket.docs.bucket}",
		"block_public_acls": true,
		"ignore_public_acls": true,
		"block_public_policy": true,
		"restrict_public_buckets": true,
	}]},
	"aws_s3_bucket_server_side_encryption_configuration": {"docs": [{
		"bucket": "${aws_s3_bucket.docs.id}",
		"rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": "AES256"}]}],
	}]},
	"aws_s3_bucket_policy": {"docs": [{
		"bucket": "${aws_s3_bucket.docs.bucket}",
		"policy": "${jsonencode({Condition = { Bool = { \"aws:SecureTransport\" = \"false\" } }})}",
	}]},
}}

patch(doc, path, value) := json.patch(doc, [{"op": "add", "path": path, "value": value}])

# A bucket with public-access block, encryption and a TLS-only policy triggers no denial.
test_protected_bucket_passes if {
	count(terraform.deny) == 0 with input as bucket
}

# Turning off block_public_policy on a bucket is denied.
test_public_policy_allowed_is_denied if {
	tf := patch(bucket, "/resource/aws_s3_bucket_public_access_block/docs/0/block_public_policy", false)
	"aws_s3_bucket_public_access_block.docs : block_public_policy doit valoir true" in terraform.deny with input as tf
}

# A bucket with force_destroy = true is denied.
test_force_destroy_is_denied if {
	tf := patch(bucket, "/resource/aws_s3_bucket/docs/0/force_destroy", true)
	"aws_s3_bucket.docs : force_destroy est interdit" in terraform.deny with input as tf
}

# A bucket without server-side encryption is denied.
test_unencrypted_bucket_is_denied if {
	tf := json.patch(bucket, [{"op": "remove", "path": "/resource/aws_s3_bucket_server_side_encryption_configuration"}])
	"aws_s3_bucket.docs : chiffrement côté serveur manquant" in terraform.deny with input as tf
}

# A bucket without a policy refusing plain HTTP is denied.
test_bucket_without_tls_policy_is_denied if {
	tf := json.patch(bucket, [{"op": "remove", "path": "/resource/aws_s3_bucket_policy"}])
	"aws_s3_bucket.docs : politique refusant le transport HTTP manquante" in terraform.deny with input as tf
}

# A protection attached to another bucket does not count for this one.
test_controls_must_target_the_right_bucket if {
	tf := patch(bucket, "/resource/aws_s3_bucket_public_access_block/docs/0/bucket", "${aws_s3_bucket.other.id}")
	"aws_s3_bucket.docs : blocage de l'accès public manquant" in terraform.deny with input as tf
}

# A KMS key without yearly rotation is denied.
test_kms_without_rotation_is_denied if {
	tf := {"resource": {"aws_kms_key": {"k": [{"description": "x"}]}}}
	"aws_kms_key.k : la rotation annuelle est obligatoire" in terraform.deny with input as tf
}

# A CloudWatch log group without retention_in_days is denied.
test_log_group_without_retention_is_denied if {
	tf := {"resource": {"aws_cloudwatch_log_group": {"app": [{"name": "/x"}]}}}
	"aws_cloudwatch_log_group.app : retention_in_days est obligatoire" in terraform.deny with input as tf
}

# An ECR repository with mutable tags is denied.
test_mutable_ecr_is_denied if {
	tf := {"resource": {"aws_ecr_repository": {"app": [{"name": "x"}]}}}
	"aws_ecr_repository.app : les tags doivent être immuables" in terraform.deny with input as tf
}

# A DynamoDB table without point-in-time recovery and deletion protection is denied.
test_unprotected_dynamodb_is_denied if {
	tf := {"resource": {"aws_dynamodb_table": {"t": [{"name": "t"}]}}}
	denials := terraform.deny with input as tf
	"aws_dynamodb_table.t : point_in_time_recovery est obligatoire" in denials
	"aws_dynamodb_table.t : deletion_protection_enabled est obligatoire" in denials
}

safe_pool := {
	"mfa_configuration": "ON",
	"deletion_protection": "ACTIVE",
	"password_policy": [{"minimum_length": 12}],
	"admin_create_user_config": [{"allow_admin_create_user_only": true}],
}

# A Cognito user pool with MFA on, 12-char passwords and admin-only sign-up passes.
test_safe_user_pool_passes if {
	count(terraform.deny) == 0 with input as {"resource": {"aws_cognito_user_pool": {"p": [safe_pool]}}}
}

# Optional MFA and a short minimum password length are both denied.
test_optional_mfa_is_denied if {
	pool := object.union(safe_pool, {"mfa_configuration": "OPTIONAL", "password_policy": [{"minimum_length": 8}]})
	denials := terraform.deny with input as {"resource": {"aws_cognito_user_pool": {"p": [pool]}}}
	"aws_cognito_user_pool.p : la MFA doit être obligatoire" in denials
	"aws_cognito_user_pool.p : mots de passe de 12 caractères minimum" in denials
}

# A Cognito client using the OAuth implicit flow is denied.
test_implicit_flow_is_denied if {
	tf := {"resource": {"aws_cognito_user_pool_client": {"web": [{"allowed_oauth_flows": ["implicit"]}]}}}
	"aws_cognito_user_pool_client.web : le flux OAuth implicit est interdit" in terraform.deny with input as tf
}

# Attaching the AdministratorAccess managed policy is denied.
test_admin_policy_attachment_is_denied if {
	tf := {"resource": {"aws_iam_role_policy_attachment": {"a": [{"policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"}]}}}
	"aws_iam_role_policy_attachment.a : politique gérée AdministratorAccess interdite" in terraform.deny with input as tf
}

# An inline IAM policy with a service-wide wildcard action (s3:*) is denied.
test_wildcard_action_is_denied if {
	policy := "${jsonencode({Statement = [{ Effect = \"Allow\", Action = [\"s3:GetObject\", \"s3:*\"], Resource = \"*\" }]})}"
	tf := {"resource": {"aws_iam_role_policy": {"p": [{"policy": policy}]}}}
	"aws_iam_role_policy.p : action IAM générique (* ou service:*) interdite" in terraform.deny with input as tf
}

# A narrow wildcard such as s3:GetBucket* is accepted.
test_scoped_wildcard_action_is_allowed if {
	policy := "${jsonencode({Statement = [{ Effect = \"Allow\", Action = [\"s3:GetBucket*\"], Resource = \"*\" }]})}"
	count(terraform.deny) == 0 with input as {"resource": {"aws_iam_role_policy": {"p": [{"policy": policy}]}}}
}

# A bare * action in an iam_policy_document data source is denied.
test_wildcard_in_policy_document_is_denied if {
	tf := {"data": {"aws_iam_policy_document": {"d": [{"statement": [{"actions": ["*"]}]}]}}}
	"data.aws_iam_policy_document.d : action IAM générique * interdite" in terraform.deny with input as tf
}

# Creating an IAM user is denied; roles and OIDC only.
test_iam_user_is_denied if {
	tf := {"resource": {"aws_iam_user": {"ci": [{"name": "ci"}]}}}
	"aws_iam_user.ci : utilisateurs IAM interdits, passer par OIDC ou des rôles" in terraform.deny with input as tf
}

# A security group ingress open to 0.0.0.0/0 is denied.
test_open_ingress_is_denied if {
	tf := {"resource": {"aws_security_group": {"sg": [{"ingress": [{"from_port": 22, "cidr_blocks": ["0.0.0.0/0"]}]}]}}}
	"aws_security_group.sg : entrée ouverte sur Internet interdite" in terraform.deny with input as tf
}

# Outbound traffic to 0.0.0.0/0 is accepted.
test_open_egress_is_allowed if {
	tf := {"resource": {"aws_security_group": {"sg": [{"egress": [{"from_port": 443, "cidr_blocks": ["0.0.0.0/0"]}]}]}}}
	count(terraform.deny) == 0 with input as tf
}

# A privileged ECS container is denied.
test_privileged_task_is_denied if {
	defs := "${jsonencode([{ name = \"x\", privileged = true, readonlyRootFilesystem = true }])}"
	tf := {"resource": {"aws_ecs_task_definition": {"t": [{"container_definitions": defs}]}}}
	"aws_ecs_task_definition.t : conteneur privilégié interdit" in terraform.deny with input as tf
}

# An ECS container without readonlyRootFilesystem = true is denied.
test_writable_root_filesystem_is_denied if {
	defs := "${jsonencode([{ name = \"x\" }])}"
	tf := {"resource": {"aws_ecs_task_definition": {"t": [{"container_definitions": defs}]}}}
	"aws_ecs_task_definition.t : readonlyRootFilesystem = true est obligatoire" in terraform.deny with input as tf
}

# A CloudTrail trail without log file validation is denied.
test_cloudtrail_without_validation_is_denied if {
	trail := {"is_multi_region_trail": true, "include_global_service_events": true}
	tf := {"resource": {"aws_cloudtrail": {"audit": [trail]}}}
	"aws_cloudtrail.audit : enable_log_file_validation doit valoir true" in terraform.deny with input as tf
}
