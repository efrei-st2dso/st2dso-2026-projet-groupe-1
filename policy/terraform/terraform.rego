# Garde-fous Terraform statiques (conftest --parser hcl2 --namespace terraform).
# Chaque fichier .tf est évalué seul : un bucket et ses protections vivent dans le même fichier.
# Complète Checkov en PR et scripts/check-plan.py sur le plan de production.
package terraform

import rego.v1

# Le parseur hcl2 renvoie chaque bloc sous forme de liste : resource.<type>.<nom>[i].
resources(kind) := {[name, body] |
	some name
	some body in input.resource[kind][name]
}

block(body, key) := object.get(body, key, [{}])[0]

# --- S3 -----------------------------------------------------------------

public_access_flags := ["block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets"]

deny contains msg if {
	some [name, body] in resources("aws_s3_bucket_public_access_block")
	some flag in public_access_flags
	object.get(body, flag, false) != true
	msg := sprintf("aws_s3_bucket_public_access_block.%s : %s doit valoir true", [name, flag])
}

deny contains msg if {
	some [name, body] in resources("aws_s3_bucket")
	object.get(body, "force_destroy", false) != false
	msg := sprintf("aws_s3_bucket.%s : force_destroy est interdit", [name])
}

references(body, kind, name) if {
	regex.match(sprintf(`\b%s\.%s\.(id|bucket)\b`, [kind, name]), body.bucket)
}

deny contains msg if {
	some [name, _] in resources("aws_s3_bucket")
	not protected_by(name, "aws_s3_bucket_public_access_block")
	msg := sprintf("aws_s3_bucket.%s : blocage de l'accès public manquant", [name])
}

deny contains msg if {
	some [name, _] in resources("aws_s3_bucket")
	not protected_by(name, "aws_s3_bucket_server_side_encryption_configuration")
	msg := sprintf("aws_s3_bucket.%s : chiffrement côté serveur manquant", [name])
}

deny contains msg if {
	some [name, _] in resources("aws_s3_bucket")
	not protected_by(name, "aws_s3_bucket_policy")
	msg := sprintf("aws_s3_bucket.%s : politique refusant le transport HTTP manquante", [name])
}

protected_by(name, kind) if {
	some [_, control] in resources(kind)
	references(control, "aws_s3_bucket", name)
}

deny contains msg if {
	some [name, body] in resources("aws_s3_bucket_policy")
	not contains(object.get(body, "policy", ""), "aws:SecureTransport")
	msg := sprintf("aws_s3_bucket_policy.%s : doit refuser aws:SecureTransport = false", [name])
}

deny contains msg if {
	some [name, _] in resources("aws_s3_bucket_acl")
	msg := sprintf("aws_s3_bucket_acl.%s : les ACL sont interdites (BucketOwnerEnforced)", [name])
}

# --- Chiffrement et rétention ------------------------------------------

deny contains msg if {
	some [name, body] in resources("aws_kms_key")
	object.get(body, "enable_key_rotation", false) != true
	msg := sprintf("aws_kms_key.%s : la rotation annuelle est obligatoire", [name])
}

deny contains msg if {
	some [name, body] in resources("aws_secretsmanager_secret")
	not body.kms_key_id
	msg := sprintf("aws_secretsmanager_secret.%s : une clé KMS gérée par le client est obligatoire", [name])
}

deny contains msg if {
	some [name, body] in resources("aws_sns_topic")
	not body.kms_master_key_id
	msg := sprintf("aws_sns_topic.%s : chiffrement KMS obligatoire", [name])
}

deny contains msg if {
	some [name, body] in resources("aws_sqs_queue")
	object.get(body, "sqs_managed_sse_enabled", false) != true
	not body.kms_master_key_id
	msg := sprintf("aws_sqs_queue.%s : chiffrement au repos obligatoire", [name])
}

deny contains msg if {
	some [name, body] in resources("aws_cloudwatch_log_group")
	not body.retention_in_days
	msg := sprintf("aws_cloudwatch_log_group.%s : retention_in_days est obligatoire", [name])
}

deny contains msg if {
	some [name, body] in resources("aws_ecr_repository")
	object.get(body, "image_tag_mutability", "MUTABLE") != "IMMUTABLE"
	msg := sprintf("aws_ecr_repository.%s : les tags doivent être immuables", [name])
}

deny contains msg if {
	some [name, body] in resources("aws_dynamodb_table")
	object.get(block(body, "point_in_time_recovery"), "enabled", false) != true
	msg := sprintf("aws_dynamodb_table.%s : point_in_time_recovery est obligatoire", [name])
}

deny contains msg if {
	some [name, body] in resources("aws_dynamodb_table")
	object.get(body, "deletion_protection_enabled", false) != true
	msg := sprintf("aws_dynamodb_table.%s : deletion_protection_enabled est obligatoire", [name])
}

# --- Journalisation ------------------------------------------------------

deny contains msg if {
	some [name, body] in resources("aws_cloudtrail")
	some flag in ["enable_log_file_validation", "is_multi_region_trail", "include_global_service_events"]
	object.get(body, flag, false) != true
	msg := sprintf("aws_cloudtrail.%s : %s doit valoir true", [name, flag])
}

# --- Identité -----------------------------------------------------------

deny contains msg if {
	some [name, body] in resources("aws_cognito_user_pool")
	object.get(body, "mfa_configuration", "OFF") != "ON"
	msg := sprintf("aws_cognito_user_pool.%s : la MFA doit être obligatoire", [name])
}

deny contains msg if {
	some [name, body] in resources("aws_cognito_user_pool")
	object.get(block(body, "password_policy"), "minimum_length", 0) < 12
	msg := sprintf("aws_cognito_user_pool.%s : mots de passe de 12 caractères minimum", [name])
}

deny contains msg if {
	some [name, body] in resources("aws_cognito_user_pool")
	object.get(body, "deletion_protection", "INACTIVE") != "ACTIVE"
	msg := sprintf("aws_cognito_user_pool.%s : deletion_protection doit valoir ACTIVE", [name])
}

deny contains msg if {
	some [name, body] in resources("aws_cognito_user_pool")
	object.get(block(body, "admin_create_user_config"), "allow_admin_create_user_only", false) != true
	msg := sprintf("aws_cognito_user_pool.%s : l'inscription libre est interdite", [name])
}

deny contains msg if {
	some [name, body] in resources("aws_cognito_user_pool_client")
	"implicit" in object.get(body, "allowed_oauth_flows", [])
	msg := sprintf("aws_cognito_user_pool_client.%s : le flux OAuth implicit est interdit", [name])
}

deny contains msg if {
	some [name, body] in resources("aws_cognito_user_pool_client")
	some flow in object.get(body, "explicit_auth_flows", [])
	flow in {"ALLOW_USER_PASSWORD_AUTH", "ADMIN_NO_SRP_AUTH", "USER_PASSWORD_AUTH"}
	msg := sprintf("aws_cognito_user_pool_client.%s : %s transmet le mot de passe en clair", [name, flow])
}

# --- IAM ----------------------------------------------------------------

admin_policies := {"AdministratorAccess", "PowerUserAccess", "IAMFullAccess"}

deny contains msg if {
	some kind in ["aws_iam_role_policy_attachment", "aws_iam_policy_attachment", "aws_iam_user_policy_attachment", "aws_iam_group_policy_attachment"]
	some [name, body] in resources(kind)
	some policy in admin_policies
	endswith(body.policy_arn, concat("", [":policy/", policy]))
	msg := sprintf("%s.%s : politique gérée %s interdite", [kind, name, policy])
}

# Dans les politiques d'identité, ni « * » ni « service:* » comme action.
wildcard_action := `(?i)\bAction\s*=\s*(\[[^\]]*)?"(\*|[a-z0-9-]+:\*)"`

deny contains msg if {
	some kind in ["aws_iam_role_policy", "aws_iam_policy", "aws_iam_user_policy", "aws_iam_group_policy"]
	some [name, body] in resources(kind)
	regex.match(wildcard_action, body.policy)
	msg := sprintf("%s.%s : action IAM générique (* ou service:*) interdite", [kind, name])
}

deny contains msg if {
	some name
	some document in input.data.aws_iam_policy_document[name]
	some statement in document.statement
	object.get(statement, "effect", "Allow") == "Allow"
	some action in statement.actions
	regex.match(`^(\*|[a-z0-9-]+:\*)$`, action)
	msg := sprintf("data.aws_iam_policy_document.%s : action IAM générique %s interdite", [name, action])
}

deny contains msg if {
	some [name, _] in resources("aws_iam_user")
	msg := sprintf("aws_iam_user.%s : utilisateurs IAM interdits, passer par OIDC ou des rôles", [name])
}

deny contains msg if {
	some [name, _] in resources("aws_iam_access_key")
	msg := sprintf("aws_iam_access_key.%s : clés d'accès longue durée interdites", [name])
}

# --- Réseau -------------------------------------------------------------

open_world := {"0.0.0.0/0", "::/0"}

deny contains msg if {
	some [name, body] in resources("aws_security_group")
	some rule in object.get(body, "ingress", [])
	some cidr in array.concat(object.get(rule, "cidr_blocks", []), object.get(rule, "ipv6_cidr_blocks", []))
	cidr in open_world
	msg := sprintf("aws_security_group.%s : entrée ouverte sur Internet interdite", [name])
}

deny contains msg if {
	some [name, body] in resources("aws_vpc_security_group_ingress_rule")
	some key in ["cidr_ipv4", "cidr_ipv6"]
	body[key] in open_world
	msg := sprintf("aws_vpc_security_group_ingress_rule.%s : entrée ouverte sur Internet interdite", [name])
}

# --- Conteneurs ---------------------------------------------------------

deny contains msg if {
	some [name, body] in resources("aws_ecs_task_definition")
	regex.match(`\bprivileged\s*=\s*true\b`, body.container_definitions)
	msg := sprintf("aws_ecs_task_definition.%s : conteneur privilégié interdit", [name])
}

deny contains msg if {
	some [name, body] in resources("aws_ecs_task_definition")
	not regex.match(`\breadonlyRootFilesystem\s*=\s*true\b`, body.container_definitions)
	msg := sprintf("aws_ecs_task_definition.%s : readonlyRootFilesystem = true est obligatoire", [name])
}

deny contains msg if {
	some [name, body] in resources("aws_ecs_task_definition")
	object.get(body, "network_mode", "awsvpc") == "host"
	msg := sprintf("aws_ecs_task_definition.%s : network_mode host interdit", [name])
}
