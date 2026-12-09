#!/usr/bin/env bash
# À exécuter avec l'identité de l'administrateur Portelune.
set -euo pipefail
export AWS_REGION=eu-west-3 AWS_DEFAULT_REGION=eu-west-3 AWS_PAGER=""

# Required input: the OIDC subject prefix, checked against the expected repository.
: "${GITHUB_OIDC_PREFIX:?Préfixe exact renvoyé par GET actions/oidc/customization/sub}"
[[ "$GITHUB_OIDC_PREFIX" =~ ^repo:efrei-st2dso(@[0-9]+)?/st2dso-2026-projet-groupe-1(@[0-9]+)?$ ]]

# Resolve the account and the names of the shared resources.
account=$(aws sts get-caller-identity --query Account --output text)
state="portelune-tfstate-${account}-eu-west-3"
provider="arn:aws:iam::$account:oidc-provider/token.actions.githubusercontent.com"
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

# GitHub OIDC identity provider: reuse it (checking the STS audience) or create it.
if aws iam get-open-id-connect-provider --open-id-connect-provider-arn "$provider" > "$scratch/oidc.json"; then
  jq -e '.ClientIDList | index("sts.amazonaws.com") != null' "$scratch/oidc.json" > /dev/null
else
  aws iam create-open-id-connect-provider --url https://token.actions.githubusercontent.com \
    --client-id-list sts.amazonaws.com --query OpenIDConnectProviderArn --output text
fi

# Terraform state bucket: create it if missing, then re-apply its hardening.
if ! aws s3api head-bucket --bucket "$state" --expected-bucket-owner "$account" >/dev/null 2>&1; then
  aws s3api create-bucket --bucket "$state" --create-bucket-configuration LocationConstraint="$AWS_REGION"
fi

# Block all public access.
aws s3api put-public-access-block --bucket "$state" --expected-bucket-owner "$account" \
  --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
# Disable ACLs: the bucket owner owns every object.
aws s3api put-bucket-ownership-controls --bucket "$state" --expected-bucket-owner "$account" \
  --ownership-controls 'Rules=[{ObjectOwnership=BucketOwnerEnforced}]'

# Encrypt at rest.
aws s3api put-bucket-encryption --bucket "$state" --expected-bucket-owner "$account" \
  --server-side-encryption-configuration '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}'

# Keep object versions so the state can be recovered.
aws s3api put-bucket-versioning --bucket "$state" --expected-bucket-owner "$account" \
  --versioning-configuration Status=Enabled

# Deny any access that is not over TLS.
jq -n --arg arn "arn:aws:s3:::$state" '{
  Version:"2012-10-17",Statement:[{Sid:"DenyInsecureTransport",Effect:"Deny",Principal:"*",
    Action:"s3:*",Resource:[$arn,($arn+"/*")],Condition:{Bool:{"aws:SecureTransport":"false"}}}]
}' > "$scratch/state-policy.json"
aws s3api put-bucket-policy --bucket "$state" --expected-bucket-owner "$account" \
  --policy "file://$scratch/state-policy.json"

# One CI role per purpose, each trusted only by its matching GitHub environment.
for purpose in publish deploy audit; do
  # Map the role to the environment allowed to assume it.
  case "$purpose" in
    publish) environment=publication ;;
    deploy) environment=production ;;
    audit) environment=audit ;;
  esac
  role="portelune-ci-$purpose"

  # Trust policy: only this repository's environment, with the STS audience.
  jq -n --arg oidc "$provider" --arg sub "$GITHUB_OIDC_PREFIX:environment:$environment" '{
    Version:"2012-10-17",Statement:[{Effect:"Allow",Principal:{Federated:$oidc},
      Action:"sts:AssumeRoleWithWebIdentity",Condition:{StringEquals:{
        "token.actions.githubusercontent.com:aud":"sts.amazonaws.com",
        "token.actions.githubusercontent.com:sub":$sub
      }}}]
  }' > "$scratch/trust.json"

  # Create the role, or refresh its trust policy if it already exists.
  if aws iam get-role --role-name "$role" >/dev/null 2>&1; then
    aws iam update-assume-role-policy --role-name "$role" --policy-document "file://$scratch/trust.json"
  else
    aws iam create-role --role-name "$role" --assume-role-policy-document "file://$scratch/trust.json" \
      --tags Key=Project,Value=Portelune --query Role.Arn --output text
  fi
done

# Report what was set up.
printf 'Compte %s, state s3://%s, région %s\n' "$account" "$state" "$AWS_REGION"
