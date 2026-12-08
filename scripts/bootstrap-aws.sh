#!/usr/bin/env bash
# À exécuter avec l'identité de l'administrateur Portelune.
set -euo pipefail
export AWS_REGION=eu-west-3 AWS_DEFAULT_REGION=eu-west-3 AWS_PAGER=""
: "${GITHUB_OIDC_PREFIX:?Préfixe exact renvoyé par GET actions/oidc/customization/sub}"
[[ "$GITHUB_OIDC_PREFIX" =~ ^repo:efrei-st2dso(@[0-9]+)?/st2dso-2026-projet-groupe-1(@[0-9]+)?$ ]]

account=$(aws sts get-caller-identity --query Account --output text)
state="portelune-tfstate-${account}-eu-west-3"
provider="arn:aws:iam::$account:oidc-provider/token.actions.githubusercontent.com"
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

if aws iam get-open-id-connect-provider --open-id-connect-provider-arn "$provider" > "$scratch/oidc.json"; then
  jq -e '.ClientIDList | index("sts.amazonaws.com") != null' "$scratch/oidc.json" > /dev/null
else
  aws iam create-open-id-connect-provider --url https://token.actions.githubusercontent.com \
    --client-id-list sts.amazonaws.com --query OpenIDConnectProviderArn --output text
fi

if ! aws s3api head-bucket --bucket "$state" --expected-bucket-owner "$account" >/dev/null 2>&1; then
  aws s3api create-bucket --bucket "$state" --create-bucket-configuration LocationConstraint="$AWS_REGION"
fi
aws s3api put-public-access-block --bucket "$state" --expected-bucket-owner "$account" \
  --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
aws s3api put-bucket-ownership-controls --bucket "$state" --expected-bucket-owner "$account" \
  --ownership-controls 'Rules=[{ObjectOwnership=BucketOwnerEnforced}]'
aws s3api put-bucket-encryption --bucket "$state" --expected-bucket-owner "$account" \
  --server-side-encryption-configuration '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}'
aws s3api put-bucket-versioning --bucket "$state" --expected-bucket-owner "$account" \
  --versioning-configuration Status=Enabled
jq -n --arg arn "arn:aws:s3:::$state" '{
  Version:"2012-10-17",Statement:[{Sid:"DenyInsecureTransport",Effect:"Deny",Principal:"*",
    Action:"s3:*",Resource:[$arn,($arn+"/*")],Condition:{Bool:{"aws:SecureTransport":"false"}}}]
}' > "$scratch/state-policy.json"
aws s3api put-bucket-policy --bucket "$state" --expected-bucket-owner "$account" \
  --policy "file://$scratch/state-policy.json"

for purpose in publish deploy audit; do
  case "$purpose" in
    publish) environment=publication ;;
    deploy) environment=production ;;
    audit) environment=audit ;;
  esac
  role="portelune-ci-$purpose"
  jq -n --arg oidc "$provider" --arg sub "$GITHUB_OIDC_PREFIX:environment:$environment" '{
    Version:"2012-10-17",Statement:[{Effect:"Allow",Principal:{Federated:$oidc},
      Action:"sts:AssumeRoleWithWebIdentity",Condition:{StringEquals:{
        "token.actions.githubusercontent.com:aud":"sts.amazonaws.com",
        "token.actions.githubusercontent.com:sub":$sub
      }}}]
  }' > "$scratch/trust.json"
  if aws iam get-role --role-name "$role" >/dev/null 2>&1; then
    aws iam update-assume-role-policy --role-name "$role" --policy-document "file://$scratch/trust.json"
  else
    aws iam create-role --role-name "$role" --assume-role-policy-document "file://$scratch/trust.json" \
      --tags Key=Project,Value=Portelune --query Role.Arn --output text
  fi
done
printf 'Compte %s, state s3://%s, région %s\n' "$account" "$state" "$AWS_REGION"
