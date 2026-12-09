#!/usr/bin/env bash
set -euo pipefail
export TF_IN_AUTOMATION=true
stack=infra/production
manifest=evidence/manifest.json
jq -e --arg sha "$GITHUB_SHA" --arg digest "$EXPECTED_DIGEST" \
  '.git_sha == $sha and .image_digest == $digest' "$manifest" >/dev/null
sbom_sha=$(jq -er .sbom.sha256 "$manifest")
test "$(sha256sum evidence/sbom.cdx.json | cut -d ' ' -f 1)" = "$sbom_sha"
sbom_key="production/sboms/sha256-${EXPECTED_DIGEST#sha256:}.cdx.json"
sbom_arn="arn:aws:s3:::$STATE_BUCKET/$sbom_key"
test "$(jq -er .sbom.arn "$manifest")" = "$sbom_arn"
plan=$(mktemp -d)
trap 'rm -rf "$plan"' EXIT
stored_sbom_sha=$(aws s3api head-object --bucket "$STATE_BUCKET" --key "$sbom_key" \
  --query 'Metadata.sha256' --output text)
test "$stored_sbom_sha" = "$sbom_sha"
aws s3api get-object --bucket "$STATE_BUCKET" --key "$sbom_key" "$plan/sbom.cdx.json" >/dev/null
test "$(sha256sum "$plan/sbom.cdx.json" | cut -d ' ' -f 1)" = "$sbom_sha"
test "$(git ls-remote "$GITHUB_SERVER_URL/$GITHUB_REPOSITORY.git" refs/heads/main | cut -f 1)" = "$GITHUB_SHA"
export TF_VAR_image="$ECR_REPOSITORY@$EXPECTED_DIGEST"
jq -e --arg image "$TF_VAR_image" '.image == $image' "$manifest" >/dev/null

terraform -chdir="$stack" init -input=false -lockfile=readonly -backend-config="bucket=$STATE_BUCKET"
terraform -chdir="$stack" plan -input=false -lock-timeout=5m -out="$plan/production.tfplan"
terraform -chdir="$stack" show -json "$plan/production.tfplan" > "$plan/production.json"
python3 scripts/check-plan.py "$plan/production.json" "portelune-documents-$AWS_ACCOUNT_ID-eu-west-3" | tee evidence/plan-gate.txt
printf 'plan_sha256=%s\n' "$(sha256sum "$plan/production.tfplan" | cut -d ' ' -f 1)" >> evidence/plan-gate.txt

terraform -chdir="$stack" apply -input=false -lock-timeout=5m "$plan/production.tfplan"
url=$(terraform -chdir="$stack" output -raw url)
service=$(terraform -chdir="$stack" output -raw service_arn)
bash .github/ci/verify-ecs.sh "$EXPECTED_DIGEST" "$service" "$url" evidence/ecs.json "$sbom_arn" \
  "$GITHUB_SHA" "$GITHUB_SERVER_URL/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID/attempts/$GITHUB_RUN_ATTEMPT"
jq --argjson subnets "$TF_VAR_subnet_ids" --arg secret "$TF_VAR_session_secret_arn" \
  --slurpfile ecs evidence/ecs.json '. + {terraform_inputs:{subnet_ids:$subnets,session_secret_arn:$secret}, ecs:$ecs[0]}' \
  "$manifest" > evidence/release.json
aws s3 cp evidence/release.json "s3://$STATE_BUCKET/production/release.json" --only-show-errors
{
  printf '### Portelune en production\n\n'
  printf -- '- URL · %s\n- Commit · `%s`\n- Digest ECS · `%s`\n' "$url" "$GITHUB_SHA" "$EXPECTED_DIGEST"
  printf -- '- Durée depuis le démarrage du workflow · %ss\n' "$(( $(date +%s) - RELEASE_STARTED ))"
} >> "$GITHUB_STEP_SUMMARY"
