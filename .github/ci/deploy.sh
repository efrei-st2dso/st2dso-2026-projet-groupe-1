#!/usr/bin/env bash
set -euo pipefail
export TF_IN_AUTOMATION=true
stack=infra/production
manifest=evidence/manifest.json
jq -e --arg sha "$GITHUB_SHA" --arg digest "$EXPECTED_DIGEST" \
  '.git_sha == $sha and .image_digest == $digest' "$manifest" >/dev/null
test "$(sha256sum evidence/sbom.cdx.json | cut -d ' ' -f 1)" = "$(jq -er .sbom.sha256 "$manifest")"
test "$(git ls-remote "$GITHUB_SERVER_URL/$GITHUB_REPOSITORY.git" refs/heads/main | cut -f 1)" = "$GITHUB_SHA"
export TF_VAR_image="$ECR_REPOSITORY@$EXPECTED_DIGEST"
jq -e --arg image "$TF_VAR_image" '.image == $image' "$manifest" >/dev/null

plan=$(mktemp -d)
trap 'rm -rf "$plan"' EXIT
terraform -chdir="$stack" init -input=false -lockfile=readonly -backend-config="bucket=$STATE_BUCKET"
terraform -chdir="$stack" plan -input=false -lock-timeout=5m -out="$plan/production.tfplan"
terraform -chdir="$stack" show -json "$plan/production.tfplan" > "$plan/production.json"
python3 scripts/check-plan.py "$plan/production.json" "portelune-documents-$AWS_ACCOUNT_ID-eu-west-3" | tee evidence/plan-gate.txt
printf 'plan_sha256=%s\n' "$(sha256sum "$plan/production.tfplan" | cut -d ' ' -f 1)" >> evidence/plan-gate.txt

terraform -chdir="$stack" apply -input=false -lock-timeout=5m "$plan/production.tfplan"
url=$(terraform -chdir="$stack" output -raw url)
service=$(terraform -chdir="$stack" output -raw service_arn)
bash .github/ci/verify-ecs.sh "$EXPECTED_DIGEST" "$service" "$url" evidence/ecs.json
jq --argjson subnets "$TF_VAR_subnet_ids" --arg secret "$TF_VAR_session_secret_arn" \
  --slurpfile ecs evidence/ecs.json '. + {terraform_inputs:{subnet_ids:$subnets,session_secret_arn:$secret}, ecs:$ecs[0]}' \
  "$manifest" > evidence/release.json
aws s3 cp evidence/release.json "s3://$STATE_BUCKET/production/release.json" --only-show-errors
{
  printf '### Portelune en production\n\n'
  printf -- '- URL · %s\n- Commit · `%s`\n- Digest ECS · `%s`\n' "$url" "$GITHUB_SHA" "$EXPECTED_DIGEST"
  printf -- '- Durée depuis le démarrage du workflow · %ss\n' "$(( $(date +%s) - RELEASE_STARTED ))"
} >> "$GITHUB_STEP_SUMMARY"
