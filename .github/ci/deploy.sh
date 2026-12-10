#!/usr/bin/env bash
# Deploy the release built by the publish job to production with Terraform.
# Expects EXPECTED_DIGEST, STATE_BUCKET, ECR_REPOSITORY and the TF_VAR_* inputs from the workflow.
set -euo pipefail
export TF_IN_AUTOMATION=true
stack=infra/production
manifest=evidence/manifest.json

# Check that the manifest matches this commit and the expected image digest.
jq -e --arg sha "$GITHUB_SHA" --arg digest "$EXPECTED_DIGEST" \
  '.git_sha == $sha and .image_digest == $digest' "$manifest" >/dev/null

# Check the SBOM: the local file and the S3 object must both match the manifest checksum.
sbom_sha=$(jq -er .sbom.sha256 "$manifest")
test "$(sha256sum evidence/sbom.cdx.json | cut -d ' ' -f 1)" = "$sbom_sha"
sbom_key="production/sboms/sha256-${EXPECTED_DIGEST#sha256:}.cdx.json"
sbom_arn="arn:aws:s3:::$STATE_BUCKET/$sbom_key"
test "$(jq -er .sbom.arn "$manifest")" = "$sbom_arn"

# Scratch directory for the plan files and the SBOM fetched from S3; removed on exit.
plan=$(mktemp -d)
trap 'rm -rf "$plan"' EXIT

# Compare the checksum stored on the S3 object, then its downloaded content, with the manifest.
stored_sbom_sha=$(aws s3api head-object --bucket "$STATE_BUCKET" --key "$sbom_key" \
  --query 'Metadata.sha256' --output text)
test "$stored_sbom_sha" = "$sbom_sha"
aws s3api get-object --bucket "$STATE_BUCKET" --key "$sbom_key" "$plan/sbom.cdx.json" >/dev/null
test "$(sha256sum "$plan/sbom.cdx.json" | cut -d ' ' -f 1)" = "$sbom_sha"

# Only deploy the commit that is currently the head of main.
test "$(git ls-remote "$GITHUB_SERVER_URL/$GITHUB_REPOSITORY.git" refs/heads/main | cut -f 1)" = "$GITHUB_SHA"

# Pin the image by digest and make sure the manifest agrees.
export TF_VAR_image="$ECR_REPOSITORY@$EXPECTED_DIGEST"
jq -e --arg image "$TF_VAR_image" '.image == $image' "$manifest" >/dev/null

# Plan: initialise, compute the plan and export it as JSON.
terraform -chdir="$stack" init -input=false -lockfile=readonly -backend-config="bucket=$STATE_BUCKET"
terraform -chdir="$stack" plan -input=false -lock-timeout=5m -out="$plan/production.tfplan"
terraform -chdir="$stack" show -json "$plan/production.tfplan" > "$plan/production.json"

# Résumé du plan dans le job summary : adresses et actions uniquement, jamais de valeurs.
jq -r '
  def kind: if (.change.actions | index("delete")) and (.change.actions | index("create")) then "replace"
    else .change.actions[0] end;
  [.resource_changes[]? | {address, kind: kind}] as $all
  | ($all | map(select(.kind != "no-op" and .kind != "read"))) as $changes
  | "### Plan Terraform · production\n",
    "| Création | Modification | Remplacement | Suppression | Inchangé |",
    "|---:|---:|---:|---:|---:|",
    "| \([$changes[] | select(.kind == "create")] | length) | \([$changes[] | select(.kind == "update")] | length) | \([$changes[] | select(.kind == "replace")] | length) | \([$changes[] | select(.kind == "delete")] | length) | \([$all[] | select(.kind == "no-op")] | length) |\n",
    (if ($changes | length) == 0 then "Aucun changement d’infrastructure."
     else "<details><summary>Ressources modifiées (\($changes | length))</summary>\n",
       ($changes[] | "- `\(.address)` · \(.kind)"), "\n</details>" end),
    "\nImage · `\($image)`\n"
' --arg image "$TF_VAR_image" "$plan/production.json" >> "${GITHUB_STEP_SUMMARY:-/dev/null}"

# Blocking policy gate on the exact plan about to be applied; records the plan hash.
python3 scripts/check-plan.py "$plan/production.json" "portelune-documents-$AWS_ACCOUNT_ID-eu-west-3" | tee evidence/plan-gate.txt
printf 'plan_sha256=%s\n' "$(sha256sum "$plan/production.tfplan" | cut -d ' ' -f 1)" >> evidence/plan-gate.txt

# Apply the saved plan, nothing else.
terraform -chdir="$stack" apply -input=false -lock-timeout=5m "$plan/production.tfplan"

# Wait until ECS runs only tasks with the expected digest, then tag them (see verify-ecs.sh).
url=$(terraform -chdir="$stack" output -raw url)
service=$(terraform -chdir="$stack" output -raw service_arn)
bash .github/ci/verify-ecs.sh "$EXPECTED_DIGEST" "$service" "$url" evidence/ecs.json "$sbom_arn" \
  "$GITHUB_SHA" "$GITHUB_SERVER_URL/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID/attempts/$GITHUB_RUN_ATTEMPT"

# Store the release record (manifest, Terraform inputs, ECS evidence) in S3.
jq --argjson subnets "$TF_VAR_subnet_ids" --arg secret "$TF_VAR_session_secret_arn" \
  --slurpfile ecs evidence/ecs.json '. + {terraform_inputs:{subnet_ids:$subnets,session_secret_arn:$secret}, ecs:$ecs[0]}' \
  "$manifest" > evidence/release.json
aws s3 cp evidence/release.json "s3://$STATE_BUCKET/production/release.json" --only-show-errors

# Job summary.
{
  printf '### Portelune en production\n\n'
  printf -- '- URL · %s\n- Commit · `%s`\n- Digest ECS · `%s`\n' "$url" "$GITHUB_SHA" "$EXPECTED_DIGEST"
  printf -- '- Durée depuis le démarrage du workflow · %ss\n' "$(( $(date +%s) - RELEASE_STARTED ))"
} >> "$GITHUB_STEP_SUMMARY"
