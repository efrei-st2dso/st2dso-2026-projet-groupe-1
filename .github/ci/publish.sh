#!/usr/bin/env bash
# Push the built image to ECR, store its SBOM in S3 and write the release manifest.
set -euo pipefail

: "${STATE_BUCKET:?Bucket S3 des preuves requis}"

# Identify the image built earlier; its tag combines commit, run and attempt.
registry=${ECR_REPOSITORY%%/*}
image_id=$(docker image inspect portelune:ci --format '{{.Id}}')
tag="${GITHUB_SHA}-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"
run_url="$GITHUB_SERVER_URL/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID"

# Log in to ECR and push the image.
aws ecr get-login-password | docker login --username AWS --password-stdin "$registry"
docker tag "$image_id" "$ECR_REPOSITORY:$tag"
docker push "$ECR_REPOSITORY:$tag"

# Resolve the pushed tag to its immutable digest.
digest=$(aws ecr describe-images --repository-name portelune --image-ids "imageTag=$tag" \
  --query 'imageDetails[0].imageDigest' --output text)
[[ "$digest" =~ ^sha256:[a-f0-9]{64}$ ]]

# Confirm the registry holds exactly the image we built (config digest equals local image ID).
published_id=$(aws ecr batch-get-image --repository-name portelune --image-ids "imageDigest=$digest" \
  --query 'images[0].imageManifest' --output text | jq -er .config.digest)
[[ "$published_id" == "$image_id" ]]

# Upload the SBOM to S3, keyed by image digest, with its checksum as object metadata.
checksum=$(sha256sum evidence/sbom.cdx.json | cut -d ' ' -f 1)
sbom_key="production/sboms/sha256-${digest#sha256:}.cdx.json"
sbom_arn="arn:aws:s3:::$STATE_BUCKET/$sbom_key"
aws s3 cp evidence/sbom.cdx.json "s3://$STATE_BUCKET/$sbom_key" \
  --sse AES256 --metadata "sha256=$checksum" --only-show-errors

# Write the release manifest consumed by the deploy job.
jq -n --arg git "$GITHUB_SHA" --arg digest "$digest" --arg image "$ECR_REPOSITORY@$digest" \
  --arg tag "$tag" --arg id "$image_id" --arg sbom "$checksum" \
  --arg sbom_arn "$sbom_arn" \
  --arg run "$run_url" \
  --argjson attempt "$GITHUB_RUN_ATTEMPT" \
  '{git_sha:$git,image_digest:$digest,image:$image,tag:$tag,image_config_digest:$id,sbom:{file:"sbom.cdx.json",sha256:$sbom,arn:$sbom_arn},run_url:$run,run_attempt:$attempt}' \
  > evidence/manifest.json

# Expose the digest and artifact name to later jobs.
printf 'digest=%s\n' "$digest" >> "$GITHUB_OUTPUT"
printf 'artifact=image-%s\n' "$GITHUB_RUN_ATTEMPT" >> "$GITHUB_OUTPUT"
