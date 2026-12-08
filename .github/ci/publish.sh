#!/usr/bin/env bash
set -euo pipefail

registry=${ECR_REPOSITORY%%/*}
image_id=$(docker image inspect portelune:ci --format '{{.Id}}')
tag="${GITHUB_SHA}-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"
aws ecr get-login-password | docker login --username AWS --password-stdin "$registry"
docker tag "$image_id" "$ECR_REPOSITORY:$tag"
docker push "$ECR_REPOSITORY:$tag"
digest=$(aws ecr describe-images --repository-name portelune --image-ids "imageTag=$tag" \
  --query 'imageDetails[0].imageDigest' --output text)
[[ "$digest" =~ ^sha256:[a-f0-9]{64}$ ]]
published_id=$(aws ecr batch-get-image --repository-name portelune --image-ids "imageDigest=$digest" \
  --query 'images[0].imageManifest' --output text | jq -er .config.digest)
[[ "$published_id" == "$image_id" ]]
checksum=$(sha256sum evidence/sbom.cdx.json | cut -d ' ' -f 1)
jq -n --arg git "$GITHUB_SHA" --arg digest "$digest" --arg image "$ECR_REPOSITORY@$digest" \
  --arg tag "$tag" --arg id "$image_id" --arg sbom "$checksum" \
  --arg run "$GITHUB_SERVER_URL/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID" \
  --argjson attempt "$GITHUB_RUN_ATTEMPT" \
  '{git_sha:$git,image_digest:$digest,image:$image,tag:$tag,image_config_digest:$id,sbom:{file:"sbom.cdx.json",sha256:$sbom},run_url:$run,run_attempt:$attempt}' \
  > evidence/manifest.json
printf 'digest=%s\n' "$digest" >> "$GITHUB_OUTPUT"
printf 'artifact=image-%s\n' "$GITHUB_RUN_ATTEMPT" >> "$GITHUB_OUTPUT"
