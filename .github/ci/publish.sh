#!/usr/bin/env bash
set -euo pipefail

registry=${ECR_REPOSITORY%%/*}
image_id=$(docker image inspect portelune:ci --format '{{.Id}}')
tag="${GITHUB_SHA}-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"
run_url="$GITHUB_SERVER_URL/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID"
docker image inspect "$image_id" | jq -e \
  --arg source "$GITHUB_SERVER_URL/$GITHUB_REPOSITORY" \
  --arg revision "$GITHUB_SHA" \
  --arg run_url "$run_url" \
  --arg run_id "$GITHUB_RUN_ID" \
  --arg run_attempt "$GITHUB_RUN_ATTEMPT" \
  '.[0].Config.Labels["org.opencontainers.image.source"] == $source
   and .[0].Config.Labels["org.opencontainers.image.revision"] == $revision
   and .[0].Config.Labels["com.portelune.pipeline.run-url"] == $run_url
   and .[0].Config.Labels["com.portelune.pipeline.run-id"] == $run_id
   and .[0].Config.Labels["com.portelune.pipeline.run-attempt"] == $run_attempt' >/dev/null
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
sbom_artifact_digest=$(oras attach \
  --artifact-type application/vnd.cyclonedx+json \
  --distribution-spec v1.1-referrers-api \
  --annotation "org.opencontainers.image.revision=$GITHUB_SHA" \
  --annotation "com.portelune.pipeline.run-url=$run_url" \
  --format go-template --template '{{.digest}}' \
  "$ECR_REPOSITORY@$digest" \
  evidence/sbom.cdx.json:application/vnd.cyclonedx+json)
[[ "$sbom_artifact_digest" =~ ^sha256:[a-f0-9]{64}$ ]]
oras manifest fetch "$ECR_REPOSITORY@$sbom_artifact_digest" > evidence/sbom-referrer.json
jq -e --arg digest "$digest" \
  '.subject.digest == $digest and .artifactType == "application/vnd.cyclonedx+json"' \
  evidence/sbom-referrer.json >/dev/null
jq -n --arg git "$GITHUB_SHA" --arg digest "$digest" --arg image "$ECR_REPOSITORY@$digest" \
  --arg tag "$tag" --arg id "$image_id" --arg sbom "$checksum" \
  --arg sbom_artifact_digest "$sbom_artifact_digest" \
  --arg run "$run_url" \
  --argjson attempt "$GITHUB_RUN_ATTEMPT" \
  '{git_sha:$git,image_digest:$digest,image:$image,tag:$tag,image_config_digest:$id,sbom:{file:"sbom.cdx.json",sha256:$sbom,artifact_type:"application/vnd.cyclonedx+json",oci_artifact_digest:$sbom_artifact_digest},run_url:$run,run_attempt:$attempt}' \
  > evidence/manifest.json
printf 'digest=%s\n' "$digest" >> "$GITHUB_OUTPUT"
printf 'artifact=image-%s\n' "$GITHUB_RUN_ATTEMPT" >> "$GITHUB_OUTPUT"
