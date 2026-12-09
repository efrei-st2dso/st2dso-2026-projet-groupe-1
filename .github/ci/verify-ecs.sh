#!/usr/bin/env bash
set -euo pipefail

expected=${1:?Digest ECR attendu}
service=${2:?ARN du service ECS}
url=${3:?URL HTTPS}
report=${4:?Chemin du rapport}
sbom_arn=${5:?ARN S3 du SBOM attendu}
cluster=portelune

[[ "$expected" =~ ^sha256:[a-f0-9]{64}$ && "$url" == https://* &&
  "$sbom_arn" =~ ^arn:aws:s3:::[a-z0-9.-]+/production/sboms/sha256-[a-f0-9]{64}\.cdx\.json$ ]]
for ((attempt=1; attempt<=36; attempt++)); do
  service_json=$(aws ecs describe-services --cluster "$cluster" --services "$service")
  deployment=$(aws ecs list-service-deployments --cluster "$cluster" --service "$service" \
    --max-results 1 --no-paginate --output json |
    jq -r '.serviceDeployments[0].status // "MISSING"')
  desired=$(jq -er '.services[0].desiredCount' <<< "$service_json")
  if [[ "$deployment" == SUCCESSFUL ]] && ((desired > 0)) &&
    jq -e '.services[0] | .pendingCount == 0 and .runningCount == .desiredCount' \
      <<< "$service_json" >/dev/null; then
    mapfile -t tasks < <(aws ecs list-tasks --cluster "$cluster" --service-name "${service##*/}" \
      --desired-status RUNNING --output json | jq -r '.taskArns[]')
    if ((${#tasks[@]} == desired)); then
      task_json=$(aws ecs describe-tasks --cluster "$cluster" --tasks "${tasks[@]}" --include TAGS)
      if jq -e --arg digest "$expected" --argjson count "$desired" '
        (.failures | length == 0) and (.tasks | length == $count) and
        all(.tasks[]; .lastStatus == "RUNNING" and (.containers | length > 0) and
          all(.containers[]; .lastStatus == "RUNNING" and .imageDigest == $digest))
      ' <<< "$task_json" > /dev/null && curl -fsS --max-time 10 "$url/health" |
        jq -e '.ok == true' >/dev/null; then
        for task_arn in "${tasks[@]}"; do
          aws ecs tag-resource --resource-arn "$task_arn" \
            --tags "key=ImageDigest,value=$expected" "key=SBOMArn,value=$sbom_arn" >/dev/null
        done
        task_json=$(aws ecs describe-tasks --cluster "$cluster" --tasks "${tasks[@]}" --include TAGS)
        if jq -e --arg digest "$expected" --arg sbom_arn "$sbom_arn" --argjson count "$desired" '
          (.failures | length == 0) and (.tasks | length == $count) and
          all(.tasks[];
            .lastStatus == "RUNNING" and
            any(.tags[]; .key == "ImageDigest" and .value == $digest) and
            any(.tags[]; .key == "SBOMArn" and .value == $sbom_arn) and
            (.containers | length > 0) and
            all(.containers[]; .lastStatus == "RUNNING" and .imageDigest == $digest))
        ' <<< "$task_json" > /dev/null; then
          jq --arg digest "$expected" --arg service "$service" --arg url "$url" \
            --arg time "$(date -u +%FT%TZ)" '
            {verified_at:$time, service:$service, url:$url, expected_digest:$digest,
             tasks:[.tasks[] | {taskArn,tags:[.tags[] | select(.key == "ImageDigest" or .key == "SBOMArn")],
               containers:[.containers[] | {name,imageDigest}]}]}
          ' <<< "$task_json" > "$report"
          exit 0
        fi
      fi
    fi
  fi
  sleep 10
done
printf 'Le service ECS ne présente pas uniquement des tâches stables au digest attendu.\n' >&2
exit 1
