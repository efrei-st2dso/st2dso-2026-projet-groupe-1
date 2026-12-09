#!/usr/bin/env bash
# Post a message to Slack through the incoming webhook stored in AWS Secrets Manager.
# Best effort: a missing secret or a Slack error never fails the job that calls it.
# Usage: notify-slack.sh "<message>"   (needs AWS credentials allowed to read the secret)
set -uo pipefail

message=${1:?Message à envoyer}
secret_id=${SLACK_WEBHOOK_SECRET:-portelune/ci/slack-webhook}

# Read the webhook URL; skip quietly if the secret has no value yet.
url=$(aws secretsmanager get-secret-value --secret-id "$secret_id" \
  --query SecretString --output text 2>/dev/null) || {
  printf 'Webhook Slack indisponible, notification ignorée.\n' >&2
  exit 0
}

# Keep the URL out of the job logs, and refuse anything that is not a Slack webhook.
echo "::add-mask::$url"
if [[ ! "$url" =~ ^https://hooks\.slack\.com/services/ ]]; then
  printf 'Valeur du webhook inattendue, notification ignorée.\n' >&2
  exit 0
fi

# Send the message. The URL goes through stdin so it never appears in the process list.
payload=$(jq -n --arg text "$message" '{text: $text}')
printf 'url = "%s"\n' "$url" |
  curl --fail --silent --show-error --max-time 10 --config - \
    --header 'Content-type: application/json' --data "$payload" > /dev/null ||
  printf 'Envoi Slack échoué.\n' >&2

exit 0
