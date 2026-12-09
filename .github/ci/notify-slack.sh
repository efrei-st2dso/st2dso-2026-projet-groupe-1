#!/usr/bin/env bash
# Post a message to Slack with the bot token stored in AWS Secrets Manager.
# The secret is JSON: {"token": "xoxb-...", "channel": "C0123456789"}.
# Best effort: a missing secret or a Slack error never fails the job that calls it.
# Usage: notify-slack.sh "<message>"   (needs AWS credentials allowed to read the secret)
set -uo pipefail

message=${1:?Message à envoyer}
secret_id=${SLACK_SECRET:-portelune/ci/slack}

# Read the credentials; skip quietly if the secret has no value yet.
value=$(aws secretsmanager get-secret-value --secret-id "$secret_id" \
  --query SecretString --output text 2>/dev/null) || {
  printf 'Identifiants Slack indisponibles, notification ignorée.\n' >&2
  exit 0
}
token=$(jq -er .token <<< "$value" 2>/dev/null) || token=
channel=$(jq -er .channel <<< "$value" 2>/dev/null) || channel=

# Keep the token out of the job logs, and refuse anything that is not a bot token and a channel ID.
echo "::add-mask::$token"
if [[ ! "$token" =~ ^xoxb-[A-Za-z0-9-]+$ || ! "$channel" =~ ^[CGD][A-Z0-9]+$ ]]; then
  printf 'Identifiants Slack inattendus, notification ignorée.\n' >&2
  exit 0
fi

# Send the message. The token goes through stdin so it never appears in the process list.
payload=$(jq -n --arg channel "$channel" --arg text "$message" '{channel: $channel, text: $text}')
response=$(printf 'url = "https://slack.com/api/chat.postMessage"\nheader = "Authorization: Bearer %s"\n' "$token" |
  curl --fail --silent --show-error --max-time 10 --config - \
    --header 'Content-type: application/json; charset=utf-8' --data "$payload") || {
  printf 'Envoi Slack échoué.\n' >&2
  exit 0
}

# Slack answers 200 even on errors: check the ok field and show only the error code.
if ! jq -e '.ok == true' <<< "$response" > /dev/null 2>&1; then
  printf 'Slack a refusé le message : %s\n' "$(jq -r '.error // "inconnu"' <<< "$response" 2>/dev/null)" >&2
fi

exit 0
