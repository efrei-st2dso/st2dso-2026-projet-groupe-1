#!/usr/bin/env bash
# Post a message to Slack with credentials stored in AWS Secrets Manager.
# The secret holds either an incoming-webhook URL (https://hooks.slack.com/services/...)
# or a JSON bot configuration {"token": "xoxb-...", "channel": "C0123456789"}.
# Best effort: a missing secret or a Slack error never fails the job that calls it.
# Usage: notify-slack.sh "<message>"   (needs AWS credentials allowed to read the secret)
set -uo pipefail

message=${1:?Message à envoyer}
secret_id=${SLACK_SECRET:-portelune/ci/slack}

# Read the credentials; skip quietly if the secret has no value yet.
value=$(aws secretsmanager get-secret-value --secret-id "$secret_id" \
  --query SecretString --output text 2> /dev/null) || {
  printf 'Identifiants Slack indisponibles, notification ignorée.\n' >&2
  exit 0
}

# Send through an incoming webhook. The URL goes through stdin so it stays out of the process list.
send_webhook() {
  local payload response
  payload=$(jq -n --arg text "$message" '{text: $text}')
  response=$(printf 'url = "%s"\n' "$value" |
    curl --fail --silent --show-error --max-time 10 --config - \
      --header 'Content-type: application/json' --data "$payload") || {
    printf 'Envoi Slack échoué.\n' >&2
    return 0
  }
  # A webhook answers the plain text "ok" on success.
  [[ "$response" == ok ]] || printf 'Slack a refusé le message : %.80s\n' "$response" >&2
}

# Send through the Web API with a bot token, which also goes through stdin.
send_bot() {
  local token channel payload response
  token=$(jq -er .token <<< "$value" 2> /dev/null) || token=
  channel=$(jq -er .channel <<< "$value" 2> /dev/null) || channel=
  echo "::add-mask::$token"
  if [[ ! "$token" =~ ^xoxb-[A-Za-z0-9-]+$ || ! "$channel" =~ ^[CGD][A-Z0-9]+$ ]]; then
    printf 'Identifiants Slack inattendus, notification ignorée.\n' >&2
    return 0
  fi
  payload=$(jq -n --arg channel "$channel" --arg text "$message" '{channel: $channel, text: $text}')
  response=$(printf 'url = "https://slack.com/api/chat.postMessage"\nheader = "Authorization: Bearer %s"\n' "$token" |
    curl --fail --silent --show-error --max-time 10 --config - \
      --header 'Content-type: application/json; charset=utf-8' --data "$payload") || {
    printf 'Envoi Slack échoué.\n' >&2
    return 0
  }
  # The Web API answers 200 even on errors: check the ok field and show only the error code.
  jq -e '.ok == true' <<< "$response" > /dev/null 2>&1 ||
    printf 'Slack a refusé le message : %s\n' "$(jq -r '.error // "inconnu"' <<< "$response" 2> /dev/null)" >&2
}

# Pick the format, keeping the secret out of the job logs.
if [[ "$value" =~ ^https://hooks\.slack\.com/services/[A-Za-z0-9/_-]+$ ]]; then
  echo "::add-mask::$value"
  send_webhook
else
  send_bot
fi

exit 0
