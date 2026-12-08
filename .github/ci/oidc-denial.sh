#!/usr/bin/env bash
set -euo pipefail
export AWS_REGION=eu-west-3 AWS_PAGER=
: "${TARGET_ROLE:?Rôle AWS à vérifier}"
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
curl -fsS -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
  "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=sts.amazonaws.com" |
  jq -er .value > "$scratch/oidc.jwt"
if aws sts assume-role-with-web-identity --role-arn "$TARGET_ROLE" \
  --role-session-name "denial-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT" \
  --web-identity-token "file://$scratch/oidc.jwt" --query AssumedRoleUser.Arn \
  > "$scratch/result" 2> "$scratch/error"; then
  printf 'Le contexte de vérification a pu prendre le rôle de production.\n' >&2
  exit 1
fi
grep -q 'AccessDenied' "$scratch/error"
printf 'STS a refusé la prise du rôle production depuis oidc-verification.\n' | tee -a "$GITHUB_STEP_SUMMARY"
