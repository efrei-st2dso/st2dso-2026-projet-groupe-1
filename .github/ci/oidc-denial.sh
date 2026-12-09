#!/usr/bin/env bash
# Proof that the oidc-verification environment can NOT assume the production role:
# the check passes only if STS refuses with AccessDenied.
set -euo pipefail

export AWS_REGION=eu-west-3 AWS_PAGER=

# Role that must stay unreachable from this job.
: "${TARGET_ROLE:?Rôle AWS à vérifier}"

# Temp directory for the token and AWS output; removed on exit.
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

# Request a GitHub OIDC token for the STS audience.
curl -fsS -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
  "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=sts.amazonaws.com" |
  jq -er .value > "$scratch/oidc.jwt"

# Try to assume the role with it; success means the isolation is broken.
if aws sts assume-role-with-web-identity --role-arn "$TARGET_ROLE" \
  --role-session-name "denial-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT" \
  --web-identity-token "file://$scratch/oidc.jwt" --query AssumedRoleUser.Arn \
  > "$scratch/result" 2> "$scratch/error"; then
  printf 'Le contexte de vérification a pu prendre le rôle de production.\n' >&2
  exit 1
fi

# The refusal must be an explicit AccessDenied, not some other failure.
grep -q 'AccessDenied' "$scratch/error"

# Record the proof in the job summary.
printf 'STS a refusé la prise du rôle production depuis oidc-verification.\n' | tee -a "$GITHUB_STEP_SUMMARY"
