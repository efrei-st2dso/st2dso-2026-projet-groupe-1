#!/usr/bin/env bash
# Exécuter depuis le compte administrateur GitHub distinct.
set -euo pipefail
repo=efrei-st2dso/st2dso-2026-projet-groupe-1
api="repos/$repo"

# Configure a deployment environment: reviewers, no self-review, no admin bypass,
# and deployments limited to branches with an explicit policy.
restrict_environment() {
  local name=$1 reviewers=$2
  jq -n --argjson reviewers "$reviewers" '{
    wait_timer:0, prevent_self_review:true, can_admins_bypass:false,
    reviewers:$reviewers,
    deployment_branch_policy:{protected_branches:false,custom_branch_policies:true}
  }' | gh api --method PUT "$api/environments/$name" --input - --silent
}

# Allow deployments to an environment from main only (idempotent).
allow_main() {
  local name=$1
  local policies="$api/environments/$name/deployment-branch-policies"
  if ! gh api --paginate "$policies" --jq '.branch_policies[]|select(.name=="main" and .type=="branch")|.id' | grep -q '[0-9]'; then
    gh api --method POST "$policies" -f name=main -f type=branch --silent
  fi
}

# Modes: stage | enforce | transition (anything else prints the usage).
case "${1:-}" in
  # stage: restrict the non-production environments to main and create production without reviewers.
  stage)
    for name in publication audit oidc-verification; do
      restrict_environment "$name" '[]'
      allow_main "$name"
    done
    # La règle personnalisée sans branche bloque toute prise de rôle production.
    if ! gh api "$api/environments/production" --silent 2>/dev/null; then

      # Production deployments need approval from these reviewers and run from main only.
      restrict_environment production '[]'
    fi
    ;;

  # enforce: protect main and set the production reviewers (run as the separate admin account).
  # transition: same, from an org admin, after granting push access to the employees.
  enforce|transition)
    mode=$1
    shift
    admin=${1:?Compte GitHub de l’administrateur distinct}
    shift
    # Between two and six employees must follow the admin account.
    if [[ $# -lt 2 || $# -gt 6 ]]; then
      printf '%s\n' 'Indiquer de deux à six comptes salariés après le compte administrateur.' >&2
      exit 1
    fi

    # enforce must run as the admin; transition checks the admin's org role and grants push to employees.
    if [[ "$mode" == enforce ]]; then
      [[ "$(gh api user --jq .login)" == "$admin" ]]
    else
      gh api "orgs/${repo%/*}/memberships/$admin" --jq '.role + ":" + .state' |
        grep -qx 'admin:active'
      for employee in "$@"; do
        [[ "$employee" != "$admin" ]]
        gh api --method PUT "$api/collaborators/$employee" -f permission=push --silent
      done
    fi

    # Employees as a JSON list; the admin must not be one of them.
    employees=$(printf '%s\n' "$@" | jq -Rs 'split("\n") | map(select(length > 0)) | unique')
    jq -e --arg admin "$admin" 'length >= 2 and index($admin) == null' <<< "$employees" >/dev/null

    # Resolve each employee into a reviewer, checking their repository permission.
    reviewers=$(
      for employee in "$@"; do
        permission=$(gh api "$api/collaborators/$employee/permission" --jq .role_name)
        [[ "$permission" == write || "$permission" == maintain ||
          ( "$mode" == transition && "$permission" == admin ) ]] || exit 1
        gh api "users/$employee" --jq '{type:"User",id}'
      done | jq -s
    )

    # Protect main: required CI check, one fresh approval, no admin bypass, no force push, restricted push.
    jq -n --argjson users "$employees" '{
      required_status_checks:{strict:true,checks:[{context:"Portelune CI",app_id:15368}]},
      enforce_admins:true,
      required_pull_request_reviews:{
        dismiss_stale_reviews:true, require_code_owner_reviews:false,
        required_approving_review_count:1, require_last_push_approval:true, bypass_pull_request_allowances:{users:[],teams:[],apps:[]}
      },
      restrictions:{users:$users,teams:[],apps:[]},
      required_conversation_resolution:true,
      allow_force_pushes:false, allow_deletions:false,
      block_creations:true
    }' | gh api --method PUT "$api/branches/main/protection" --input - --silent
    restrict_environment production "$reviewers"
    allow_main production
    if [[ "$mode" == transition ]]; then
      # L'administrateur indépendant conserve son accès par l'organisation.
      gh api --method PUT "orgs/${repo%/*}/teams/groupe-1/repos/$repo" -f permission=pull --silent
    fi
    ;;
  # Unknown mode: print the usage.
  *)
    printf '%s\n' 'Usage: configure-github.sh stage | enforce ADMIN SALARIE SALARIE [...] | transition ADMIN SALARIE SALARIE [...]' >&2
    exit 2
    ;;
esac
