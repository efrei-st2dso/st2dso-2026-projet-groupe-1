#!/usr/bin/env bash
# Politiques Rego (policy/) : tests unitaires puis contrôle du dépôt.
set -euo pipefail
shopt -s nullglob
output=${CONFTEST_OUTPUT:-stdout}
conftest verify --policy policy --no-color
conftest test --policy policy --namespace docker --parser dockerfile --output "$output" Dockerfile
conftest test --policy policy --namespace github --output "$output" .github/workflows/*.yml
conftest test --policy policy --namespace terraform --parser hcl2 --output "$output" infra/platform/*.tf infra/production/*.tf
