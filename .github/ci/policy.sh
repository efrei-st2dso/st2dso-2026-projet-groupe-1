#!/usr/bin/env bash
# Politiques Rego (policy/) : tests unitaires puis contrôle du dépôt.
set -euo pipefail
# Globs with no match expand to nothing instead of staying literal.
shopt -s nullglob
# Output format, overridable through CONFTEST_OUTPUT.
output=${CONFTEST_OUTPUT:-stdout}

# Unit-test the Rego policies themselves.
conftest verify --policy policy --no-color

# Check the Dockerfile.
conftest test --policy policy --namespace docker --parser dockerfile --output "$output" Dockerfile

# Check the GitHub workflows.
conftest test --policy policy --namespace github --output "$output" .github/workflows/*.yml

# Check the Terraform code of both stacks.
conftest test --policy policy --namespace terraform --parser hcl2 --output "$output" infra/platform/*.tf infra/production/*.tf
