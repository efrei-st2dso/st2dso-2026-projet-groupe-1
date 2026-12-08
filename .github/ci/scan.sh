#!/usr/bin/env bash
set -euo pipefail
export TRIVY_CACHE_DIR=${TRIVY_CACHE_DIR:-.ci-cache/trivy}
case "${1:-}" in
  lock)
    directory=${2:-.}
    mkdir -p evidence
    trivy fs --no-progress --scanners vuln --pkg-types library --severity CRITICAL --exit-code 1 \
      --list-all-pkgs --skip-dirs .venv --skip-dirs .terraform --skip-dirs fixtures \
      --format json --output evidence/lock-scan.json "$directory"
    jq -e '[.Results[] | select(.Target | endswith("uv.lock")) | .Packages[]] | length > 0' \
      evidence/lock-scan.json > /dev/null
    ;;
  image)
    image=${2:?Image préalablement construite}
    mkdir -p evidence
    trivy image --no-progress --image-src docker --scanners vuln --severity CRITICAL --exit-code 1 \
      --list-all-pkgs --format json --output evidence/image-scan.json "$image"
    jq -e '[.Results[].Packages[]?] | length > 0' evidence/image-scan.json >/dev/null
    trivy image --no-progress --image-src docker --format cyclonedx --output evidence/sbom.cdx.json "$image"
    jq -e '.bomFormat == "CycloneDX" and (.components | length > 0)' evidence/sbom.cdx.json >/dev/null
    ;;
  *) exit 2 ;;
esac
