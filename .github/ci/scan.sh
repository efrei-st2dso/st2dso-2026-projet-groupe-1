#!/usr/bin/env bash
# Vulnerability scans and SBOM generation with Trivy.
# Usage: scan.sh lock [directory] | scan.sh image <image>
set -euo pipefail

# Cache the vulnerability database between runs.
export TRIVY_CACHE_DIR=${TRIVY_CACHE_DIR:-.ci-cache/trivy}
case "${1:-}" in
  # lock: fail on CRITICAL vulnerabilities in the dependency lockfile.
  lock)
    directory=${2:-.}
    mkdir -p evidence
    trivy fs --no-progress --scanners vuln --pkg-types library --severity CRITICAL --exit-code 1 \
      --list-all-pkgs --skip-dirs .venv --skip-dirs .terraform --skip-dirs fixtures \
      --format json --output evidence/lock-scan.json "$directory"

    # Guard against a silent no-op: uv.lock must really have been parsed.
    jq -e '[.Results[] | select(.Target | endswith("uv.lock")) | .Packages[]] | length > 0' \
      evidence/lock-scan.json > /dev/null
    ;;

  # image: fail on CRITICAL vulnerabilities in the image, then generate its SBOM.
  image)
    image=${2:?Image préalablement construite}
    mkdir -p evidence

    # Fail on CRITICAL vulnerabilities.
    trivy image --no-progress --image-src docker --scanners vuln --severity CRITICAL --exit-code 1 \
      --list-all-pkgs --format json --output evidence/image-scan.json "$image"
    # Guard: the scan must have listed packages.
    jq -e '[.Results[].Packages[]?] | length > 0' evidence/image-scan.json >/dev/null

    # Generate the CycloneDX SBOM.
    trivy image --no-progress --image-src docker --format cyclonedx --output evidence/sbom.cdx.json "$image"
    # Guard: the SBOM must be valid CycloneDX and non-empty.
    jq -e '.bomFormat == "CycloneDX" and (.components | length > 0)' evidence/sbom.cdx.json >/dev/null
    ;;
  # Unknown mode.
  *) exit 2 ;;
esac
