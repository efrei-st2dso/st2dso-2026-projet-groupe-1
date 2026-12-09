#!/usr/bin/env bash
# Download Trivy at a pinned version, verify its SHA-256, and install it into a directory.
set -euo pipefail

# Pinned release.
version=0.77.0

# Select the release asset and its pinned checksum for this platform.
case "$(uname -s):$(uname -m)" in
  Linux:x86_64)
    platform=Linux-64bit
    checksum=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6 ;;
  Darwin:arm64)
    platform=macOS-ARM64
    checksum=83a0ed9b360e31c07b9bdfed3dadea01136f83fbe3b7f6f57112b2aa033783c5 ;;
  *) printf 'Plateforme Trivy non prise en charge\n' >&2; exit 1 ;;
esac

# Directory receiving the binary (first argument).
dest=${1:?Répertoire hôte pour le binaire}
mkdir -p "$dest"

# Download to a temp file removed on exit.
archive=$(mktemp)
trap 'rm -f "$archive"' EXIT
curl --fail --silent --show-error --location --retry 3 \
  "https://github.com/aquasecurity/trivy/releases/download/v$version/trivy_${version}_${platform}.tar.gz" -o "$archive"

# Refuse the archive unless it matches the pinned checksum.
printf '%s  %s\n' "$checksum" "$archive" | shasum -a 256 --check

# Extract only the binary.
tar -xzf "$archive" -C "$dest" trivy

# On GitHub Actions, put the directory on PATH for the following steps.
if [[ -n ${GITHUB_PATH:-} ]]; then
  realpath "$dest" >> "$GITHUB_PATH"
fi
