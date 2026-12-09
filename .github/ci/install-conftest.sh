#!/usr/bin/env bash
# Download Conftest at a pinned version, verify its SHA-256, and install it into a directory.
set -euo pipefail

# Pinned release.
version=0.71.1

# Select the release asset and its pinned checksum for this platform.
case "$(uname -s):$(uname -m)" in
  Linux:x86_64)
    platform=Linux_x86_64
    checksum=c3f6b2a753bd56e377a1e51a95ae3e057f926f2e9139f7d5b5dfbbaf810f7985 ;;
  Darwin:arm64)
    platform=Darwin_arm64
    checksum=e1cc50d2590b6c5e3da6912666a71264bae82d60bdd62d7ae2b99971ccc8eedd ;;
  *) printf 'Plateforme Conftest non prise en charge\n' >&2; exit 1 ;;
esac

# Directory receiving the binary (first argument).
dest=${1:?Répertoire hôte pour le binaire}
mkdir -p "$dest"

# Download to a temp file removed on exit.
archive=$(mktemp)
trap 'rm -f "$archive"' EXIT
curl --fail --silent --show-error --location --retry 3 \
  "https://github.com/open-policy-agent/conftest/releases/download/v$version/conftest_${version}_${platform}.tar.gz" -o "$archive"

# Refuse the archive unless it matches the pinned checksum.
printf '%s  %s\n' "$checksum" "$archive" | shasum -a 256 --check

# Extract only the binary.
tar -xzf "$archive" -C "$dest" conftest

# On GitHub Actions, put the directory on PATH for the following steps.
if [[ -n ${GITHUB_PATH:-} ]]; then
  realpath "$dest" >> "$GITHUB_PATH"
fi
