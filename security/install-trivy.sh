#!/usr/bin/env bash
# Downloads the pinned Trivy, checks its hash, and prints the path to the binary.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "${here}/trivy.lock"
dir="${TRIVY_BIN_DIR:-${here}/.cache/bin}"

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64)  platform=Linux-64bit; want="$SHA256_Linux_64bit" ;;
  Linux-aarch64) platform=Linux-ARM64; want="$SHA256_Linux_ARM64" ;;
  Darwin-arm64)  platform=macOS-ARM64; want="$SHA256_macOS_ARM64" ;;
  *) echo "No pinned Trivy for $(uname -s)-$(uname -m)" >&2; exit 1 ;;
esac

# Keep the archive and re-check it every time, so a swapped cached binary is not trusted.
archive="${dir}/trivy_${TRIVY_VERSION}_${platform}.tar.gz"
mkdir -p "$dir"
[ -f "$archive" ] || curl -fsSL --proto '=https' -o "$archive" \
  "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/$(basename "$archive")"
got="$( (command -v sha256sum >/dev/null && sha256sum "$archive" || shasum -a 256 "$archive") | cut -d' ' -f1)"
if [ "$got" != "$want" ]; then
  echo "HASH MISMATCH for $archive: expected $want, got $got. Do not run it." >&2
  exit 1
fi
tar -xzf "$archive" -C "$dir" trivy
echo "${dir}/trivy"
