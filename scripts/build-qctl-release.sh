#!/usr/bin/env bash
set -euo pipefail

# Build reproducible multi-arch static qctl release binaries and SHA256SUMS.txt.
# Usage:
#   VERSION=v0.19.0 OUT_DIR=dist/qctl ./scripts/build-qctl-release.sh

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

VERSION="${VERSION:-dev}"
COMMIT="${COMMIT:-$(git rev-parse --short=12 HEAD 2>/dev/null || echo none)}"
BUILD_DATE="${BUILD_DATE:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}"
OUT_DIR="${OUT_DIR:-bin/release}"

TARGETS=(
  "linux/amd64"
  "linux/arm64"
  "darwin/amd64"
  "darwin/arm64"
  "windows/amd64"
)

case "$OUT_DIR" in
  ""|"/"|"."|".."|"$REPO_ROOT")
    echo "Refusing unsafe OUT_DIR=${OUT_DIR}" >&2
    exit 1
    ;;
esac

rm -rf -- "$OUT_DIR"
mkdir -p -- "$OUT_DIR"

LDFLAGS="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.buildDate=${BUILD_DATE}"

for target in "${TARGETS[@]}"; do
  GOOS="${target%/*}"
  GOARCH="${target#*/}"
  EXT=""
  if [[ "$GOOS" == "windows" ]]; then
    EXT=".exe"
  fi
  BIN_NAME="qctl-${GOOS}-${GOARCH}${EXT}"
  echo "Building ${BIN_NAME} (${VERSION}, ${COMMIT})..."
  CGO_ENABLED=0 GOOS="$GOOS" GOARCH="$GOARCH" \
    go build -trimpath -ldflags="$LDFLAGS" -o "${OUT_DIR}/${BIN_NAME}" ./packages/qctl/cmd/qctl
done

(
  cd "$OUT_DIR"
  if command -v sha256sum >/dev/null 2>&1; then
    LC_ALL=C sha256sum qctl-* | LC_ALL=C sort -k2 > SHA256SUMS.txt
    sha256sum -c SHA256SUMS.txt
  else
    LC_ALL=C shasum -a 256 qctl-* | LC_ALL=C sort -k2 > SHA256SUMS.txt
    shasum -a 256 -c SHA256SUMS.txt
  fi
)

echo "Release artifacts written to ${OUT_DIR}:"
cat "${OUT_DIR}/SHA256SUMS.txt"
