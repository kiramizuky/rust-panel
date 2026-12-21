#!/usr/bin/env bash
set -euo pipefail

# One-line installer for panelku-cli.
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/<owner>/<repo>/main/packaging/install-cli.sh | \
#     sudo PANELKU_REPO="kiramizuky/rust-panel" PANELKU_VERSION="v4.0.0-alpha.1" bash

REPO="${PANELKU_REPO:-kiramizuky/rust-panel}"
VERSION="${PANELKU_VERSION:-latest}"
INSTALL_DIR="${PANELKU_INSTALL_DIR:-/usr/local/bin}"

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) TAR_ARCH="x86_64" ;;
  aarch64|arm64) TAR_ARCH="aarch64" ;;
  *)
    echo "ERROR: Unsupported architecture: ${ARCH}" >&2
    exit 1
    ;;
esac

WORKDIR="$(mktemp -d /tmp/panelku_cli_inst.XXXXXX)"
chmod 700 "$WORKDIR"
trap 'rm -rf "$WORKDIR"' EXIT

if [[ "$VERSION" == "latest" ]]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
  curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${WORKDIR}/SHA256SUMS.txt"
  ARCHIVE_NAME="$(awk -v pat="panelku-cli-.*-linux-${TAR_ARCH}\\.tar\\.gz$" '$2 ~ pat {print $2; exit}' "${WORKDIR}/SHA256SUMS.txt")"
  if [[ -z "$ARCHIVE_NAME" ]]; then
    echo "ERROR: Could not find panelku-cli archive for ${TAR_ARCH} in SHA256SUMS.txt" >&2
    exit 1
  fi
else
  VER_CLEAN="${VERSION#v}"
  BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
  ARCHIVE_NAME="panelku-cli-${VER_CLEAN}-linux-${TAR_ARCH}.tar.gz"
  curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${WORKDIR}/SHA256SUMS.txt"
fi

echo "==> Downloading ${ARCHIVE_NAME}"
curl -fsSL "${BASE_URL}/${ARCHIVE_NAME}" -o "${WORKDIR}/${ARCHIVE_NAME}"

echo "==> Verifying SHA-256 checksum"
EXPECTED_SUM="$(awk -v f="$ARCHIVE_NAME" '$2 == f {print $1; exit}' "${WORKDIR}/SHA256SUMS.txt")"
if [[ -z "$EXPECTED_SUM" ]]; then
  echo "ERROR: Checksum entry missing for ${ARCHIVE_NAME}" >&2
  exit 1
fi
ACTUAL_SUM="$(sha256sum "${WORKDIR}/${ARCHIVE_NAME}" | awk '{print $1}')"
if [[ "$ACTUAL_SUM" != "$EXPECTED_SUM" ]]; then
  echo "ERROR: SHA-256 mismatch for ${ARCHIVE_NAME}!" >&2
  exit 1
fi

tar -C "$WORKDIR" -xzf "${WORKDIR}/${ARCHIVE_NAME}"
EXTRACTED_DIR="${WORKDIR}/${ARCHIVE_NAME%.tar.gz}"

mkdir -p "$INSTALL_DIR"
install -m 755 "${EXTRACTED_DIR}/panelku-cli" "${INSTALL_DIR}/panelku-cli"
echo "==> Installed panelku-cli to ${INSTALL_DIR}/panelku-cli"
