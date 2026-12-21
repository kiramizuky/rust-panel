#!/usr/bin/env bash
set -euo pipefail

# One-line installer for panelku-agent.
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/<owner>/<repo>/main/packaging/install-agent.sh | \
#     sudo PANELKU_REPO="kiramizuky/rust-panel" \
#          PANELKU_VERSION="v4.0.0-alpha.1" \
#          PANELKU_CONTROLLER_URL="https://panel.example.com" \
#          PANELKU_NODE_ID="<node-id>" \
#          PANELKU_NODE_API_KEY="<node-api-key>" \
#          bash

REPO="${PANELKU_REPO:-kiramizuky/rust-panel}"
VERSION="${PANELKU_VERSION:-latest}"
CONTROLLER_URL="${PANELKU_CONTROLLER_URL:-}"
NODE_ID="${PANELKU_NODE_ID:-}"
NODE_API_KEY="${PANELKU_NODE_API_KEY:-}"
HEARTBEAT_INTERVAL="${PANELKU_HEARTBEAT_INTERVAL:-30}"
SECURITY_SYNC="${PANELKU_SECURITY_SYNC:-0}"

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "ERROR: Please run install-agent.sh as root (use sudo)." >&2
  exit 1
fi

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) TAR_ARCH="x86_64" ;;
  aarch64|arm64) TAR_ARCH="aarch64" ;;
  *)
    echo "ERROR: Unsupported architecture: ${ARCH}" >&2
    exit 1
    ;;
esac

WORKDIR="$(mktemp -d /tmp/panelku_agent_inst.XXXXXX)"
chmod 700 "$WORKDIR"
trap 'rm -rf "$WORKDIR"' EXIT

if [[ "$VERSION" == "latest" ]]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
  curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${WORKDIR}/SHA256SUMS.txt"
  ARCHIVE_NAME="$(awk -v pat="panelku-agent-.*-linux-${TAR_ARCH}\\.tar\\.gz$" '$2 ~ pat {print $2; exit}' "${WORKDIR}/SHA256SUMS.txt")"
  if [[ -z "$ARCHIVE_NAME" ]]; then
    echo "ERROR: Could not find panelku-agent archive for ${TAR_ARCH} in SHA256SUMS.txt" >&2
    exit 1
  fi
else
  VER_CLEAN="${VERSION#v}"
  BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
  ARCHIVE_NAME="panelku-agent-${VER_CLEAN}-linux-${TAR_ARCH}.tar.gz"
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

install -m 755 "${EXTRACTED_DIR}/panelku-agent" /usr/local/bin/panelku-agent
install -m 644 "${EXTRACTED_DIR}/panelku-agent.service" /etc/systemd/system/panelku-agent.service

mkdir -p /etc/panelku
chmod 700 /etc/panelku
if [[ -n "$CONTROLLER_URL" || -n "$NODE_ID" || -n "$NODE_API_KEY" || ! -f /etc/panelku/agent.env ]]; then
  umask 077
  cat > /etc/panelku/agent.env <<EOF
PANELKU_CONTROLLER_URL=${CONTROLLER_URL}
PANELKU_NODE_ID=${NODE_ID}
PANELKU_NODE_API_KEY=${NODE_API_KEY}
PANELKU_HEARTBEAT_INTERVAL=${HEARTBEAT_INTERVAL}
PANELKU_SECURITY_SYNC=${SECURITY_SYNC}
EOF
  chmod 600 /etc/panelku/agent.env
fi

if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
  systemctl daemon-reload
  systemctl enable --now panelku-agent.service
  echo "==> panelku-agent installed and started."
else
  echo "==> panelku-agent binary installed to /usr/local/bin/panelku-agent (systemd not active)."
fi
