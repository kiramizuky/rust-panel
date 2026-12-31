#!/usr/bin/env bash
# PanelKu Rust — Ed25519 Release Signing & Verification Helper (Fase v8-3)
#
# Usage:
#   ./packaging/sign-release.sh --sign <release-dir> <private-ed25519.pem>
#   ./packaging/sign-release.sh --verify <release-dir> <public-ed25519.pem>
#   ./packaging/sign-release.sh --keygen <out-prefix>

set -euo pipefail

usage() {
  echo "Usage:" >&2
  echo "  $0 --keygen <out-prefix>" >&2
  echo "  $0 --sign <release-dir> <private-ed25519.pem>" >&2
  echo "  $0 --verify <release-dir> <public-ed25519.pem>" >&2
  exit 1
}

if [ $# -lt 2 ]; then
  usage
fi

if ! command -v openssl >/dev/null 2>&1; then
  echo "ERROR: openssl is required for Ed25519 signing/verification." >&2
  exit 1
fi

MODE="$1"
case "$MODE" in
  --keygen)
    PREFIX="$2"
    PRIV="${PREFIX}.pem"
    PUB="${PREFIX}.pub.pem"
    openssl genpkey -algorithm ED25519 -out "$PRIV"
    chmod 600 "$PRIV"
    openssl pkey -in "$PRIV" -pubout -out "$PUB"
    echo "Generated Ed25519 keypair: $PRIV (0600) and $PUB"
    ;;
  --sign)
    [ $# -eq 3 ] || usage
    DIR="$2"
    PRIV="$3"
    SUMS="${DIR}/SHA256SUMS.txt"
    SIG="${DIR}/SHA256SUMS.txt.sig"
    [ -d "$DIR" ] || { echo "ERROR: Release directory not found: $DIR" >&2; exit 1; }
    [ -f "$PRIV" ] || { echo "ERROR: Private key not found: $PRIV" >&2; exit 1; }
    (
      cd "$DIR"
      if command -v sha256sum >/dev/null 2>&1; then
        find . -maxdepth 1 -type f ! -name 'SHA256SUMS.txt*' -exec sha256sum {} + | sort -k2 > SHA256SUMS.txt
      else
        find . -maxdepth 1 -type f ! -name 'SHA256SUMS.txt*' -exec shasum -a 256 {} + | sort -k2 > SHA256SUMS.txt
      fi
    )
    openssl pkeyutl -sign -inkey "$PRIV" -rawin -in "$SUMS" -out "$SIG"
    echo "Signed $SUMS -> $SIG"
    ;;
  --verify)
    [ $# -eq 3 ] || usage
    DIR="$2"
    PUB="$3"
    SUMS="${DIR}/SHA256SUMS.txt"
    SIG="${DIR}/SHA256SUMS.txt.sig"
    [ -f "$SUMS" ] || { echo "ERROR: Missing $SUMS" >&2; exit 1; }
    [ -f "$SIG" ] || { echo "ERROR: Missing $SIG" >&2; exit 1; }
    [ -f "$PUB" ] || { echo "ERROR: Missing public key $PUB" >&2; exit 1; }
    openssl pkeyutl -verify -pubin -inkey "$PUB" -rawin -in "$SUMS" -sigfile "$SIG"
    (
      cd "$DIR"
      if command -v sha256sum >/dev/null 2>&1; then
        sha256sum -c SHA256SUMS.txt
      else
        shasum -a 256 -c SHA256SUMS.txt
      fi
    )
    echo "Verified Ed25519 signature and SHA-256 checksums for $DIR"
    ;;
  *)
    usage
    ;;
esac
