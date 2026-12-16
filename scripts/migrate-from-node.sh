#!/usr/bin/env bash
set -euo pipefail

NODE_DIR="${1:-/opt/panelku}"
RUST_DIR="/opt/panelku-rust"
TS="$(date +%Y%m%d_%H%M%S)"

echo "==> [PanelKu Cutover] Migrasi data dari ${NODE_DIR} ke ${RUST_DIR}..."

mkdir -p "${RUST_DIR}/storage"

if [ -f "${NODE_DIR}/storage/panelku.db" ]; then
  echo "==> Mem-backup SQLite database lama..."
  cp -f "${NODE_DIR}/storage/panelku.db" "${RUST_DIR}/storage/panelku.db.bak.${TS}"
  cp -f "${NODE_DIR}/storage/panelku.db" "${RUST_DIR}/storage/panelku.db"
  chmod 600 "${RUST_DIR}/storage/panelku.db"
fi

if [ -f "${NODE_DIR}/.env" ] && [ ! -f "${RUST_DIR}/.env" ]; then
  echo "==> Menyalin APP_SECRET dari .env lama..."
  APP_SECRET="$(grep -E '^APP_SECRET=' "${NODE_DIR}/.env" | cut -d= -f2- || openssl rand -hex 32)"
  VAULT_SECRET="$(grep -E '^VAULT_SECRET=' "${NODE_DIR}/.env" | cut -d= -f2- || openssl rand -hex 32)"
  cat > "${RUST_DIR}/.env" <<EOF
PANELKU_ENV=production
HOST=0.0.0.0
PORT=54321
DB_PATH=${RUST_DIR}/storage/panelku.db
STORAGE_DIR=${RUST_DIR}/storage
STATIC_DIR=${RUST_DIR}/public
TEMPLATES_DIR=${RUST_DIR}/templates
PLUGINS_DIR=${RUST_DIR}/plugins
APP_SECRET=${APP_SECRET}
VAULT_SECRET=${VAULT_SECRET}
EOF
  chmod 600 "${RUST_DIR}/.env"
fi

echo "==> Mengaktifkan panelku-rust.service..."
systemctl daemon-reload
systemctl enable --now panelku-rust

echo "==> Cutover selesai. Gunakan deploy/nginx-strangler.conf pada Nginx."
