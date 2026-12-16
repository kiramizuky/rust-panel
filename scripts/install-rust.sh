#!/usr/bin/env bash
set -euo pipefail

INSTALL_DIR="/opt/panelku-rust"
SERVICE_NAME="panelku-rust"

echo "==> [PanelKu Rust] Memulai build & instalasi..."

if ! command -v cargo >/dev/null 2>&1; then
  echo "==> Menginstall Rust toolchain (rustup)..."
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
  # shellcheck disable=SC1091
  source "$HOME/.cargo/env"
fi

echo "==> Mengkompilasi workspace release binary..."
cargo build --release --workspace

echo "==> Menyalin binary & aset ke ${INSTALL_DIR}..."
mkdir -p "${INSTALL_DIR}/storage" "${INSTALL_DIR}/public" "${INSTALL_DIR}/templates" "${INSTALL_DIR}/plugins"
cp -f target/release/panelku-server "${INSTALL_DIR}/panelku-server"
cp -rf public/* "${INSTALL_DIR}/public/" 2>/dev/null || true
cp -rf templates/* "${INSTALL_DIR}/templates/" 2>/dev/null || true
cp -rf plugins/* "${INSTALL_DIR}/plugins/" 2>/dev/null || true
chmod +x "${INSTALL_DIR}/panelku-server"

if [ ! -f "${INSTALL_DIR}/.env" ]; then
  APP_SECRET="$(openssl rand -hex 32)"
  VAULT_SECRET="$(openssl rand -hex 32)"
  cat > "${INSTALL_DIR}/.env" <<EOF
PANELKU_ENV=production
HOST=0.0.0.0
PORT=54321
DB_PATH=${INSTALL_DIR}/storage/panelku.db
STORAGE_DIR=${INSTALL_DIR}/storage
STATIC_DIR=${INSTALL_DIR}/public
TEMPLATES_DIR=${INSTALL_DIR}/templates
PLUGINS_DIR=${INSTALL_DIR}/plugins
APP_SECRET=${APP_SECRET}
VAULT_SECRET=${VAULT_SECRET}
EOF
  chmod 600 "${INSTALL_DIR}/.env"
fi

cp -f panelku-rust.service "/etc/systemd/system/${SERVICE_NAME}.service"
systemctl daemon-reload
systemctl enable --now "${SERVICE_NAME}"

echo "==> Selesai! PanelKu Rust Engine berjalan di port 54321."
