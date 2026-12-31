#!/usr/bin/env bash
# ==============================================================================
# PanelKu Rust - One-Click Installer & Lifecycle Manager
# Repo: git@github.com:kiramizuky/rust-panel.git (SSH, conflict-free sync)
# Supports: install | update | backup | restore | reset | status | logs
# ==============================================================================

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m'

COMMAND="install"
PANEL_DIR="${PANELKU_INSTALL_DIR:-/opt/panelku-rust}"
BACKUP_DIR="${PANELKU_BACKUP_DIR:-/var/backups/panelku-rust}"
PANEL_PORT="${PANELKU_PORT:-54321}"
REPO_URL="${PANELKU_REPO_URL:-git@github.com:kiramizuky/rust-panel.git}"
REPO_BRANCH="${PANELKU_BRANCH:-main}"
SERVICE_NAME="panelku-rust"
PANEL_USER="${PANELKU_USER:-root}"
PRIVSEP_MODE="${PANELKU_PRIVSEP:-0}"
HARD_RESET=0
RESTORE_FILE=""
NEW_ADMIN_PASSWORD=""
SSH_KEY_PATH=""

log()   { echo -e "${GREEN}[OK]${NC} $1"; }
warn()  { echo -e "${YELLOW}[!]${NC} $1"; }
error() { echo -e "${RED}[ERR]${NC} $1"; exit 1; }
info()  { echo -e "${BLUE}[->]${NC} $1"; }

# Allow SSH first-time host key acceptance without interactive prompt
export GIT_SSH_COMMAND="${GIT_SSH_COMMAND:-ssh -o StrictHostKeyChecking=accept-new}"

usage() {
  cat <<EOF
PanelKu Rust Installer & Lifecycle Manager

Usage:
  sudo bash install.sh [COMMAND] [OPTIONS]

Commands:
  install            Install PanelKu Rust from GitHub SSH (default)
  update             Backup, conflict-free git pull, rebuild & restart (--upgrade also upgrades OS packages)
  upgrade            Upgrade OS packages, Rust toolchain, & PanelKu Rust
  backup             Create backup archive (.env, SQLite DB, storage, binary)
  restore [file]     Restore from backup archive (latest if file omitted)
  reset              Reset admin password & restart (--hard wipes DB + .env)
  status             Show systemd service status
  logs               Show recent journald logs

Options:
  --port, -p <port>    Listen port (default: 54321)
  --dir, -d <path>     Install directory (default: /opt/panelku-rust)
  --branch, -b <br>    Git branch (default: main)
  --repo, -r <url>     Git SSH URL (default: git@github.com:kiramizuky/rust-panel.git)
  --user, -u <user>    Systemd service user (default: root)
  --privsep            Enable privilege separation (non-root panelku + panelku-privd daemon)
  --ssh-key <path>     Path to SSH private key for GitHub pull
  --hard               For 'reset': wipe DB & regenerate secrets (creates backup first)
  --help, -h           Show this help message
EOF
  exit 0
}

# Parse command + flags
if [ $# -gt 0 ]; then
  case "$1" in
    install|update|upgrade|backup|restore|reset|status|logs)
      COMMAND="$1"
      shift
      ;;
  esac
fi

while [ $# -gt 0 ]; do
  case "$1" in
    --port|-p)   PANEL_PORT="$2"; shift 2 ;;
    --dir|-d)    PANEL_DIR="$2"; shift 2 ;;
    --branch|-b) REPO_BRANCH="$2"; shift 2 ;;
    --repo|-r)   REPO_URL="$2"; shift 2 ;;
    --user|-u)   PANEL_USER="$2"; shift 2 ;;
    --privsep)   PRIVSEP_MODE=1; PANEL_USER="panelku"; shift ;;
    --ssh-key)   SSH_KEY_PATH="$2"; shift 2 ;;
    --upgrade)   UPGRADE_PACKAGES=1; shift ;;
    --hard)      HARD_RESET=1; shift ;;
    --help|-h)   usage ;;
    *)
      if [ "$COMMAND" = "restore" ] && [ -z "$RESTORE_FILE" ]; then
        RESTORE_FILE="$1"
      fi
      shift
      ;;
  esac
done

check_root() {
  if [ "$EUID" -ne 0 ]; then
    error "Jalankan script ini sebagai root (gunakan sudo)."
  fi
}

configure_git_ssh() {
  if [ -n "$SSH_KEY_PATH" ]; then
    [ -f "$SSH_KEY_PATH" ] || error "SSH key tidak ditemukan: $SSH_KEY_PATH"
    export GIT_SSH_COMMAND="ssh -i \"${SSH_KEY_PATH}\" -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new"
    info "Menggunakan SSH key: $SSH_KEY_PATH"
    return
  fi

  # Saat dijalankan via sudo, gunakan SSH key milik $SUDO_USER jika /root/.ssh belum punya key
  if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
    local root_has_key=0
    local k
    for k in /root/.ssh/id_ed25519 /root/.ssh/id_rsa /root/.ssh/id_ecdsa; do
      [ -f "$k" ] && root_has_key=1 && break
    done
    if [ "$root_has_key" -eq 0 ]; then
      local sudo_home
      sudo_home="$(getent passwd "$SUDO_USER" | cut -d: -f6 || true)"
      for k in "${sudo_home}/.ssh/id_ed25519" "${sudo_home}/.ssh/id_rsa" "${sudo_home}/.ssh/id_ecdsa"; do
        if [ -f "$k" ]; then
          export GIT_SSH_COMMAND="ssh -i \"${k}\" -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new"
          info "Menggunakan SSH key milik ${SUDO_USER}: ${k}"
          return
        fi
      done
    fi
  fi
}

detect_pm() {
  if command -v apt-get >/dev/null 2>&1; then PM="apt"
  elif command -v dnf >/dev/null 2>&1; then PM="dnf"
  elif command -v yum >/dev/null 2>&1; then PM="yum"
  elif command -v pacman >/dev/null 2>&1; then PM="pacman"
  elif command -v apk >/dev/null 2>&1; then PM="apk"
  elif command -v zypper >/dev/null 2>&1; then PM="zypper"
  else PM="unknown"
  fi
}

upgrade_packages() {
  detect_pm
  info "Mengupgrade paket sistem ($PM)..."
  case "$PM" in
    apt)
      DEBIAN_FRONTEND=noninteractive apt-get update -qq || true
      DEBIAN_FRONTEND=noninteractive apt-get upgrade -y || true
      ;;
    dnf|yum)
      "$PM" upgrade -y || true
      ;;
    pacman)
      pacman -Syu --noconfirm || true
      ;;
    apk)
      apk upgrade || true
      ;;
    zypper)
      zypper update -y || true
      ;;
    *)
      warn "Package manager tidak dikenal; melewati upgrade paket OS."
      ;;
  esac
  if command -v rustup >/dev/null 2>&1; then
    info "Memperbarui Rust toolchain..."
    rustup update || true
  fi
}

install_dependencies() {
  detect_pm
  info "Menginstal dependensi sistem ($PM)..."
  case "$PM" in
    apt)
      DEBIAN_FRONTEND=noninteractive apt-get update -qq || true
      DEBIAN_FRONTEND=noninteractive apt-get install -y curl git openssh-client openssl pkg-config build-essential sqlite3 nginx ufw || true
      ;;
    dnf|yum)
      "$PM" install -y curl git openssh-clients openssl pkgconfig gcc gcc-c++ make sqlite nginx ufw || true
      ;;
    pacman)
      pacman -Sy --noconfirm --needed curl git openssh openssl pkgconf base-devel sqlite nginx ufw || true
      ;;
    apk)
      apk add --no-cache curl git openssh-client openssl pkgconfig build-base sqlite nginx ufw || true
      ;;
    zypper)
      zypper install -y curl git openssh openssl pkg-config gcc gcc-c++ make sqlite3 nginx ufw || true
      ;;
    *)
      warn "Package manager tidak dikenal; pastikan git, ssh, openssl, gcc, dan sqlite3 sudah terpasang."
      ;;
  esac
}

ensure_rust() {
  if [ -f "$HOME/.cargo/env" ]; then
    # shellcheck disable=SC1091
    source "$HOME/.cargo/env"
  fi
  if ! command -v cargo >/dev/null 2>&1; then
    info "Menginstal Rust toolchain (rustup)..."
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
    # shellcheck disable=SC1091
    source "$HOME/.cargo/env"
  fi
  log "Rust ready: $(rustc --version)"
}

# Conflict-free SSH Git sync: preserves .env, storage/, and target/
sync_repo() {
  info "Menyelaraskan source dari ${REPO_URL} (branch: ${REPO_BRANCH})..."

  if [ -d "$PANEL_DIR/.git" ]; then
    git -C "$PANEL_DIR" remote set-url origin "$REPO_URL"
    git -C "$PANEL_DIR" fetch --prune origin "$REPO_BRANCH" || error "Gagal fetch via SSH. Pastikan SSH key terdaftar di GitHub (ssh -T git@github.com)."
    git -C "$PANEL_DIR" checkout -B "$REPO_BRANCH" "origin/$REPO_BRANCH"
    git -C "$PANEL_DIR" reset --hard "origin/$REPO_BRANCH"
    # Bersihkan file untracked yang bisa memicu konflik, KECUALI .env, storage/, target/
    git -C "$PANEL_DIR" clean -fd -e .env -e storage/ -e target/
    log "Source berhasil diperbarui tanpa konflik"
  else
    if [ -d "$PANEL_DIR" ] && [ -n "$(ls -A "$PANEL_DIR" 2>/dev/null || true)" ]; then
      local tmp_preserve
      tmp_preserve="$(mktemp -d /tmp/panelku_preserve.XXXXXX)"
      chmod 700 "$tmp_preserve"
      [ -f "$PANEL_DIR/.env" ] && cp -a "$PANEL_DIR/.env" "$tmp_preserve/"
      [ -d "$PANEL_DIR/storage" ] && cp -a "$PANEL_DIR/storage" "$tmp_preserve/"
      mv "$PANEL_DIR" "${PANEL_DIR}.non_git.bak.$(date +%s)"
      mkdir -p "$(dirname "$PANEL_DIR")"
      git clone --depth 1 --branch "$REPO_BRANCH" "$REPO_URL" "$PANEL_DIR" || error "Gagal clone ${REPO_URL}"
      [ -f "$tmp_preserve/.env" ] && mv "$tmp_preserve/.env" "$PANEL_DIR/.env"
      [ -d "$tmp_preserve/storage" ] && cp -a "$tmp_preserve/storage/." "$PANEL_DIR/storage/"
      rm -rf "$tmp_preserve"
    else
      mkdir -p "$(dirname "$PANEL_DIR")"
      git clone --depth 1 --branch "$REPO_BRANCH" "$REPO_URL" "$PANEL_DIR" || error "Gagal clone ${REPO_URL}"
    fi
    log "Repository berhasil di-clone ke $PANEL_DIR"
  fi
}

build_binary() {
  cd "$PANEL_DIR" || error "Gagal masuk ke direktori $PANEL_DIR"
  info "Mengkompilasi PanelKu Rust (release)..."
  cargo build --release --workspace
  mkdir -p "$PANEL_DIR/bin" "$PANEL_DIR/storage/backups"
  chmod 700 "$PANEL_DIR/storage"
  cp -f "$PANEL_DIR/target/release/panelku-server" "$PANEL_DIR/bin/panelku-server.new"
  chmod +x "$PANEL_DIR/bin/panelku-server.new"
  mv -f "$PANEL_DIR/bin/panelku-server.new" "$PANEL_DIR/bin/panelku-server"
  if [ -f "$PANEL_DIR/target/release/panelku-cli" ]; then
    cp -f "$PANEL_DIR/target/release/panelku-cli" "$PANEL_DIR/bin/panelku-cli.new"
    chmod +x "$PANEL_DIR/bin/panelku-cli.new"
    mv -f "$PANEL_DIR/bin/panelku-cli.new" "$PANEL_DIR/bin/panelku-cli"
  fi
  if [ -f "$PANEL_DIR/target/release/panelku-agent" ]; then
    cp -f "$PANEL_DIR/target/release/panelku-agent" "$PANEL_DIR/bin/panelku-agent.new"
    chmod +x "$PANEL_DIR/bin/panelku-agent.new"
    mv -f "$PANEL_DIR/bin/panelku-agent.new" "$PANEL_DIR/bin/panelku-agent"
  fi
  if [ -f "$PANEL_DIR/target/release/panelku-privd" ]; then
    cp -f "$PANEL_DIR/target/release/panelku-privd" "$PANEL_DIR/bin/panelku-privd.new"
    chmod +x "$PANEL_DIR/bin/panelku-privd.new"
    mv -f "$PANEL_DIR/bin/panelku-privd.new" "$PANEL_DIR/bin/panelku-privd"
  fi
  log "Binary siap di $PANEL_DIR/bin/panelku-server"
}

write_env_if_missing() {
  if [ ! -f "$PANEL_DIR/.env" ]; then
    local app_secret vault_secret
    app_secret="$(openssl rand -hex 32)"
    vault_secret="$(openssl rand -hex 32)"
    NEW_ADMIN_PASSWORD="$(openssl rand -base64 24 | tr -d '/+=' | cut -c1-16)"
    cat > "$PANEL_DIR/.env" <<EOF
PANELKU_ENV=production
HOST=0.0.0.0
PORT=${PANEL_PORT}
DB_PATH=${PANEL_DIR}/storage/panelku.db
STORAGE_DIR=${PANEL_DIR}/storage
STATIC_DIR=${PANEL_DIR}/public
TEMPLATES_DIR=${PANEL_DIR}/templates
PLUGINS_DIR=${PANEL_DIR}/plugins
APP_SECRET=${app_secret}
VAULT_SECRET=${vault_secret}
ADMIN_INIT_PASSWORD=${NEW_ADMIN_PASSWORD}
EOF
    chmod 600 "$PANEL_DIR/.env"
    log "File .env produksi dibuat"
  fi
}

install_service() {
  mkdir -p "$PANEL_DIR/storage" "$PANEL_DIR/plugins"
  chmod 700 "$PANEL_DIR/storage"
  [ -f "$PANEL_DIR/.env" ] && chmod 600 "$PANEL_DIR/.env"

  if [ "$PRIVSEP_MODE" -eq 1 ]; then
    if ! id "$PANEL_USER" >/dev/null 2>&1; then
      if command -v useradd >/dev/null 2>&1; then
        useradd --system --no-create-home --shell /usr/sbin/nologin "$PANEL_USER"
      else
        adduser -S -D -H -s /sbin/nologin "$PANEL_USER" 2>/dev/null || true
      fi
    fi
    chown -R "${PANEL_USER}:${PANEL_USER}" "$PANEL_DIR/storage" "$PANEL_DIR/plugins" "$PANEL_DIR/.env" 2>/dev/null || true

    if [ -x "$PANEL_DIR/bin/panelku-privd" ]; then
      cat > "/etc/systemd/system/panelku-privd.service" <<EOF
[Unit]
Description=PanelKu Privilege Separation Daemon (panelku-privd)
After=local-fs.target network.target
Before=${SERVICE_NAME}.service
StartLimitIntervalSec=0

[Service]
Type=simple
User=root
Group=${PANEL_USER}
RuntimeDirectory=panelku
RuntimeDirectoryMode=0750
Environment="PANELKU_PRIVD_SOCKET=/run/panelku/privd.sock"
Environment="PANELKU_PRIVD_GROUP=${PANEL_USER}"
ExecStart=${PANEL_DIR}/bin/panelku-privd
Restart=always
RestartSec=2
UMask=0007
PrivateTmp=true
ProtectHome=true
ProtectKernelModules=true
RestrictRealtime=true
LockPersonality=true

[Install]
WantedBy=multi-user.target
EOF
      systemctl daemon-reload
      systemctl enable panelku-privd >/dev/null 2>&1 || true
      systemctl restart panelku-privd || warn "panelku-privd belum aktif"
    fi

    cat > "/etc/systemd/system/${SERVICE_NAME}.service" <<EOF
[Unit]
Description=PanelKu Rust Server (Non-Root Hardened Sandbox)
After=network-online.target panelku-privd.service
Wants=network-online.target panelku-privd.service
StartLimitIntervalSec=0

[Service]
Type=simple
User=${PANEL_USER}
Group=${PANEL_USER}
WorkingDirectory=${PANEL_DIR}
Environment="PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
Environment="PANELKU_PRIVD_SOCKET=/run/panelku/privd.sock"
EnvironmentFile=${PANEL_DIR}/.env
ExecStart=${PANEL_DIR}/bin/panelku-server
Restart=always
RestartSec=3
LimitNOFILE=65535
UMask=0077
OOMScoreAdjust=-500
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
CapabilityBoundingSet=
AmbientCapabilities=
ReadWritePaths=${PANEL_DIR}/storage ${PANEL_DIR}/plugins /run/panelku
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
RestrictRealtime=true
LockPersonality=true

[Install]
WantedBy=multi-user.target
EOF
  else
    if [ "$PANEL_USER" != "root" ] && id "$PANEL_USER" >/dev/null 2>&1; then
      chown -R "${PANEL_USER}:${PANEL_USER}" "$PANEL_DIR/storage" "$PANEL_DIR/.env" 2>/dev/null || true
    fi
    cat > "/etc/systemd/system/${SERVICE_NAME}.service" <<EOF
[Unit]
Description=PanelKu Rust Server (Axum + SQLx + Tokio)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${PANEL_USER}
Group=${PANEL_USER}
WorkingDirectory=${PANEL_DIR}
Environment="PATH=/root/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
EnvironmentFile=${PANEL_DIR}/.env
ExecStart=${PANEL_DIR}/bin/panelku-server
Restart=always
RestartSec=3
LimitNOFILE=65535
UMask=0077
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF
  fi
  systemctl daemon-reload
  systemctl enable "$SERVICE_NAME" >/dev/null 2>&1 || true
  systemctl restart "$SERVICE_NAME"
  sleep 2
  if systemctl is-active --quiet "$SERVICE_NAME"; then
    log "Service $SERVICE_NAME aktif dan berjalan"
  else
    warn "Service belum aktif; cek log dengan: journalctl -u $SERVICE_NAME -n 30 --no-pager"
  fi
}

cmd_backup() {
  [ -d "$PANEL_DIR" ] || error "Direktori $PANEL_DIR tidak ditemukan."
  mkdir -p "$BACKUP_DIR"
  chmod 700 "$BACKUP_DIR"
  local ts archive tmp_dir
  ts="$(date +%Y%m%d_%H%M%S)"
  archive="${BACKUP_DIR}/panelku-backup-${ts}.tar.gz"
  tmp_dir="$(mktemp -d /tmp/panelku_bk.XXXXXX)"
  chmod 700 "$tmp_dir"

  info "Membuat backup ke ${archive}..."
  [ -f "$PANEL_DIR/.env" ] && cp -a "$PANEL_DIR/.env" "$tmp_dir/.env"
  [ -x "$PANEL_DIR/bin/panelku-server" ] && cp -a "$PANEL_DIR/bin/panelku-server" "$tmp_dir/panelku-server"

  if [ -d "$PANEL_DIR/storage" ]; then
    mkdir -p "$tmp_dir/storage"
    cp -a "$PANEL_DIR/storage/." "$tmp_dir/storage/"
    # Gunakan sqlite3 online backup jika tersedia agar DB konsisten
    if [ -f "$PANEL_DIR/storage/panelku.db" ] && command -v sqlite3 >/dev/null 2>&1; then
      sqlite3 "$PANEL_DIR/storage/panelku.db" ".backup '${tmp_dir}/storage/panelku.db'"
    fi
  fi

  tar -czf "$archive" -C "$tmp_dir" .
  chmod 600 "$archive"
  rm -rf "$tmp_dir"
  log "Backup selesai: $archive"
}

cmd_restore() {
  local target="${RESTORE_FILE:-}"
  if [ -z "$target" ]; then
    # shellcheck disable=SC2012
    target="$(ls -1t "${BACKUP_DIR}"/panelku-backup-*.tar.gz 2>/dev/null | head -1 || true)"
  fi
  [ -n "$target" ] && [ -f "$target" ] || error "File backup tidak ditemukan (${BACKUP_DIR})."

  info "Merestore dari ${target}..."
  systemctl stop "$SERVICE_NAME" 2>/dev/null || true

  local tmp_dir
  tmp_dir="$(mktemp -d /tmp/panelku_restore.XXXXXX)"
  chmod 700 "$tmp_dir"
  tar -xzf "$target" -C "$tmp_dir"

  mkdir -p "$PANEL_DIR/storage" "$PANEL_DIR/bin"
  [ -f "$tmp_dir/.env" ] && cp -f "$tmp_dir/.env" "$PANEL_DIR/.env" && chmod 600 "$PANEL_DIR/.env"
  [ -f "$tmp_dir/panelku-server" ] && cp -f "$tmp_dir/panelku-server" "$PANEL_DIR/bin/panelku-server" && chmod +x "$PANEL_DIR/bin/panelku-server"
  [ -d "$tmp_dir/storage" ] && cp -a "$tmp_dir/storage/." "$PANEL_DIR/storage/"
  chmod 700 "$PANEL_DIR/storage"
  [ -f "$PANEL_DIR/.env" ] && chmod 600 "$PANEL_DIR/.env"
  if [ "$PANEL_USER" != "root" ] && id "$PANEL_USER" >/dev/null 2>&1; then
    chown -R "${PANEL_USER}:${PANEL_USER}" "$PANEL_DIR/storage" "$PANEL_DIR/.env" 2>/dev/null || true
  fi

  rm -rf "$tmp_dir"
  systemctl start "$SERVICE_NAME" 2>/dev/null || true
  log "Restore selesai dan service dijalankan ulang"
}

cmd_update() {
  [ -d "$PANEL_DIR" ] || error "PanelKu Rust belum terinstal di $PANEL_DIR. Jalankan 'install' terlebih dahulu."
  if [ "${UPGRADE_PACKAGES:-0}" = "1" ]; then
    upgrade_packages
  fi
  cmd_backup
  local latest_bk
  # shellcheck disable=SC2012
  latest_bk="$(ls -1t "${BACKUP_DIR}"/panelku-backup-*.tar.gz 2>/dev/null | head -1 || true)"

  ensure_rust
  sync_repo
  build_binary

  if systemctl is-active --quiet panelku-privd; then
    info "Merestart service panelku-privd..."
    systemctl restart panelku-privd || warn "Gagal restart panelku-privd"
  fi
  info "Merestart service $SERVICE_NAME..."
  systemctl restart "$SERVICE_NAME"
  sleep 2
  if ! systemctl is-active --quiet "$SERVICE_NAME"; then
    warn "Service gagal start setelah update! Melakukan rollback otomatis..."
    if [ -n "$latest_bk" ]; then
      RESTORE_FILE="$latest_bk"
      cmd_restore
    fi
    error "Update gagal dan sudah di-rollback."
  fi
  log "Update PanelKu Rust selesai!"
}

cmd_reset() {
  [ -d "$PANEL_DIR" ] || error "PanelKu Rust belum terinstal di $PANEL_DIR."
  cmd_backup
  systemctl stop "$SERVICE_NAME" 2>/dev/null || true

  if [ "$HARD_RESET" = "1" ]; then
    warn "Hard reset: menghapus SQLite DB & membuat ulang .env (backup sudah dibuat)..."
    rm -f "$PANEL_DIR/storage/panelku.db" "$PANEL_DIR/storage/panelku.db-wal" "$PANEL_DIR/storage/panelku.db-shm"
    rm -f "$PANEL_DIR/.env"
    write_env_if_missing
  else
    info "Soft reset: membersihkan session aktif & merestart service..."
    if [ -f "$PANEL_DIR/storage/panelku.db" ] && command -v sqlite3 >/dev/null 2>&1; then
      sqlite3 "$PANEL_DIR/storage/panelku.db" "DELETE FROM sessions;" || true
    fi
  fi

  systemctl start "$SERVICE_NAME"
  if [ "$HARD_RESET" = "1" ] && [ -f "$PANEL_DIR/.env" ]; then
    sleep 2
    sed -i '/^ADMIN_INIT_PASSWORD=/d' "$PANEL_DIR/.env" 2>/dev/null || true
  fi
  log "Reset selesai."
  if [ -n "$NEW_ADMIN_PASSWORD" ]; then
    echo -e "  Login baru: ${YELLOW}admin${NC} / ${YELLOW}${NEW_ADMIN_PASSWORD}${NC}"
  fi
}

cmd_install() {
  install_dependencies
  ensure_rust
  sync_repo
  build_binary
  write_env_if_missing
  install_service
  if [ -n "$NEW_ADMIN_PASSWORD" ] && [ -f "$PANEL_DIR/.env" ]; then
    sed -i '/^ADMIN_INIT_PASSWORD=/d' "$PANEL_DIR/.env" 2>/dev/null || true
  fi

  if command -v ufw >/dev/null 2>&1; then
    ufw allow "${PANEL_PORT}/tcp" comment 'PanelKu Rust' >/dev/null 2>&1 || true
  fi
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --permanent --add-port="${PANEL_PORT}/tcp" >/dev/null 2>&1 || true
    firewall-cmd --reload >/dev/null 2>&1 || true
  fi

  echo ""
  echo -e "${GREEN}========================================${NC}"
  echo -e "${GREEN}  PanelKu Rust terinstal & berjalan!    ${NC}"
  echo -e "${GREEN}========================================${NC}"
  echo -e "  URL:   ${CYAN}http://$(hostname -I | awk '{print $1}'):${PANEL_PORT}${NC}"
  if [ -n "$NEW_ADMIN_PASSWORD" ]; then
    echo -e "  Login: ${YELLOW}admin${NC} / ${YELLOW}${NEW_ADMIN_PASSWORD}${NC}"
  fi
  echo ""
}

check_root
configure_git_ssh
case "$COMMAND" in
  install) cmd_install ;;
  update)  cmd_update ;;
  upgrade) UPGRADE_PACKAGES=1; cmd_update ;;
  backup)  cmd_backup ;;
  restore) cmd_restore ;;
  reset)   cmd_reset ;;
  status)  systemctl status "$SERVICE_NAME" --no-pager ;;
  logs)    journalctl -u "$SERVICE_NAME" -n 50 --no-pager ;;
esac
