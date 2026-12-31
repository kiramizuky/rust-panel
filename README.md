# PanelKu Rust (`panelku-server`)

Engine backend & UI modern berbasis **Rust (Axum + SQLx + Tokio + MiniJinja + Socket.IO)** untuk PanelKu Linux Server Control Panel.

---

## Arsitektur Workspace

| Crate | Tanggung Jawab |
|---|---|
| `panelku-core` | Konfigurasi (`AppConfig`), SQLite pool & migrasi (`sqlx`), `SecretVault` (AES-256-GCM), `ResourceLocks`, `ProcessRunner`, helper `record_audit` |
| `panelku-auth` | Autentikasi JWT HS256, `bcrypt`, TOTP 2FA, RBAC (`AuthUser`, Bearer + `X-API-Key`), Users, Roles, Audit Logs, seed admin awal |
| `panelku-ops` | File Manager (path traversal guard, download token HMAC, streaming, zip/unzip), WebSocket PTY Terminal (`portable-pty`), System Monitor (`sysinfo`), Services, Cron |
| `panelku-infra` | Docker & Compose, Websites/Nginx, Caddy, Apache, Node.js, Python, SSL (`certbot`), DNS Providers (terenkripsi) |
| `panelku-data` | Database Explorer & Streaming SQL Dump (anti-OOM/timeout), MongoDB, Redis, Backup Snapshots & Remote Sync (S3 / Rclone) |
| `panelku-security` | Vulnerability Scanner & remediasi idempoten, Baseline Hardening + auto-rollback, FIM SHA-256 + watcher, Firewall (UFW/nftables), WAF & Honeypot middleware, Cluster mTLS, Agent API (`/api/agent/*`), Auto-Heal, Updater |
| `panelku-plugins` | Dynamic `PluginLoader` (membaca `plugins/*/plugin.json`), katalog install/update/uninstall asinkron, Notifications, Alerts, Settings, Analytics, AI/Tasks |
| `panelku-ui` | Template engine **MiniJinja** (`templates/`), CSP nonce injection, dan lapisan realtime **Socket.IO** (`socketioxide`) untuk `/`, `/monitor`, `/terminal`, `/notifications`, `/docker` |
| `panelku-server` | Binary utama server (`axum`), background jobs (monitor history, retention, health check), dan endpoint Prometheus `/metrics` |

---

## Fitur Utama

- **Keamanan Berlapis**:
  - Header CSP berbasis per-request `nonce`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`.
  - Middleware WAF in-memory cache (5 detik), sliding-window rate limiter per IP (300 req/menit pada `/api/*`), serta trap Honeypot dengan auto-ban IP.
  - Enkripsi AES-256-GCM (`SecretVault`) untuk API key, token DNS, kredensial remote backup, dan API key cluster node.
  - Zero-Trust mTLS internal CA (`POST /api/cluster/mtls/init`) dan penerbitan sertifikat node.
- **Operasi Server & Streaming Dump**:
  - Backup/dump MySQL & PostgreSQL di-stream langsung via `ReaderStream` tanpa buffering penuh di RAM.
  - Eksekusi proses panjang asinkron (`ProcessRunner`) dengan live step & log streaming (`process:state` via Socket.IO).
- **UI & Plugin Kompatibel**:
  - 50 halaman antarmuka MiniJinja + aset statis mandiri di `public/` + 17 plugin di `plugins/`.

---

## Instalasi & Manajemen Lifecycle (Linux)

Gunakan `install.sh` yang menarik source dari GitHub via SSH (`git@github.com:kiramizuky/rust-panel.git`) secara anti-konflik (menjaga `.env`, `storage/`, dan `target/`):

```bash
# 1. Instalasi awal (default port 54321)
sudo bash install.sh install --port 54321 --branch main

# 2. Update tanpa konflik git (otomatis backup sebelum update & rollback jika gagal)
sudo bash install.sh update

# 3. Backup & Restore
sudo bash install.sh backup
sudo bash install.sh restore

# 4. Reset (soft reset sessions / --hard reset DB & secrets)
sudo bash install.sh reset
sudo bash install.sh reset --hard

# 5. Status & Log
sudo bash install.sh status
sudo bash install.sh logs
```

---

## Variabel Environment (`.env`)

| Variabel | Keterangan | Default |
|---|---|---|
| `PANELKU_ENV` | Mode aplikasi (`production` mewajibkan secret >= 16 karakter) | — |
| `HOST` | Alamat bind server | `0.0.0.0` |
| `PORT` | Port HTTP server | `54321` |
| `DB_PATH` | Path database SQLite (juga mendukung `DATABASE_URL`) | `storage/panelku.db` |
| `STORAGE_DIR` | Direktori penyimpanan backup, cert, dan stack | `storage` |
| `STATIC_DIR` | Direktori aset statis | `public` |
| `TEMPLATES_DIR` | Direktori template MiniJinja | `templates` |
| `PLUGINS_DIR` | Direktori manifest plugin | `plugins` |
| `APP_SECRET` | Secret penandatanganan JWT & download token | wajib di produksi |
| `VAULT_SECRET` | Kunci enkripsi AES-256-GCM `SecretVault` | wajib di produksi |
| `ADMIN_INIT_PASSWORD` | Password awal user `admin` saat DB masih kosong | acak otomatis |

---

## Build & CI

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --workspace
```

Workflow CI otomatis tersedia di `.github/workflows/rust.yml`.

---

## Dokumentasi & Roadmap

- [docs/ROADMAP_V8_ENTERPRISE_STANDARD.md](docs/ROADMAP_V8_ENTERPRISE_STANDARD.md) — Roadmap v8 (Privilege Separation, Full FIDO2, eBPF/XDP, AI-Ops Playbooks, OpenAPI 3.1, HA/Litestream)
- [docs/ROADMAP_V7.md](docs/ROADMAP_V7.md) — Roadmap v7 (Topology, Fleet, DR, Blue-Green GitOps, Enterprise Auth, K8s/Podman/CIS)
- [docs/ARCHITECTURE_V5_CYBER_DEFENSE.md](docs/ARCHITECTURE_V5_CYBER_DEFENSE.md) — Arsitektur Cyber-Defense, WAF, XDR/EDR & Active Response
- [docs/UI_OVERHAUL_PLAN.md](docs/UI_OVERHAUL_PLAN.md) — Rencana & penyelesaian perombakan UI Design System v6
- [docs/SIDEBAR_MODULE_ARCHITECTURE.md](docs/SIDEBAR_MODULE_ARCHITECTURE.md) — Struktur navigasi sidebar & pengelompokan modul
- [docs/ROADMAP_NEXT_GEN.md](docs/ROADMAP_NEXT_GEN.md) — Roadmap fitur lanjutan panel
