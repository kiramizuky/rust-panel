# Roadmap Pengembangan Lanjutan PanelKu Rust (`v4.5` – `v6.0`)

Dokumen ini merangkum rencana pengembangan lanjutan **PanelKu Rust** setelah penyelesaian fondasi **Fase A–E**, **Cyber Defense V1–V6**, **File Manager Paket 1–3**, **Hardening S0–S2**, **RAM Cleaner & Smart Process Killer**, serta **Test Suite & Release Packaging (`.tar.gz`, `.deb`, `.rpm`)**.

---

## Ringkasan Status

| Fase | Versi Target | Fokus Utama | Status |
| :--- | :---: | :--- | :---: |
| **Fase 1** | `v4.5` | UX Operasional: Command Palette Pro (`Ctrl+K`), Dashboard Pro Widgets, & Polish Dark/Light/Mobile | **Selesai** |
| **Fase 2** | `v4.6` | GitOps & Zero-Downtime Deployment UI (Webhook HMAC, Live Build Log, Rollback, Encrypted `.env`) | **Selesai** |
| **Fase 3** | `v5.0` | SOC & Blue Team Live Experience (Session Replay, Visual Sigma/SOAR Builder, Incident Timeline) | Direncanakan |
| **Fase 4** | `v5.2` | `panelku-cli` Pro, Multi-Arch ARM64 Release Pipeline, & Full Axum Integration Test Suite | Direncanakan |
| **Fase 5** | `v6.0` | Multi-Tenant Resource-Scoped RBAC, Optional HA PostgreSQL, & Scheduled Compliance Reports | Direncanakan |

---

## Fase 1 — UX Operasional & Productivity Power-Ups (`v4.5`)
Fokus: mempercepat alur kerja harian admin & developer.

1. **Global Command Palette Pro (`Ctrl+K` / `Cmd+K`)**
   - Mengindeks seluruh menu sidebar + semua sub-modul hub dari `LP.MODULE_HUBS` (Analytics, n8n, Caddy, Apache, SSL, Python, MongoDB, Redis, WAF, Vulnerabilities, Cloudflare, AI Repair, Alerts, dll.).
   - Pencarian entitas live (lazy-loaded dengan cache 60 detik): **Websites** (`/api/websites`), **Docker Containers** (`/api/docker/containers`), dan **Databases** (`/api/database`).
   - Quick actions operasional: *RAM Cleaner*, *Process Manager*, *Security Scan*, *Firewall Rules*, *Panel Updates*, *Backups*, *Toggle Theme*, *Toggle Sidebar*, *Background Tasks*, dan *AI Copilot*.
   - Riwayat lompatan terakhir (*Recent Jumps* di `localStorage`, maks. 4 item), navigasi keyboard penuh (`ArrowUp`/`ArrowDown`/`Enter`/`Escape`), serta tombol trigger khusus di tampilan mobile.
2. **Dashboard Pro Widgets (`/dashboard`)**
   - **Security Posture Card**: status Firewall, jumlah temuan Vulnerability Critical/High + skor, serta jumlah event WAF/Honeypot terblokir.
   - **Quick Maintenance & Operations Bar**: shortcut 1-klik ke *RAM Cleaner* (`/monitor?action=cleaner`), *Process Killer* (`/monitor?action=processes`), *Security Scan*, *Backup Now*, dan *Quick Jump (`Ctrl+K`)*.
   - **Recent Audit & Activity Feed**: menampilkan 5 log audit terbaru dari `/api/system/audit/logs?limit=5` beserta status & waktu.
3. **Audit & Polish Dark/Light Mode + Mobile UX**
   - Memastikan dialog Command Palette solid (tidak transparan), kontras jelas di dark mode & light mode, serta aksesibilitas mobile rapi.

---

## Fase 2 — GitOps & Zero-Downtime Deployment UI (`v4.6`)
Fokus: melengkapi backend deploy yang sudah ada menjadi pengalaman CI/CD modern seperti Coolify/Forge.

1. **GitOps Project & Webhook Manager** (tab baru di hub **Web Servers** atau `/deploy`)
   - Manajemen repository GitHub/GitLab/Gitea per aplikasi, auto-generate webhook URL + secret HMAC-SHA256, pilihan branch, dan custom build command.
2. **Live Build Log & 1-Klik Rollback**
   - Streaming log `git pull` → `build` → `health check` → `atomic switch` secara real-time di UI, lengkap dengan riwayat release & tombol **Rollback** ke commit/release sebelumnya.
3. **Encrypted `.env` Manager per Aplikasi**
   - Editor environment variables terenkripsi di `SecretVault`, dengan masking nilai rahasia, impor/ekspor `.env`, dan pratinjau diff sebelum deploy.

---

## Fase 3 — SOC & Blue Team Live Experience (`v5.0`)
Fokus: menaikkan pengalaman `/security-center` setara konsol SOC profesional.

1. **SSH Bastion Session Replay Player**
   - Pemutar ulang interaktif di UI untuk rekaman sesi terminal (`asciinema`-compatible cast) lengkap dengan scrubber timeline, kecepatan playback, dan pencarian perintah untuk audit forensik.
2. **Visual Sigma Rule & SOAR Playbook Builder**
   - Editor visual + tombol *Dry-Run / Test Rule* untuk menyusun aturan korelasi Sigma dan alur otomasi SOAR (trigger → condition → action seperti ban IP / quarantine container / kirim alert) tanpa edit JSON/YAML manual.
3. **Unified Incident Correlation Timeline**
   - Menggabungkan event XDR, WAF, FIM, auditd, dan Fleet Mesh Bans dalam satu timeline kronologis per insiden + ekspor laporan insiden (Markdown/JSON/SARIF).

---

## Fase 4 — `panelku-cli` Pro, Multi-Arch ARM64 & Full Integration Test (`v5.2`)
Fokus: kesiapan skala produksi lintas arsitektur & otomasi DevOps.

1. **Ekspansi `panelku-cli`**
   - Tambahkan `panelku-cli login` (simpan profil & token aman `0600` di `~/.config/panelku/config.toml`), output `--json` / tabel, serta subcommand `docker`, `firewall`, `backup`, `users`, `monitor`, dan `logs --follow`.
2. **Multi-Arch Release Pipeline (`x86_64` + `aarch64` / ARM64)**
   - Perluas `.github/workflows/release.yml` dengan matrix `x86_64` & `aarch64` agar `.deb`, `.rpm`, dan `.tar.gz` langsung mendukung Raspberry Pi, Oracle ARM, dan AWS Graviton.
3. **Full API Integration Test Coverage**
   - Perluas integration test HTTP Axum (seperti `crates/panelku-auth/tests/auth_api.rs`) untuk `panelku-ops` (`/api/filemanager`, `/api/monitor`), `panelku-security` (`/api/firewall`, `/api/secops`), `panelku-infra` (`/api/websites`), dan `panelku-data` (`/api/backup`).

---

## Fase 5 — Multi-Tenant, HA & Enterprise Compliance (`v6.0`)
Fokus: penggunaan tim besar, agensi, dan multi-server enterprise.

1. **Resource-Scoped RBAC / Multi-Tenant**
   - Pembatasan izin hingga tingkat resource spesifik (misalnya user A hanya boleh mengelola website/container/database milik project tertentu).
2. **Opsi Backend Database HA (SQLite / PostgreSQL)**
   - Dukungan opsional PostgreSQL untuk deployment multi-controller High Availability.
3. **Scheduled Executive & Compliance Reports**
   - Pengiriman laporan otomatis mingguan/bulanan (CIS Benchmark, tren CPU/RAM/Disk, status backup & DR drill, ringkasan ancaman terblokir) ke Telegram, Slack, Discord, atau Email.

---

## Matriks Prioritas

| Fase | Dampak ke Pengguna | Estimasi Kompleksitas | Urutan |
| :--- | :---: | :---: | :---: |
| **Fase 1** (Command Palette `Ctrl+K` + Dashboard Pro + Polish Tema) | **Sangat Tinggi (Harian)** | Rendah–Sedang | **#1 (Selesai)** |
| **Fase 2** (GitOps Deploy UI + Live Build Log + Env Vault) | **Sangat Tinggi (Developer)** | Sedang | **#2 (Selesai)** |
| **Fase 3** (SOC Replay Player + Visual Sigma/SOAR + Incident Timeline) | **Tinggi (Blue Team)** | Sedang–Tinggi | **#3** |
| **Fase 4** (`panelku-cli` Pro + ARM64 Release + Full Integration Tests) | **Tinggi (DevOps/Reliability)** | Sedang | **#4** |
| **Fase 5** (Multi-Tenant RBAC + HA PostgreSQL + Scheduled Reports) | **Tinggi (Enterprise)** | Tinggi | **#5** |
