# Roadmap Pengembangan Lanjutan PanelKu Rust (`v4.5` – `v6.0`)

Dokumen ini merangkum pencapaian terkini dan rencana pengembangan lanjutan **PanelKu Rust** setelah penyelesaian fondasi **Fase A–E**, **Cyber Defense V1–V6**, **File Manager Paket 1–3**, **Hardening S0–S2**, **RAM Cleaner & Smart Process Killer**, serta **Test Suite & Release Packaging (`.tar.gz`, `.deb`, `.rpm`)**.

---

## Ringkasan Status

| Fase | Versi Target | Fokus Utama | Status |
| :--- | :---: | :--- | :---: |
| **Fase 1** | `v4.5` | UX Operasional: Command Palette Pro (`Ctrl+K`), Dashboard Pro Widgets, & Polish Dark/Light/Mobile | **Selesai** |
| **Fase 2** | `v4.6` | GitOps & Zero-Downtime Deployment UI (Webhook HMAC, Live Build Log, Rollback, Encrypted `.env`) | **Selesai** |
| **Fase 2.5** | `v4.7` | Smart AIOps (Groq & Multi-AI Fallback, Telegram Approval), Docker Network Assignment (`bridge`/`host`/`none`/custom), Plugins Pro UI, Cache-Busting & Optimasi Resource (`sysinfo`/poller) | **Selesai** |
| **Fase 3** | `v5.0` | SOC & Blue Team Live Experience (Session Replay, Visual Sigma/SOAR Builder, Incident Timeline) | **Selesai** |
| **Fase 4** | `v5.2` | `panelku-cli` Pro, Multi-Arch ARM64 Release Pipeline, & Full Axum Integration Test Suite | **Selesai** |
| **Fase 5** | `v6.0` | Multi-Tenant Resource-Scoped RBAC, Docker Network/Volume Manager, & Scheduled Compliance Reports | **Selesai** |

---

## Fase 1 — UX Operasional & Productivity Power-Ups (`v4.5`)
Fokus: mempercepat alur kerja harian admin & developer.

1. **Global Command Palette Pro (`Ctrl+K` / `Cmd+K`)** — Indeks penuh semua menu, hub, Websites, Docker Containers, Databases, quick actions, recent jumps.
2. **Dashboard Pro Widgets (`/dashboard`)** — Security Posture Card, Quick Maintenance Bar, Recent Audit & Activity Feed.
3. **Audit & Polish Dark/Light Mode + Mobile UX** — Kontras solid dan aksesibilitas mobile.

---

## Fase 2 — GitOps & Zero-Downtime Deployment UI (`v4.6`)
Fokus: pengalaman CI/CD modern seperti Coolify/Forge.

1. **GitOps Project & Webhook Manager** — Repository GitHub/GitLab/Gitea, webhook HMAC-SHA256, custom build command.
2. **Live Build Log & 1-Klik Rollback** — Streaming log deploy & rollback ke commit/release sebelumnya.
3. **Encrypted `.env` Manager per Aplikasi** — Masking nilai rahasia di `SecretVault` & pratinjau diff.

---

## Fase 2.5 — Smart AIOps, Docker Networks, Plugins Pro & Resource Efficiency (`v4.7`)
Fokus: reliabilitas operasional, performa rendah resource, dan antarmuka lebih profesional.

1. **Smart AIOps & Multi-AI Key Fallback** — Dukungan Groq, provider default + fallback otomatis, serta approval interaktif via bot Telegram untuk tindakan sensitif.
2. **Docker Network Assignment (`/docker`)** — Dukungan pemilihan `bridge`, `host`, `none`, dan custom Docker network pada *Create Container*, *One-Click App Store*, dan *Compose Visual Studio* lengkap dengan validasi nama network & endpoint `GET /api/docker/networks`.
3. **Manage Plugins Pro (`/plugins`)** — KPI summary strip, tab badge, filter category pills, toggle Grid/List view, drag-and-drop upload zone, XSS-safe rendering (`LP.escHtml`), dan konfirmasi uninstall (`LP.confirm`).
4. **Optimasi Resource & Cache-Busting** —
   - Loop telemetri `/monitor` 2 detik **pause otomatis** saat 0 client terhubung.
   - `sysinfo::System::new_with_specifics(...)` di `realtime.rs`, `jobs.rs`, dan `secops.rs` untuk menghindari full `/proc` process scan berulang.
   - Reuse `sysinfo::Disks` dan refresh disk setiap 10 detik (bukan tiap 2 detik).
   - Backoff 60 detik pada Telegram poller saat kredensial belum dikonfigurasi.
   - Header `Cache-Control: no-cache, must-revalidate` + `?v={{ assetVersion }}` pada aset JS/CSS inti.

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
   - Perluas integration test HTTP Axum untuk `panelku-ops`, `panelku-security`, `panelku-infra`, dan `panelku-data`.

---

## Fase 5 — Multi-Tenant, HA & Enterprise Compliance (`v6.0`)
Fokus: penggunaan tim besar, agensi, dan multi-server enterprise.

1. **Resource-Scoped RBAC / Multi-Tenant**
   - Pembatasan izin hingga tingkat resource spesifik (user A hanya boleh mengelola website/container/database milik project tertentu).
2. **Opsi Backend Database HA (SQLite / PostgreSQL)**
   - Dukungan opsional PostgreSQL untuk deployment multi-controller High Availability.
3. **Scheduled Executive & Compliance Reports**
   - Pengiriman laporan otomatis mingguan/bulanan (CIS Benchmark, tren CPU/RAM/Disk, status backup & DR drill, ringkasan ancaman terblokir) ke Telegram, Slack, Discord, atau Email.
4. **Docker Network & Volume Manager Penuh**
   - Tambahan tab khusus di `/docker` untuk create/inspect/prune custom bridge/overlay networks dan volumes dengan visualisasi container yang terhubung.
5. **Plugin Upload Sandbox & Signed Registry**
   - Ekstraksi `.zip` server-side aman (zip-slip protection, batas ukuran) dan verifikasi checksum SHA256/signature manifest plugin.
