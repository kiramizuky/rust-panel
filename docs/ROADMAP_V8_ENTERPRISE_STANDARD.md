# PanelKu Rust — Enterprise Architecture Roadmap (v8.0)

Dokumen ini menetapkan rencana pengembangan berstandar tinggi (*enterprise-grade*) untuk **PanelKu Rust** pasca penyelesaian **v6.0 Design System** dan **Roadmap v7.0** (Topology, Fleet Enrollment, Encrypted DR, Blue-Green/Canary GitOps, Email Deliverability, K8s/Podman/CIS).

---

## 1. Ringkasan Eksekutif & Baseline Saat Ini

| Dimensi | Baseline Saat Ini (v6.0 + v7) | Hasil Audit |
|---|---|---|
| **Workspace** | 11 Crates Rust (`Edition 2021`, `0` blok `unsafe`) | Bersih, modular |
| **Antarmuka & Plugin** | 54 template MiniJinja (43 modul) + 23 plugin manifest | **0** handler `undefined`, **0** CSP inline attributes |
| **API & Kontrak** | 849 pasangan route-method Axum, ~700 panggilan frontend | **0** route mismatch, **0** duplicate routes |
| **Hardening & WAF** | PoW Shield (manual + auto RPS), L7 Self-Defense, CIDR block, CSRF Origin Guard, nftables silent drop, Honeypot, OOMScoreAdjust | Aktif & berlapis |
| **Automasi Kontrak** | `node scripts/audit-contracts.js` | Siap dijadikan gate CI |

---

## 2. Target Non-Fungsional (*Performance & Security SLOs*)

| Metrik | Target v8.0 |
|---|---|
| **Idle RAM `panelku-server`** | `< 35 MB` RSS |
| **Latensi API p99 (tanpa subprocess)** | `< 15 ms` |
| **Privilege Footprint Web/API Process** | Berjalan non-root (`panelku`) — operasi root terisolasi via `panelku-privd` |
| **RBAC & Auth Coverage** | `100%` endpoint mutasi memverifikasi `AuthUser` + izin granular atau signature kriptografis |
| **Contract & CI Regression** | `0` error pada `audit-contracts.js`, `clippy -D warnings`, `cargo test`, `cargo-deny`, `shellcheck` |
| **Recovery Point / Time (RPO / RTO)** | RPO `< 60 detik` (Litestream SQLite), RTO `< 5 menit` |

---

## 3. Tujuh Pilar Arsitektur Standar Enterprise

### Pilar 1 — Privilege Separation Daemon (`panelku-server` Non-Root + `panelku-privd`)
- **Masalah saat ini:** proses web/API berjalan dalam konteks hak istimewa penuh (`root`) agar dapat mengelola `systemctl`, `nftables`, `nginx`, `certbot`, dan `sysctl`.
- **Desain Target:**
  - Buat crate baru `crates/panelku-privd` yang mendengarkan pada Unix Domain Socket `/run/panelku/privd.sock` (`chmod 0660 root:panelku`).
  - Protokol RPC berbasis JSON-lines bertipe ketat (*strongly-typed enum commands*, tanpa shell string bebas).
  - Jalankan `panelku-server` sebagai user non-root `panelku` dengan systemd sandbox ketat (`NoNewPrivileges=true`, `ProtectSystem=strict`, `CapabilityBoundingSet=`).
  - **Acceptance Criteria:** eksploit RCE hipotetis pada layer HTTP tidak memperoleh akses `uid=0` secara langsung.

### Pilar 2 — Full FIDO2/WebAuthn, Ed25519 Signed Artifacts & Supply Chain
- **Cakupan:**
  - Implementasi verifikasi kriptografis assertion WebAuthn penuh (`webauthn-rs`) meliputi `authenticatorData`, `clientDataJSON`, origin/RP-ID check, signature COSE, dan monotone counter replay protection.
  - Penandatanganan **Ed25519** untuk seluruh rilis binary `panelku-server`, `panelku-cli`, `panelku-agent`, dan paket plugin `.zip` (diverifikasi sebelum ekstraksi/eksekusi).
  - Integrasi `cargo-deny`, generasi **CycloneDX SBOM**, dan *SLSA provenance* pada `.github/workflows/rust.yml`.
  - **Acceptance Criteria:** login Passkey berfungsi end-to-end secara kriptografis; plugin/update tanpa signature valid ditolak otomatis.

### Pilar 3 — Kernel-Native eBPF/XDP Telemetry & Fleet Threat-Intel Mesh
- **Cakupan:**
  - Tambah mode opsional **XDP drop** berbasis eBPF (`aya`) untuk membuang flood DDoS L3/L4 di level NIC driver sebelum membebani TCP stack Linux.
  - Bangun protokol **gossip/sync threat-intel** antar-node `panelku-agent` (ditandatangani mTLS) agar IP penyerang yang diblokir di 1 node otomatis terdistribusi ke seluruh cluster dalam `< 5 detik`.
  - Sinkronisasi dua arah dengan AbuseIPDB & CrowdSec LAPI dengan rate-budgeting dan deduplikasi `/24`.
  - **Acceptance Criteria:** simulasi flood SYN/HTTP ditahan dengan CPU control-plane `< 20%` dan ban ter-propagasi lintas-node.

### Pilar 4 — Deterministic Sandboxed AI-Ops Playbooks
- **Cakupan:**
  - Pisahkan rekomendasi AI dari eksekusi langsung melalui **Playbook Schema YAML/JSON** terstruktur (`id`, `prechecks`, `dryRun`, `action`, `rollback`, `riskLevel`).
  - Tambahkan **Dry-Run Preview** & *pre-execution config snapshot* (Nginx/Caddy/Firewall/SQLite) otomatis sebelum aksi remediasi dijalankan.
  - Kebijakan **Policy Engine** berbasis tingkat risiko:
    - `low` (cache cleanup, vacuum journal, read diagnostics) → auto-execute bila mode *Autonomous* aktif.
    - `medium/high` (restart database, modifikasi firewall/SSH, rollback release) → wajib persetujuan 2FA/Telegram/Admin.
  - **Acceptance Criteria:** setiap aksi AI memiliki jejak audit deterministik, hasil dry-run, dan 1-klik rollback teruji.

### Pilar 5 — Formal OpenAPI 3.1 Contract (`utoipa`), Automated Gate & Headless E2E
- **Cakupan:**
  - Integrasikan `utoipa` / `utoipa-axum` sehingga `/api/api-docs` dihasilkan langsung dari struct Rust (*single source of truth*, zero drift).
  - Masukkan `node scripts/audit-contracts.js` ke job `security-and-lint` di `.github/workflows/rust.yml`.
  - Tambahkan suite E2E **Playwright** untuk alur kritis: Login + 2FA, RBAC denial (403), Websites CRUD, File Manager upload/rename/zip/unzip, WAF Threat Map (Dark & Light Mode), dan Backup DR Drill.
  - **Acceptance Criteria:** PR ditolak otomatis bila ada drift kontrak API, handler frontend mati, atau regresi visual/fungsional utama.

### Pilar 6 — High-Availability State, OpenTelemetry & Disaster Recovery
- **Cakupan:**
  - Integrasi replikasi SQLite berkelanjutan (**Litestream** ke S3/R2/B2) dengan dukungan mode *read-replica* opsional untuk dashboard analitik berat.
  - Instrumentasi **OpenTelemetry** (`tracing-opentelemetry`) untuk distributed tracing lintas `panelku-server` → `panelku-privd` → `panelku-agent`.
  - Tambahkan panel **SLO Burn-Rate & Alert Routing Rules** (escalating policy: Telegram → WhatsApp → Webhook/Email).
  - **Acceptance Criteria:** kehilangan disk total dapat dipulihkan ke node baru dalam `< 5 menit` dengan kehilangan data `< 60 detik`.

### Pilar 7 — Continuous CISA KEV, Live Future-CVE Intelligence (OSV.dev + Distro Advisories) & Edge Virtual Patching
- **Sumber Awal:** katalog resmi `docs/known_exploited_vulnerabilities.json` (1.882 CVE aktif dieksploitasi, 519 relevan dengan stack Linux/Server/Web/DB/Container).
- **4 Lapis Pertahanan CVE Saat Ini & Masa Depan:**
  1. **Bundled + Live-Synced CISA KEV Catalog**: seed offline dari `docs/known_exploited_vulnerabilities.json` + pembaruan atomik ke `storage/threat_intel/kev_live.json` melalui sinkronisasi terjadwal tiap 12 jam dari feed resmi CISA atau *custom mirror* (SSRF-validated).
  2. **Real-Time Future CVE Discovery (`OSV.dev` Batch API + Distro Security Advisories)**: pemindaian versi paket server kritis terinstal (`dpkg-query` / `rpm`) terhadap `https://api.osv.dev/v1/querybatch` dan metadata keamanan distro (`dnf updateinfo list cves`) untuk mendeteksi CVE baru pada hari publikasinya bahkan sebelum masuk katalog KEV, lalu dikorelasikan silang dengan KEV untuk eskalasi `CRITICAL` + penanda `RANSOMWARE`.
  3. **Custom / Zero-Day Advisory Registry**: API & UI bagi admin/SOC (termasuk server *air-gapped*) untuk mendaftarkan CVE 0-day baru secara manual lengkap dengan opsi auto-virtual-patch.
  4. **1-Click Edge WAF Virtual Patching & Proactive Alerting**: pembuatan otomatis aturan blokir L7 di `waf_rules` + signature eksploit KEV di `SecurityMiddlewareState` (`/..;/`, `%ad` PHP-CGI, Struts OGNL, `php://input`, `php://filter`, `/cgi-bin/.`) untuk menahan eksploitasi sebelum jadwal patching, disertai alert otomatis via Telegram/WhatsApp/Panel Notification.
- **Acceptance Criteria:** server mendeteksi baik CVE di katalog KEV maupun CVE baru di masa depan dari OSV.dev, dapat dimitigasi dengan 1-klik Virtual Patch WAF, dan terpantau penuh di `/vulnerabilities`.

---

## 4. Tahapan Eksekusi Terukur

| Fase | Fokus Utama | Crate / Area | Prioritas | Status |
|---|---|---|---|---|
| **Fase v8-1** | **CISA KEV + Live Future-CVE Engine** (OSV.dev batch, Custom 0-Day Registry, 1-Click WAF Virtual Patch, L7 KEV signatures, 12h scheduled sync & alert) + `scripts/audit-contracts.js` CI gate | `panelku-security`, `panelku-server`, `templates/vulnerabilities/`, `.github/` | **P0** | ✅ Selesai |
| **Fase v8-2** | **OpenAPI 3.1 Single-Source-of-Truth (`scripts/gen-openapi.js` + embedded `/api/api-docs/spec.json`), Native Interactive Explorer (`/api-docs`), CI Drift Gate (`--check`), & Playwright E2E Smoke Suite (`e2e/`)** | `panelku-server`, `scripts/`, `templates/api-docs/`, `e2e/`, `.github/` | **P0** | ✅ Selesai |
| **Fase v8-3** | **Full WebAuthn/FIDO2 (`ES256` P-256 + `Ed25519` + CBOR attestation + monotone counter replay protection), Ed25519 Signed Plugins/Releases (`panelku_core::signing` + `packaging/sign-release.sh`), `deny.toml` (`cargo-deny`) & CycloneDX SBOM** | `panelku-core`, `panelku-auth`, `panelku-plugins`, `packaging/`, `.github/` | **P0** | ✅ Selesai |
| **Fase v8-4** | **Privilege Separation Daemon (`crates/panelku-privd` JSON-lines Unix socket + typed `PrivdCommand` RPC + `GET /api/system/privd/status` + hardened non-root systemd units + `install.sh --privsep`)** | `crates/panelku-privd`, `panelku-core`, `panelku-ops`, `packaging/`, `install.sh` | **P1** | ✅ Selesai |
| **Fase v8-5** | **Deterministic AI-Ops Playbooks (6 built-in playbooks, prechecks, dry-run preview, auto config snapshots, risk-tier policy engine, 1-click rollback & `/ai-repair` UI tab)** | `panelku-plugins`, `templates/ai-repair/`, `public/js/ai-repair.js` | **P1** | ✅ Selesai |
| **Fase v8-6** | **Fleet Threat-Intel Gossip Mesh (HMAC-signed + `/24` dedup), eBPF/XDP Fast-Drop config, Litestream Continuous SQLite HA (`<60s` RPO), & OpenTelemetry + SLO Burn-Rate Observability** | `panelku-security`, `panelku-data`, `panelku-server`, `panelku-core` | **P2** | ✅ Selesai |

---

## 5. Tata Kelola Rilis & Standar Kode

- Setiap perubahan PR wajib lulus:
  1. `cargo fmt --all -- --check`
  2. `cargo clippy --workspace --all-targets -- -D warnings`
  3. `cargo test --workspace`
  4. `node scripts/audit-contracts.js`
  5. `shellcheck -S warning install.sh packaging/*.sh`
  6. `cargo audit` & `cargo deny check`
- Gunakan *semantic versioning* ketat (`MAJOR.MINOR.PATCH`), *signed git tags*, dan dokumentasikan seluruh perubahan pada `/settings/changelog` serta `panelku-landing/index.html`.
