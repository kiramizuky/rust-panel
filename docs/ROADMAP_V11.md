# Roadmap v11 — PanelKu Ecosystem (Server + Mobile)

Rencana pengembangan lanjutan untuk **`rust-panel`** dan **`panelku-android`** setelah seluruh fase v10 (v10-1 s/d v10-4) dan fitur PIN cadangan 6 digit selesai.

---

## [x] Fase v11-1 — Incident Command, Audit Forensik & Keamanan Lanjutan
- **`rust-panel`**
  - [x] **SIEM & Log Forwarder (`GET/POST /api/soc/siem/config`, `POST /api/soc/siem/test`):** Konfigurasi pengiriman event XDR/WAF/Audit dalam format `JSON`, `CEF`, atau `Syslog` ke endpoint eksternal dengan kredensial terenkripsi vault dan validasi anti-SSRF.
  - [x] **Signed Audit Export Ed25519 (`GET /api/soc/audit/signed-export`):** Ekspor 200 entri audit log terbaru lengkap dengan digest SHA-256 dan tanda tangan digital Ed25519 (*tamper-evident*).
  - [x] **Docker Container Security Audit (`GET /api/soc/containers/audit`):** Deteksi kontainer `privileged`, `network_mode: host`, mount `/var/run/docker.sock`, user `root`, dan tag `:latest`.
  - [x] **Just-In-Time (JIT) Approval Inbox (`GET/POST /api/soc/approvals`, `POST /api/soc/approvals/{id}/decision`):** Permintaan persetujuan berbatas waktu dengan auto-expiry dan pencatatan keputusan ke audit log.
- **`panelku-android`**
  - [x] **PIN Lockout & Anti-Brute-Force (`PinLockoutPolicy.kt`):** Jeda eksponensial mulai percobaan gagal ke-5 (`30d` → `60d` → `120d` → `240d` → `300d`) dan opsi *auto-wipe* vault API Key setelah 10× gagal.
  - [x] **Mobile Approval Inbox:** Daftar permintaan JIT / aksi berisiko tinggi pada tab Security → Playbooks dengan tombol *Setujui* (dilindungi Biometrik / PIN 6 digit) dan *Tolak*.

---

## [x] Fase v11-2 — Observabilitas Historis, SSL & Prediksi Kapasitas
- **`rust-panel`**
  - [x] Historical Telemetry Rollup (`GET /api/monitor/rollup?range=24h|7d|30d`) di SQLite + kalkulasi **Disk-Full ETA**.
  - [x] Synthetic Uptime & SSL Expiry Monitor (`GET /api/monitor/uptime-ssl`) untuk daftar domain `websites`.
- **`panelku-android`**
  - [x] Grafik historis `Live / 24h / 7d / 30d` pada tab Monitor + indikator *Disk-Full ETA*.
  - [x] Kartu **Watchlist SSL & Uptime** pada tab Monitor.

---

## [x] Fase v11-3 — DevOps Automation, Verifikasi Backup & Database Mobile
- **`rust-panel`**
  - [x] Automated Backup Integrity Check (`POST /api/backup/verify-all` — SHA-256 + `tar -tzf`).
  - [x] Fleet Config Drift Detection (`GET /api/system/config-drift`, `POST /api/system/config-drift/baseline`).
  - [x] Database Quick Health (`GET /api/database/quick-health` — SQLite, MySQL, PostgreSQL, Redis).
- **`panelku-android`**
  - [x] Dialog **Shell Kontainer Docker** (`execDockerContainer`) dan tombol **Verifikasi Backup (SHA-256)** di tab Ops.
  - [x] Kartu **Kesehatan DB & Drift Konfigurasi** dengan tombol **Simpan Golden Baseline**.

---

## [x] Fase v11-4 — UX Mobile Premium & Portabilitas
- **`rust-panel` & `panelku-android`**
  - [x] QR Code Pairing di `/settings/profile` (`public/js/qr-mini.js` SVG CSP-safe) dan pemindai QR di Android (`play-services-code-scanner` tanpa izin `CAMERA`).
  - [x] Encrypted Vault Export/Import (`.pkvault` — PBKDF2WithHmacSHA256 + AES-256-GCM) untuk migrasi perangkat Android.
  - [x] Android Quick Settings Tile (`QuickOpsTileService`) & tombol Refresh pada Home-Screen Widget (`FleetWidgetProvider`).
