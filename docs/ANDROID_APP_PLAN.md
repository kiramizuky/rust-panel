# Rencana Arsitektur — PanelKu Mobile (Android Fleet Monitor)

Dokumen ini merancang aplikasi **Android native** (**PanelKu Mobile**) untuk memantau, mengamankan, dan mengendalikan seluruh server yang menjalankan **PanelKu Rust** (`rust-panel`) menggunakan **Domain/IP + API Key** dari halaman `/settings/profile`.

---

## 1. Tujuan & Keunggulan Utama

- **Multi-Server Fleet Control:** Tambahkan banyak server cukup dengan memasukkan **Domain/IP** (HTTPS atau IP lokal) dan **API Key** (`/settings/profile` → *API Key*), termasuk opsi scan **QR Code**.
- **Monitoring Resource Real-Time:** Grafik CPU, RAM, Disk, Load Average, Uptime, Network I/O, daftar proses teratas (*kill process*), dan status service `systemd` (+ live logs).
- **Akses Terminal Interaktif:** Live PTY Terminal langsung dari HP via WebSocket dengan *macro keybar* (`Tab`, `Esc`, `Ctrl+C`, `↑/↓`, `sudo`, snippets, multi-tab).
- **Security Center Lengkap:** Pantau `/security-center` (XDR/EDR), `/waf` (Under-Attack Shield, Blocked Feed, CrowdSec), `/vulnerabilities` (CISA KEV + live OSV.dev + **1-Tap Virtual Patch WAF**), serta **Auto-Heal & AI-Ops Playbooks**.
- **Kontrol Cepat & Aman:** **Clean RAM**, **Restart Panel**, **Reboot Server**, Start/Stop Docker Container, Trigger Backup & cek Litestream HA, serta **Updater** — seluruh aksi berisiko tinggi dilindungi **BiometricPrompt** (sidik jari/wajah) + dialog konfirmasi.

---

## 2. Tech Stack & Arsitektur Proyek

| Layer | Teknologi | Alasan |
|---|---|---|
| **Bahasa & UI** | Kotlin + **Jetpack Compose (Material 3)** | Modern, ringan, mendukung Dark/Light/Dynamic Color & Compose Preview |
| **Arsitektur** | Clean Architecture (`ui` → `domain` → `data`) + MVVM + StateFlow | Mudah diuji, modular, dan tahan perubahan API |
| **DI** | Hilt (Dagger) | Standar industri Android |
| **Networking** | Retrofit 2 + OkHttp 4 + Kotlinx Serialization | Mendukung `X-API-Key` interceptor dinamis per-server, custom CA / self-signed cert pinning, timeout & retry |
| **Live Terminal** | OkHttp WebSocket + custom VT100/ANSI emulator Compose view | Koneksi langsung ke `/api/terminal/ws` (rendah latensi, tanpa WebView berat) |
| **Penyimpanan Aman** | Room (metadata server non-sensitif) + **Android Keystore (`EncryptedSharedPreferences`)** | **API Key tidak pernah disimpan dalam plaintext** |
| **Background Alert** | WorkManager (interval 15 menit) + Notification Channels | Notifikasi lokal otomatis bila server down, CPU/RAM kritis, atau ada alert XDR/KEV baru |
| **Keamanan Aplikasi** | `BiometricPrompt` + App PIN fallback + `FLAG_SECURE` opsional | Mencegah akses tanpa izin saat HP tidak terkunci |

### Struktur Direktori (`panelku-android/`)
```text
panelku-android/
├── app/src/main/java/id/panelku/mobile/
│   ├── PanelKuApp.kt
│   ├── core/
│   │   ├── network/        # DynamicServerInterceptor, TlsPinning, ApiEnvelope<T>
│   │   ├── security/       # KeystoreVault, BiometricGate
│   │   └── notifications/  # AlertWorker, NotificationChannels
│   ├── data/
│   │   ├── local/          # ServerDao, ServerEntity (tanpa API key plaintext)
│   │   ├── remote/         # PanelKuApiService (Retrofit), TerminalWsClient
│   │   └── repository/     # FleetRepo, MonitorRepo, SecurityRepo, OpsRepo
│   └── ui/
│       ├── theme/          # Material 3 Dark/Light tokens selaras Design System v6
│       ├── fleet/          # Home multi-server dashboard & Add Server (+ QR scan)
│       ├── server/         # Resource detail, processes, services, power actions
│       ├── terminal/       # Multi-tab WebSocket PTY + macro keybar
│       ├── security/       # XDR/EDR, WAF, KEV/Vulnerabilities, Auto-Heal & Playbooks
│       ├── ops/            # Docker, Websites, Backups/Litestream, Updater
│       └── settings/       # Biometric lock, polling interval, theme, export/import
```

---

## 3. Model Koneksi & Autentikasi (`Domain/IP + API Key`)

Backend `rust-panel` **sudah mendukung** header `X-API-Key` pada extractor `AuthUser` ([rbac.rs](file:///e:/Proyek/homeserver/rust-panel/crates/panelku-auth/src/rbac.rs#L153)) untuk seluruh **710+ endpoint REST**, sehingga aplikasi Android bisa langsung terhubung tanpa login username/password berulang kali:

1. **Form Tambah Server:**
   - **Label Server** (mis. `Server Produksi`, `HomeLab Ubuntu`)
   - **URL / Domain / IP** (mis. `https://back.balabkespak.id` atau `http://192.168.1.10:54321`)
   - **API Key** (copy-paste atau scan QR dari `/settings/profile` → *API Key*)
   - **Grup / Tag** (opsional: `production`, `homelab`, `staging`)
   - **Opsi TLS:** Standard HTTPS / Izinkan Self-Signed Certificate (disimpan fingerprint SHA-256 *Trust-On-First-Use* / TOFU)
2. **Uji Koneksi Otomatis Sebelum Simpan:**
   - `GET /api/health` → cek `engine == "rust-axum"`, versi panel, dan ukur latensi (`ms`)
   - `GET /api/auth/profile` (dengan `X-API-Key`) → validasi API Key & ambil daftar izin RBAC user
3. **Mendukung Scoped Token (`pk_tok_...`):**
   - Jika user hanya ingin aplikasi Android berstatus *read-only monitoring* (tanpa akses terminal/reboot), cukup masukkan token ber-scope `Bearer pk_tok_...`.

---

## 4. Endpoint Pendamping Kecil di `rust-panel` (Fase M-0)

Mayoritas API sudah tersedia di [openapi.json](file:///e:/Proyek/homeserver/rust-panel/crates/panelku-server/openapi/openapi.json) (**825 operasi**). Cukup tambahkan **4 endpoint pendamping ringan** di backend agar pengalaman Android optimal:

1. **`GET /api/mobile/overview`** (*single round-trip*, hemat baterai & kuota):
   - Mengembalikan ringkasan CPU/RAM/Disk/Load/Uptime, status service inti, jumlah alert XDR aktif, blokir WAF hari ini, temuan KEV kritis, dan status Auto-Heal dalam **1 request JSON kecil**.
2. **`POST /api/terminal/ws-ticket`** (autentikasi via `X-API-Key`, TTL 30 detik, single-use):
   - Menukar `X-API-Key` menjadi ticket sekali pakai untuk koneksi WebSocket `/api/terminal/ws?ticket=...` agar API Key tidak pernah terekspos di query string URL.
3. **`POST /api/system/memory/clean`** (`system:execute`, terintegrasi dengan `panelku-privd` bila `--privsep`):
   - Menjalankan `sync` lalu drop pagecache (`vm.drop_caches=3`) secara aman dan mengembalikan jumlah RAM yang dibebaskan (`freedBytes`).
4. **`POST /api/system/panel/restart`** & **`POST /api/system/power/reboot`** (`system:execute` + `confirm: true`):
   - Restart service `panelku-rust` (dan `panelku-privd` jika aktif) atau `systemctl reboot` secara terkontrol dan tercatat di `audit_logs`.

---

## 5. Peta Layar & Integrasi API PanelKu

| Layar / Tab Android | Fitur Utama | Endpoint Backend `rust-panel` |
|---|---|---|
| **Fleet Home** | Daftar semua server, indikator online/offline, latensi, bar CPU/RAM/Disk, badge jumlah alert keamanan, pull-to-refresh, filter tag | `GET /api/health`, `GET /api/mobile/overview` (atau `GET /api/monitor/stats`) |
| **Add / Edit Server** | Input Domain/IP, API Key, QR Scanner, Uji Koneksi, TOFU TLS Cert pinning | `GET /api/health`, `GET /api/auth/profile` |
| **Resource Monitor** | Grafik CPU/RAM/Disk/Network live, Top Processes + Kill Process, daftar systemd Services (start/stop/restart/logs) | `GET /api/monitor/stats`, `GET /api/monitor/history`, `GET /api/monitor/processes`, `POST /api/monitor/processes/{pid}/kill`, `GET/POST /api/system/services`, `GET /api/system/services/{service}/logs` |
| **Quick Power Actions** | **Clean RAM**, **Restart Panel**, **Reboot Server** (+ Biometric & confirm modal) | `POST /api/system/memory/clean`, `POST /api/system/panel/restart`, `POST /api/system/power/reboot`, `GET /api/system/privd/status` |
| **Terminal (PTY)** | Multi-tab interactive shell, keybar khusus mobile (`Tab`, `Esc`, `Ctrl+C`, `↑/↓`, `sudo`), snippets, auto-reconnect | `POST /api/terminal/ws-ticket`, `WS /api/terminal/ws` |
| **Security Hub — XDR/EDR** | Correlated alerts, detail forensik, **1-Tap Block IP** (single/multi), status anti-DDoS & MITRE summary | `GET /api/xdr/overview`, `GET /api/xdr/alerts`, `POST /api/xdr/alerts/{id}/status`, `POST /api/gateway/blocklist` |
| **Security Hub — WAF** | Toggle Under-Attack Shield, Blocked Attack Feed, CrowdSec decisions, Geo-Shield, Fleet Gossip Mesh & XDP status | `GET /api/waf/engine/status`, `POST /api/waf/engine/config`, `GET /api/waf/blocked`, `GET /api/waf/crowdsec/decisions`, `GET /api/fleet/gossip/status`, `GET /api/gateway/xdp/status` |
| **Security Hub — Vulnerabilities & KEV** | Status katalog CISA KEV, Live OSV.dev scan, temuan kritis/ransomware, **1-Tap Virtual Patch WAF** | `GET /api/vulnerabilities/kev/status`, `POST /api/vulnerabilities/kev/live-scan`, `POST /api/vulnerabilities/kev/virtual-patch`, `GET /api/waf/security/scan` |
| **Auto-Heal & AI-Ops Playbooks** | Insiden layanan, kesehatan sistem, daftar playbook (`low`/`medium`/`high`), Dry-Run, Execute, **1-Tap Rollback** | `GET /api/autoheal/status`, `POST /api/autoheal/heal`, `GET /api/ai-repair/playbooks`, `POST /api/ai-repair/playbooks/{id}/dry-run`, `POST /api/ai-repair/playbooks/{id}/execute`, `POST /api/ai-repair/playbooks/runs/{run_id}/rollback` |
| **Quick Ops (Docker / Backup / Updater)** | Start/stop/restart/logs container, status backup & Litestream HA (`<60s` RPO), cek & jalankan update panel, SLO Burn-Rate | `GET /api/docker/containers`, `POST /api/docker/containers/{id}/{action}`, `GET /api/backup/litestream/status`, `GET /api/updater/check`, `POST /api/updater/update`, `GET /api/metrics/slo` |

---

## 6. Tahapan Eksekusi (Roadmap Pengembangan Mobile)

| Fase | Fokus Utama | Deliverable & Acceptance Criteria |
|---|---|---|
| **Fase M-0** | **Backend Companion Endpoints (`rust-panel`)** | Implementasi `/api/mobile/overview`, `/api/terminal/ws-ticket`, `/api/system/memory/clean`, `/api/system/panel/restart`, `/api/system/power/reboot` + regenerate `openapi.json` (`✅ Selesai`) |
| **Fase M-1** | **Core Android Shell & Fleet Manager** | Proyek Kotlin + Compose Material 3 (`e:\Proyek\homeserver\panelku-android`), Android Keystore vault, tambah/edit/hapus server via Domain/IP + API Key (+ uji koneksi & TOFU TLS), layar **Fleet Home** multi-server (`✅ Selesai`) |
| **Fase M-2** | **Resource Monitor & Power Actions** | Telemetry CPU/RAM/Load, Top Processes (+ kill), systemd Services (+ start/stop/restart), aksi **Clean RAM**, **Restart Panel**, **Reboot Server** dengan konfirmasi `BiometricPrompt` (`✅ Selesai`) |
| **Fase M-3** | **Security Hub Lengkap** | Tab **XDR/EDR** (+ 1-tap Block IP), **WAF** (Under-Attack Shield & Blocked Feed), **Vulnerabilities/KEV** (Live OSV scan + 1-tap Virtual Patch), **AI-Ops Playbooks** (+ 1-tap Rollback) (`✅ Selesai`) |
| **Fase M-4** | **Interactive WebSocket Terminal** | Klien WebSocket PTY menggunakan `ws-ticket`, ANSI cleanup, macro keybar mobile (`Tab`, `Ctrl+C`, `Ctrl+D`, `df -h`, `free -m`, `top`) (`✅ Selesai`) |
| **Fase M-5** | **Quick Ops & Background Alerts** | Kontrol Docker container, Backup/Litestream HA, Updater, SLO Burn-Rate, **WorkManager** periodic alerts + Notification Channels (`✅ Selesai`) |
| **Fase M-6** | **Hardening & Biometric App Lock** | `BiometricGate`, `EncryptedSharedPreferences` hardware-backed Keystore, ProGuard/R8 release config (`✅ Selesai`) |

---

## 7. Standar Keamanan Aplikasi Android

- **Zero Plaintext Secrets:** Semua API Key dienkripsi dengan `EncryptedSharedPreferences` berbasis hardware-backed **Android Keystore**.
- **No Key in Query String:** Terminal WebSocket memakai `ws-ticket` berumur 30 detik sekali pakai, bukan mengirim API Key di URL.
- **Biometric Gate untuk Aksi Destruktif:** `Reboot Server`, `Restart Panel`, `Kill Process`, `Execute High-Risk Playbook`, dan `Update Panel` mewajibkan verifikasi biometrik/PIN.
- **TLS Strict by Default:** Sertifikat self-signed hanya diizinkan bila user secara eksplisit mengaktifkan *Trust-On-First-Use (TOFU)* per-server.
