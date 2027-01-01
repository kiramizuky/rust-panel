# PanelKu Ecosystem Roadmap (v9.0 Server & v2.0 Android)

Dokumen ini merangkum rencana pengembangan terpadu untuk **`rust-panel`** (server Linux berbasis Rust/Axum) dan **`panelku-android`** (`id.pcstudio.panelku`) agar semakin aman, cepat, real-time, dan siap skala enterprise maupun rilis publik Google Play Store.

---

## Fase 1 — QR Pairing & Instant Push Notifications (Prioritas Tinggi) — ✅ Selesai (Pairing Deep-Link & Action Buttons)
- **QR Code / Deep-Link 1-Click Onboarding** — ✅ Selesai
  - Backend (`rust-panel`): Endpoint `POST /api/auth/mobile-pairing` dan kartu **Pair PanelKu Mobile** di `/settings/profile` menghasilkan token `pk_tok_...` dan URI `panelku://pair?...`.
  - Mobile (`panelku-android`): Dukungan deep-link `panelku://pair` di `AndroidManifest.xml`, parser URI/JSON `PairingParser.kt`, dan tombol **Paste Pairing Link** di dialog **Fleet → Add Server**.
- **Notification Action Buttons** — ✅ Selesai
  - Mobile (`AlertActionReceiver` + `FleetMonitorWorker`): Tombol aksi langsung di notifikasi Android (`Open Security`, `Clean RAM`, `Open Monitor`) beserta navigasi langsung ke tab/server terkait.
  - Opsional lanjutan: Webhook dispatcher eksternal UnifiedPush/FCM & pemindai kamera QR CameraX.

## Fase 2 — Live Telemetry & Rich Mobile Terminal — ✅ Selesai (Core)
- **Live Sparkline & Area Charts** — ✅ Selesai
  - Komponen `SparklineChart` (Compose `Canvas` dengan gradient fill) di tab **Monitor** dengan buffer 30 sampel & auto-refresh tiap 6 detik saat tab aktif.
- **Rich PTY Terminal Controls** — ✅ Selesai
  - Tombol zoom font `A-` / `A+`, **Paste** langsung ke PTY, dan **Copy** output terminal di `TerminalScreen.kt`.
- **Service Log Viewer** — ✅ Selesai
  - Tombol **Logs** pada setiap item Systemd Services membuka dialog monospace dari `GET /api/system/services/{service}/logs`.

## Fase 3 — Enterprise Multi-Tenancy & Zero-Downtime Deploy — ✅ Selesai
- **Per-Tenant Resource Quotas** — ✅ Selesai
  - Endpoint `GET/POST /api/system/tenants/quotas` dan `DELETE /api/system/tenants/quotas/{user_id}` (`system.rs` & `router.rs`), tersimpan di SQLite `settings` dengan audit log.
- **Blue/Green & PR Preview Deployments** — ✅ Selesai
  - Endpoint `GET/POST /api/deploy/bluegreen/config`, `POST /api/deploy/bluegreen/switch`, dan `POST /api/deploy/bluegreen/rollback` untuk switching slot zero-downtime dan rollback instan.
- **Automated Disaster Recovery Drills** — ✅ Selesai
  - Terintegrasi ke endpoint `/api/backup/dr-drill` di server serta tombol **DR Restore Drill** pada layar **Quick Ops** aplikasi Android.

## Fase 4 — Kernel Defense, Threat Intel & Native Server i18n — ✅ Selesai
- **Kernel XDP & Fleet Gossip Status** — ✅ Selesai
  - Panel collapsible **Kernel XDP & Fleet Gossip** di `SecurityHubScreen` Android membaca `/api/gateway/xdp/status` dan `/api/fleet/gossip/status`.
- **Native Server-Side JSON Locale Bundles** — ✅ Selesai
  - File `locales/en.json` dan `locales/id.json` tersemat di `rust-panel` (`crates/panelku-ops/src/system.rs`), endpoint `GET /api/system/locale` membaca query `?lang=` atau header `Accept-Language`.
- **Bi-Directional Threat Intelligence** — ✅ Selesai
  - Terintegrasi ke endpoint `/api/gateway/feeds/sync` & AbuseIPDB di `rust-panel` serta tombol **Sync Threat Feeds (CrowdSec / AbuseIPDB)** di tab WAF `SecurityHubScreen` Android.

## Fase 5 — Android Home Widgets, Offline Cache & Play Store Automation — ✅ Selesai
- **Home-Screen Fleet Widget** — ✅ Selesai
  - `FleetWidgetProvider` + `widget_fleet.xml` + `fleet_widget_info.xml` menampilkan jumlah server, server utama, CPU/RAM (`%.2f%%`), dan alert XDR/Blocked IP dengan tap-to-open.
- **Offline Snapshot Cache** — ✅ Selesai
  - `ServerProfileStore` menyimpan snapshot terakhir per server sehingga `FleetRepository` tetap menampilkan data terakhir (`fromCache = true`) saat server sementara offline.
- **Automated Signed AAB CI/CD** — ✅ Selesai
  - Workflow `.github/workflows/android.yml` diperbarui untuk `testDebugUnitTest`, `assembleDebug`, `assembleRelease`, dan `bundleRelease` (`.aab`) dengan dukungan secrets signing Play Store.
