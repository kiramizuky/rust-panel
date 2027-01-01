# Roadmap v10 — PanelKu Ecosystem (Server + Mobile)

Dokumen ini merangkum rencana pengembangan lanjutan untuk **`rust-panel`** dan **`panelku-android`** setelah rilis produksi **PanelKu Mobile v1.0.0** (dengan Dual Speedometers, Changelog & GitHub, Light/Dark Switch, dan Laporan Bilingual PDF/Excel/JSON).

---

## Fase v10-1: Otomasi & Distribusi Laporan Eksekutif
- **Penjadwalan Laporan Otomatis (`rust-panel`):** Pilihan bahasa (`EN`/`ID`) dan format lampiran (`PDF`/`HTML`, `Excel`, `JSON`) pada jadwal laporan berkala (`/api/soc/reports/schedule`) untuk Telegram, Discord, Email, dan WhatsApp.
- **Laporan Gabungan Multi-Server (`panelku-android`):** Ekspor ringkasan kesehatan & keamanan seluruh armada dalam satu dokumen PDF/Excel/JSON dari tab **Fleet**.
- **Riwayat Ekspor Lokal:** Daftar file laporan yang pernah diunduh di `Downloads/PanelKu` dengan aksi *Buka*, *Bagikan*, dan *Hapus*.

## Fase v10-2: Mobile File Manager & Service Console
- **SFTP / API File Browser (`panelku-android`):** Jelajahi direktori server, lihat/edit file konfigurasi kecil (`.env`, `nginx.conf`), dan cek ukuran disk per folder dengan perlindungan anti-path-traversal.
- **Log Stream Real-Time:** Mode *follow* (live tail) untuk log `systemd`, Docker container, dan Nginx/Caddy langsung di aplikasi mobile.
- **Quick Config Diff:** Pratinjau perubahan sebelum reload Nginx/Caddy atau eksekusi Playbook AI-Ops.

## Fase v10-3: Multi-Node Bulk Ops & Alert Intelligence
- **Aksi Massal Armada (`panelku-android` & `rust-panel`):** Jalankan *Clean RAM*, *Sync Threat Feeds*, *KEV Live Scan*, atau *Panel Update* ke beberapa server terpilih secara paralel dengan status progres per-node.
- **Alert Quiet Hours & Threshold Kustom:** Pengaturan ambang batas CPU/RAM/Disk dan jam hening (*quiet hours*) per server di `FleetMonitorWorker` agar notifikasi tidak mengganggu di luar jam kerja (kecuali alert keamanan kritis).
- **FCM / UnifiedPush Optional Bridge:** Opsi notifikasi push real-time tanpa polling berkala bagi server dengan HTTPS publik.

## Fase v10-4: Kualitas, Performa & Kepatuhan Play Store
- **Automated Play Store Release Pipeline:** Integrasi GitHub Actions (`panelku-android/.github/workflows/android.yml`) untuk *version bump*, signed AAB, unggah ke *Internal Testing Track*, dan sinkronisasi catatan rilis otomatis.
- **Aksesibilitas & Adaptive Layout Foldable:** Layout *dual-pane* asli (`ListDetailPaneScaffold` / `WindowSizeClass`) di tablet & perangkat lipat unfolded sehingga **Fleet** dan **Monitor/Security** benar-benar tampil berdampingan secara interaktif.
- **Expanded Unit & UI Instrumentation Tests:** Cakupan tes untuk `ReportGenerator`, `ThemeMode`, `BiometricGate`, dan navigasi Compose.
