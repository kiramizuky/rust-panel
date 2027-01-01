# Roadmap v10 — PanelKu Ecosystem (Server + Mobile)

Dokumen ini merangkum rencana dan status pengembangan untuk **`rust-panel`** dan **`panelku-android`** pada siklus **v10 / PanelKu Mobile v1.1.0**.

---

## [x] Fase v10-1: Otomasi & Distribusi Laporan
- [x] **Penjadwalan Laporan Otomatis (`rust-panel`):** Pilihan bahasa (`EN`/`ID`) dan format (`markdown`, `html`, `json`) pada jadwal laporan berkala (`/api/soc/reports/schedule` & dispatcher `jobs.rs`).
- [x] **Laporan Gabungan Multi-Server (`panelku-android`):** Ekspor ringkasan kesehatan & keamanan seluruh armada dalam satu dokumen PDF/Excel/JSON dari tab **Fleet**.
- [x] **Riwayat Ekspor Lokal:** Daftar file laporan yang pernah diunduh dengan aksi *Share/Open* dan *Hapus* di tab **Ops**.

## [x] Fase v10-2: Mobile File Manager & Service Console
- [x] **API Config File Browser (`panelku-android`):** Jelajahi direktori server dan edit file konfigurasi via `/api/filemanager/*` (`FileBrowserDialog`).
- [x] **Pratinjau Config Diff:** Tampilan diff `+`/`-` berwarna berbasis LCS (`LineDiff.kt`) sebelum menyimpan perubahan.
- [x] **Live Log Tail:** Mode *Live Follow (3s)* untuk log `systemd` dan kontainer Docker.

## [x] Fase v10-3: Multi-Node Bulk Ops & Alert Intelligence
- [x] **Aksi Massal Armada (`panelku-android`):** *Clean RAM*, *Sync Feeds*, *KEV Scan*, dan *Auto-Heal* paralel lintas server terpilih dengan status hasil per node.
- [x] **Alert Quiet Hours & Threshold Kustom:** Ambang batas CPU/RAM dan jam hening per server di `FleetMonitorWorker` (alert offline & XDR tetap dikirim).
- [x] **Real-Time Push Bridge:** Opsi endpoint UnifiedPush / ntfy / webhook untuk alert kritis beserta tombol *Test*.

## [x] Fase v10-4: Kualitas, Performa & Kepatuhan Play Store
- [x] **Automated Play Store Release Pipeline:** Workflow GitHub Actions (`panelku-android/.github/workflows/android.yml`) mendukung `workflow_dispatch` track/version override, signed AAB, catatan rilis dwibahasa (`play_assets/whatsnew`), dan unggah otomatis ke Google Play saat secret `PLAY_SERVICE_ACCOUNT_JSON` tersedia.
- [x] **Adaptive Dual-Pane Layout Foldable & Tablet:** Layout dua panel otomatis (`isExpandedDualPane`, lebar ≥ 720dp) di `MainActivity.kt` yang menampilkan **Fleet** berdampingan dengan **Monitor / Terminal / Security / Ops**.
- [x] **Expanded Unit Tests:** Cakupan tes tambahan untuk `buildFleetReport`, sanitasi formula Excel, `computeLineDiff`, `isWithinQuietHours`, dan breakpoint dual-pane (`10` unit tests).
