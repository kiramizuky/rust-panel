/**
 * PanelKu — Unified Bidirectional Multi-Language Engine (English ↔ Bahasa Indonesia)
 * CSP-safe, lossless DOM translator with regex patterns & MutationObserver support.
 */
(function () {
  'use strict';

  const EN_TO_ID = {
    // ── Sidebar & Navigation Groups ─────────────────────────
    'Overview': 'Ringkasan',
    'Core Operations': 'Operasi Inti',
    'Web, Apps & Data': 'Web, Aplikasi & Data',
    'Security & Network': 'Keamanan & Jaringan',
    'Platform & Settings': 'Platform & Pengaturan',
    'Navigation': 'Navigasi',
    'Quick Actions': 'Aksi Cepat',
    'All Menus': 'Semua Menu',
    'Panel': 'Panel',
    'Home': 'Beranda',
    'Files': 'File',
    'Web': 'Web',
    'DB': 'Basis Data',
    'Security': 'Keamanan',
    'Copilot': 'Copilot',
    'Monitor': 'Pantau',

    // ── Sidebar Links & Module Names ────────────────────────
    'Dashboard': 'Dasbor',
    'Monitoring': 'Pemantauan',
    'Terminal': 'Terminal',
    'File Manager': 'Manajer File',
    'System & Vault': 'Sistem & Vault',
    'Cron & Automation': 'Cron & Otomasi',
    'Web Servers': 'Web Server',
    'Websites': 'Situs Web',
    'Docker': 'Docker',
    'App Runtimes': 'Runtime Aplikasi',
    'DNS Manager': 'Manajer DNS',
    'Databases': 'Basis Data',
    'Backups': 'Cadangan',
    'Security Center': 'Pusat Keamanan',
    'Firewall': 'Firewall',
    'Tunnels & VPN': 'Tunnel & VPN',
    'Alerts & Auto-Heal': 'Alert & Auto-Heal',
    'Cluster & Fleet': 'Cluster & Fleet',
    'Plugins': 'Plugin',
    'Updater': 'Pembaruan',
    'Settings': 'Pengaturan',
    'API Docs': 'Dokumentasi API',
    'Update Available!': 'Pembaruan Tersedia!',
    'Analytics': 'Analitik',
    'Vulnerabilities': 'Kerentanan',
    'AI Repair': 'Perbaikan AI',
    'Audit Logs': 'Log Audit',
    'Audit Trail': 'Jejak Audit',
    'Roles & Permissions': 'Peran & Izin',
    'Users': 'Pengguna',
    'Profile': 'Profil',
    'Changelog': 'Catatan Perubahan',
    'Changelogs': 'Catatan Perubahan',
    'Deploy': 'Deploy',
    'SSL Certificates': 'Sertifikat SSL',
    'Mail Server': 'Server Email',
    'Topology': 'Topologi',
    'Power': 'Daya',

    // ── Top Navbar & Drawers ────────────────────────────────
    'Quick jump to module...': 'Lompat cepat ke modul...',
    'Quick Jump (Ctrl+K)': 'Lompat Cepat (Ctrl+K)',
    'Toggle Sidebar': 'Buka/Tutup Sidebar',
    'Toggle Dark/Light Mode': 'Ganti Mode Gelap/Terang',
    'Switch Language (EN/ID)': 'Ganti Bahasa (EN/ID)',
    'Open Menu': 'Buka Menu',
    'Open Quick Actions': 'Buka Aksi Cepat',
    'Background Tasks': 'Tugas Latar Belakang',
    'Background Tasks & Queue': 'Tugas Latar Belakang & Antrean',
    'Workers & BullMQ Queue': 'Worker & Antrean Tugas',
    'Panel Update Available!': 'Pembaruan Panel Tersedia!',
    'Logout': 'Keluar',
    'Sign Out': 'Keluar',
    'Ask about Linux, server configuration, or troubleshooting...': 'Tanyakan tentang Linux, konfigurasi server, atau pemecahan masalah...',
    'Send': 'Kirim',
    'Run': 'Jalankan',
    'Filter modules...': 'Filter modul...',

    // ── Login Page ──────────────────────────────────────────
    'Welcome Back': 'Selamat Datang Kembali',
    'Sign in to your Panelku': 'Masuk ke PanelKu Anda',
    'System Operational': 'Sistem Beroperasi Normal',
    'The Next-Gen Linux Server Control Panel': 'Panel Kontrol Server Linux Generasi Berikutnya',
    'Websites & SSL': 'Situs Web & SSL',
    'Databases & Backups': 'Basis Data & Cadangan',
    'App Engine & Docker': 'App Engine & Docker',
    'Security & WAF': 'Keamanan & WAF',
    'Username': 'Nama Pengguna',
    'Password': 'Kata Sandi',
    'New Password': 'Kata Sandi Baru',
    'Remember me': 'Ingat saya',
    'Sign In': 'Masuk',
    'Login': 'Masuk',
    'Forgot Password?': 'Lupa Kata Sandi?',
    'Forgot Password / Reset Instructions': 'Lupa Kata Sandi / Petunjuk Reset',
    'Close': 'Tutup',
    'Verification Code': 'Kode Verifikasi',
    'Two-Factor Authentication': 'Autentikasi Dua Faktor',
    'Authentication': 'Autentikasi',
    'Min 6 characters': 'Minimal 6 karakter',

    // ── Common Actions & Buttons ────────────────────────────
    'Save': 'Simpan',
    'Save Changes': 'Simpan Perubahan',
    'Save Settings': 'Simpan Pengaturan',
    'Save Config': 'Simpan Konfigurasi',
    'Cancel': 'Batal',
    'Delete': 'Hapus',
    'Remove': 'Hapus',
    'Edit': 'Ubah',
    'Add': 'Tambah',
    '+ Add': '+ Tambah',
    'Add New': 'Tambah Baru',
    'Create': 'Buat',
    'Refresh': 'Muat Ulang',
    'Reload': 'Muat Ulang',
    'Search': 'Cari',
    'Search...': 'Cari...',
    'Filter': 'Filter',
    'Reset': 'Reset',
    'Apply': 'Terapkan',
    'Confirm': 'Konfirmasi',
    'Proceed': 'Lanjutkan',
    'Submit': 'Kirim',
    'Back': 'Kembali',
    'Next': 'Berikutnya',
    'Previous': 'Sebelumnya',
    'Restart': 'Mulai Ulang',
    'Restart Panel': 'Mulai Ulang Panel',
    'Reboot': 'Reboot',
    'Reboot Server': 'Reboot Server',
    'Start': 'Mulai',
    'Stop': 'Hentikan',
    'Kill': 'Hentikan Paksa',
    'Enable': 'Aktifkan',
    'Disable': 'Nonaktifkan',
    'Install': 'Pasang',
    'Uninstall': 'Hapus Instalasi',
    'Update': 'Perbarui',
    'Check for Updates': 'Periksa Pembaruan',
    'Update Now': 'Perbarui Sekarang',
    'Backup': 'Cadangkan',
    'Backup Now': 'Cadangkan Sekarang',
    'Restore': 'Pulihkan',
    'Rollback': 'Kembalikan',
    'Scan': 'Pindai',
    'Scan Now': 'Pindai Sekarang',
    'Run Scan': 'Jalankan Pemindaian',
    'Block': 'Blokir',
    'Block IP': 'Blokir IP',
    'Unblock': 'Buka Blokir',
    'Resolve': 'Selesaikan',
    'Dismiss': 'Abaikan',
    'Export': 'Ekspor',
    'Import': 'Impor',
    'Download': 'Unduh',
    'Upload': 'Unggah',
    'Copy': 'Salin',
    'Copied': 'Tersalin',
    'View': 'Lihat',
    'View Logs': 'Lihat Log',
    'Details': 'Detail',
    'Manage': 'Kelola',
    'Configure': 'Konfigurasi',
    'Test': 'Uji',
    'Test Connection': 'Uji Koneksi',
    'Connect': 'Hubungkan',
    'Disconnect': 'Putuskan',
    'Clear': 'Bersihkan',
    'Clean RAM': 'Bersihkan RAM',
    'Execute': 'Eksekusi',
    'Run Now': 'Jalankan Sekarang',
    'New Folder': 'Folder Baru',
    'New File': 'File Baru',
    'Rename': 'Ganti Nama',
    'Move': 'Pindahkan',
    'Compress': 'Kompres',
    'Extract': 'Ekstrak',
    'Open': 'Buka',
    'Browse': 'Telusuri',
    'Inspect': 'Inspeksi',
    'Select All': 'Pilih Semua',
    'Mark All Read': 'Tandai Semua Dibaca',
    'Generate': 'Buat Otomatis',
    'Verify': 'Verifikasi',
    'Sync': 'Sinkronisasi',
    'Deploy Now': 'Deploy Sekarang',

    // ── Common Statuses, Headers & Audit-Discovered Labels ──
    'Status': 'Status',
    'Actions': 'Aksi',
    'Action': 'Aksi',
    'Name': 'Nama',
    'Type': 'Tipe',
    'Description': 'Deskripsi',
    'Description (Optional)': 'Deskripsi (Opsional)',
    'Created': 'Dibuat',
    'Created At': 'Dibuat Pada',
    'Updated': 'Diperbarui',
    'Updated At': 'Diperbarui Pada',
    'Size': 'Ukuran',
    'Owner': 'Pemilik',
    'Permissions': 'Izin',
    'Access': 'Akses',
    'Port': 'Port',
    'Ports': 'Port',
    'Host': 'Host',
    'Hostname': 'Nama Host',
    'Domain': 'Domain',
    'Domain Name': 'Nama Domain',
    'Domains': 'Domain',
    'IP Address': 'Alamat IP',
    'Source IP': 'IP Sumber',
    'Attacker IP': 'IP Penyerang',
    'Custom IP / CIDR': 'IP Kustom / CIDR',
    'Target': 'Target',
    'Source': 'Sumber',
    'Value': 'Nilai',
    'Key': 'Kunci',
    'Reason': 'Alasan',
    'User': 'Pengguna',
    'Email': 'Email',
    'Email Address': 'Alamat Email',
    'Branch': 'Cabang',
    'Command': 'Perintah',
    'Content': 'Konten',
    'Channel': 'Saluran',
    'Driver': 'Driver',
    'Duration': 'Durasi',
    'Time': 'Waktu',
    'Events': 'Peristiwa',
    'Options': 'Opsi',
    'Version': 'Versi',
    'Uptime': 'Waktu Aktif',
    'Memory': 'Memori',
    'Storage': 'Penyimpanan',
    'Disk': 'Disk',
    'Network': 'Jaringan',
    'Load Average': 'Rata-rata Beban',
    'Active': 'Aktif',
    'Inactive': 'Tidak Aktif',
    'Enabled': 'Aktif',
    'Disabled': 'Nonaktif',
    'Running': 'Berjalan',
    'Stopped': 'Berhenti',
    'Online': 'Online',
    'Offline': 'Offline',
    'Disconnected': 'Terputus',
    'Idle': 'Siaga',
    'Healthy': 'Sehat',
    'Detected': 'Terdeteksi',
    'Warning': 'Peringatan',
    'Critical': 'Kritis',
    'High': 'Tinggi',
    'Medium': 'Sedang',
    'Low': 'Rendah',
    'Error': 'Kesalahan',
    'Success': 'Berhasil',
    'Failed': 'Gagal',
    'Pending': 'Menunggu',
    'Checking...': 'Memeriksa...',
    'Completed': 'Selesai',
    'Not configured': 'Belum dikonfigurasi',
    'Always': 'Selalu',
    'Open Alerts': 'Alert Terbuka',
    'Blocked IPs': 'IP Terblokir',
    'Severity': 'Tingkat Keparahan',
    'Category': 'Kategori',
    'Rule': 'Aturan',
    'Rules': 'Aturan',
    'Logs': 'Log',
    'All Logs': 'Semua Log',
    'All Status': 'Semua Status',
    'History': 'Riwayat',
    'General': 'Umum',
    'Advanced': 'Lanjutan',
    'All': 'Semua',
    'ALL': 'SEMUA',
    'None': 'Tidak Ada',
    'Loading...': 'Memuat...',
    'Loading logs...': 'Memuat log...',
    'Loading websites...': 'Memuat situs web...',
    'No data': 'Tidak ada data',
    'No data available': 'Tidak ada data tersedia',
    'No records found': 'Tidak ada data ditemukan',
    'Total': 'Total',
    'Used': 'Terpakai',
    'Free': 'Tersedia',
    'Available': 'Tersedia',
    'Language': 'Bahasa',
    'Theme': 'Tema',
    'Dark Mode': 'Mode Gelap',
    'Light Mode': 'Mode Terang',
    'Yes': 'Ya',
    'No': 'Tidak',

    // ── Module-Specific Labels ──────────────────────────────
    'System Information': 'Informasi Sistem',
    'System Services': 'Layanan Sistem',
    'Top Processes': 'Proses Teratas',
    'Resource Usage': 'Penggunaan Sumber Daya',
    'Server Health': 'Kesehatan Server',
    'Active Services': 'Layanan Aktif',
    'Recent Activity': 'Aktivitas Terbaru',
    'Recent Logs': 'Log Terbaru',
    'Quick Stats': 'Statistik Cepat',
    'Containers': 'Kontainer',
    'Images': 'Image',
    'Volumes': 'Volume',
    'Networks': 'Jaringan',
    'App Store': 'Toko Aplikasi',
    'App Name': 'Nama Aplikasi',
    'Package Name': 'Nama Paket',
    'Compose Stacks': 'Stack Compose',
    'Add Site': 'Tambah Situs',
    'Add Website': 'Tambah Situs Web',
    'Document Root': 'Root Dokumen',
    'Proxy Target Port': 'Port Target Proxy',
    'Reverse Proxy': 'Reverse Proxy',
    'Static HTML': 'HTML Statis',
    'Issue SSL': 'Terbitkan SSL',
    'Renew SSL': 'Perbarui SSL',
    'Auto-Renew': 'Perpanjang Otomatis',
    'Database': 'Basis Data',
    'Database Name': 'Nama Basis Data',
    'Database Explorer': 'Penjelajah Basis Data',
    'Create Database': 'Buat Basis Data',
    'Create User': 'Buat Pengguna',
    'Create Backup': 'Buat Cadangan',
    'Auto-Backup': 'Cadangan Otomatis',
    'Cron Jobs': 'Tugas Cron',
    'Cron Expression': 'Ekspresi Cron',
    'Add Cron Job': 'Tambah Tugas Cron',
    'Firewall Rules': 'Aturan Firewall',
    'Add Rule': 'Tambah Aturan',
    'Open Ports': 'Port Terbuka',
    'Blocked Requests': 'Permintaan Terblokir',
    'Under-Attack Shield': 'Perisai Under-Attack',
    'Threat Map': 'Peta Ancaman',
    'Security Posture': 'Postur Keamanan',
    'Live Scan': 'Pemindaian Langsung',
    'Virtual Patch': 'Patch Virtual',
    'Playbooks': 'Playbook',
    'Execute Playbook': 'Jalankan Playbook',
    'Incidents': 'Insiden',
    'Alerts': 'Peringatan',
    'Auto-Heal': 'Auto-Heal',
    'API Keys': 'Kunci API',
    'API Key': 'Kunci API',
    'AI Provider': 'Penyedia AI',
    'Webhook URL': 'URL Webhook',
    'Enable Auto Deploy via Webhook': 'Aktifkan Deploy Otomatis via Webhook',
    'Add Node': 'Tambah Node',
    'Cluster Nodes': 'Node Cluster',
    'Recycle Bin': 'Tempat Sampah',
    'Trash': 'Sampah',
    'Edit File': 'Ubah File',
    'Save File': 'Simpan File',
    'Path': 'Lokasi',
    'Left File Path': 'Lokasi File Kiri',
    'Environment Variables': 'Variabel Lingkungan',
    'Current Version': 'Versi Saat Ini',
    'Latest Version': 'Versi Terbaru',
    'Update History': 'Riwayat Pembaruan',
    'Notifications': 'Notifikasi',
    'Settings & Profile': 'Pengaturan & Profil',
    'Change Password': 'Ubah Kata Sandi',
    'Add Role': 'Tambah Peran',
    'Add User': 'Tambah Pengguna',
    'Computed SHA-256': 'SHA-256 Terhitung',
    'Auto (2s)': 'Otomatis (2dtk)',
    'Pair PanelKu Mobile (Android)': 'Pasangkan PanelKu Mobile (Android)',
    'Generate Pairing Link': 'Buat Tautan Pairing',
    'Generate Key': 'Buat Kunci',
    'API Credentials': 'Kredensial API',
    'WebPush Notifications': 'Notifikasi WebPush',
    'Enable Push Alerts': 'Aktifkan Alert Push',
    'Tenant Quotas': 'Kuota Tenant',
    'Blue/Green Deploy': 'Deploy Blue/Green',
    'DR Drill': 'Uji Pemulihan DR',
    'Threat Intelligence': 'Intelijen Ancaman',
    'Sync Threat Feeds': 'Sinkronisasi Feed Ancaman',
    'Panel Changelog': 'Catatan Perubahan Panel',
    'Release details & features history': 'Detail rilis & riwayat fitur',
    'Version Changelog': 'Catatan Perubahan Versi',
    'Latest Release': 'Rilis Terbaru',
    'View on GitHub': 'Lihat di GitHub',
    'GitHub Repository': 'Repositori GitHub',
    'GitHub Releases': 'Rilis GitHub',
    'Releases': 'Rilis',
    'Report Issue': 'Laporkan Masalah',
    'Account': 'Akun',
    'My Profile': 'Profil Saya',
    'Access & Identity': 'Akses & Identitas',
    'Roles & RBAC': 'Peran & RBAC',
    'Password Policy': 'Kebijakan Kata Sandi',
    'Appearance & System': 'Tampilan & Sistem',
    'Themes': 'Tema',
    'Audit Log': 'Log Audit',
  };

  // Explicit Indonesian-authored phrases -> English
  const EXPLICIT_ID_TO_EN = {
    'Waktu Eksekusi (Jam:Menit)': 'Execution Time (Hour:Minute)',
    '1 = Tiap Bulan, 2 = 2 Bulan Sekali': '1 = Monthly, 2 = Every 2 Months',
    '⚡ RAM Tertinggi': '⚡ Top RAM',
    '🔥 CPU Tertinggi': '🔥 Top CPU',
    '💾 Cek Disk': '💾 Check Disk',
    '🌐 Cek Port': '🌐 Check Ports',
    '🐳 Cek Docker': '🐳 Check Docker',
    'Kirim': 'Send',
    'Tutup': 'Close',
    'Batal': 'Cancel',
    'Simpan': 'Save',
    'Hapus': 'Delete',
    'Ubah': 'Edit',
    'Semua': 'All',
    'Muat Ulang': 'Refresh',
    'Berhasil': 'Success',
    'Gagal': 'Failed',
  };

  const ID_TO_EN = Object.assign({}, EXPLICIT_ID_TO_EN);
  Object.entries(EN_TO_ID).forEach(([en, id]) => {
    if (!ID_TO_EN[id]) ID_TO_EN[id] = en;
  });

  // Dynamic regex patterns (both directions)
  const EN_TO_ID_PATTERNS = [
    [/^Last (\d+) hours?$/i, '$1 jam terakhir'],
    [/^Last (\d+) days?$/i, '$1 hari terakhir'],
    [/^Last (\d+) lines?$/i, '$1 baris terakhir'],
    [/^(\d+) lines?$/i, '$1 baris'],
    [/^Loading (.+)\.\.\.$/i, 'Memuat $1...'],
    [/^Filter lines \((.+)\)\.\.\.$/i, 'Filter baris ($1)...'],
  ];

  const ID_TO_EN_PATTERNS = [
    [/^(\d+) jam terakhir$/i, 'Last $1 hours'],
    [/^(\d+) hari terakhir$/i, 'Last $1 days'],
    [/^(\d+) baris terakhir$/i, 'Last $1 lines'],
    [/^(\d+) baris$/i, '$1 lines'],
    [/^Memuat (.+)\.\.\.$/i, 'Loading $1...'],
    [/^Filter baris \((.+)\)\.\.\.$/i, 'Filter lines ($1)...'],
  ];

  // Path-keyed sidebar dictionary (compatible with legacy LP.I18N)
  const PATH_DICT = {
    en: {
      '/dashboard': 'Dashboard',
      '/monitor': 'Monitoring',
      '/terminal': 'Terminal',
      '/filemanager': 'File Manager',
      '/system': 'System & Vault',
      '/cron': 'Cron & Automation',
      '/websites': 'Web Servers',
      '/docker': 'Docker',
      '/nodejs': 'App Runtimes',
      '/dns': 'DNS Manager',
      '/database': 'Databases',
      '/backup': 'Backups',
      '/security-center': 'Security Center',
      '/firewall': 'Firewall',
      '/tailscale': 'Tunnels & VPN',
      '/autoheal': 'Alerts & Auto-Heal',
      '/cluster': 'Cluster & Fleet',
      '/plugins': 'Plugins',
      '/updater': 'Updater',
      '/settings/profile': 'Settings',
      '/api-docs': 'API Docs',
    },
    id: {
      '/dashboard': 'Dasbor',
      '/monitor': 'Pemantauan',
      '/terminal': 'Terminal',
      '/filemanager': 'Manajer File',
      '/system': 'Sistem & Vault',
      '/cron': 'Cron & Otomasi',
      '/websites': 'Web Server',
      '/docker': 'Docker',
      '/nodejs': 'Runtime App',
      '/dns': 'Manajer DNS',
      '/database': 'Basis Data',
      '/backup': 'Cadangan',
      '/security-center': 'Pusat Keamanan',
      '/firewall': 'Firewall',
      '/tailscale': 'Tunnel & VPN',
      '/autoheal': 'Alert & Auto-Heal',
      '/cluster': 'Cluster & Fleet',
      '/plugins': 'Plugin',
      '/updater': 'Pembaruan',
      '/settings/profile': 'Pengaturan',
      '/api-docs': 'Dok. API',
    },
  };

  const SKIP_TAGS = new Set(['SCRIPT', 'STYLE', 'CODE', 'PRE', 'TEXTAREA', 'SVG', 'PATH', 'NOSCRIPT']);
  const origTextMap = new WeakMap();
  const origAttrMap = new WeakMap();
  let observer = null;
  let debounceTimer = null;

  function shouldSkipElement(el) {
    if (!el || el.nodeType !== 1) return true;
    if (SKIP_TAGS.has(el.tagName)) return true;
    if (el.id === 'terminal' || el.classList?.contains('xterm') || el.closest?.('.xterm, #terminal, code, pre, [data-no-i18n]')) {
      return true;
    }
    return false;
  }

  function getLocale() {
    try {
      return localStorage.getItem('lp_locale') === 'id' ? 'id' : 'en';
    } catch {
      return 'en';
    }
  }

  function translateString(raw, locale) {
    if (!raw || typeof raw !== 'string') return raw;
    const trimmed = raw.trim();
    if (!trimmed) return raw;
    if (locale === 'id') {
      if (EN_TO_ID[trimmed]) return raw.replace(trimmed, EN_TO_ID[trimmed]);
      for (const [re, rep] of EN_TO_ID_PATTERNS) {
        if (re.test(trimmed)) return raw.replace(trimmed, trimmed.replace(re, rep));
      }
      return raw;
    }
    // Locale 'en': translate Indonesian-authored strings back to English
    if (ID_TO_EN[trimmed]) return raw.replace(trimmed, ID_TO_EN[trimmed]);
    for (const [re, rep] of ID_TO_EN_PATTERNS) {
      if (re.test(trimmed)) return raw.replace(trimmed, trimmed.replace(re, rep));
    }
    return raw;
  }

  function getAttrStore(el) {
    let store = origAttrMap.get(el);
    if (!store) {
      store = {};
      origAttrMap.set(el, store);
    }
    return store;
  }

  function applyAttrTranslation(el, attr, locale) {
    const val = el.getAttribute(attr);
    if (!val) return;
    const store = getAttrStore(el);
    if (store[attr] === undefined) store[attr] = val;
    const base = store[attr];
    const next = translateString(base, locale);
    if (el.getAttribute(attr) !== next) {
      el.setAttribute(attr, next);
    }
  }

  function translateTree(root, locale) {
    if (!root) return;
    const pathDict = PATH_DICT[locale] || PATH_DICT.en;
    const scope = root.nodeType === 1 ? root : document;

    // 1. Sidebar links (desktop & mobile)
    scope.querySelectorAll?.('#lpDesktopSidebar a.lp-side-link, #mobileSidebar a.lp-nav-link').forEach((a) => {
      const href = a.getAttribute('href');
      if (!href || !pathDict[href]) return;
      const labelEl = a.querySelector('.lp-side-label');
      if (labelEl && labelEl.textContent !== pathDict[href]) {
        labelEl.textContent = pathDict[href];
      }
    });

    // 2. Explicit data-i18n attributes
    scope.querySelectorAll?.('[data-i18n]').forEach((el) => {
      const key = el.getAttribute('data-i18n');
      const translated = translateKey(key, locale);
      if (translated && translated !== key) el.textContent = translated;
    });
    scope.querySelectorAll?.('[data-i18n-placeholder]').forEach((el) => {
      const key = el.getAttribute('data-i18n-placeholder');
      const translated = translateKey(key, locale);
      if (translated && translated !== key) el.setAttribute('placeholder', translated);
    });
    scope.querySelectorAll?.('[data-i18n-title]').forEach((el) => {
      const key = el.getAttribute('data-i18n-title');
      const translated = translateKey(key, locale);
      if (translated && translated !== key) el.setAttribute('title', translated);
    });

    // 3. Text nodes (lossless bidirectional via WeakMap)
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, {
      acceptNode(node) {
        const parent = node.parentElement;
        if (!parent || shouldSkipElement(parent)) return NodeFilter.FILTER_REJECT;
        if (!node.nodeValue || !node.nodeValue.trim()) return NodeFilter.FILTER_REJECT;
        return NodeFilter.FILTER_ACCEPT;
      },
    });
    let node;
    while ((node = walker.nextNode())) {
      if (!origTextMap.has(node)) {
        origTextMap.set(node, node.nodeValue);
      }
      const orig = origTextMap.get(node);
      const next = translateString(orig, locale);
      if (node.nodeValue !== next) {
        node.nodeValue = next;
      }
    }

    // 4. Placeholder, title, and Bootstrap tooltip attributes
    scope.querySelectorAll?.('[placeholder]').forEach((el) => {
      if (!shouldSkipElement(el)) applyAttrTranslation(el, 'placeholder', locale);
    });
    scope.querySelectorAll?.('[title]').forEach((el) => {
      if (!shouldSkipElement(el)) applyAttrTranslation(el, 'title', locale);
    });
    scope.querySelectorAll?.('[data-bs-original-title]').forEach((el) => {
      if (!shouldSkipElement(el)) applyAttrTranslation(el, 'data-bs-original-title', locale);
    });
  }

  function translateKey(key, localeOrParams, maybeParams) {
    let locale = getLocale();
    let params = {};
    if (typeof localeOrParams === 'string') {
      if (localeOrParams === 'en' || localeOrParams === 'id') {
        locale = localeOrParams;
        if (maybeParams && typeof maybeParams === 'object') params = maybeParams;
      } else {
        const fromDict = PATH_DICT[locale]?.[key] || (locale === 'id' ? EN_TO_ID[key] : ID_TO_EN[key]);
        return fromDict || localeOrParams || key;
      }
    } else if (localeOrParams && typeof localeOrParams === 'object') {
      params = localeOrParams;
    }

    const serverMsgs = window.LP?._i18n?.messages;
    if (serverMsgs && typeof key === 'string' && key.includes('.')) {
      const val = key.split('.').reduce((acc, part) => (acc && acc[part] !== undefined ? acc[part] : undefined), serverMsgs);
      if (typeof val === 'string') {
        return val.replace(/\{\{(\w+)\}\}/g, (_, tok) => (params[tok] !== undefined ? String(params[tok]) : `{{${tok}}}`));
      }
    }

    const dictVal = PATH_DICT[locale]?.[key] || (locale === 'id' ? EN_TO_ID[key] : ID_TO_EN[key]) || key;
    if (typeof dictVal === 'string') {
      return dictVal.replace(/\{\{(\w+)\}\}/g, (_, tok) => (params[tok] !== undefined ? String(params[tok]) : `{{${tok}}}`));
    }
    return key;
  }

  function updateBadges(locale) {
    const label = locale === 'id' ? 'ID' : 'EN';
    document.querySelectorAll('#lpLangBadge, .lp-lang-badge').forEach((el) => {
      el.textContent = label;
    });
    const btn = document.getElementById('langToggleBtn');
    if (btn) {
      btn.setAttribute('title', locale === 'id' ? 'Ganti Bahasa (ID/EN)' : 'Switch Language (EN/ID)');
    }
  }

  function startObserver() {
    if (observer || typeof MutationObserver === 'undefined' || !document.body) return;
    observer = new MutationObserver((mutations) => {
      let hasAdded = false;
      for (const m of mutations) {
        if (m.addedNodes && m.addedNodes.length > 0) {
          hasAdded = true;
          break;
        }
      }
      if (!hasAdded) return;
      clearTimeout(debounceTimer);
      debounceTimer = setTimeout(() => {
        translateTree(document.body, getLocale());
      }, 120);
    });
    observer.observe(document.body, { childList: true, subtree: true });
  }

  function applyLocale(localeInput) {
    const locale = localeInput === 'id' ? 'id' : 'en';
    document.documentElement.setAttribute('lang', locale);
    updateBadges(locale);
    if (document.body) {
      translateTree(document.body, locale);
      startObserver();
    }
  }

  function setLocale(lang) {
    const locale = lang === 'id' ? 'id' : 'en';
    try {
      localStorage.setItem('lp_locale', locale);
    } catch {}
    applyLocale(locale);
    if (window.LP?.toast) {
      window.LP.toast(locale === 'id' ? 'Bahasa diubah ke Bahasa Indonesia' : 'Language switched to English', 'success');
    }
  }

  function toggleLocale() {
    setLocale(getLocale() === 'id' ? 'en' : 'id');
  }

  const API = {
    dict: EN_TO_ID,
    reverseDict: ID_TO_EN,
    paths: PATH_DICT,
    getLocale,
    setLocale,
    toggleLocale,
    applyLocale,
    t: translateKey,
  };

  window.LP_I18N = API;

  if (window.LP) {
    window.LP.I18N = PATH_DICT;
    window.LP.I18N_DICT = EN_TO_ID;
    window.LP.getLocale = getLocale;
    window.LP.setLocale = setLocale;
    window.LP.toggleLocale = toggleLocale;
    window.LP.applyLocale = applyLocale;
    window.LP.t = translateKey;
    window.LP.initLocale = () => applyLocale(getLocale());
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => applyLocale(getLocale()));
  } else {
    applyLocale(getLocale());
  }
})();
