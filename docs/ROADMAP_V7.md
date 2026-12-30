# Roadmap Pengembangan PanelKu Rust v7

Dokumen ini merangkum rencana pengembangan lanjutan setelah rilis publik **v6.0.0** (Design System v6, RBAC end-to-end, XDR/EDR + HTTP Tarpit + AbuseIPDB, dan installer publik `dl.panelku.fun/install.sh`).

## Status Pelaksanaan (7 Fase)

| Fase | Fokus & Ruang Lingkup | Status |
| :--- | :--- | :---: |
| **Fase v7-1** | High-Contrast WCAG AAA Theme, Lightweight i18n (`ID`/`EN`), Keyboard-First Chords (`g <key>`), & Dashboard Layout Presets (`Default`/`DevOps`/`SecOps`/`DBA`) | **Selesai** |
| **Fase v7-2** | Interactive Infrastructure Topology Map (`/topology`) & Declarative Plugin UI Contract | **Selesai** |
| **Fase v7-3** | Active-Active Multi-Node Fleet Mesh (mTLS Token Enrollment & Parallel Batch Ops) | **Selesai** |
| **Fase v7-4** | Automated Offsite S3/R2/B2 Encrypted Snapshots & Restore Drill | **Selesai** |
| **Fase v7-5** | Zero-Downtime Blue-Green / Canary GitOps Deploys | **Selesai** |
| **Fase v7-6** | Full Email Deliverability Stack (SPF/DKIM/DMARC/PTR Wizard) & Enterprise OIDC/Passkey Policy | **Selesai** |
| **Fase v7-7** | Kubernetes/K3s & Podman Native Support + CIS Linux Compliance Benchmarks | **Selesai** |

---

## Status Akhir

Seluruh **7 fase (`v7-1` s.d. `v7-7`)** pada **Roadmap v7** telah **Selesai** diimplementasikan.

---

## Bagian 1 — Pengembangan Tampilan, Tata Letak Modul & Plugins (UI/UX v7)

1. **Standardized Module Shell (`<pk-page>`)**
   - Menyatukan seluruh 50+ halaman ke satu kerangka baku: *Header + KPI Strip + Filter Toolbar + Data Surface (Table/Grid) + Empty State & Skeleton Loading*.
   - Menurunkan duplikasi CSS inline antar modul agar pemeliharaan tema Dark, Light, Midnight, dan Dracula cukup dari satu sumber token.
2. **Declarative Plugin UI SDK**
   - Menyediakan skema manifest JSON/YAML untuk plugin sehingga plugin baru otomatis mendapat halaman pengaturan, KPI card, log viewer, dan integrasi menu RBAC tanpa menulis HTML/JS mentah.
   - Isolasi sandbox iframe / CSP ketat untuk plugin pihak ketiga.
3. **Interactive Infrastructure Topology Graph**
   - Visualisasi graf interaktif berbasis SVG/Canvas yang menghubungkan Domain → Cloudflare/Edge → Reverse Proxy (Nginx/Caddy/Apache) → Container/Runtime → Database → Tunnel/VPN lengkap dengan indikator latensi & status.
4. **Customizable Drag-and-Drop Dashboard Grid**
   - Memungkinkan admin menyusun ulang, menyembunyikan, dan menyimpan layout widget di `/dashboard` per user/role (mis. profil *DevOps*, *SecOps*, *DBA*).
5. **Keyboard-First Operations**
   - Memperluas Command Palette (`Ctrl+K`) dengan aksi kontekstual langsung (restart container, block IP, trigger backup, switch theme) dan shortcut navigasi `g d`, `g s`, `g t`, `g f`.
6. **High-Contrast WCAG AAA & Localization (i18n)**
   - Menambahkan opsi tema *High-Contrast* (WCAG AAA) serta dukungan multi-bahasa penuh (**Bahasa Indonesia** / **English**) lewat file dictionary ringan.

---

## Bagian 2 — Pengembangan Fungsi Panel Server (Platform v7)

1. **Active-Active Multi-Node Fleet Mesh (mTLS)**
   - Pendaftaran node otomatis dengan token sekali pakai, sinkronisasi kebijakan firewall/blocklist real-time, dan eksekusi perintah batch paralel ke seluruh cluster dengan status per-node.
2. **Kubernetes / K3s & Podman Native Support**
   - Pengelolaan Pod, Deployment, Ingress, ConfigMap, dan Secret untuk cluster K3s/Kubernetes, plus dukungan runtime rootless **Podman** sebagai alternatif Docker.
3. **Zero-Downtime Blue-Green & Canary GitOps**
   - Pipeline deploy otomatis dari webhook GitHub/GitLab dengan health-check otomatis, traffic switching via Nginx/Caddy, dan rollback 1-klik ke rilis sebelumnya.
4. **Automated S3 / R2 / B2 Encrypted Snapshots & Restore Drill**
   - Jadwal backup terenkripsi (AES-256 / age) ke object storage eksternal lengkap dengan verifikasi integritas periodik dan simulasi *restore drill* otomatis ke database sandbox.
5. **Full Email Server Stack**
   - Manajemen terintegrasi Postfix + Dovecot + Rspamd dengan wizard otomatis untuk SPF, DKIM, DMARC, dan PTR/rDNS check.
6. **Enterprise Identity (OIDC / SAML SSO + Passkey Policy)**
   - Kebijakan login berbasis organisasi: wajib 2FA/Passkey per role, integrasi Authentik/Keycloak/Google Workspace, dan batas masa aktif API token ter-scope.
7. **eBPF / XDP Kernel Telemetry & CIS Compliance Benchmarks**
   - Pemantauan paket/koneksi tingkat kernel ber-overhead rendah untuk deteksi DDoS & eksfiltrasi real-time, serta skor kepatuhan otomatis **CIS Linux Benchmark** dengan remediasi bertahap.
