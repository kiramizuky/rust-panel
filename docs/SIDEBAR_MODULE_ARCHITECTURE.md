# Analisis & Konsolidasi Sidebar / Modul PanelKu (`rust-panel`)

Dokumen ini memetakan seluruh **35 menu sidebar sebelumnya** menjadi **21 menu terstruktur** (20 modul utama + `API Docs`) dalam **5 grup navigasi** menggunakan arsitektur **Module Hub Switcher** — **tanpa menghapus atau merusak satu pun URL lama**.

---

## 1. Masalah Utama pada Struktur Lama (35 Menu)
1. **Terlalu banyak entri untuk domain yang sama**: Web server terpecah menjadi 4 menu (`Websites (Nginx)`, `Caddy Server`, `Apache`, `SSL Certificates`), database terpecah menjadi 3 menu (`Databases`, `MongoDB`, `Redis`), runtime terpecah menjadi 2 (`Node.js`, `Python`), dan keamanan terpecah menjadi 8 menu.
2. **Redundansi langsung**: `Themes` (`/settings/themes`) muncul di sidebar utama padahal sudah menjadi bagian dari submenu **Settings**.
3. **Navigasi kurang fokus**: `Monitoring` vs `Analytics`, `Cron Jobs` vs `n8n Automation`, `Tailscale VPN` vs `Cloudflare Tunnel`, serta `Auto-Healing` / `AI Auto-Repair` / `Alerts` berada di tempat terpisah padahal sering digunakan bersama.

---

## 2. Rekomendasi Penggabungan (8 Module Hub)

Setiap hub tetap mempertahankan URL masing-masing halaman (`/caddy`, `/mongodb`, `/waf`, dll.), namun di sidebar utama cukup diwakili **1 menu utama**, lalu pengguna berpindah antar sub-modul menggunakan **Module Hub Bar** otomatis di bagian atas konten.

| # | Menu Hub Baru | Route Default | Sub-Modul yang Digabung | Alasan |
|---|---|---|---|---|
| 1 | **Monitoring** | `/monitor` | Live Monitor (`/monitor`), Analytics (`/analytics`) | Satu alur observabilitas metrik real-time & historis. |
| 2 | **Cron & Automation** | `/cron` | Cron Jobs (`/cron`), n8n Workflows (`/n8n`) | Keduanya adalah penjadwalan & otomasi tugas server. |
| 3 | **Web Servers** | `/websites` | Nginx (`/websites`), Caddy (`/caddy`), Apache (`/apache`), SSL Certificates (`/ssl`) | Satu siklus pengelolaan web server, virtual host, & TLS. |
| 4 | **App Runtimes** | `/nodejs` | Node.js (`/nodejs`), Python (`/python`) | Manajemen versi & environment runtime aplikasi. |
| 5 | **Databases** | `/database` | SQL (`/database`), MongoDB (`/mongodb`), Redis (`/redis-manager`) | Seluruh manajemen mesin database & cache di satu tempat. |
| 6 | **Security Center** | `/security-center` | XDR/EDR v5 (`/security-center`), WAF & CrowdSec (`/waf`), Vulnerabilities (`/vulnerabilities`) | Satu konsol keamanan siber (deteksi, proteksi L7, CVE). |
| 7 | **Tunnels & VPN** | `/tailscale` | Tailscale VPN (`/tailscale`), Cloudflare Tunnel (`/cloudflare`) | Seluruh akses jaringan privat & ingress terenkripsi. |
| 8 | **Alerts & Auto-Heal** | `/autoheal` | Auto-Healing (`/autoheal`), AI Auto-Repair (`/ai-repair`), Alerts (`/alerts`) | Satu siklus deteksi gangguan, notifikasi, & perbaikan otomatis. |

### Penghapusan Redundansi
- **Themes** (`/settings/themes`) dihapus dari sidebar utama karena sudah tersedia di dalam **Settings** (`/settings/profile`).

### Kandidat Split Masa Depan (Opsional)
1. **System & Vault** (`/system`) → bila fitur Vault semakin besar, dapat dipecah menjadi `OS & Services` (`/system`) dan `Secret Vault` (`/vault`).
2. **Security Center v5** (`/security-center`) → saat ini sudah memiliki 8 tab; bila nanti dikembangkan dengan log volume tinggi & SOC map interaktif, dapat dipecah menjadi `SOC & XDR` (`/security-center`) dan `Edge Anti-DDoS Gateway` (`/gateway`).

---

## 3. Struktur Sidebar Baru (5 Grup, 21 Menu)

1. **Overview (2)**: `Dashboard` (`/dashboard`), `Monitoring` (`/monitor`)
2. **Core Operations (4)**: `Terminal` (`/terminal`), `File Manager` (`/filemanager`), `System & Vault` (`/system`), `Cron & Automation` (`/cron`)
3. **Web, Apps & Data (6)**: `Web Servers` (`/websites`), `Docker` (`/docker`), `App Runtimes` (`/nodejs`), `DNS Manager` (`/dns`), `Databases` (`/database`), `Backups` (`/backup`)
4. **Security & Network (4)**: `Security Center` (`/security-center`), `Firewall` (`/firewall`), `Tunnels & VPN` (`/tailscale`), `Alerts & Auto-Heal` (`/autoheal`)
5. **Platform & Settings (5)**: `Cluster & Fleet` (`/cluster`), `Plugins` (`/plugins`), `Updater` (`/updater`), `Settings` (`/settings/profile`), `API Docs` (`/api-docs`)

*(Plugin dinamis yang terinstal tetap muncul di bagian **Installed Plugins** bila tersedia.)*

---

## 4. Implementasi Teknis
- **[layout.html](file:///e:/Proyek/homeserver/rust-panel/templates/layout.html)**: merapikan sidebar desktop (`#lpDesktopSidebar`) & mobile (`#mobileSidebar`) ke 5 grup di atas dengan warna tema standar, serta menambahkan placeholder `#lpModuleHubBar` tepat di atas `{% block body %}`.
- **[app.js](file:///e:/Proyek/homeserver/rust-panel/public/js/app.js)**: menambahkan definisi `MODULE_HUBS`, fungsi `renderModuleHubBar()`, dan peningkatan `highlightActiveNav()` agar menu induk di sidebar ikut aktif saat membuka sub-route hub maupun `/settings/*`.
