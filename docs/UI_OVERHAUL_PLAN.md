# Rencana Perombakan Total UI/UX PanelKu Rust (`Design System v6`)

Dokumen ini menjadi acuan perombakan menyeluruh **50 template** di `templates/` dari gaya lama (wallpaper CasaOS + kartu promo) menjadi **Enterprise Server & Cyber-Defense Control Panel** yang modern, interaktif, konsisten di 4 tema (`Dark`, `Light`, `Midnight`, `Dracula`), memenuhi standar **WCAG 2.1 AA**, dan optimal di mobile dengan **Floating Bottom Navigation Dock**.

Mengacu pada standar skill di `.skill/`:
- `ui-ux-designer` (design tokens, visual hierarchy, atomic primitives)
- `kpi-dashboard-design` (actionable telemetry, `tabular-nums`, status density)
- `frontend-developer` (clean modular CSS, zero breaking changes on JS bindings)
- `mobile-developer` (touch targets ≥ `44×44px`, safe-area insets, bottom sheet)
- `wcag-audit-patterns` (contrast ≥ 4.5:1, visible focus rings, keyboard Escape)
- `ui-visual-validator` (konsistensi lintas tema & viewport `375px` / `768px` / `1280px`)

---

## Status Pelaksanaan (7 Fase)

| Fase | Fokus & Ruang Lingkup | Modul / File Utama | Status |
| :--- | :--- | :--- | :---: |
| **Fase UI-1** | **Design System v6, App Shell & Mobile Floating Dock** | `app.css`, `layout.html`, `app.js`, `login/index.html`, `login/2fa.html` | **Selesai** |
| **Fase UI-2** | **Interactive Server Cockpit Dashboard** | `dashboard/index.html`, `public/js/dashboard.js` | **Selesai** |
| **Fase UI-3** | **Monitoring, Observability & Core Operations** (`8` modul) | `monitor`, `analytics`, `terminal`, `filemanager`, `system`, `power`, `cron`, `n8n` | Direncanakan |
| **Fase UI-4** | **Web Servers, GitOps Deploy & App Runtimes** (`9` modul) | `websites`, `caddy`, `apache`, `ssl`, `deploy`, `dns`, `cdn`, `nodejs`, `python` | Direncanakan |
| **Fase UI-5** | **Containers, Databases & Backup/DR** (`7` modul) | `docker`, `database`, `mongodb`, `redis`, `backup`, `gpu`, `iot` | Direncanakan |
| **Fase UI-6** | **Security Center, Cyber Defense & Auto-Heal** (`11` modul) | `security-center`, `waf`, `vulnerabilities`, `firewall`, `tailscale`, `cloudflare`, `autoheal`, `ai-repair`, `alerts`, `whatsapp`, `mail` | Direncanakan |
| **Fase UI-7** | **Cluster, Plugins, Updater, Settings & QA Audit** (`14` modul) | `cluster`, `plugins/*`, `updater`, `api-docs`, `settings/*` | Direncanakan |

---

## Prinsip Design System v6

1. **Elevated Surface Hierarchy (tanpa wallpaper ramai):**
   - `--pk-canvas` → `--pk-surface-1` → `--pk-surface-2` → `--pk-surface-3`
   - Border halus 1px (`--pk-border`, `--pk-border-strong`) & bayangan lembut (`--pk-shadow-sm/md/lg`).
2. **Tipografi Operasional:**
   - UI: `Inter`, data/metrik/IP/port: `JetBrains Mono` dengan `font-variant-numeric: tabular-nums`.
3. **Komponen Standar Reusable (`.pk-*`):**
   - `.pk-page-header`, `.pk-kpi-grid`, `.pk-stat-card`, `.pk-toolbar`, `.pk-empty-state`, `.pk-skeleton`.
4. **Mobile-First Floating Navigation Dock (`< 992px`):**
   - *Floating pill* di bawah layar (`env(safe-area-inset-bottom)`): **Home**, **Monitor**, **Quick `+` Sheet**, **Docker**, **Security**.
   - Auto-hide halus saat scroll ke bawah, muncul kembali saat scroll ke atas.
   - Quick Action Bottom Sheet (`2×4` grid) untuk akses 1-tap ke Terminal, File Manager, Web Servers, Databases, Command Palette (`Ctrl+K`), AI Copilot, Auto-Heal, dan Full Navigation Drawer.
5. **Zero Regression:**
   - Seluruh ID DOM, kelas `.lp-*` existing, dan binding `data-lp-*` tetap dipertahankan agar semua script JS tetap berjalan tanpa putus.

---

## Target Berikutnya — Fase UI-2 (`Dashboard Cockpit`)
- Hapus banner promo gaya CasaOS & tinggi widget kaku.
- Tambahkan **Host Command Strip** (hostname, OS, uptime, tombol cepat Terminal / RAM Cleaner / Security Scan / Backup).
- **4 KPI Telemetry Cards** interaktif (CPU, RAM + 1-klik clean, Disk per-mount, Network RX/TX).
- **Live Multi-Series Performance Chart** dengan timeframe switcher.
- **Operations & Security Bento Grid** (Services Matrix, Security Posture & Threat Pulse, Recent Audit Feed, Quick Launch Apps).
