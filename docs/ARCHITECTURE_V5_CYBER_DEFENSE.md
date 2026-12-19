# PanelKu v5 — Unified Server Panel, Zero-Trust Security Gateway & Enterprise XDR/SIEM Blueprint

Dokumen ini menyimpan rancangan arsitektur pengembangan besar-besaran **PanelKu (`rust-panel`)** dari panel server Linux menjadi **gerbang keamanan siber & platform pertahanan tingkat profesional**, terinspirasi dari prinsip inti **Wazuh, CrowdSec, Falco/Tetragon, Cloudflare Edge, Teleport, dan Velociraptor** di atas fondasi native Rust (`axum`, `tokio`, `sqlx`, `dashmap`, `sysinfo`).

---

## 1. Arsitektur Target: 3-Layer Defense + Unified Agent

```mermaid
flowchart TB
    Internet["Internet / Attacker Traffic"] --> Edge["Layer 1: Edge Security Gateway (panelku-gateway / gateway.rs)<br/>nftables + sysctl SYNPROXY + L7 Adaptive Rate-Limit + PoW Challenge + Threat Feeds + WAF"]
    Edge --> Host["Layer 2: Host Runtime & Anti-Ransomware EDR<br/>fanotify/inotify Real-Time FIM + Canary Traps + Process/Egress Guard + Ephemeral SSH CA"]
    Host --> XDR["Layer 3: Wazuh-Class XDR / SIEM & SOAR Engine (xdr.rs)<br/>Multi-Stage Decoders + Stateful Correlation + MITRE ATT&CK + Active Response Playbooks"]
    Agents["Fleet Nodes (panelku-agent v2)<br/>Outbound mTLS Streaming"] --> XDR
    XDR --> SOC["SOC Command Center (/security-center & /soc)<br/>Alerts + MITRE Heatmap + Threat Map + Incident Cases + Panic Lockdown"]
    XDR --> Intel["Threat Intel & Immutable WORM Backup<br/>Spamhaus / FireHOL / CrowdSec / AbuseIPDB + S3 Object Lock"]
```

---

## 2. Tujuh Pilar Pengembangan Besar

### Pilar 1 — Wazuh-Class Unified XDR & Stateful SIEM (`xdr.rs`)
1. **Multi-Stage Log Decoder Pipeline**: parser terstruktur untuk `sshd`, `sudo`, `nginx`/web, `auditd`/kernel, `fim`, dan `waf` dengan deduplikasi fingerprint SHA-256.
2. **Stateful Correlation Engine**: mendukung `frequency`, `timeframe`, `same_source_ip`, dan `if_matched_event_type` (contoh: *`ssh_failed` >= 3 diikuti `ssh_accepted` dari IP sama dalam 300 detik* -> alert **Critical `T1078`**).
3. **MITRE ATT&CK Mapping & Matrix**: setiap event dan alert dipetakan ke tactic & technique (`T1110.001`, `T1078`, `T1190`, `T1059.004`, `T1548`, `T1053.003`, `T1548.003`, `T1565.001`).
4. **Continuous Vulnerability Intelligence (CTI)**: sinkronisasi berkala feed CVE lokal (OSV.dev / NVD / distro security tracker) terhadap inventori paket OS dan SBOM container.
5. **Compliance & SCA**: audit profil CIS Linux L1/L2, PCI-DSS, ISO 27001, HIPAA, NIST 800-53 dengan preview diff & rollback.

### Pilar 2 — Anti-DDoS & Edge Security Gateway (`gateway.rs` + `middleware.rs`)
1. **L3/L4 Kernel-Level Anti-DDoS**:
   - Dynamic `nftables` table `inet panelku_shield` + set `blocked_v4` (`flags interval`) untuk drop IP/CIDR berbahaya langsung di kernel.
   - Kernel sysctl hardening (`/etc/sysctl.d/99-panelku-antiddos.conf`): `tcp_syncookies`, `rp_filter`, `tcp_max_syn_backlog`, `tcp_fin_timeout`, dll.
   - Evolusi lanjut: eBPF/XDP (`aya`) untuk line-rate drop di level NIC.
2. **L7 Anti-DDoS & Proof-of-Work Challenge**:
   - Adaptive sliding-window rate limiting per IP **dan** per `/24` subnet dengan auto-ban untuk pelanggar berulang (`429` threshold).
   - **Under-Attack Mode**: challenge SHA-256 Proof-of-Work (HMAC-signed challenge & cookie `pk_clearance` 30 menit) untuk menyaring botnet HTTP.
3. **Automated Threat Intelligence Blocklist**:
   - Feed terkelola (Spamhaus DROP, FireHOL Level 1, Blocklist.de SSH, feed kustom), fetch murni via Rust `reqwest` (`panelku_core::http::request_json`), dengan filter ketat anti-private/loopback IP agar server tidak pernah mengunci diri sendiri.

### Pilar 3 — Anti-Ransomware & Real-Time Host EDR (Fase V3)
1. **Real-Time Kernel FIM** (`notify`/`fanotify` menggantikan polling berkala).
2. **Ransomware Canary Traps**: file umpan tersembunyi di `/var/www`, `/home`, `/var/lib/mysql`, `/opt` dengan Kill-Switch (`SIGKILL` process tree + network quarantine + forensic bundle).
3. **Entropy & Mass-Modification Velocity Detector**: mendeteksi lonjakan Shannon Entropy (>7.5 bit/byte) + rename/write massal dalam jendela waktu singkat.
4. **Immutable WORM Backup**: `chattr +i` / Btrfs / ZFS snapshot + S3 Object Lock / append-only Restic/Borg.

### Pilar 4 — Anti-Hijacking & Zero-Trust Access (Fase V4)
1. **Session & Account Anti-Hijacking**: token binding (subnet IP + UA/TLS fingerprint), impossible travel detection, dan Step-Up Auth (WebAuthn/Passkey/TOTP) untuk aksi berisiko tinggi.
2. **Zero-Trust Ephemeral SSH CA**: sertifikat SSH berumur pendek (1–8 jam), TTY session recording penuh, monitoring `/etc/sudoers`, `/etc/passwd`, `authorized_keys`, `crontab`, `systemd`, `LD_PRELOAD`, dan `ptrace`.
3. **Reverse-Shell & C2 Egress Blocker**: deteksi koneksi keluar tak wajar dari proses web/shell + auto-kill & egress block.
4. **DNS, Domain & LAN Anti-Hijacking**: monitoring record DNS (`A/AAAA/MX/NS/CAA/SPF/DKIM/DMARC`), DNSSEC, Certificate Transparency log, dan ARP spoofing (`ip neigh`).

### Pilar 5 — Active Response, SOAR Playbooks & Deception (Fase V5)
1. **Rule-Driven Playbooks** (*Trigger -> Condition -> Automated Actions*): Ransomware Kill-Switch, Webshell Quarantine, Fleet-Wide Auto-Ban.
2. **Deception Technology**: Decoy SSH tarpit, HTTP honeypot endpoints, dan decoy DB port.
3. **Incident Case Management**: alur `New -> Triaged -> Investigating -> Contained -> Resolved` dengan ekspor JSON / PDF / STIX 2.1.

### Pilar 6 — Multi-Node Enterprise Fleet (`panelku-agent` v2 — Fase V6)
1. **Outbound-Only mTLS Streaming** agar node di belakang NAT tetap terkelola aman.
2. **Fleet-Wide Mesh Ban (<2 detik)** ke semua node cluster.
3. **Centralized Policy Push** berbasis tag (`production`, `dmz`, `database`).

### Pilar 7 — SOC Command Center, AI Co-Pilot & Enterprise Interop (Fase V5–V6)
1. **SOC Command Center UI** (`/security-center` -> `/soc`): Threat Level Indicator, Live Attack Stream, MITRE Heatmap, Panic Lockdown.
2. **AI Blue-Team Co-Pilot**: korelasi insiden & generator rule Sigma/WAF/nftables dengan redaksi PII/secret (cloud atau lokal Ollama).
3. **Interoperabilitas**: ekspor CEF, LEEF, Syslog RFC 5424, ECS, OpenTelemetry, dan opsi sink ClickHouse/OpenSearch/TimescaleDB.

---

## 3. Perbandingan vs Sistem Profesional

| Kapabilitas | Wazuh | CrowdSec | Cloudflare | Teleport | **PanelKu v5 (Target)** |
|---|:---:|:---:|:---:|:---:|:---:|
| Full Server & Web/DB/Docker Panel | — | — | — | — | **Ya (Native Rust)** |
| SIEM + Stateful Rule Correlation + MITRE | Ya | Sebagian | — | — | **Ya (V1)** |
| L3/L4/L7 Anti-DDoS + PoW + Threat Intel | — | Ya (L7/L3) | Ya | — | **Ya (V2)** |
| Real-Time `fanotify` FIM + Anti-Ransomware Canary | FIM | — | — | — | **Ya (V3)** |
| Ephemeral SSH CA + Step-Up Auth + Egress Guard | — | — | Zero Trust | Ya | **Ya (V4)** |
| SOAR Playbooks + Panic Button + Fleet Mesh Ban | Active Resp | Bouncer | — | — | **Ya (V5–V6)** |

---

## 4. Skema Database Tambahan (`migrations/002_v5_xdr_gateway.sql`)

| Tabel | Fungsi |
|---|---|
| `xdr_events` | Penyimpanan event log ter-decode, ter-deduplikasi (`fingerprint` unik), dengan label MITRE ATT&CK & level |
| `xdr_alerts` | Alert hasil korelasi stateful (`open`, `investigating`, `contained`, `resolved`, `false_positive`) beserta bukti JSON & active response |
| `gateway_threat_feeds` | Daftar feed Threat Intelligence (Spamhaus DROP, FireHOL, Blocklist.de, kustom) |
| `gateway_blocked_ips` | Daftar IP/CIDR terblokir (dari XDR, Threat Feed, auto-ban 429, atau manual) untuk sinkronisasi ke middleware & `nftables` |

---

## 5. Daftar Endpoint API V1 & V2

### V1 — Unified XDR & Stateful SIEM (`/api/xdr/*`)
- `GET /api/xdr/overview` — ringkasan metrik XDR (event, alert aktif, critical, top IP, top MITRE)
- `GET /api/xdr/events` — pencarian & filter event SIEM (`q`, `source`, `mitre`, `min_level`, `limit`)
- `POST /api/xdr/ingest` — ingest manual batch log mentah untuk decode & korelasi langsung
- `POST /api/xdr/collect` — memicu sweep log host (`auth.log`/`secure`, `nginx`, `auditd`, `fim`, `honeypot`)
- `GET /api/xdr/alerts` — daftar alert hasil korelasi stateful (`status`, `severity`, `limit`)
- `POST /api/xdr/alerts/{id}/status` — perbarui status investigasi alert
- `GET /api/xdr/rules` — daftar aturan korelasi XDR & mapping MITRE
- `GET /api/xdr/mitre` — matriks & agregasi heatmap MITRE ATT&CK

### V2 — Anti-DDoS & Edge Security Gateway (`/api/gateway/*`)
- `GET /api/gateway/status` — status `nftables`, konfigurasi aktif, jumlah IP diblokir, status feed
- `GET /api/gateway/config` — ambil konfigurasi rate-limit & Under-Attack Mode
- `POST /api/gateway/config` — simpan konfigurasi gateway (tersimpan di `settings`)
- `POST /api/gateway/kernel-harden` — terapkan sysctl anti-DDoS (`/etc/sysctl.d/99-panelku-antiddos.conf`)
- `POST /api/gateway/nftables/sync` — sinkronisasi `gateway_blocked_ips` ke `nftables` `inet panelku_shield`
- `GET /api/gateway/blocklist` — daftar IP/CIDR terblokir
- `POST /api/gateway/blocklist` — tambah IP/CIDR blokir manual (+ validasi anti-private/loopback)
- `DELETE /api/gateway/blocklist/{id}` — hapus IP/CIDR dari blocklist
- `GET /api/gateway/feeds` — daftar Threat Intel feed
- `POST /api/gateway/feeds` — tambah feed kustom (HTTPS/HTTP SSRF-safe)
- `DELETE /api/gateway/feeds/{id}` — hapus feed
- `POST /api/gateway/feeds/sync` — sinkronisasi semua feed aktif -> `gateway_blocked_ips` -> `nftables`
- `POST /api/gateway/pow/verify` — endpoint publik untuk verifikasi SHA-256 Proof-of-Work & penerbitan cookie `pk_clearance`

---

## 6. Roadmap Implementasi

| Fase | Nama & Fokus Utama | Crate / Modul Utama | Status |
|---|---|---|---|
| **V1** | Real-Time XDR Core & Stateful SIEM | `panelku-security/src/xdr.rs`, `jobs.rs` | Diimplementasikan |
| **V2** | Anti-DDoS & Edge Security Gateway | `panelku-security/src/gateway.rs`, `middleware.rs` | Diimplementasikan |
| **V3** | Anti-Ransomware & Real-Time EDR | `ransomware.rs`, `fim.rs`, `migrations/003_v5_edr_hijack.sql` | Diimplementasikan |
| **V4** | Anti-Hijacking & Zero-Trust Access | `hijack.rs`, `security-center`, `migrations/003_v5_edr_hijack.sql` | Diimplementasikan |
| **V5** | SOAR Playbooks, Deception & Full SOC | `soar.rs`, `security-center`, `migrations/004_v5_soar_fleet_interop.sql` | Diimplementasikan |
| **V6** | Enterprise Fleet (`panelku-agent` v2) & Interop | `interop.rs`, `panelku-agent/src/main.rs`, `migrations/004_v5_soar_fleet_interop.sql` | Diimplementasikan |
