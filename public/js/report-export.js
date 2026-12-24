/**
 * PanelKu Formal Report Exporter (PDF / Excel / CSV)
 * Generates executive-grade Security, Incident, and Server Health reports.
 * Strictly CSP-compliant (no inline scripts or event handlers in generated documents).
 */
(function () {
  const esc = (v) => {
    if (v === null || v === undefined) return '';
    return String(v)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  };

  const csvCell = (v) => {
    let s = v === null || v === undefined ? '' : String(v);
    // Prevent CSV formula injection in Excel/LibreOffice
    if (/^[=+\-@\t\r]/.test(s)) {
      s = "'" + s;
    }
    return `"${s.replace(/"/g, '""')}"`;
  };

  const buildDocId = () => {
    const d = new Date();
    const pad = (n) => String(n).padStart(2, '0');
    const datePart = `${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}`;
    const rand = Math.random().toString(36).substring(2, 6).toUpperCase();
    return `PK-RPT-${datePart}-${rand}`;
  };

  const formatNow = () => {
    try {
      return new Date().toLocaleString('id-ID', {
        dateStyle: 'full',
        timeStyle: 'medium',
      });
    } catch {
      return new Date().toISOString();
    }
  };

  const triggerDownload = (blob, filename) => {
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  };

  const badgeHtml = (val) => {
    const raw = String(val ?? '');
    const u = raw.trim().toUpperCase();
    let cls = 'badge-neutral';
    if (['CRITICAL', 'EMERGENCY', 'FAILED', 'ERROR', 'AUTO-BANNED', 'BLOCKED', 'DENY', 'OPEN', 'DOWN'].includes(u)) {
      cls = 'badge-danger';
    } else if (['HIGH', 'WARNING', 'WARN', 'DEGRADED', 'INVESTIGATING', 'MITIGATING'].includes(u)) {
      cls = 'badge-warning';
    } else if (['MEDIUM', 'INFO', 'MONITOR', 'LOG', 'PENDING'].includes(u)) {
      cls = 'badge-info';
    } else if (['LOW', 'OK', 'HEALTHY', 'ACTIVE', 'RUNNING', 'RESOLVED', 'CLOSED', 'PASS', 'PASSED', 'ALLOW', 'SUCCESS'].includes(u)) {
      cls = 'badge-success';
    } else {
      return esc(raw);
    }
    return `<span class="rpt-badge ${cls}">${esc(raw)}</span>`;
  };

  const normalizeSections = (cfg) => {
    if (Array.isArray(cfg.sections) && cfg.sections.length > 0) {
      return cfg.sections;
    }
    return [{
      title: cfg.title || 'Data Laporan',
      columns: cfg.columns || [],
      rows: cfg.rows || [],
    }];
  };

  const ReportExporter = {
    exportCSV(cfg) {
      const docId = cfg.docId || buildDocId();
      const generatedAt = formatNow();
      const host = cfg.meta?.host || window.location.hostname || 'localhost';
      const operator = cfg.meta?.operator || (window.LP?.state?.user?.username) || 'admin';
      const sections = normalizeSections(cfg);

      const lines = [];
      lines.push([csvCell('Dokumen'), csvCell(cfg.title || 'PanelKu Report')].join(','));
      lines.push([csvCell('Kategori'), csvCell(cfg.category || 'LAPORAN SISTEM')].join(','));
      lines.push([csvCell('No. Referensi'), csvCell(docId)].join(','));
      lines.push([csvCell('Waktu Dibuat'), csvCell(generatedAt)].join(','));
      lines.push([csvCell('Server / Host'), csvCell(host)].join(','));
      lines.push([csvCell('Operator'), csvCell(operator)].join(','));
      lines.push('');

      if (Array.isArray(cfg.summary) && cfg.summary.length > 0) {
        lines.push(csvCell('RINGKASAN EKSEKUTIF'));
        lines.push([csvCell('Metrik'), csvCell('Nilai')].join(','));
        cfg.summary.forEach((s) => {
          lines.push([csvCell(s.label), csvCell(s.value)].join(','));
        });
        lines.push('');
      }

      sections.forEach((sec) => {
        if (sec.title) lines.push(csvCell(sec.title.toUpperCase()));
        if (Array.isArray(sec.columns) && sec.columns.length > 0) {
          lines.push(sec.columns.map(csvCell).join(','));
        }
        (sec.rows || []).forEach((r) => {
          lines.push(r.map(csvCell).join(','));
        });
        lines.push('');
      });

      const bom = '\uFEFF';
      const blob = new Blob([bom + lines.join('\r\n')], { type: 'text/csv;charset=utf-8;' });
      const fname = `${cfg.filename || 'panelku-report'}-${new Date().toISOString().slice(0, 10)}.csv`;
      triggerDownload(blob, fname);
      window.LP?.toast?.(`Export CSV berhasil: ${fname}`, 'success');
    },

    exportExcel(cfg) {
      const docId = cfg.docId || buildDocId();
      const generatedAt = formatNow();
      const host = cfg.meta?.host || window.location.hostname || 'localhost';
      const operator = cfg.meta?.operator || (window.LP?.state?.user?.username) || 'admin';
      const sections = normalizeSections(cfg);

      const summaryHtml = Array.isArray(cfg.summary) && cfg.summary.length > 0
        ? `
          <table border="1" cellspacing="0" cellpadding="6" style="border-collapse:collapse; margin-bottom:16px; width:100%;">
            <tr><th colspan="2" style="background:#1e293b; color:#ffffff; text-align:left; font-size:12pt;">RINGKASAN EKSEKUTIF</th></tr>
            <tr><th style="background:#e2e8f0; text-align:left;">Indikator</th><th style="background:#e2e8f0; text-align:left;">Nilai</th></tr>
            ${cfg.summary.map((s) => `
              <tr>
                <td style="font-weight:bold; color:#1e293b;">${esc(s.label)}</td>
                <td style="color:#0f172a;">${esc(s.value)}</td>
              </tr>
            `).join('')}
          </table>
        `
        : '';

      const sectionsHtml = sections.map((sec) => {
        const cols = sec.columns || [];
        const rows = sec.rows || [];
        return `
          <table border="1" cellspacing="0" cellpadding="6" style="border-collapse:collapse; margin-bottom:18px; width:100%;">
            <tr><th colspan="${Math.max(cols.length, 1)}" style="background:#0f172a; color:#ffffff; text-align:left; font-size:11pt;">${esc(sec.title || 'Detail')}</th></tr>
            <tr>${cols.map((c) => `<th style="background:#334155; color:#ffffff; text-align:left; font-size:10pt;">${esc(c)}</th>`).join('')}</tr>
            ${rows.length === 0
              ? `<tr><td colspan="${Math.max(cols.length, 1)}" style="color:#64748b; text-align:center;">Tidak ada data</td></tr>`
              : rows.map((r, idx) => `
                <tr style="background:${idx % 2 === 0 ? '#ffffff' : '#f8fafc'};">
                  ${r.map((cell) => `<td style="font-size:10pt; vertical-align:top;">${esc(cell)}</td>`).join('')}
                </tr>
              `).join('')}
          </table>
        `;
      }).join('');

      const html = `\uFEFF<html xmlns:o="urn:schemas-microsoft-com:office:office" xmlns:x="urn:schemas-microsoft-com:office:excel" xmlns="http://www.w3.org/TR/REC-html40">
<head>
  <meta charset="utf-8" />
  <style>
    body { font-family: Calibri, Arial, sans-serif; color: #0f172a; }
    td, th { border: 1px solid #cbd5e1; mso-number-format:"\\@"; }
  </style>
</head>
<body>
  <table border="1" cellspacing="0" cellpadding="8" style="border-collapse:collapse; margin-bottom:16px; width:100%;">
    <tr>
      <td colspan="4" style="background:#0f172a; color:#ffffff; font-size:15pt; font-weight:bold;">
        PANELKU ENTERPRISE — ${esc(cfg.category || 'LAPORAN RESMI')}
      </td>
    </tr>
    <tr>
      <td colspan="4" style="background:#1e293b; color:#cbd5e1; font-size:12pt; font-weight:bold;">
        ${esc(cfg.title || 'Laporan Sistem')}
      </td>
    </tr>
    <tr>
      <td style="background:#f1f5f9; font-weight:bold;">No. Dokumen</td><td>${esc(docId)}</td>
      <td style="background:#f1f5f9; font-weight:bold;">Tanggal Cetak</td><td>${esc(generatedAt)}</td>
    </tr>
    <tr>
      <td style="background:#f1f5f9; font-weight:bold;">Server / Host</td><td>${esc(host)}</td>
      <td style="background:#f1f5f9; font-weight:bold;">Operator</td><td>${esc(operator)}</td>
    </tr>
  </table>
  ${summaryHtml}
  ${sectionsHtml}
</body>
</html>`;

      const blob = new Blob([html], { type: 'application/vnd.ms-excel;charset=utf-8;' });
      const fname = `${cfg.filename || 'panelku-report'}-${new Date().toISOString().slice(0, 10)}.xls`;
      triggerDownload(blob, fname);
      window.LP?.toast?.(`Export Excel berhasil: ${fname}`, 'success');
    },

    exportPDF(cfg) {
      const docId = cfg.docId || buildDocId();
      const generatedAt = formatNow();
      const host = cfg.meta?.host || window.location.hostname || 'localhost';
      const operator = cfg.meta?.operator || (window.LP?.state?.user?.username) || 'admin';
      const classification = cfg.classification || 'INTERNAL / CONFIDENTIAL';
      const sections = normalizeSections(cfg);

      const toneBorder = (tone) => {
        if (tone === 'danger') return '#dc2626';
        if (tone === 'warning') return '#d97706';
        if (tone === 'success') return '#059669';
        if (tone === 'info') return '#0284c7';
        return '#4f46e5';
      };

      const summaryHtml = Array.isArray(cfg.summary) && cfg.summary.length > 0
        ? `
          <div class="section-label">RINGKASAN EKSEKUTIF</div>
          <div class="kpi-grid">
            ${cfg.summary.map((s) => `
              <div class="kpi-card" style="border-top: 3px solid ${toneBorder(s.tone)};">
                <div class="kpi-label">${esc(s.label)}</div>
                <div class="kpi-value">${esc(s.value)}</div>
              </div>
            `).join('')}
          </div>
        `
        : '';

      const sectionsHtml = sections.map((sec) => {
        const cols = sec.columns || [];
        const rows = sec.rows || [];
        return `
          <div class="rpt-section">
            <div class="section-label">${esc(sec.title || 'Detail Data')}</div>
            <table class="rpt-table">
              <thead>
                <tr>${cols.map((c) => `<th>${esc(c)}</th>`).join('')}</tr>
              </thead>
              <tbody>
                ${rows.length === 0
                  ? `<tr><td colspan="${Math.max(cols.length, 1)}" class="empty-row">Tidak ada catatan pada periode ini.</td></tr>`
                  : rows.map((r) => `
                    <tr>${r.map((cell, ci) => `<td>${ci === cols.length - 1 || String(cols[ci]).toLowerCase().match(/status|severity|aksi|action|level|risiko/) ? badgeHtml(cell) : esc(cell)}</td>`).join('')}</tr>
                  `).join('')}
              </tbody>
            </table>
          </div>
        `;
      }).join('');

      const printHtml = `<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="utf-8" />
  <title>${esc(cfg.title || 'PanelKu Report')} — ${esc(docId)}</title>
  <style>
    @page { size: A4; margin: 14mm 12mm; }
    * { box-sizing: border-box; }
    body {
      font-family: 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
      color: #0f172a;
      background: #ffffff;
      margin: 0;
      padding: 20px;
      font-size: 11px;
      line-height: 1.45;
    }
    .rpt-header {
      background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%);
      color: #ffffff;
      padding: 20px 24px;
      border-radius: 10px;
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      border-bottom: 4px solid #3b82f6;
      margin-bottom: 16px;
      -webkit-print-color-adjust: exact;
      print-color-adjust: exact;
    }
    .brand-row {
      display: flex;
      align-items: center;
      gap: 10px;
      margin-bottom: 8px;
    }
    .cat-pill {
      display: inline-block;
      background: rgba(59, 130, 246, 0.25);
      border: 1px solid rgba(96, 165, 250, 0.5);
      color: #93c5fd;
      padding: 2px 10px;
      border-radius: 999px;
      font-size: 9px;
      font-weight: 700;
      letter-spacing: 0.8px;
      text-transform: uppercase;
    }
    .rpt-title {
      font-size: 19px;
      font-weight: 700;
      margin: 0 0 4px 0;
      letter-spacing: -0.2px;
    }
    .rpt-subtitle {
      font-size: 11px;
      color: #cbd5e1;
      margin: 0;
    }
    .doc-box {
      text-align: right;
      font-size: 10px;
      color: #cbd5e1;
      min-width: 190px;
    }
    .doc-id {
      font-family: Consolas, monospace;
      font-size: 11px;
      font-weight: 700;
      color: #ffffff;
      margin-bottom: 4px;
    }
    .class-badge {
      display: inline-block;
      margin-top: 6px;
      padding: 2px 8px;
      border-radius: 4px;
      background: rgba(239, 68, 68, 0.2);
      border: 1px solid rgba(248, 113, 113, 0.45);
      color: #fecaca;
      font-size: 8.5px;
      font-weight: 700;
      letter-spacing: 0.6px;
    }
    .meta-strip {
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 10px;
      background: #f8fafc;
      border: 1px solid #e2e8f0;
      border-radius: 8px;
      padding: 10px 14px;
      margin-bottom: 16px;
      -webkit-print-color-adjust: exact;
      print-color-adjust: exact;
    }
    .meta-item label {
      display: block;
      font-size: 9px;
      text-transform: uppercase;
      color: #64748b;
      font-weight: 700;
      letter-spacing: 0.5px;
    }
    .meta-item span {
      font-size: 11px;
      font-weight: 600;
      color: #0f172a;
    }
    .section-label {
      font-size: 10px;
      font-weight: 800;
      text-transform: uppercase;
      letter-spacing: 0.8px;
      color: #334155;
      border-left: 3px solid #2563eb;
      padding-left: 8px;
      margin: 14px 0 8px 0;
    }
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(120px, 1fr));
      gap: 10px;
      margin-bottom: 14px;
    }
    .kpi-card {
      background: #f8fafc;
      border: 1px solid #e2e8f0;
      border-radius: 8px;
      padding: 10px 12px;
      -webkit-print-color-adjust: exact;
      print-color-adjust: exact;
    }
    .kpi-label {
      font-size: 9.5px;
      color: #64748b;
      font-weight: 600;
      text-transform: uppercase;
    }
    .kpi-value {
      font-size: 17px;
      font-weight: 800;
      color: #0f172a;
      margin-top: 2px;
    }
    .rpt-section { page-break-inside: auto; margin-bottom: 14px; }
    .rpt-table {
      width: 100%;
      border-collapse: collapse;
      font-size: 10px;
    }
    .rpt-table thead th {
      background: #0f172a;
      color: #ffffff;
      text-align: left;
      padding: 7px 8px;
      font-weight: 700;
      font-size: 9.5px;
      text-transform: uppercase;
      letter-spacing: 0.4px;
      -webkit-print-color-adjust: exact;
      print-color-adjust: exact;
    }
    .rpt-table tbody td {
      padding: 6px 8px;
      border-bottom: 1px solid #e2e8f0;
      vertical-align: top;
      word-break: break-word;
    }
    .rpt-table tbody tr:nth-child(even) {
      background: #f8fafc;
      -webkit-print-color-adjust: exact;
      print-color-adjust: exact;
    }
    .empty-row { text-align: center; color: #64748b; padding: 14px !important; }
    .rpt-badge {
      display: inline-block;
      padding: 2px 6px;
      border-radius: 4px;
      font-size: 8.5px;
      font-weight: 700;
      text-transform: uppercase;
      -webkit-print-color-adjust: exact;
      print-color-adjust: exact;
    }
    .badge-danger { background: #fee2e2; color: #991b1b; border: 1px solid #fca5a5; }
    .badge-warning { background: #fef3c7; color: #92400e; border: 1px solid #fcd34d; }
    .badge-info { background: #dbeafe; color: #1e40af; border: 1px solid #93c5fd; }
    .badge-success { background: #d1fae5; color: #065f46; border: 1px solid #6ee7b7; }
    .badge-neutral { background: #f1f5f9; color: #334155; border: 1px solid #cbd5e1; }
    .rpt-footer {
      margin-top: 22px;
      padding-top: 10px;
      border-top: 1px solid #cbd5e1;
      display: flex;
      justify-content: space-between;
      font-size: 9px;
      color: #64748b;
    }
  </style>
</head>
<body>
  <div class="rpt-header">
    <div>
      <div class="brand-row">
        <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#60a5fa" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
          <path d="M9 12l2 2 4-4"/>
        </svg>
        <span class="cat-pill">${esc(cfg.category || 'LAPORAN RESMI')}</span>
      </div>
      <h1 class="rpt-title">${esc(cfg.title || 'Laporan PanelKu')}</h1>
      <p class="rpt-subtitle">${esc(cfg.subtitle || 'Dokumen Audit & Operasional Server')}</p>
    </div>
    <div class="doc-box">
      <div class="doc-id">${esc(docId)}</div>
      <div>${esc(generatedAt)}</div>
      <div class="class-badge">${esc(classification)}</div>
    </div>
  </div>

  <div class="meta-strip">
    <div class="meta-item"><label>Server / Hostname</label><span>${esc(host)}</span></div>
    <div class="meta-item"><label>Operator / Auditor</label><span>${esc(operator)}</span></div>
    <div class="meta-item"><label>Platform</label><span>PanelKu Security &amp; Ops</span></div>
  </div>

  ${summaryHtml}
  ${sectionsHtml}

  <div class="rpt-footer">
    <span>Dihasilkan secara otomatis oleh PanelKu Reporting Engine &bull; ${esc(docId)}</span>
    <span>Dokumen Sah Sistem &bull; ${esc(generatedAt)}</span>
  </div>
</body>
</html>`;

      const win = window.open('', '_blank', 'width=1050,height=800');
      if (!win) {
        window.LP?.toast?.('Pop-up diblokir browser. Izinkan pop-up untuk mencetak PDF.', 'warning');
        return;
      }
      win.document.open();
      win.document.write(printHtml);
      win.document.close();
      win.focus();
      setTimeout(() => {
        try { win.print(); } catch {}
      }, 350);
    },
  };

  window.LP = window.LP || {};
  window.LP.ReportExporter = ReportExporter;
})();
