/**
 * PanelKu Declarative Plugin UI SDK v1.0
 * Renders safe Design System v6 components from a JSON uiManifest.
 */
(function () {
  function esc(v) {
    if (window.LP && typeof window.LP.escHtml === 'function') return window.LP.escHtml(v);
    return String(v ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function render(container, manifest, onAction) {
    if (!container || !manifest || typeof manifest !== 'object') return false;
    const parts = [];

    if (manifest.title || manifest.subtitle) {
      parts.push(`<div class="mb-3">
        ${manifest.title ? `<h5 class="fw-bold m-0" style="color:var(--text-primary);font-size:15px;">${esc(manifest.title)}</h5>` : ''}
        ${manifest.subtitle ? `<div style="font-size:12px;color:var(--text-muted);">${esc(manifest.subtitle)}</div>` : ''}
      </div>`);
    }

    if (Array.isArray(manifest.alerts)) {
      manifest.alerts.forEach(a => {
        const level = ['info', 'success', 'warning', 'danger'].includes(a.level) ? a.level : 'info';
        parts.push(`<div class="alert alert-${level} py-2 px-3 mb-2" style="font-size:12.5px;">${esc(a.message || '')}</div>`);
      });
    }

    if (Array.isArray(manifest.kpis) && manifest.kpis.length) {
      parts.push(`<div class="pk-kpi-grid mb-3">${manifest.kpis.map(k => `
        <div class="pk-stat-card">
          <span class="pk-stat-label">${esc(k.label || '')}</span>
          <div class="pk-stat-value">${esc(k.value ?? '--')}</div>
          ${k.sub ? `<div style="font-size:11px;color:var(--text-muted);">${esc(k.sub)}</div>` : ''}
        </div>
      `).join('')}</div>`);
    }

    if (Array.isArray(manifest.actions) && manifest.actions.length) {
      parts.push(`<div class="d-flex gap-2 flex-wrap mb-3">${manifest.actions.map((act, idx) => {
        const variant = act.variant === 'primary' ? 'btn-lp-primary' : (act.variant === 'danger' ? 'btn-lp-danger' : 'btn-lp-ghost');
        const icon = act.icon ? `<i class="bi ${esc(act.icon)} me-1"></i>` : '';
        return `<button type="button" class="btn-lp ${variant} btn-lp-sm pk-sdk-action" data-sdk-idx="${idx}">${icon}${esc(act.label || act.action || 'Run')}</button>`;
      }).join('')}</div>`);
    }

    if (Array.isArray(manifest.sections)) {
      manifest.sections.forEach(sec => {
        const head = sec.title ? `<h6 class="fw-bold mb-2" style="font-size:13px;color:var(--text-primary);">${esc(sec.title)}</h6>` : '';
        if (sec.type === 'kv' && sec.items && typeof sec.items === 'object') {
          const rows = Object.entries(sec.items).map(([k, v]) => `
            <tr>
              <td style="width:36%;color:var(--text-muted);font-size:12px;">${esc(k)}</td>
              <td class="font-mono" style="font-size:12px;color:var(--text-primary);">${esc(v)}</td>
            </tr>`).join('');
          parts.push(`<div class="mb-3">${head}<div class="table-responsive"><table class="lp-table"><tbody>${rows}</tbody></table></div></div>`);
        } else if (sec.type === 'table' && Array.isArray(sec.headers) && Array.isArray(sec.rows)) {
          const th = sec.headers.map(h => `<th>${esc(h)}</th>`).join('');
          const tr = sec.rows.map(r => `<tr>${(Array.isArray(r) ? r : []).map(c => `<td>${esc(c)}</td>`).join('')}</tr>`).join('');
          parts.push(`<div class="mb-3">${head}<div class="table-responsive"><table class="lp-table"><thead><tr>${th}</tr></thead><tbody>${tr}</tbody></table></div></div>`);
        } else if (sec.type === 'code') {
          parts.push(`<div class="mb-3">${head}<pre style="background:var(--pk-surface-2);border:1px solid var(--pk-border);border-radius:8px;padding:12px;font-size:11.5px;max-height:280px;overflow:auto;color:var(--text-primary);">${esc(sec.content || '')}</pre></div>`);
        }
      });
    }

    container.innerHTML = parts.join('');
    if (typeof onAction === 'function' && Array.isArray(manifest.actions)) {
      container.querySelectorAll('.pk-sdk-action').forEach(btn => {
        btn.addEventListener('click', () => {
          const idx = parseInt(btn.getAttribute('data-sdk-idx'), 10);
          const act = manifest.actions[idx];
          if (act && act.action) onAction(act.action, act.payload || {});
        });
      });
    }
    return true;
  }

  window.PanelKuPluginUI = { VERSION: '1.0', render };
})();
