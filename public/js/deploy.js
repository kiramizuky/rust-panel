/**
 * PanelKu — GitOps & Zero-Downtime Deploy Controller (/deploy)
 */
const DeployPage = (() => {
  let _sites = [];
  let _siteId = '';
  let _releases = [];
  let _envRevealed = false;
  let _envBaseline = [];
  let _envRows = [];

  async function init() {
    await LP.init();
    bindTabStyles();
    await loadWebsites();
  }

  function bindTabStyles() {
    document.querySelectorAll('#deployTabs button[data-bs-toggle="pill"]').forEach((btn) => {
      btn.addEventListener('shown.bs.tab', () => {
        document.querySelectorAll('#deployTabs button[data-bs-toggle="pill"]').forEach((b) => {
          b.classList.remove('btn-lp-primary');
          b.classList.add('btn-lp-ghost');
        });
        btn.classList.remove('btn-lp-ghost');
        btn.classList.add('btn-lp-primary');
      });
    });
  }

  async function loadWebsites() {
    const sel = document.getElementById('deploySiteSelect');
    const emptyEl = document.getElementById('deployEmptyState');
    const wsEl = document.getElementById('deployWorkspace');
    try {
      const res = await LP.get('/websites');
      _sites = LP.asArray(res?.data?.websites || res?.data);
      if (!_sites.length) {
        if (sel) sel.innerHTML = '<option value="">No websites</option>';
        emptyEl?.classList.remove('d-none');
        wsEl?.classList.add('d-none');
        return;
      }
      emptyEl?.classList.add('d-none');
      wsEl?.classList.remove('d-none');

      const params = new URLSearchParams(window.location.search);
      const preselect = params.get('site') || _siteId || _sites[0].id;
      _siteId = _sites.some((s) => s.id === preselect) ? preselect : _sites[0].id;

      if (sel) {
        sel.innerHTML = _sites
          .map((s) => `<option value="${LP.escHtml(s.id)}" ${s.id === _siteId ? 'selected' : ''}>${LP.escHtml(s.domain || s.name || s.id)}</option>`)
          .join('');
      }
      await refreshAll();
    } catch (err) {
      LP.toast('Failed to load websites: ' + (err?.message || err), 'error');
    }
  }

  async function onSiteChange(id) {
    _siteId = String(id || '');
    _envRevealed = false;
    document.getElementById('gitopsNewSecretBox')?.classList.add('d-none');
    hideEnvDiff();
    if (_siteId) await refreshAll();
  }

  async function refreshAll() {
    if (!_siteId) return;
    await Promise.allSettled([loadConfig(), loadReleases(), loadEnv(false)]);
  }

  async function loadConfig() {
    if (!_siteId) return;
    try {
      const res = await LP.get(`/websites/${encodeURIComponent(_siteId)}/gitops`);
      if (!res?.success) return;
      const d = res.data || {};
      const enabledEl = document.getElementById('gitopsEnabled');
      if (enabledEl) enabledEl.checked = !!d.enabled;
      const badge = document.getElementById('deployStatusBadge');
      if (badge) {
        badge.className = `lp-badge ${d.enabled ? 'lp-badge-success' : 'lp-badge-secondary'}`;
        badge.textContent = d.enabled ? 'GitOps Enabled' : 'Manual Mode';
      }
      document.getElementById('gitopsRepoUrl').value = d.repoUrl || '';
      document.getElementById('gitopsBranch').value = d.branch || 'main';
      document.getElementById('gitopsBuildCmd').value = d.buildCommand || '';
      document.getElementById('gitopsHealthUrl').value = d.healthUrl || '';
      document.getElementById('gitopsNotifyUrl').value = d.notifyWebhookUrl || '';

      const stratEl = document.getElementById('gitopsStrategy');
      if (stratEl) stratEl.value = d.strategy || 'rolling';
      const blueEl = document.getElementById('gitopsBluePort');
      if (blueEl) blueEl.value = d.bluePort || 3001;
      const greenEl = document.getElementById('gitopsGreenPort');
      if (greenEl) greenEl.value = d.greenPort || 3002;
      const slot = (d.activeSlot || 'blue').toUpperCase();
      const slotBadge = document.getElementById('gitopsActiveSlotBadge');
      if (slotBadge) {
        slotBadge.textContent = `Active: ${slot}`;
        slotBadge.dataset.slot = (d.activeSlot || 'blue').toLowerCase();
      }
      const slider = document.getElementById('gitopsCanarySlider');
      if (slider) slider.value = d.canaryWeight || 0;
      updateCanaryReadout();

      const whInput = document.getElementById('gitopsWebhookUrl');
      if (whInput) {
        whInput.value = `${window.location.origin}${d.webhookEndpoint || `/api/gitops/webhook/${_siteId}`}`;
      }

      const secBadge = document.getElementById('gitopsSecretState');
      if (secBadge) {
        secBadge.className = `lp-badge ${d.hasWebhookSecret ? 'lp-badge-success' : 'lp-badge-warning'}`;
        secBadge.textContent = d.hasWebhookSecret ? 'Configured (Encrypted)' : 'Not configured';
      }

      const lastEl = document.getElementById('gitopsLastDeploy');
      if (lastEl) {
        if (d.lastDeploy && d.lastDeploy.at) {
          lastEl.innerHTML = `
            <div class="d-flex justify-content-between mb-1">
              <span>Status:</span>
              <span class="lp-badge ${d.lastDeploy.status === 'success' ? 'lp-badge-success' : 'lp-badge-danger'}">${LP.escHtml(d.lastDeploy.status || 'unknown')}</span>
            </div>
            <div class="d-flex justify-content-between mb-1"><span>Branch:</span><code class="text-info">${LP.escHtml(d.lastDeploy.branch || '-')}</code></div>
            <div class="d-flex justify-content-between mb-1"><span>Commit:</span><code class="text-warning">${LP.escHtml(d.lastDeploy.commitSha || '-')}</code></div>
            <div class="d-flex justify-content-between"><span>Time:</span><span>${LP.escHtml(new Date(d.lastDeploy.at).toLocaleString())}</span></div>
          `;
        } else {
          lastEl.textContent = 'No deployment recorded yet.';
        }
      }
    } catch (err) {
      LP.toast('Failed to load GitOps config', 'error');
    }
  }

  async function saveConfig(e) {
    if (e) e.preventDefault();
    if (!_siteId) return;
    const payload = {
      enabled: !!document.getElementById('gitopsEnabled')?.checked,
      repoUrl: document.getElementById('gitopsRepoUrl')?.value.trim() || '',
      branch: document.getElementById('gitopsBranch')?.value.trim() || 'main',
      buildCommand: document.getElementById('gitopsBuildCmd')?.value || '',
      healthUrl: document.getElementById('gitopsHealthUrl')?.value.trim() || '',
      notifyWebhookUrl: document.getElementById('gitopsNotifyUrl')?.value.trim() || '',
      strategy: document.getElementById('gitopsStrategy')?.value || 'rolling',
      bluePort: parseInt(document.getElementById('gitopsBluePort')?.value || '3001', 10),
      greenPort: parseInt(document.getElementById('gitopsGreenPort')?.value || '3002', 10),
    };
    try {
      const res = await LP.post(`/websites/${encodeURIComponent(_siteId)}/gitops`, payload);
      if (res?.success) {
        LP.toast('GitOps pipeline config saved', 'success');
        await loadConfig();
      } else {
        LP.toast(res?.message || 'Failed to save config', 'error');
      }
    } catch (err) {
      LP.toast('Error saving config: ' + (err?.message || err), 'error');
    }
  }

  async function rotateSecret() {
    if (!_siteId) return;
    const ok = await LP.confirm(
      'Rotating the webhook secret will invalidate the previous secret in GitHub/GitLab/Gitea. Continue?',
      'Rotate Webhook Secret'
    );
    if (!ok) return;
    try {
      const res = await LP.post(`/websites/${encodeURIComponent(_siteId)}/gitops/secret/rotate`, {});
      if (res?.success && res.data?.webhookSecret) {
        const box = document.getElementById('gitopsNewSecretBox');
        const val = document.getElementById('gitopsNewSecretVal');
        if (val) val.value = res.data.webhookSecret;
        box?.classList.remove('d-none');
        LP.toast('New webhook secret generated — copy it now!', 'success');
        await loadConfig();
      } else {
        LP.toast(res?.message || 'Failed to rotate secret', 'error');
      }
    } catch (err) {
      LP.toast('Error rotating secret', 'error');
    }
  }

  function copyWebhookUrl() {
    const val = document.getElementById('gitopsWebhookUrl')?.value || '';
    if (!val) return;
    navigator.clipboard?.writeText(val).then(() => LP.toast('Webhook URL copied', 'success'));
  }

  function copyNewSecret() {
    const val = document.getElementById('gitopsNewSecretVal')?.value || '';
    if (!val) return;
    navigator.clipboard?.writeText(val).then(() => LP.toast('Secret copied to clipboard', 'success'));
  }

  async function runDeploy() {
    if (!_siteId) return;
    const ok = await LP.confirm('Run GitOps deployment (git pull + build + health check + nginx reload)?', 'Deploy Website');
    if (!ok) return;

    const btn = document.getElementById('btnRunDeploy');
    if (btn) {
      btn.disabled = true;
      btn.innerHTML = '<span class="spinner-border spinner-border-sm me-1"></span>Deploying...';
    }
    try {
      const res = await LP.post(`/websites/${encodeURIComponent(_siteId)}/gitops/deploy`, {});
      const relTab = document.getElementById('tab-releases-btn');
      if (relTab && window.bootstrap?.Tab) {
        window.bootstrap.Tab.getOrCreateInstance(relTab).show();
      }
      if (res?.success) {
        LP.toast(`Deployed ${res.data?.commitSha || ''} (${res.data?.durationMs || 0}ms)`, 'success');
        setLogOutput(res.data?.logOutput || 'Deploy succeeded.', `${res.data?.branch || ''} @ ${res.data?.commitSha || ''}`);
      } else {
        LP.toast(res?.message || 'Deployment failed', 'error');
        setLogOutput(res?.message || 'Deployment failed.', 'failed');
      }
      await Promise.allSettled([loadConfig(), loadReleases()]);
    } catch (err) {
      LP.toast('Deploy error: ' + (err?.message || err), 'error');
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.innerHTML = '<i class="bi bi-play-fill"></i> Deploy Now';
      }
    }
  }

  function setLogOutput(text, meta = '--') {
    const pre = document.getElementById('deployLogOutput');
    const metaEl = document.getElementById('deployLogMeta');
    if (pre) pre.textContent = text || '(empty log)';
    if (metaEl) metaEl.textContent = meta;
  }

  async function loadReleases() {
    if (!_siteId) return;
    const tbody = document.getElementById('deployReleasesBody');
    const commitsEl = document.getElementById('deployCommitsList');
    const headEl = document.getElementById('deployCurrentCommit');
    try {
      const res = await LP.get(`/websites/${encodeURIComponent(_siteId)}/gitops/releases`);
      if (!res?.success) {
        if (tbody) tbody.innerHTML = '<tr><td colspan="7" class="text-center text-danger py-3">Failed to load releases.</td></tr>';
        return;
      }
      const d = res.data || {};
      if (headEl) headEl.textContent = `HEAD: ${d.currentCommit || 'unknown'}`;
      _releases = LP.asArray(d.releases);

      if (tbody) {
        if (!_releases.length) {
          tbody.innerHTML = '<tr><td colspan="7" class="text-center text-muted py-3">No releases recorded yet.</td></tr>';
        } else {
          tbody.innerHTML = _releases.map((r, idx) => {
            const st = String(r.status || 'unknown').toLowerCase();
            const badge = st === 'success' ? 'lp-badge-success' : (st === 'rollback' ? 'lp-badge-warning' : 'lp-badge-danger');
            const sha = LP.escHtml(r.commitSha || '-');
            const canRollback = /^[0-9a-f]{7,40}$/i.test(r.commitSha || '');
            return `<tr>
              <td><code class="text-info">${sha}</code></td>
              <td>${LP.escHtml(r.branch || '-')}</td>
              <td style="font-size:12px;">${LP.escHtml(r.triggeredBy || '-')}</td>
              <td><span class="lp-badge ${badge}">${LP.escHtml(st)}</span></td>
              <td class="font-mono" style="font-size:12px;">${Number(r.durationMs || 0)} ms</td>
              <td style="font-size:12px;color:var(--text-muted);">${LP.escHtml(r.createdAt ? new Date(r.createdAt).toLocaleString() : '-')}</td>
              <td style="text-align:right;white-space:nowrap;">
                <button type="button" class="btn-lp btn-lp-ghost btn-lp-sm" data-lp-on-click="${LP.registerInlineHandler('click', function () { DeployPage.viewReleaseLog(idx); })}"><i class="bi bi-terminal"></i> Log</button>
                ${canRollback ? `<button type="button" class="btn-lp btn-lp-ghost btn-lp-sm text-warning" data-lp-on-click="${LP.registerInlineHandler('click', function () { LP.call('DeployPage.rollbackTo', LP.encJsArg(r.commitSha)); })}"><i class="bi bi-arrow-counterclockwise"></i> Rollback</button>` : ''}
              </td>
            </tr>`;
          }).join('');
        }
      }

      const commits = LP.asArray(d.recentCommits);
      if (commitsEl) {
        if (!commits.length) {
          commitsEl.innerHTML = '<div class="text-muted text-center py-3" style="font-size:12px;">No git history detected in root directory.</div>';
        } else {
          commitsEl.innerHTML = commits.map((c) => `
            <div class="d-flex align-items-center justify-content-between gap-2 p-2 mb-1 rounded" style="background:rgba(255,255,255,0.03);border:1px solid rgba(255,255,255,0.05);">
              <div style="min-width:0;flex:1;">
                <div class="text-truncate" style="font-size:12px;font-weight:500;">${LP.escHtml(c.message || '(no message)')}</div>
                <div class="text-muted font-mono" style="font-size:10.5px;">${LP.escHtml(c.shortSha || '')} · ${LP.escHtml(c.date || '')}</div>
              </div>
              <button type="button" class="btn-lp btn-lp-ghost btn-lp-sm text-warning" data-lp-on-click="${LP.registerInlineHandler('click', function () { LP.call('DeployPage.rollbackTo', LP.encJsArg(c.sha)); })}" title="Rollback to this commit"><i class="bi bi-arrow-counterclockwise"></i></button>
            </div>
          `).join('');
        }
      }
    } catch (err) {
      if (tbody) tbody.innerHTML = '<tr><td colspan="7" class="text-center text-danger py-3">Error loading releases.</td></tr>';
    }
  }

  function viewReleaseLog(idx) {
    const r = _releases[idx];
    if (!r) return;
    setLogOutput(r.logOutput || '(no log output recorded)', `${r.status} · ${r.commitSha} · ${r.durationMs || 0}ms`);
  }

  async function rollbackTo(sha) {
    if (!_siteId || !sha) return;
    const ok = await LP.confirm(`Rollback this website to commit ${sha}? This runs git checkout --force and rebuilds.`, 'Confirm Rollback');
    if (!ok) return;
    try {
      const res = await LP.post(`/websites/${encodeURIComponent(_siteId)}/gitops/rollback`, { commitSha: sha });
      if (res?.success) {
        LP.toast(`Rolled back to ${res.data?.commitSha || sha}`, 'success');
        setLogOutput(res.data?.logOutput || 'Rollback completed.', `rollback @ ${res.data?.commitSha || sha}`);
        await Promise.allSettled([loadConfig(), loadReleases()]);
      } else {
        LP.toast(res?.message || 'Rollback failed', 'error');
      }
    } catch (err) {
      LP.toast('Rollback error: ' + (err?.message || err), 'error');
    }
  }

  // ── Encrypted .env Vault ──────────────────────────────────
  async function loadEnv(revealOverride) {
    if (!_siteId) return;
    if (typeof revealOverride === 'boolean') _envRevealed = revealOverride;
    const btn = document.getElementById('btnEnvReveal');
    if (btn) {
      btn.innerHTML = _envRevealed
        ? '<i class="bi bi-eye-slash me-1"></i>Mask Values'
        : '<i class="bi bi-eye me-1"></i>Reveal Values';
    }
    try {
      const res = await LP.get(`/websites/${encodeURIComponent(_siteId)}/env?reveal=${_envRevealed ? 'true' : 'false'}`);
      if (!res?.success) {
        LP.toast(res?.message || 'Failed to load .env vault', 'error');
        return;
      }
      _envRows = LP.asArray(res.data?.entries).map((e) => ({ key: e.key || '', value: e.value || '', masked: !!e.masked }));
      _envBaseline = _envRows.map((e) => ({ key: e.key, value: e.value }));
      renderEnvTable();
    } catch (err) {
      LP.toast('Error loading .env vault', 'error');
    }
  }

  function toggleEnvReveal() {
    loadEnv(!_envRevealed);
  }

  function renderEnvTable() {
    const tbody = document.getElementById('envVarsBody');
    if (!tbody) return;
    if (!_envRows.length) {
      tbody.innerHTML = '<tr><td colspan="3" class="text-center text-muted py-3">No environment variables stored yet. Click "Add Variable" or "Import .env".</td></tr>';
      return;
    }
    tbody.innerHTML = _envRows.map((row, idx) => `
      <tr>
        <td>
          <input type="text" class="lp-input font-mono w-100 env-key-input" data-env-idx="${idx}" value="${LP.escHtml(row.key)}" placeholder="KEY_NAME" style="margin:0;height:34px;font-size:12px;">
        </td>
        <td>
          <input type="${row.masked ? 'password' : 'text'}" class="lp-input font-mono w-100 env-val-input" data-env-idx="${idx}" value="${LP.escHtml(row.value)}" placeholder="${row.masked ? 'Click Reveal Values to edit' : 'value'}" ${row.masked ? 'readonly' : ''} style="margin:0;height:34px;font-size:12px;">
        </td>
        <td style="text-align:right;">
          <button type="button" class="btn-lp btn-lp-ghost btn-lp-sm text-danger" data-lp-on-click="${LP.registerInlineHandler('click', function () { DeployPage.removeEnvRow(idx); })}"><i class="bi bi-trash"></i></button>
        </td>
      </tr>
    `).join('');

    tbody.querySelectorAll('.env-key-input').forEach((el) => {
      el.addEventListener('input', () => {
        const i = Number(el.getAttribute('data-env-idx'));
        if (_envRows[i]) _envRows[i].key = el.value;
      });
    });
    tbody.querySelectorAll('.env-val-input').forEach((el) => {
      el.addEventListener('input', () => {
        const i = Number(el.getAttribute('data-env-idx'));
        if (_envRows[i]) _envRows[i].value = el.value;
      });
    });
  }

  function addEnvRow() {
    if (!_envRevealed && _envRows.some((r) => r.masked)) {
      LP.toast('Click "Reveal Values" first before editing/saving masked variables', 'warning');
      return;
    }
    _envRows.push({ key: '', value: '', masked: false });
    renderEnvTable();
  }

  function removeEnvRow(idx) {
    _envRows.splice(idx, 1);
    renderEnvTable();
  }

  function openEnvImport() {
    if (!_envRevealed && _envRows.some((r) => r.masked)) {
      LP.toast('Click "Reveal Values" first so existing values are not lost on import', 'warning');
      return;
    }
    document.getElementById('envImportText').value = '';
    bootstrap.Modal.getOrCreateInstance(document.getElementById('envImportModal')).show();
  }

  function applyEnvImport() {
    const raw = document.getElementById('envImportText')?.value || '';
    const map = new Map(_envRows.filter((r) => r.key.trim()).map((r) => [r.key.trim(), r.value]));
    raw.split(/\r?\n/).forEach((line) => {
      const t = line.trim();
      if (!t || t.startsWith('#')) return;
      const eq = t.indexOf('=');
      if (eq <= 0) return;
      const k = t.slice(0, eq).trim();
      let v = t.slice(eq + 1).trim();
      if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) {
        v = v.slice(1, -1);
      }
      if (k) map.set(k, v);
    });
    _envRows = Array.from(map.entries()).map(([key, value]) => ({ key, value, masked: false }));
    renderEnvTable();
    bootstrap.Modal.getInstance(document.getElementById('envImportModal'))?.hide();
    LP.toast(`Imported ${_envRows.length} variable(s)`, 'success');
  }

  function exportEnv() {
    if (!_envRevealed) {
      LP.toast('Click "Reveal Values" first to export unmasked .env', 'warning');
      return;
    }
    const content = _envRows
      .filter((r) => r.key.trim())
      .map((r) => `${r.key.trim()}="${String(r.value).replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`)
      .join('\n') + '\n';
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = '.env';
    a.click();
    URL.revokeObjectURL(url);
  }

  function previewEnvDiff() {
    const box = document.getElementById('envDiffBox');
    const pre = document.getElementById('envDiffPre');
    if (!box || !pre) return;
    const oldMap = new Map(_envBaseline.map((e) => [e.key, e.value]));
    const newMap = new Map(_envRows.filter((e) => e.key.trim()).map((e) => [e.key.trim(), e.value]));
    const lines = [];
    for (const [k, v] of newMap.entries()) {
      if (!oldMap.has(k)) lines.push(`+ ${k}=${_envRevealed ? v : '••••'}`);
      else if (oldMap.get(k) !== v) lines.push(`~ ${k}: updated`);
    }
    for (const k of oldMap.keys()) {
      if (!newMap.has(k)) lines.push(`- ${k} (removed)`);
    }
    pre.textContent = lines.length ? lines.join('\n') : 'No pending changes.';
    box.classList.remove('d-none');
  }

  function hideEnvDiff() {
    document.getElementById('envDiffBox')?.classList.add('d-none');
  }

  async function saveEnv() {
    if (!_siteId) return;
    if (!_envRevealed && _envRows.some((r) => r.masked)) {
      LP.toast('Click "Reveal Values" first before saving so masked secrets are not overwritten', 'warning');
      return;
    }
    const entries = _envRows
      .filter((r) => r.key.trim())
      .map((r) => ({ key: r.key.trim(), value: r.value }));
    const syncToFile = !!document.getElementById('envSyncToFile')?.checked;
    try {
      const res = await LP.put(`/websites/${encodeURIComponent(_siteId)}/env`, { entries, syncToFile });
      if (res?.success) {
        LP.toast(
          res.data?.syncedToFile
            ? `Saved ${res.data.count} encrypted var(s) and synced .env (0600)`
            : `Saved ${res.data?.count ?? entries.length} encrypted var(s)`,
          'success'
        );
        hideEnvDiff();
        await loadEnv(_envRevealed);
      } else {
        LP.toast(res?.message || 'Failed to save .env', 'error');
      }
    } catch (err) {
      LP.toast('Error saving .env: ' + (err?.message || err), 'error');
    }
  }

  function updateCanaryReadout() {
    const slider = document.getElementById('gitopsCanarySlider');
    const readout = document.getElementById('gitopsCanaryReadout');
    if (!slider || !readout) return;
    const standby = parseInt(slider.value || '0', 10);
    readout.textContent = `${standby}% standby / ${100 - standby}% active`;
  }

  async function _switchTraffic(payload, okMsg) {
    if (!_siteId) return;
    try {
      const res = await LP.post(`/websites/${encodeURIComponent(_siteId)}/gitops/traffic`, payload);
      if (res?.success) {
        LP.toast(okMsg || res.message || 'Traffic updated', 'success');
        await loadConfig();
      } else {
        LP.toast(res?.message || 'Traffic switch failed', 'error');
      }
    } catch (err) {
      LP.toast('Traffic switch error: ' + (err?.message || err), 'error');
    }
  }

  async function applyTrafficSplit() {
    const slotBadge = document.getElementById('gitopsActiveSlotBadge');
    const activeSlot = slotBadge?.dataset.slot || 'blue';
    const canaryWeight = parseInt(document.getElementById('gitopsCanarySlider')?.value || '0', 10);
    const bluePort = parseInt(document.getElementById('gitopsBluePort')?.value || '3001', 10);
    const greenPort = parseInt(document.getElementById('gitopsGreenPort')?.value || '3002', 10);
    const verifyHealth = !!document.getElementById('gitopsVerifyHealth')?.checked;
    await _switchTraffic({ activeSlot, canaryWeight, bluePort, greenPort, verifyHealth }, `Canary split applied (${canaryWeight}% standby)`);
  }

  async function promoteStandbySlot() {
    const slotBadge = document.getElementById('gitopsActiveSlotBadge');
    const current = slotBadge?.dataset.slot || 'blue';
    const next = current === 'blue' ? 'green' : 'blue';
    const bluePort = parseInt(document.getElementById('gitopsBluePort')?.value || '3001', 10);
    const greenPort = parseInt(document.getElementById('gitopsGreenPort')?.value || '3002', 10);
    const verifyHealth = !!document.getElementById('gitopsVerifyHealth')?.checked;
    await _switchTraffic({ activeSlot: next, canaryWeight: 0, bluePort, greenPort, verifyHealth }, `Promoted ${next.toUpperCase()} slot to 100%`);
  }

  async function rollbackSlot() {
    await promoteStandbySlot();
  }

  return {
    init,
    onSiteChange,
    refreshAll,
    saveConfig,
    updateCanaryReadout,
    applyTrafficSplit,
    promoteStandbySlot,
    rollbackSlot,
    rotateSecret,
    copyWebhookUrl,
    copyNewSecret,
    runDeploy,
    loadReleases,
    viewReleaseLog,
    rollbackTo,
    loadEnv,
    toggleEnvReveal,
    addEnvRow,
    removeEnvRow,
    openEnvImport,
    applyEnvImport,
    exportEnv,
    previewEnvDiff,
    hideEnvDiff,
    saveEnv,
  };
})();

window.DeployPage = DeployPage;
document.addEventListener('DOMContentLoaded', () => DeployPage.init());
