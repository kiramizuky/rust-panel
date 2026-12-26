/**
 * Panelku — autoheal.js
 * Auto-Healing Dashboard & Multi-Module Diagnostics Frontend
 */

const AutoHealPage = {
  async init() {
    await LP.init();
    if (!LP.state.accessToken) return;
    this.refresh();
  },

  async refresh() {
    await Promise.all([
      this.loadStatus(),
      this.loadModulesDiagnosis(),
      this.loadConfig(),
      this.loadIncidents(),
    ]);
  },

  // ── Tab Switching ────────────────────────────────────

  switchTab(tabId) {
    document.querySelectorAll('.ah-tab').forEach(t => t.classList.remove('active'));
    document.querySelectorAll('.ah-tab-content').forEach(t => t.classList.remove('active'));
    const tabBtn = document.querySelector(`.ah-tab[data-tab="${tabId}"]`);
    if (tabBtn) tabBtn.classList.add('active');
    const tabContent = document.getElementById(`tab-${tabId}`);
    if (tabContent) tabContent.classList.add('active');

    if (tabId === 'modules') this.loadModulesDiagnosis();
    if (tabId === 'services') this.loadServiceManager();
    if (tabId === 'incidents') this.loadIncidents();
    if (tabId === 'aiops') {
      this.runIntegrityCheck(false);
      this.loadAiDecisions();
    }
  },

  // ══════════════════════════════════════════════════════
  //  MULTI-MODULE DIAGNOSIS (AutoHeal 2.0)
  // ══════════════════════════════════════════════════════

  async loadModulesDiagnosis() {
    const grid = document.getElementById('ahModulesGrid');
    if (!grid) return;

    try {
      const res = await LP.post('/autoheal/diagnose-all');
      if (!res?.success) throw new Error(res?.message);

      const modules = res.data?.diagnosis || {};
      const moduleKeys = Object.keys(modules);

      if (moduleKeys.length === 0) {
        grid.innerHTML = '<div class="col-12 text-center py-4 text-muted">No module providers registered</div>';
        return;
      }

      const icons = {
        web: 'bi-globe text-primary',
        database: 'bi-database text-warning',
        container: 'bi-box-seam text-info',
        storage: 'bi-hdd-network text-success',
        security: 'bi-shield-check text-danger',
        runtime: 'bi-gear-wide-connected text-purple',
      };

      grid.innerHTML = moduleKeys.map(key => {
        const mod = modules[key];
        const icon = icons[key] || 'bi-cpu text-info';
        const items = mod.items || [];
        const hasCritical = items.some(i => i.status === 'critical');
        const hasWarning = items.some(i => i.status === 'warning');
        const statusBadge = !mod.enabled
          ? '<span class="badge bg-secondary">Disabled</span>'
          : hasCritical
          ? '<span class="badge bg-danger">Issues Detected</span>'
          : hasWarning
          ? '<span class="badge bg-warning text-dark">Warning</span>'
          : '<span class="badge bg-success">Healthy</span>';

        return `
          <div class="col-12 col-md-6 col-lg-4">
            <div class="ah-module-card">
              <div>
                <div class="d-flex justify-content-between align-items-start mb-2">
                  <div class="d-flex align-items-center gap-2">
                    <i class="bi ${icon}" style="font-size:20px;"></i>
                    <strong style="font-size:14px;color:var(--text-primary);">${LP.escHtml(mod.name || key)}</strong>
                  </div>
                  <div>${statusBadge}</div>
                </div>

                <div class="py-2" style="font-size:12px;display:flex;flex-direction:column;gap:6px;">
                  ${items.map(i => {
                    const stColor = i.status === 'healthy' ? '#10b981' : i.status === 'warning' ? '#f59e0b' : i.status === 'critical' ? '#ef4444' : '#6b7280';
                    return `
                      <div class="p-2 rounded" style="background:rgba(255,255,255,0.03);border-left:2px solid ${stColor};">
                        <div class="d-flex justify-content-between">
                          <span style="font-weight:600;color:var(--text-primary);">${LP.escHtml(i.name)}</span>
                          <span style="font-size:10px;text-transform:uppercase;color:${stColor};">${LP.escHtml(i.status)}</span>
                        </div>
                        <div style="font-size:11px;color:var(--text-muted);margin-top:2px;">${LP.escHtml(i.message || '')}</div>
                      </div>
                    `;
                  }).join('')}
                </div>
              </div>

              <div class="pt-3 mt-2 border-top" style="border-color:var(--glass-border) !important;display:flex;justify-content:space-between;align-items:center;">
                <span style="font-size:11px;color:var(--text-muted);">${items.length} items verified</span>
                <button class="btn-lp btn-lp-ghost btn-lp-sm text-info" data-lp-on-click="${LP.registerInlineHandler('click', function (_event) { LP.call('AutoHealPage.healModule', (LP.encJsArg(key)))
    })}">
                  <i class="bi bi-arrow-repeat me-1"></i> Heal Module
                </button>
              </div>
            </div>
          </div>
        `;
      }).join('');
    } catch (err) {
      grid.innerHTML = `<div class="col-12 text-center py-4 text-danger">Error: ${LP.escHtml(err.message)}</div>`;
    }
  },

  // ══════════════════════════════════════════════════════
  //  STATUS (Legacy Overview & Engine Counts)
  // ══════════════════════════════════════════════════════

  async loadStatus() {
    try {
      const res = await LP.get('/autoheal/status');
      if (!res?.success) throw new Error(res?.message);

      const services = LP.asArray(res.data, 'status', 'services');
      let healthy = 0, warning = 0, critical = 0;

      services.forEach(s => {
        if (s.status === 'healthy' || s.status === 'running') healthy++;
        else if (s.status === 'warning') warning++;
        else if (s.status === 'critical') critical++;
      });

      document.getElementById('ahHealthyCount').textContent = healthy;
      document.getElementById('ahWarningCount').textContent = warning;
      document.getElementById('ahCriticalCount').textContent = critical;

      const engineEl = document.getElementById('ahEngineStatus');
      engineEl.innerHTML = '<span style="color:#10b981;">● Active (2.0)</span>';

      const grid = document.getElementById('ahServiceGrid');
      if (!grid) return;

      if (services.length === 0) {
        grid.innerHTML = '<div class="col-12 text-center py-4 text-muted font-sm">No services monitored</div>';
        return;
      }

      grid.innerHTML = services.map(s => {
        const isHealthy = s.status === 'healthy' || s.status === 'running';
        const isWarning = s.status === 'warning';
        const isCritical = s.status === 'critical';
        const borderColor = isHealthy ? 'var(--accent-success)' : isWarning ? 'var(--accent-warning)' : isCritical ? 'var(--accent-danger)' : 'var(--text-muted)';
        const icon = isHealthy ? 'bi-check-circle-fill' : isCritical ? 'bi-exclamation-triangle-fill' : 'bi-dash-circle';
        const iconColor = isHealthy ? '#10b981' : isCritical ? '#ef4444' : '#6b7280';

        return `
          <div class="col-6 col-md-4 col-lg-3">
            <div class="p-3 rounded d-flex align-items-center gap-2" style="border-left:3px solid ${borderColor};background:rgba(0,0,0,0.08);">
              <i class="bi ${icon}" style="font-size:18px;color:${iconColor};flex-shrink:0;"></i>
              <div style="min-width:0;">
                <div style="font-size:12px;font-weight:600;color:var(--text-primary);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${LP.escHtml(s.name)}</div>
                <div style="font-size:10px;color:var(--text-muted);">${LP.escHtml(s.message || s.status)}</div>
              </div>
              ${isCritical ? `<button class="btn-lp btn-lp-ghost btn-lp-sm p-0 ms-auto" style="font-size:10px;color:#ef4444;flex-shrink:0;" data-lp-on-click="${LP.registerInlineHandler('click', function (_event) { LP.call('AutoHealPage.healService', (LP.encJsArg(s.serviceName || s.name)))
    })}" title="Restart Service"><i class="bi bi-arrow-clockwise"></i></button>` : ''}
            </div>
          </div>
        `;
      }).join('');
    } catch (err) {
      console.error('Status error:', err);
    }
  },

  // ══════════════════════════════════════════════════════
  //  CONFIG
  // ══════════════════════════════════════════════════════

  async loadConfig() {
    try {
      const res = await LP.get('/autoheal/config');
      if (!res?.success) return;
      const cfg = res.data?.config || {};

      document.getElementById('ahEnabled').checked = cfg.enabled !== false;
      const engEl = document.getElementById('ahEngineStatus');
      if (engEl) {
        engEl.innerHTML = cfg.enabled !== false
          ? '<span class="text-success">● Active (2.0)</span>'
          : '<span class="text-muted">○ Paused</span>';
      }
      document.getElementById('ahInterval').value = cfg.checkInterval || cfg.intervalSeconds || 180;
      document.getElementById('ahMaxRetries').value = cfg.maxRetries || 3;
      document.getElementById('ahCooldown').value = cfg.cooldownMinutes || 15;
      document.getElementById('ahNotifyHeal').checked = cfg.notifyOnHeal !== false;
      document.getElementById('ahNotifyRecovery').checked = cfg.notifyOnRecovery !== false;
      const cpuEl = document.getElementById('ahCpuThreshold');
      const memEl = document.getElementById('ahMemThreshold');
      const diskEl = document.getElementById('ahDiskThreshold');
      if (cpuEl) cpuEl.value = cfg.cpuThreshold || 90;
      if (memEl) memEl.value = cfg.memoryThreshold || cfg.ramThreshold || 90;
      if (diskEl) diskEl.value = cfg.diskThreshold || 90;

      // Multi-module toggles
      const mods = cfg.modules || {};
      if (document.getElementById('ahModWeb')) document.getElementById('ahModWeb').checked = mods.web !== false;
      if (document.getElementById('ahModDatabase')) document.getElementById('ahModDatabase').checked = mods.database !== false;
      if (document.getElementById('ahModContainer')) document.getElementById('ahModContainer').checked = mods.container !== false;
      if (document.getElementById('ahModStorage')) document.getElementById('ahModStorage').checked = mods.storage !== false;
      if (document.getElementById('ahModSecurity')) document.getElementById('ahModSecurity').checked = mods.security !== false;
      if (document.getElementById('ahModRuntime')) document.getElementById('ahModRuntime').checked = mods.runtime !== false;
    } catch { /* ignore */ }
  },

  async toggleEngine() {
    this.saveConfig();
  },

  async saveConfig() {
    const cpuEl = document.getElementById('ahCpuThreshold');
    const memEl = document.getElementById('ahMemThreshold');
    const diskEl = document.getElementById('ahDiskThreshold');
    const config = {
      enabled: document.getElementById('ahEnabled').checked,
      checkInterval: parseInt(document.getElementById('ahInterval').value) || 180,
      maxRetries: parseInt(document.getElementById('ahMaxRetries').value) || 3,
      cooldownMinutes: parseInt(document.getElementById('ahCooldown').value) || 15,
      notifyOnHeal: document.getElementById('ahNotifyHeal').checked,
      notifyOnRecovery: document.getElementById('ahNotifyRecovery').checked,
      cpuThreshold: cpuEl ? (parseInt(cpuEl.value) || 90) : 90,
      memoryThreshold: memEl ? (parseInt(memEl.value) || 90) : 90,
      diskThreshold: diskEl ? (parseInt(diskEl.value) || 90) : 90,
      modules: {
        web: document.getElementById('ahModWeb')?.checked !== false,
        database: document.getElementById('ahModDatabase')?.checked !== false,
        container: document.getElementById('ahModContainer')?.checked !== false,
        storage: document.getElementById('ahModStorage')?.checked !== false,
        security: document.getElementById('ahModSecurity')?.checked !== false,
        runtime: document.getElementById('ahModRuntime')?.checked !== false,
      },
    };

    try {
      const res = await LP.post('/autoheal/config', config);
      if (res?.success) {
        LP.toast('Auto-Healing configuration saved!', 'success');
        this.refresh();
      } else {
        LP.toast(res?.message || 'Failed to save config', 'error');
      }
    } catch (err) {
      LP.toast('Error saving config: ' + err.message, 'error');
    }
  },

  // ══════════════════════════════════════════════════════
  //  SERVICE MANAGER
  // ══════════════════════════════════════════════════════

  async loadServiceManager() {
    try {
      const [res, availRes] = await Promise.all([
        LP.get('/autoheal/config'),
        LP.get('/autoheal/services').catch(() => null),
      ]);
      if (!res?.success) throw new Error(res?.message);

      const rawServices = LP.asArray(res.data?.config, 'services');
      const services = rawServices.map(s => typeof s === 'string'
        ? { name: s, displayName: s, type: 'systemd', enabled: true, critical: false }
        : s);
      const available = LP.asArray(availRes?.data, 'services');
      const container = document.getElementById('ahServiceManagerList');

      if (services.length === 0) {
        container.innerHTML = '<div style="padding:20px;text-align:center;color:var(--text-muted);font-size:13px;">No core services configured</div>';
        return;
      }

      const configured = new Set(services.map((s) => s.name));
      const detected = available.filter((s) => s.eligible && !configured.has(s.name));

      const detectedHtml = detected.length ? `
        <div style="margin-top:14px;padding-top:10px;border-top:1px solid var(--glass-border);">
          <div style="font-size:11px;text-transform:uppercase;letter-spacing:.5px;color:var(--text-muted);margin-bottom:6px;">
            Detected services (opt-in)
          </div>
          ${detected.map((svc) => `
            <div class="d-flex justify-content-between align-items-center py-1">
              <code style="font-size:12px;color:var(--text-secondary);">${LP.escHtml(svc.unit)}</code>
              <button class="btn-lp btn-lp-ghost btn-lp-sm" style="font-size:11px;"
                data-lp-on-click="${LP.registerInlineHandler('click', function (_event) { LP.call('AutoHealPage.addService', (LP.encJsArg(svc.name)))
    })}">
                <i class="bi bi-plus-circle me-1"></i> Monitor
              </button>
            </div>
          `).join('')}
        </div>` : '';

      container.innerHTML = services.map((svc, idx) => `
        <div class="d-flex justify-content-between align-items-center py-2 px-3 rounded mb-1" style="background:rgba(0,0,0,0.08);border:1px solid var(--glass-border);">
          <div style="display:flex;align-items:center;gap:10px;">
            <div class="form-check" style="margin:0;">
              <input class="form-check-input" type="checkbox" ${svc.enabled ? 'checked' : ''} id="svc_${idx}" data-lp-on-change="${LP.registerInlineHandler('change', function (_event) { AutoHealPage.toggleService((idx), this.checked)
    })}" style="cursor:pointer;">
            </div>
            <div>
              <strong style="font-size:14px;color:var(--text-primary);">${LP.escHtml(svc.displayName || svc.name)}</strong>
              <div style="font-size:11px;color:var(--text-muted);">
                <code>${LP.escHtml(svc.name)}</code> · ${svc.type || 'systemd'}
                ${svc.critical ? '· <span class="text-warning">Critical</span>' : ''}
              </div>
            </div>
          </div>
          <div style="display:flex;gap:5px;">
            <button class="btn-lp btn-lp-ghost btn-lp-sm text-info" data-lp-on-click="${LP.registerInlineHandler('click', function (_event) { LP.call('AutoHealPage.healService', (LP.encJsArg(svc.name)))
    })}" title="Restart ${LP.escHtml(svc.name)}" style="font-size:11px;">
              <i class="bi bi-arrow-clockwise"></i> Restart
            </button>
            <button class="btn-lp btn-lp-ghost btn-lp-sm" data-lp-on-click="${LP.registerInlineHandler('click', function (_event) { LP.call('AutoHealPage.checkService', (LP.encJsArg(svc.name)))
    })}" title="Check ${LP.escHtml(svc.name)} status" style="font-size:11px;">
              <i class="bi bi-search"></i>
            </button>
          </div>
        </div>
      `).join('') + detectedHtml;
    } catch (err) {
      document.getElementById('ahServiceManagerList').innerHTML =
        `<div style="padding:20px;text-align:center;color:var(--accent-danger);font-size:13px;">Error: ${LP.escHtml(err.message)}</div>`;
    }
  },

  async addService(name) {
    try {
      const res = await LP.get('/autoheal/config');
      const config = res.data?.config || {};
      const services = LP.asArray(config, 'services');
      if (services.some((s) => s.name === name)) return;
      services.push({ name, displayName: name, type: 'systemd', enabled: true, critical: false });
      await LP.post('/autoheal/config', { ...config, services });
      LP.toast(`${name} added to AutoHeal monitoring`, 'success');
      await this.loadServiceManager();
    } catch (err) {
      LP.toast('Error adding service: ' + err.message, 'error');
    }
  },

  async toggleService(idx, enabled) {
    try {
      const res = await LP.get('/autoheal/config');
      const rawServices = LP.asArray(res.data?.config, 'services');
      const services = rawServices.map(s => typeof s === 'string'
        ? { name: s, displayName: s, type: 'systemd', enabled: true, critical: false }
        : s);
      if (services[idx]) {
        services[idx].enabled = enabled;
        await LP.post('/autoheal/config', { ...res.data.config, services });
        LP.toast(`Service monitoring ${enabled ? 'enabled' : 'disabled'}`, 'success');
      }
    } catch (err) {
      LP.toast('Error: ' + err.message, 'error');
    }
  },

  // ══════════════════════════════════════════════════════
  //  ACTIONS (Multi-Module Execution)
  // ══════════════════════════════════════════════════════

  async runCheck() {
    LP.toast('Running multi-module diagnostics...', 'info');
    try {
      const res = await LP.post('/autoheal/check');
      if (res?.success) {
        LP.toast('Diagnostics & auto-healing complete', 'success');
        this.refresh();
      } else {
        LP.toast(res?.message || 'Check failed', 'error');
      }
    } catch (err) {
      LP.toast('Error: ' + err.message, 'error');
    }
  },

  async healModule(moduleKey, target = 'all') {
    LP.toast(`Executing remediation for [${moduleKey}]...`, 'info');
    try {
      const res = await LP.post('/autoheal/heal-module', { module: moduleKey, target });
      if (res?.success) {
        LP.toast(res.message || `Module [${moduleKey}] healed`, 'success');
        this.loadModulesDiagnosis();
      } else {
        LP.toast(res?.message || `Failed to heal module [${moduleKey}]`, 'error');
      }
    } catch (err) {
      LP.toast('Error: ' + err.message, 'error');
    }
  },

  async healAll() {
    const confirmed = await LP.confirm('Run Auto-Healing across all modules now? This will inspect and safely resolve issues on web, databases, containers, security, runtimes, and storage.', 'Universal Auto-Healing');
    if (!confirmed) return;
    LP.toast('Healing all modules in sequence...', 'info');
    try {
      const res = await LP.post('/autoheal/heal-all');
      if (res?.success) {
        if (res.data?.processId) LP.ProcessModal.open(res.data.processId, { title: 'Universal Auto-Healing', onComplete: () => this.refresh() });
        LP.toast(res.message || 'Universal healing completed!', 'success');
        this.refresh();
      } else {
        LP.toast(res?.message || 'Healing failed', 'error');
      }
    } catch (err) {
      LP.toast('Error: ' + err.message, 'error');
    }
  },

  async healService(serviceName) {
    if (!serviceName) return;
    LP.toast(`Attempting to restart ${serviceName}...`, 'info');
    try {
      const res = await LP.post('/autoheal/heal', { name: serviceName });
      if (res?.success) {
        LP.toast(res.message || `${serviceName} restarted`, 'success');
        setTimeout(() => this.loadStatus(), 2000);
      } else {
        LP.toast(res?.message || `Failed to restart ${serviceName}`, 'error');
      }
    } catch (err) {
      LP.toast('Error: ' + err.message, 'error');
    }
  },

  async checkService(serviceName) {
    LP.toast(`Checking ${serviceName}...`, 'info');
    try {
      const res = await LP.get('/autoheal/status');
      const svc = LP.asArray(res.data, 'status', 'services').find(s => s.serviceName === serviceName || s.name === serviceName);
      if (svc) {
        LP.toast(`${serviceName}: ${svc.status} — ${svc.message}`, svc.status === 'healthy' ? 'success' : 'warning');
      } else {
        LP.toast(`${serviceName}: Unknown status`, 'info');
      }
    } catch (err) {
      LP.toast('Error: ' + err.message, 'error');
    }
  },

  async emergencyClean() {
    const confirmed = await LP.confirm('Execute Emergency Multi-Stage Disk Clean? This will prune Docker layers, vacuum journalctl logs, and clean package caches.', 'Emergency Disk Clean');
    if (!confirmed) return;
    LP.toast('Executing emergency disk cleanup...', 'info');
    try {
      const res = await LP.post('/autoheal/emergency-clean');
      if (res?.success) {
        LP.toast(res.message || 'Disk cleanup executed successfully!', 'success');
        this.refresh();
      } else {
        LP.toast(res?.message || 'Cleanup failed', 'error');
      }
    } catch (err) {
      LP.toast('Error: ' + err.message, 'error');
    }
  },

  // ══════════════════════════════════════════════════════
  //  INCIDENTS
  // ══════════════════════════════════════════════════════

  async loadIncidents() {
    try {
      const res = await LP.get('/autoheal/incidents?limit=50');
      if (!res?.success) throw new Error(res?.message);

      const incidents = LP.asArray(res.data, 'incidents');
      const container = document.getElementById('ahIncidentList');

      if (incidents.length === 0) {
        container.innerHTML = '<div style="padding:30px;text-align:center;color:var(--text-muted);font-size:13px;">No incidents recorded. All systems healthy! <i class="bi bi-emoji-smile ms-1"></i></div>';
        return;
      }

      container.innerHTML = incidents.map(inc => {
        const incType = inc.incidentType || inc.type || '';
        const incCreated = inc.createdAt || inc.created || '';
        const incMsg = inc.summary || inc.message || '';
        const isAlert = incType === 'alert' || inc.title?.toLowerCase().includes('alert') || inc.title?.toLowerCase().includes('critical');
        const icon = isAlert ? 'bi-exclamation-triangle-fill text-danger' : 'bi-info-circle-fill text-info';
        const time = incCreated ? new Date(incCreated).toLocaleString() : '';

        return `
          <div class="d-flex gap-3 py-2 px-3 rounded mb-1" style="background:rgba(0,0,0,0.06);border:1px solid var(--glass-border);">
            <div style="flex-shrink:0;margin-top:2px;"><i class="bi ${icon}" style="font-size:14px;"></i></div>
            <div style="flex:1;min-width:0;">
              <div style="font-size:12px;font-weight:600;color:var(--text-primary);">${LP.escHtml(inc.title || 'Incident')}</div>
              <div style="font-size:11px;color:var(--text-muted);">${LP.escHtml(incMsg)}</div>
            </div>
            <div style="font-size:10px;color:var(--text-muted);flex-shrink:0;white-space:nowrap;">${time}</div>
          </div>
        `;
      }).join('');
    } catch (err) {
      document.getElementById('ahIncidentList').innerHTML =
        `<div style="padding:20px;text-align:center;color:var(--accent-danger);font-size:13px;">Error: ${LP.escHtml(err.message)}</div>`;
    }
  },

  // ══════════════════════════════════════════════════════
  //  SMART AI BRAIN & SYSTEM INTEGRITY
  // ══════════════════════════════════════════════════════

  async saveAutonomyMode() {
    const sel = document.getElementById('ahAutonomyMode');
    if (!sel) return;
    try {
      const res = await LP.post('/autoheal/config', { aiAutonomyMode: sel.value });
      if (res?.success) {
        LP.toast(`AI Autonomy mode set to ${sel.value}`, 'success');
      } else {
        LP.toast(res?.message || 'Failed saving autonomy mode', 'error');
      }
    } catch (err) {
      LP.toast('Error: ' + err.message, 'error');
    }
  },

  async repairSafeCorruption() {
    if (!(await LP.confirm('Jalankan perbaikan aman otomatis (dpkg --configure -a, SQLite WAL checkpoint, bersihkan disk jika >=90%)?', 'Auto-Repair Safe Corruption'))) return;
    await this.runIntegrityCheck(true);
  },

  async runIntegrityCheck(autoRepair = false) {
    const grid = document.getElementById('ahIntegrityGrid');
    if (grid) {
      grid.innerHTML = '<div class="col-12 text-center py-3 text-muted"><span class="spinner-border spinner-border-sm me-2"></span>Scanning system integrity...</div>';
    }
    try {
      const res = await LP.post('/autoheal/integrity-check', { autoRepair: autoRepair === true });
      if (!res?.success) throw new Error(res?.message || 'Integrity check failed');
      const snap = res.data?.snapshot || {};
      const repaired = LP.asArray(res.data?.repaired);
      if (repaired.length > 0) {
        LP.toast(`Auto-repaired ${repaired.length} item(s)`, 'success');
      }
      this._renderIntegrityGrid(snap);
    } catch (err) {
      if (grid) {
        grid.innerHTML = `<div class="col-12 text-danger text-center py-3">${LP.escHtml(err.message)}</div>`;
      }
    }
  },

  _renderIntegrityGrid(snap) {
    const grid = document.getElementById('ahIntegrityGrid');
    if (!grid) return;
    const m = snap.metrics || {};
    const failed = LP.asArray(snap.failedUnits);
    const cards = [
      {
        title: 'SQLite Panel DB',
        ok: snap.sqlite?.ok !== false,
        detail: snap.sqlite?.detail || 'ok',
        icon: 'bi-database-check',
      },
      {
        title: 'Nginx Config',
        ok: snap.nginxSyntax?.ok !== false,
        detail: snap.nginxSyntax?.detail || 'not installed',
        icon: 'bi-globe',
      },
      {
        title: 'Apache Config',
        ok: snap.apacheSyntax?.ok !== false,
        detail: snap.apacheSyntax?.detail || 'not installed',
        icon: 'bi-hdd-network',
      },
      {
        title: 'Package Manager (dpkg)',
        ok: snap.dpkgAudit?.ok !== false,
        detail: snap.dpkgAudit?.detail || 'clean',
        icon: 'bi-box-seam',
      },
      {
        title: 'Failed Systemd Units',
        ok: failed.length === 0,
        detail: failed.length === 0 ? 'All units healthy' : failed.join(', '),
        icon: 'bi-exclamation-diamond',
      },
      {
        title: 'Disk & Inodes',
        ok: (m.diskPercent || 0) < 90 && (m.inodePercent || 0) < 90,
        detail: `Disk ${m.diskPercent ?? 0}% · Inodes ${m.inodePercent ?? 0}% · RAM ${m.ramPercent ?? 0}%`,
        icon: 'bi-hdd',
      },
    ];
    grid.innerHTML = cards.map(c => `
      <div class="col-12 col-md-6 col-xl-4">
        <div class="ah-module-card" style="border-left:3px solid ${c.ok ? '#10b981' : '#ef4444'}; padding:12px 14px;">
          <div class="d-flex justify-content-between align-items-center mb-1">
            <span style="font-size:12.5px;font-weight:700;"><i class="bi ${c.icon} me-1 ${c.ok ? 'text-success' : 'text-danger'}"></i>${LP.escHtml(c.title)}</span>
            <span class="badge ${c.ok ? 'bg-success' : 'bg-danger'}" style="font-size:9px;">${c.ok ? 'OK' : 'ISSUE'}</span>
          </div>
          <div class="small text-muted font-monospace" style="word-break:break-word;">${LP.escHtml(c.detail)}</div>
        </div>
      </div>
    `).join('');
  },

  async runAiDecision() {
    this.switchTab('aiops');
    const box = document.getElementById('ahAiSummaryBox');
    if (box) {
      box.innerHTML = '<div class="py-3 text-info"><span class="spinner-border spinner-border-sm me-2"></span>AI Brain sedang menganalisis integritas &amp; log sistem...</div>';
    }
    const mode = document.getElementById('ahAutonomyMode')?.value || 'approval';
    try {
      const res = await LP.post('/autoheal/ai-decide', { executeSafe: mode === 'autonomous' });
      if (!res?.success) throw new Error(res?.message || 'AI decision failed');
      const d = res.data || {};
      if (d.snapshot) this._renderIntegrityGrid(d.snapshot);
      this._renderAiSummary(d);
      await this.loadAiDecisions();
      LP.toast(d.aiPowered ? 'AI Decision cycle completed' : 'Heuristic Decision cycle completed (no active AI key)', 'success');
    } catch (err) {
      if (box) box.innerHTML = `<div class="text-danger">${LP.escHtml(err.message)}</div>`;
      LP.toast('AI Brain error: ' + err.message, 'error');
    }
  },

  _renderAiSummary(d) {
    const box = document.getElementById('ahAiSummaryBox');
    if (!box) return;
    if (!d) {
      box.innerHTML = '<div class="text-muted">Belum ada analisis AI yang dijalankan.</div>';
      return;
    }
    const grade = d.healthGrade || '?';
    const gradeCls = grade === 'A' ? 'bg-success' : grade === 'B' ? 'bg-info' : grade === 'C' ? 'bg-warning text-dark' : 'bg-danger';
    const executed = LP.asArray(d.executedActions);
    const execHtml = executed.length > 0
      ? `<div class="mt-2"><strong class="small text-success">Tindakan Otomatis Dijalankan:</strong><ul class="mb-0 ps-3 small">${executed.map(e => `<li><code>${LP.escHtml(e.action)}</code> ${LP.escHtml(e.target || '')}: ${LP.escHtml(e.summary || '')}</li>`).join('')}</ul></div>`
      : '';
    box.innerHTML = `
      <div class="d-flex align-items-center justify-content-between mb-2">
        <div class="d-flex align-items-center gap-2">
          <span class="badge ${gradeCls}" style="font-size:13px;">Grade ${LP.escHtml(grade)}</span>
          <span class="badge ${d.aiPowered ? 'bg-primary' : 'bg-secondary'}" style="font-size:10px;">${d.aiPowered ? 'AI Powered' : 'Heuristic Fallback'}</span>
        </div>
        <span class="small text-muted">${LP.escHtml(d.decidedAt ? new Date(d.decidedAt).toLocaleString('id-ID') : '')}</span>
      </div>
      <div style="font-size:12.5px;color:var(--text-primary);">${LP.escHtml(d.summary || '')}</div>
      ${execHtml}
    `;
  },

  async loadAiDecisions() {
    try {
      const [decRes, cfgRes] = await Promise.all([
        LP.get('/autoheal/ai-decisions').catch(() => null),
        LP.get('/autoheal/config').catch(() => null),
      ]);
      const modeSel = document.getElementById('ahAutonomyMode');
      if (modeSel && cfgRes?.data?.aiAutonomyMode) {
        modeSel.value = cfgRes.data.aiAutonomyMode;
      }
      if (decRes?.data?.lastDecision) {
        this._renderAiSummary(decRes.data.lastDecision);
      }
      const listEl = document.getElementById('ahPendingApprovalsList');
      if (!listEl) return;
      const approvals = LP.asArray(decRes?.data, 'approvals');
      if (!approvals.length) {
        listEl.innerHTML = '<div class="text-muted">Tidak ada antrean persetujuan saat ini.</div>';
        return;
      }
      listEl.innerHTML = approvals.map(a => {
        const st = a.status || 'pending';
        const isPending = st === 'pending';
        const sevCls = a.severity === 'critical' ? 'bg-danger' : a.severity === 'high' ? 'bg-warning text-dark' : 'bg-info text-dark';
        const hYes = LP.registerInlineHandler('click', () => AutoHealPage.decideApproval(a.id, 'yes'));
        const hNo = LP.registerInlineHandler('click', () => AutoHealPage.decideApproval(a.id, 'no'));
        return `
          <div class="p-2 rounded mb-2" style="background:rgba(255,255,255,0.03);border:1px solid var(--glass-border);">
            <div class="d-flex justify-content-between align-items-start gap-2">
              <div style="min-width:0;">
                <div class="d-flex align-items-center gap-1 flex-wrap mb-1">
                  <span class="badge ${sevCls}" style="font-size:9px;">${LP.escHtml(a.severity || 'medium')}</span>
                  <span class="badge bg-secondary" style="font-size:9px;">${LP.escHtml(st)}</span>
                  <strong style="font-size:12px;">${LP.escHtml(a.title || a.ruleId || 'Action')}</strong>
                </div>
                <div class="small text-muted">Action: <code>${LP.escHtml(a.action || a.ruleId || '-')}</code> ${LP.escHtml(a.target || '')}</div>
                ${a.reasoning || a.aiAdvice ? `<div class="small text-light mt-1">${LP.escHtml(a.reasoning || a.aiAdvice)}</div>` : ''}
              </div>
              ${isPending ? `
                <div class="d-flex gap-1 flex-shrink-0">
                  <button type="button" class="btn btn-sm btn-outline-success py-0 px-2" style="font-size:11px;" data-lp-on-click="${hYes}">Approve</button>
                  <button type="button" class="btn btn-sm btn-outline-danger py-0 px-2" style="font-size:11px;" data-lp-on-click="${hNo}">Dismiss</button>
                </div>
              ` : ''}
            </div>
          </div>
        `;
      }).join('');
    } catch (err) {
      const listEl = document.getElementById('ahPendingApprovalsList');
      if (listEl) listEl.innerHTML = `<div class="text-danger">${LP.escHtml(err.message)}</div>`;
    }
  },

  async decideApproval(id, decision) {
    try {
      const res = await LP.post(`/autoheal/ai-decisions/${encodeURIComponent(id)}/decide`, { decision });
      if (res?.success) {
        LP.toast(res.message || `Decision: ${decision}`, 'success');
        await this.loadAiDecisions();
      } else {
        LP.toast(res?.message || 'Failed processing decision', 'error');
      }
    } catch (err) {
      LP.toast('Error: ' + err.message, 'error');
    }
  },
};

window.AutoHealPage = AutoHealPage;
document.addEventListener('DOMContentLoaded', () => AutoHealPage.init());
