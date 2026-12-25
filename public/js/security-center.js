/**
 * PanelKu v5 Security Center Controller (XDR/SIEM + Anti-DDoS Gateway)
 */
const SecurityCenter = {
  activeTab: 'alerts',

  async _req(method, endpoint, data = null) {
    const clean = endpoint.startsWith('/api/') ? endpoint.slice(4) : endpoint;
    const res = await LP.api(method.toUpperCase(), clean, data);
    if (!res || res.success === false) {
      throw new Error(res?.message || `Request failed (${method.toUpperCase()} ${clean})`);
    }
    return res;
  },

  async refreshAll() {
    await Promise.allSettled([
      this.loadOverview(),
      this.loadAlerts(),
      this.loadMitre(),
      this.loadRules(),
      this.loadEvents(),
      this.loadGatewayStatus(),
      this.loadBlocklist(),
      this.loadFeeds(),
      this.loadEdrAll(),
      this.loadHijackAll(),
      this.loadSoarAll(),
      this.loadInteropAll(),
    ]);
  },

  switchTab(targetArg) {
    const target = typeof targetArg === 'string' && targetArg ? targetArg : 'alerts';
    this.activeTab = target;
    document.querySelectorAll('.sc-tab-pane').forEach(el => {
      el.style.display = el.id === `scTab-${target}` ? 'block' : 'none';
    });
    document.querySelectorAll('.sc-tab-btn').forEach(btn => {
      const active = btn.dataset.tab === target;
      btn.classList.toggle('btn-lp-primary', active);
      btn.classList.toggle('btn-lp-ghost', !active);
    });
  },

  async collectLogs() {
    try {
      const res = await this._req('POST', '/api/xdr/collect');
      const d = res?.data || {};
      const alerts = LP.asArray(d.newAlerts).length;
      LP.success(`Collected ${d.ingested || 0} new event(s), triggered ${alerts} alert(s).`);
      await this.refreshAll();
    } catch (err) {
      LP.error('Log collection failed: ' + (err.message || err));
    }
  },

  async loadOverview() {
    try {
      const res = await this._req('GET', '/api/xdr/overview');
      const d = res?.data || {};
      document.getElementById('kpiOpenAlerts').textContent = d.openAlerts ?? 0;
      document.getElementById('kpiCriticalAlerts').textContent = d.criticalAlerts ?? 0;
      document.getElementById('kpiTotalEvents').textContent = d.totalEvents ?? 0;
      document.getElementById('kpiRulesLoaded').textContent = d.rulesLoaded ?? 0;
      document.getElementById('kpiBlockedIps').textContent = d.blockedIps ?? 0;
      document.getElementById('kpiAutoBans').textContent = d.autoBans ?? 0;
      const badge = document.getElementById('scThreatBadge');
      const level = d.threatLevel || 'NORMAL';
      badge.textContent = level;
      badge.className = 'badge d-inline-flex align-items-center px-3 py-2 ' + (
        level === 'CRITICAL' ? 'bg-danger' :
        level === 'HIGH' ? 'bg-warning text-dark' :
        level === 'ELEVATED' ? 'bg-info text-dark' : 'bg-success'
      );
    } catch (_) {}
  },

  async loadAlerts() {
    const tbody = document.getElementById('scAlertsBody');
    try {
      const st = document.getElementById('scAlertStatusFilter')?.value || '';
      const q = st ? `?status=${encodeURIComponent(st)}` : '';
      const res = await this._req('GET', '/api/xdr/alerts' + q);
      const alerts = LP.asArray(res?.data, 'alerts');
      if (!alerts.length) {
        tbody.innerHTML = '<tr><td colspan="8" class="text-center text-muted py-4">No correlated XDR alerts recorded.</td></tr>';
        return;
      }
      tbody.innerHTML = alerts.map((a, idx) => {
        const sevClass = a.severity === 'critical' ? 'bg-danger' : a.severity === 'high' ? 'bg-warning text-dark' : 'bg-info text-dark';
        const btnResolve = LP.registerInlineHandler('click', () => SecurityCenter.setAlertStatus(a.id, 'resolved'));
        const btnInvest = LP.registerInlineHandler('click', () => SecurityCenter.setAlertStatus(a.id, 'investigating'));
        const detailRowId = `scAlertDetail_${idx}`;
        const chevId = `scAlertChev_${idx}`;
        const btnToggle = LP.registerInlineHandler('click', () => SecurityCenter.toggleAlertDetail(detailRowId, chevId));

        const evList = Array.isArray(a.evidence) ? a.evidence : (a.evidence ? [a.evidence] : []);
        const hasEvidence = evList.length > 0;
        const evidenceHtml = hasEvidence
          ? evList.slice(0, 8).map(ev => {
              const txt = typeof ev === 'string' ? ev : JSON.stringify(ev);
              return `<div class="font-monospace small text-light py-1 px-2 rounded mb-1" style="background:rgba(0,0,0,0.35); border-left:2px solid #38bdf8; word-break:break-all;">${LP.escHtml(txt)}</div>`;
            }).join('')
          : '<div class="small text-muted fst-italic">Tidak ada payload evidence tambahan pada alert ini.</div>';

        const remList = Array.isArray(a.remediation) && a.remediation.length > 0
          ? a.remediation
          : ['Periksa log sistem terkait dan blokir IP sumber di Edge Gateway bila terbukti berbahaya.'];
        const remediationHtml = `<ol class="mb-0 ps-3 small text-light" style="line-height:1.6;">${remList.map(step => `<li>${LP.escHtml(step)}</li>`).join('')}</ol>`;

        const canBlockIp = a.srcIp && a.srcIp !== 'host';
        const btnBlockIp = canBlockIp
          ? LP.registerInlineHandler('click', () => SecurityCenter.quickBlockAlertIp(a.srcIp, a.ruleId))
          : '';

        return `<tr style="border-bottom:1px solid rgba(255,255,255,0.05); font-size:12.5px;">
          <td class="text-center">
            <button type="button" class="btn btn-sm btn-outline-secondary py-0 px-1" data-lp-on-click="${btnToggle}" title="Detail &amp; Saran Penanganan">
              <i id="${chevId}" class="bi bi-chevron-right"></i>
            </button>
          </td>
          <td><span class="badge ${sevClass}">${LP.escHtml(a.severity)}</span><div class="small text-muted font-monospace mt-1">${LP.escHtml(a.ruleId)}</div></td>
          <td>
            <div class="fw-bold" style="cursor:pointer;" data-lp-on-click="${btnToggle}">${LP.escHtml(a.title)}</div>
            ${a.description ? `<div class="small text-muted">${LP.escHtml(a.description)}</div>` : ''}
          </td>
          <td><span class="badge bg-dark border border-secondary">${LP.escHtml(a.mitreTechnique || '-')}</span><div class="small text-muted">${LP.escHtml(a.mitreTactic || '')}</div></td>
          <td class="font-monospace">${LP.escHtml(a.srcIp || 'host')}</td>
          <td>${a.eventCount ?? 0}</td>
          <td class="small text-info">${LP.escHtml(a.activeResponse || '-')}</td>
          <td>
            <div class="d-flex align-items-center gap-1 flex-wrap">
              <span class="badge bg-secondary">${LP.escHtml(a.status)}</span>
              ${a.status === 'open' ? `<button class="btn btn-sm btn-outline-info py-0 px-2" data-lp-on-click="${btnInvest}">Triage</button>` : ''}
              ${a.status !== 'resolved' ? `<button class="btn btn-sm btn-outline-success py-0 px-2" data-lp-on-click="${btnResolve}">Resolve</button>` : ''}
            </div>
          </td>
        </tr>
        <tr id="${detailRowId}" class="d-none" style="background:rgba(15,23,42,0.65); border-bottom:1px solid rgba(255,255,255,0.08);">
          <td colspan="8" class="p-3">
            <div class="row g-3">
              <div class="col-12 col-lg-6">
                <div class="d-flex justify-content-between align-items-center mb-2">
                  <span class="small fw-bold text-info text-uppercase"><i class="bi bi-terminal me-1"></i>Detail &amp; Evidence</span>
                  <span class="small text-muted">Level ${LP.escHtml(a.level ?? '-')} &bull; Update: ${LP.escHtml(a.updatedAt ? new Date(a.updatedAt).toLocaleString('id-ID') : '-')}</span>
                </div>
                ${evidenceHtml}
              </div>
              <div class="col-12 col-lg-6">
                <div class="d-flex justify-content-between align-items-center mb-2">
                  <span class="small fw-bold text-warning text-uppercase"><i class="bi bi-lightbulb me-1"></i>Saran Penanganan</span>
                  ${canBlockIp ? `<button type="button" class="btn btn-sm btn-outline-danger py-0 px-2" data-lp-on-click="${btnBlockIp}"><i class="bi bi-shield-x me-1"></i>Blokir IP ${LP.escHtml(a.srcIp)}</button>` : ''}
                </div>
                <div class="p-2 rounded" style="background:rgba(245,158,11,0.08); border:1px solid rgba(245,158,11,0.25);">
                  ${remediationHtml}
                </div>
              </div>
            </div>
          </td>
        </tr>`;
      }).join('');
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="8" class="text-danger text-center py-3">${LP.escHtml(err.message || err)}</td></tr>`;
    }
  },

  toggleAlertDetail(detailRowId, chevId) {
    const row = document.getElementById(detailRowId);
    const chev = document.getElementById(chevId);
    if (!row) return;
    const willShow = row.classList.contains('d-none');
    row.classList.toggle('d-none');
    if (chev) {
      chev.classList.toggle('bi-chevron-right', !willShow);
      chev.classList.toggle('bi-chevron-down', willShow);
    }
  },

  async quickBlockAlertIp(ip, ruleId) {
    if (!(await LP.confirm(`Blokir IP ${ip} di Edge Gateway?`, 'Blokir IP Penyerang'))) return;
    try {
      await this._req('POST', '/api/gateway/block', {
        ip,
        reason: `Blocked from XDR Alert ${ruleId || ''}`.trim(),
      });
      LP.success(`IP ${ip} berhasil diblokir.`);
      await Promise.all([this.loadOverview(), this.loadGatewayBlocked?.()]);
    } catch (err) {
      LP.error('Gagal memblokir IP: ' + (err.message || err));
    }
  },

  async setAlertStatus(id, status) {
    try {
      await this._req('POST', `/api/xdr/alerts/${encodeURIComponent(id)}/status`, { status });
      LP.success(`Alert marked as ${status}`);
      await Promise.all([this.loadAlerts(), this.loadOverview()]);
    } catch (err) {
      LP.error('Failed updating alert: ' + (err.message || err));
    }
  },

  async loadMitre() {
    const tbody = document.getElementById('scMitreBody');
    try {
      const res = await this._req('GET', '/api/xdr/mitre');
      const items = LP.asArray(res?.data, 'techniques');
      tbody.innerHTML = items.map(t => `<tr style="border-bottom:1px solid rgba(255,255,255,0.04); font-size:12px;">
        <td>${LP.escHtml(t.tactic)}</td>
        <td><code class="text-info">${LP.escHtml(t.technique)}</code></td>
        <td class="text-end">${t.events ?? 0}</td>
        <td class="text-end fw-bold ${t.alerts > 0 ? 'text-danger' : 'text-muted'}">${t.alerts ?? 0}</td>
      </tr>`).join('');
    } catch (_) {}
  },

  async loadRules() {
    const tbody = document.getElementById('scRulesBody');
    try {
      const res = await this._req('GET', '/api/xdr/rules');
      const rules = LP.asArray(res?.data, 'rules');
      tbody.innerHTML = rules.map(r => `<tr style="border-bottom:1px solid rgba(255,255,255,0.04); font-size:12px;">
        <td class="font-monospace text-warning">${LP.escHtml(r.id)}</td>
        <td>${LP.escHtml(r.title)}</td>
        <td>${r.minCount} / ${r.windowSecs}s</td>
        <td><code>${LP.escHtml(r.mitreTechnique)}</code></td>
        <td>${r.autoBan ? '<span class="badge bg-danger">Auto-Ban</span>' : '<span class="text-muted">Alert</span>'}</td>
      </tr>`).join('');
    } catch (_) {}
  },

  async loadEvents() {
    const tbody = document.getElementById('scEventsBody');
    try {
      const search = document.getElementById('scEventSearch')?.value?.trim() || '';
      const q = search ? `?q=${encodeURIComponent(search)}&limit=50` : '?limit=50';
      const res = await this._req('GET', '/api/xdr/events' + q);
      const events = LP.asArray(res?.data, 'events');
      if (!events.length) {
        tbody.innerHTML = '<tr><td colspan="6" class="text-center text-muted py-3">No matching SIEM events.</td></tr>';
        return;
      }
      tbody.innerHTML = events.map(ev => `<tr style="border-bottom:1px solid rgba(255,255,255,0.04); font-size:12px;">
        <td class="text-muted small">${LP.escHtml((ev.createdAt || '').replace('T', ' ').slice(0, 19))}</td>
        <td>${LP.escHtml(ev.source)}</td>
        <td><span class="badge ${ev.ruleLevel >= 12 ? 'bg-danger' : ev.ruleLevel >= 7 ? 'bg-warning text-dark' : 'bg-secondary'}">${ev.ruleLevel}</span></td>
        <td><code>${LP.escHtml(ev.mitreTechnique || '-')}</code></td>
        <td class="font-monospace">${LP.escHtml(ev.srcIp || '-')}</td>
        <td>${LP.escHtml(ev.summary)}</td>
      </tr>`).join('');
    } catch (_) {}
  },

  async loadGatewayStatus() {
    try {
      const res = await this._req('GET', '/api/gateway/status');
      const d = res?.data || {};
      const c = d.config || {};
      document.getElementById('gwUnderAttack').checked = !!c.underAttackMode;
      document.getElementById('gwApiLimit').value = c.apiRateLimitPerMin ?? 300;
      document.getElementById('gwAuthLimit').value = c.authRateLimitPerMin ?? 15;
      document.getElementById('gwSubnetLimit').value = c.subnetRateLimitPerMin ?? 600;
      document.getElementById('gwAutoBan').value = c.autoBan429Threshold ?? 20;
      document.getElementById('gwPowDiff').value = c.powDifficulty ?? 4;
      document.getElementById('gwAutoRps').value = c.autoUnderAttackRps ?? 120;
      document.getElementById('kpiShieldMode').textContent = c.underAttackMode ? 'UNDER ATTACK' : 'Standard';
      document.getElementById('kpiShieldMode').className = 'fs-5 fw-bold ' + (c.underAttackMode ? 'text-danger' : 'text-success');
      document.getElementById('kpiNftStatus').textContent = `nftables: ${d.nftablesAvailable ? 'ready' : 'unavailable'} (${d.syncedNftCount ?? 0} synced)`;
    } catch (_) {}
  },

  async saveGatewayConfig() {
    try {
      const payload = {
        underAttackMode: document.getElementById('gwUnderAttack').checked,
        apiRateLimitPerMin: parseInt(document.getElementById('gwApiLimit').value, 10) || 300,
        authRateLimitPerMin: parseInt(document.getElementById('gwAuthLimit').value, 10) || 15,
        subnetRateLimitPerMin: parseInt(document.getElementById('gwSubnetLimit').value, 10) || 600,
        autoBan429Threshold: parseInt(document.getElementById('gwAutoBan').value, 10) || 20,
        powDifficulty: parseInt(document.getElementById('gwPowDiff').value, 10) || 4,
        autoUnderAttackRps: parseInt(document.getElementById('gwAutoRps').value, 10) || 120,
      };
      await this._req('POST', '/api/gateway/config', payload);
      LP.success('Gateway Anti-DDoS config saved.');
      await this.loadGatewayStatus();
    } catch (err) {
      LP.error('Failed saving config: ' + (err.message || err));
    }
  },

  async hardenKernel() {
    try {
      const res = await this._req('POST', '/api/gateway/kernel-harden');
      const okCount = LP.asArray(res?.data, 'applied').filter(x => x.ok).length;
      LP.success(`Applied ${okCount} kernel Anti-DDoS sysctl parameter(s).`);
      await this.loadGatewayStatus();
    } catch (err) {
      LP.error('Kernel hardening failed: ' + (err.message || err));
    }
  },

  async syncNftables() {
    try {
      const res = await this._req('POST', '/api/gateway/nftables/sync');
      const d = res?.data || {};
      if (d.available) {
        LP.success(`Synced ${d.synced ?? 0} entries to nftables inet panelku_shield.`);
      } else {
        LP.warning(d.message || 'nftables is not installed.');
      }
      await this.loadGatewayStatus();
      await this.loadBlocklist();
    } catch (err) {
      LP.error('nftables sync failed: ' + (err.message || err));
    }
  },

  async loadBlocklist() {
    const tbody = document.getElementById('scBlocklistBody');
    try {
      const res = await this._req('GET', '/api/gateway/blocklist');
      const entries = LP.asArray(res?.data, 'entries');
      if (!entries.length) {
        tbody.innerHTML = '<tr><td colspan="4" class="text-center text-muted py-3">Blocklist is empty.</td></tr>';
        return;
      }
      tbody.innerHTML = entries.map(e => {
        const delH = LP.registerInlineHandler('click', () => SecurityCenter.removeBlockEntry(e.id));
        return `<tr style="border-bottom:1px solid rgba(255,255,255,0.04); font-size:12px;">
          <td class="font-monospace">${LP.escHtml(e.target)}</td>
          <td class="small text-muted">${LP.escHtml(e.source)}</td>
          <td>${e.syncedNft ? '<span class="badge bg-success">yes</span>' : '<span class="badge bg-secondary">no</span>'}</td>
          <td class="text-end"><button class="btn btn-sm btn-outline-danger py-0 px-2" data-lp-on-click="${delH}">&times;</button></td>
        </tr>`;
      }).join('');
    } catch (_) {}
  },

  async addBlockEntry() {
    const target = document.getElementById('gwBlockTarget').value.trim();
    const reason = document.getElementById('gwBlockReason').value.trim();
    if (!target) return LP.warning('Enter an IPv4 or CIDR to block.');
    try {
      await this._req('POST', '/api/gateway/blocklist', { target, reason, hours: 24 });
      document.getElementById('gwBlockTarget').value = '';
      document.getElementById('gwBlockReason').value = '';
      LP.success(`Blocked ${target}`);
      await Promise.all([this.loadBlocklist(), this.loadGatewayStatus(), this.loadOverview()]);
    } catch (err) {
      LP.error('Block failed: ' + (err.message || err));
    }
  },

  async removeBlockEntry(id) {
    try {
      await this._req('DELETE', `/api/gateway/blocklist/${encodeURIComponent(id)}`);
      await Promise.all([this.loadBlocklist(), this.loadGatewayStatus(), this.loadOverview()]);
    } catch (err) {
      LP.error('Delete failed: ' + (err.message || err));
    }
  },

  async loadFeeds() {
    const tbody = document.getElementById('scFeedsBody');
    try {
      const res = await this._req('GET', '/api/gateway/feeds');
      const feeds = LP.asArray(res?.data, 'feeds');
      tbody.innerHTML = feeds.map(f => {
        const togH = LP.registerInlineHandler('click', () => SecurityCenter.toggleFeed(f.id, !f.enabled));
        const delH = LP.registerInlineHandler('click', () => SecurityCenter.deleteFeed(f.id));
        return `<tr style="border-bottom:1px solid rgba(255,255,255,0.04); font-size:12.5px;">
          <td><strong>${LP.escHtml(f.name)}</strong></td>
          <td class="small text-muted font-monospace" style="max-width:260px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${LP.escHtml(f.url)}</td>
          <td>${f.entryCount ?? 0}</td>
          <td class="small text-muted">${LP.escHtml(f.lastStatus || 'never')}</td>
          <td><button class="btn btn-sm ${f.enabled ? 'btn-success' : 'btn-outline-secondary'} py-0 px-2" data-lp-on-click="${togH}">${f.enabled ? 'On' : 'Off'}</button></td>
          <td class="text-end"><button class="btn btn-sm btn-outline-danger py-0 px-2" data-lp-on-click="${delH}">&times;</button></td>
        </tr>`;
      }).join('');
    } catch (_) {}
  },

  async addFeed() {
    const name = document.getElementById('feedName').value.trim();
    const url = document.getElementById('feedUrl').value.trim();
    if (!name || !url) return LP.warning('Enter feed name and URL.');
    try {
      await this._req('POST', '/api/gateway/feeds', { name, url, enabled: true });
      document.getElementById('feedName').value = '';
      document.getElementById('feedUrl').value = '';
      LP.success('Threat feed added.');
      await this.loadFeeds();
    } catch (err) {
      LP.error('Add feed failed: ' + (err.message || err));
    }
  },

  async toggleFeed(id, enabled) {
    try {
      await this._req('POST', `/api/gateway/feeds/${encodeURIComponent(id)}/toggle`, { enabled });
      await this.loadFeeds();
    } catch (err) {
      LP.error('Toggle failed: ' + (err.message || err));
    }
  },

  async deleteFeed(id) {
    try {
      await this._req('DELETE', `/api/gateway/feeds/${encodeURIComponent(id)}`);
      await this.loadFeeds();
    } catch (err) {
      LP.error('Delete failed: ' + (err.message || err));
    }
  },

  async syncFeeds() {
    try {
      const res = await this._req('POST', '/api/gateway/feeds/sync');
      const d = res?.data || {};
      LP.success(`Synced feeds: +${d.totalAdded ?? 0} new blocked entries.`);
      await Promise.all([this.loadFeeds(), this.loadBlocklist(), this.loadGatewayStatus(), this.loadOverview()]);
    } catch (err) {
      LP.error('Feed sync failed: ' + (err.message || err));
    }
  },

  // ── V3: Anti-Ransomware EDR ────────────────────────────────────────────────
  async loadEdrAll() {
    await Promise.allSettled([this.loadCanaries(), this.loadEdrIncidents()]);
  },

  async loadCanaries() {
    const tbody = document.getElementById('scCanariesBody');
    if (!tbody) return;
    try {
      const res = await this._req('GET', '/api/edr/canaries');
      const items = LP.asArray(res?.data, 'canaries');
      if (!items.length) {
        tbody.innerHTML = '<tr><td colspan="4" class="text-center text-muted py-3">No ransomware canaries armed yet.</td></tr>';
        return;
      }
      tbody.innerHTML = items.map(c => {
        const delH = LP.registerInlineHandler('click', () => SecurityCenter.disarmCanary(c.id));
        const stCls = c.status === 'triggered' ? 'bg-danger' : 'bg-success';
        return `<tr style="border-bottom:1px solid rgba(255,255,255,0.04); font-size:12px;">
          <td class="font-monospace">${LP.escHtml(c.filePath)}</td>
          <td><span class="badge ${stCls}">${LP.escHtml(c.status)}</span></td>
          <td>${c.autoKill ? '<span class="badge bg-warning text-dark">on</span>' : '<span class="text-muted">off</span>'}</td>
          <td class="text-end"><button class="btn btn-sm btn-outline-danger py-0 px-2" data-lp-on-click="${delH}">&times;</button></td>
        </tr>`;
      }).join('');
    } catch (_) {}
  },

  async armCanary() {
    const directory = document.getElementById('edrCanaryDir').value.trim();
    const autoKill = document.getElementById('edrCanaryAutoKill').checked;
    if (!directory) return LP.warning('Enter a directory path to arm.');
    try {
      await this._req('POST', '/api/edr/canaries', { directory, autoKill });
      document.getElementById('edrCanaryDir').value = '';
      LP.success(`Canary trap armed in ${directory}`);
      await this.loadCanaries();
    } catch (err) {
      LP.error('Arm canary failed: ' + (err.message || err));
    }
  },

  async disarmCanary(id) {
    try {
      await this._req('DELETE', `/api/edr/canaries/${encodeURIComponent(id)}`);
      await this.loadCanaries();
    } catch (err) {
      LP.error('Disarm failed: ' + (err.message || err));
    }
  },

  async checkCanaries() {
    try {
      const res = await this._req('POST', '/api/edr/canaries/check');
      const d = res?.data || {};
      const trig = LP.asArray(d.triggered).length;
      if (trig > 0) LP.error(`ALERT: ${trig} canary trap(s) triggered!`);
      else LP.success(`Checked ${d.checked ?? 0} canary trap(s) — all intact.`);
      await this.loadEdrAll();
    } catch (err) {
      LP.error('Canary check failed: ' + (err.message || err));
    }
  },

  async runEntropyScan() {
    const directory = document.getElementById('edrScanDir').value.trim();
    const out = document.getElementById('edrScanResult');
    if (!directory) return LP.warning('Enter a directory path to scan.');
    out.textContent = 'Scanning directory entropy...';
    try {
      const res = await this._req('POST', '/api/edr/entropy-scan', { directory, maxFiles: 500 });
      const d = res?.data || {};
      const flagged = LP.asArray(d.flagged);
      out.innerHTML = `Scanned <strong>${d.scannedFiles ?? 0}</strong> file(s), modified &lt;60s: <strong>${d.recentModified60s ?? 0}</strong>, flagged: <strong class="${flagged.length ? 'text-danger' : 'text-success'}">${flagged.length}</strong>`;
      if (flagged.length) await this.loadEdrIncidents();
    } catch (err) {
      out.textContent = 'Scan error: ' + (err.message || err);
    }
  },

  async wormLock(action) {
    const path = document.getElementById('edrWormPath').value.trim();
    if (!path) return LP.warning('Enter a backup path under /var/backups/ or /opt/panelku-rust/storage/.');
    try {
      await this._req('POST', '/api/edr/worm/lock', { path, lock: action === 'lock' });
      LP.success(action === 'lock' ? 'Backup locked (immutable +i).' : 'Backup unlocked (-i).');
    } catch (err) {
      LP.error('WORM lock failed: ' + (err.message || err));
    }
  },

  async loadEdrIncidents() {
    const tbody = document.getElementById('scEdrIncidentsBody');
    if (!tbody) return;
    try {
      const res = await this._req('GET', '/api/edr/incidents');
      const items = LP.asArray(res?.data, 'incidents');
      if (!items.length) {
        tbody.innerHTML = '<tr><td colspan="5" class="text-center text-muted py-3">No EDR incidents recorded.</td></tr>';
        return;
      }
      tbody.innerHTML = items.map(i => {
        const resH = LP.registerInlineHandler('click', () => SecurityCenter.resolveEdrIncident(i.id));
        const sevCls = i.severity === 'critical' ? 'bg-danger' : 'bg-warning text-dark';
        return `<tr style="border-bottom:1px solid rgba(255,255,255,0.04); font-size:12px;">
          <td><span class="badge ${sevCls}">${LP.escHtml(i.severity)}</span> <span class="small text-muted">${LP.escHtml(i.incidentType)}</span></td>
          <td class="font-monospace small">${LP.escHtml(i.targetPath)}</td>
          <td>${i.pid ?? '-'}</td>
          <td class="small text-info">${LP.escHtml(i.actionTaken || '-')}</td>
          <td>${i.status === 'resolved' ? '<span class="badge bg-success">resolved</span>' : `<button class="btn btn-sm btn-outline-success py-0 px-2" data-lp-on-click="${resH}">Resolve</button>`}</td>
        </tr>`;
      }).join('');
    } catch (_) {}
  },

  async resolveEdrIncident(id) {
    try {
      await this._req('POST', `/api/edr/incidents/${encodeURIComponent(id)}/resolve`);
      await this.loadEdrIncidents();
    } catch (err) {
      LP.error('Resolve failed: ' + (err.message || err));
    }
  },

  // ── V4: Anti-Hijacking & Zero-Trust ────────────────────────────────────────
  async loadHijackAll() {
    await Promise.allSettled([
      this.loadSshCa(),
      this.loadEgress(),
      this.loadPersistence(),
      this.loadMonitors(),
      this.loadSessionPolicy(),
    ]);
  },

  async loadSshCa() {
    const wrap = document.getElementById('hjCaPubWrap');
    const tbody = document.getElementById('scSshCertsBody');
    if (!wrap || !tbody) return;
    try {
      const res = await this._req('GET', '/api/hijack/ssh-ca');
      const d = res?.data || {};
      wrap.innerHTML = d.initialized
        ? `<div class="text-success mb-1"><i class="bi bi-check-circle me-1"></i>CA Ready (add to <code>TrustedUserCAKeys</code>)</div><code class="d-block p-2 rounded" style="background:rgba(0,0,0,0.25); font-size:10px; word-break:break-all;">${LP.escHtml(d.publicKey || '')}</code>`
        : '<span class="text-warning">SSH CA not initialized yet. Click Init CA.</span>';
      const certs = LP.asArray(d.certs);
      if (!certs.length) {
        tbody.innerHTML = '<tr><td colspan="4" class="text-center text-muted py-2">No ephemeral certs issued.</td></tr>';
        return;
      }
      tbody.innerHTML = certs.map(c => {
        const revH = LP.registerInlineHandler('click', () => SecurityCenter.revokeSshCert(c.id));
        return `<tr style="border-bottom:1px solid rgba(255,255,255,0.04); font-size:11.5px;">
          <td>${LP.escHtml(c.principal)}</td>
          <td class="text-muted">${LP.escHtml((c.validUntil || '').replace('T', ' ').slice(0, 16))}</td>
          <td>${c.revoked ? '<span class="badge bg-danger">revoked</span>' : '<span class="badge bg-success">active</span>'}</td>
          <td class="text-end">${c.revoked ? '' : `<button class="btn btn-sm btn-outline-danger py-0 px-2" data-lp-on-click="${revH}">Revoke</button>`}</td>
        </tr>`;
      }).join('');
    } catch (_) {}
  },

  async initSshCa() {
    try {
      await this._req('POST', '/api/hijack/ssh-ca/init');
      LP.success('Ephemeral SSH CA initialized.');
      await this.loadSshCa();
    } catch (err) {
      LP.error('Init CA failed: ' + (err.message || err));
    }
  },

  async signSshCert() {
    const principal = document.getElementById('hjSshPrincipal').value.trim();
    const publicKey = document.getElementById('hjSshPubKey').value.trim();
    const ttlHours = parseInt(document.getElementById('hjSshTtl').value, 10) || 2;
    if (!principal || !publicKey) return LP.warning('Enter principal and SSH public key.');
    try {
      const res = await this._req('POST', '/api/hijack/ssh-ca/sign', { principal, publicKey, ttlHours });
      document.getElementById('hjSignedCertOut').textContent = res?.data?.certificate || '';
      LP.success(`Issued ${ttlHours}h SSH certificate for ${principal}`);
      await this.loadSshCa();
    } catch (err) {
      LP.error('Sign cert failed: ' + (err.message || err));
    }
  },

  async revokeSshCert(id) {
    try {
      await this._req('POST', `/api/hijack/ssh-ca/revoke/${encodeURIComponent(id)}`);
      await this.loadSshCa();
    } catch (err) {
      LP.error('Revoke failed: ' + (err.message || err));
    }
  },

  async loadEgress() {
    const tbody = document.getElementById('scEgressBody');
    if (!tbody) return;
    try {
      const res = await this._req('GET', '/api/hijack/egress');
      const conns = LP.asArray(res?.data, 'connections');
      if (!conns.length) {
        tbody.innerHTML = '<tr><td colspan="4" class="text-center text-muted py-2">No established public egress connections.</td></tr>';
        return;
      }
      tbody.innerHTML = conns.map(c => {
        const killH = LP.registerInlineHandler('click', () => SecurityCenter.containEgress(c.pid, c.remoteIp));
        return `<tr style="border-bottom:1px solid rgba(255,255,255,0.04); font-size:11.5px;">
          <td>${LP.escHtml(c.process || 'unknown')} <span class="text-muted">(${c.pid ?? '-'})</span></td>
          <td class="font-monospace">${LP.escHtml(c.remote)}</td>
          <td>${c.suspicious ? '<span class="badge bg-danger">high</span>' : '<span class="badge bg-secondary">low</span>'}</td>
          <td class="text-end"><button class="btn btn-sm btn-outline-danger py-0 px-2" data-lp-on-click="${killH}">Block</button></td>
        </tr>`;
      }).join('');
    } catch (_) {}
  },

  async containEgress(pid, remoteIp) {
    if (!(await LP.confirm(`Block egress IP ${LP.escHtml(remoteIp)}${pid ? ` and kill PID ${LP.escHtml(String(pid))}` : ''}?`, 'Contain Egress'))) return;
    try {
      await this._req('POST', '/api/hijack/egress/contain', { pid: pid || null, remoteIp });
      LP.success(`Contained egress to ${remoteIp}`);
      await this.loadEgress();
    } catch (err) {
      LP.error('Containment failed: ' + (err.message || err));
    }
  },

  async loadPersistence() {
    const out = document.getElementById('scPersistenceOut');
    if (!out) return;
    try {
      const res = await this._req('GET', '/api/hijack/persistence');
      const d = res?.data || {};
      const ld = LP.asArray(d.ldSoPreload);
      const u0 = LP.asArray(d.uid0NonRoot);
      out.innerHTML = `
        <div class="mb-1">Risk Flags: <strong class="${d.riskFlags > 0 ? 'text-danger' : 'text-success'}">${d.riskFlags ?? 0}</strong></div>
        <div class="mb-1"><code>/etc/ld.so.preload</code>: ${ld.length ? `<span class="text-danger">${LP.escHtml(ld.join(', '))}</span>` : '<span class="text-success">clean</span>'}</div>
        <div class="mb-1">Non-root UID 0: ${u0.length ? `<span class="text-danger">${LP.escHtml(u0.join(', '))}</span>` : '<span class="text-success">none</span>'}</div>
        <div class="mb-1"><code>ptrace_scope</code>: <strong>${LP.escHtml(String(d.ptraceScope ?? 'unknown'))}</strong></div>
        <div class="mb-1">Root authorized_keys: <strong>${d.rootAuthorizedKeysCount ?? 0}</strong></div>
        <div><code>cron.d</code>: ${LP.asArray(d.cronD).length} file(s) &middot; <code>sudoers.d</code>: ${LP.asArray(d.sudoersD).length} file(s)</div>`;
    } catch (_) {}
  },

  async loadMonitors() {
    const tbody = document.getElementById('scMonitorsBody');
    if (!tbody) return;
    try {
      const res = await this._req('GET', '/api/hijack/monitors');
      const items = LP.asArray(res?.data, 'monitors');
      if (!items.length) {
        tbody.innerHTML = '<tr><td colspan="4" class="text-center text-muted py-2">No DNS/CT/ARP monitors configured.</td></tr>';
        return;
      }
      tbody.innerHTML = items.map(m => {
        const delH = LP.registerInlineHandler('click', () => SecurityCenter.deleteMonitor(m.id));
        return `<tr style="border-bottom:1px solid rgba(255,255,255,0.04); font-size:12px;">
          <td><code>${LP.escHtml(m.kind)}</code></td>
          <td>${LP.escHtml(m.target)}</td>
          <td><span class="badge ${m.status === 'drift' ? 'bg-danger' : 'bg-success'}">${LP.escHtml(m.status)}</span></td>
          <td class="text-end"><button class="btn btn-sm btn-outline-danger py-0 px-2" data-lp-on-click="${delH}">&times;</button></td>
        </tr>`;
      }).join('');
    } catch (_) {}
  },

  async addMonitor() {
    const kind = document.getElementById('hjMonKind').value;
    const target = document.getElementById('hjMonTarget').value.trim() || 'default-gateway';
    try {
      await this._req('POST', '/api/hijack/monitors', { kind, target });
      document.getElementById('hjMonTarget').value = '';
      LP.success('Anti-hijacking monitor added.');
      await this.loadMonitors();
    } catch (err) {
      LP.error('Add monitor failed: ' + (err.message || err));
    }
  },

  async deleteMonitor(id) {
    try {
      await this._req('DELETE', `/api/hijack/monitors/${encodeURIComponent(id)}`);
      await this.loadMonitors();
    } catch (err) {
      LP.error('Delete monitor failed: ' + (err.message || err));
    }
  },

  async checkMonitors() {
    try {
      const res = await this._req('POST', '/api/hijack/monitors/check');
      const d = res?.data || {};
      if ((d.drifts ?? 0) > 0) LP.error(`ALERT: ${d.drifts} hijacking drift(s) detected!`);
      else LP.success(`Checked ${d.checked ?? 0} monitor(s) — no drift.`);
      await this.loadMonitors();
    } catch (err) {
      LP.error('Monitor check failed: ' + (err.message || err));
    }
  },

  async loadSessionPolicy() {
    try {
      const res = await this._req('GET', '/api/hijack/session-policy');
      const p = res?.data || {};
      document.getElementById('hjBindSubnet').checked = !!p.bindIpSubnet;
      document.getElementById('hjBindUa').checked = !!p.bindUserAgent;
      document.getElementById('hjStepUp').checked = !!p.stepUpDestructiveActions;
      document.getElementById('hjTravel').checked = !!p.impossibleTravelAlert;
      document.getElementById('hjMaxSess').value = p.maxConcurrentSessions ?? 5;
    } catch (_) {}
  },

  async saveSessionPolicy() {
    try {
      await this._req('POST', '/api/hijack/session-policy', {
        bindIpSubnet: document.getElementById('hjBindSubnet').checked,
        bindUserAgent: document.getElementById('hjBindUa').checked,
        stepUpDestructiveActions: document.getElementById('hjStepUp').checked,
        impossibleTravelAlert: document.getElementById('hjTravel').checked,
        maxConcurrentSessions: parseInt(document.getElementById('hjMaxSess').value, 10) || 5,
      });
      LP.success('Session anti-hijacking policy saved.');
    } catch (err) {
      LP.error('Save policy failed: ' + (err.message || err));
    }
  },

  async revokeAllSessions() {
    if (!(await LP.confirm('Revoke ALL active sessions across all users? Everyone will have to log in again.', 'Revoke All Sessions'))) return;
    try {
      const res = await this._req('POST', '/api/hijack/sessions/revoke-all', {});
      LP.success(`Revoked ${res?.data?.revoked ?? 0} active session(s).`);
    } catch (err) {
      LP.error('Revoke failed: ' + (err.message || err));
    }
  },

  // ── V5: SOAR Playbooks, Incident Cases & Panic Lockdown ────────────────────
  async loadSoarAll() {
    await Promise.allSettled([this.loadSoarOverview(), this.loadPlaybooks(), this.loadCases()]);
  },

  async loadSoarOverview() {
    const badge = document.getElementById('soarPanicBadge');
    if (!badge) return;
    try {
      const res = await this._req('GET', '/api/soar/overview');
      const active = !!res?.data?.panicLockdownActive;
      badge.textContent = active ? 'LOCKDOWN ACTIVE' : 'Standby';
      badge.className = 'badge ' + (active ? 'bg-danger' : 'bg-success');
    } catch (_) {}
  },

  async panicAction(action) {
    const msg = action === 'engage'
      ? 'ENGAGE Emergency Panic Lockdown? Under-Attack Mode will activate and ALL active sessions will be revoked.'
      : 'Release Emergency Panic Lockdown and disable Under-Attack Mode?';
    if (!(await LP.confirm(msg, 'Panic Lockdown'))) return;
    try {
      await this._req('POST', '/api/soar/panic-lockdown', { action });
      LP.success(action === 'engage' ? 'Panic Lockdown ENGAGED!' : 'Panic Lockdown released.');
      await Promise.all([this.loadSoarAll(), this.loadGatewayStatus()]);
    } catch (err) {
      LP.error('Panic lockdown failed: ' + (err.message || err));
    }
  },

  async loadPlaybooks() {
    const tbody = document.getElementById('scPlaybooksBody');
    if (!tbody) return;
    try {
      const res = await this._req('GET', '/api/soar/playbooks');
      const items = LP.asArray(res?.data, 'playbooks');
      tbody.innerHTML = items.map(p => {
        const runH = LP.registerInlineHandler('click', () => SecurityCenter.runPlaybook(p.id));
        const togH = LP.registerInlineHandler('click', () => SecurityCenter.togglePlaybook(p.id, !p.enabled));
        return `<tr style="border-bottom:1px solid rgba(255,255,255,0.04); font-size:12px;">
          <td><strong>${LP.escHtml(p.name)}</strong><div class="small text-muted">${LP.escHtml(p.triggerType)}</div></td>
          <td>${p.runCount ?? 0}</td>
          <td class="text-end">
            <button class="btn btn-sm ${p.enabled ? 'btn-outline-success' : 'btn-outline-secondary'} py-0 px-2 me-1" data-lp-on-click="${togH}">${p.enabled ? 'On' : 'Off'}</button>
            <button class="btn btn-sm btn-outline-info py-0 px-2" data-lp-on-click="${runH}">Run</button>
          </td>
        </tr>`;
      }).join('');
    } catch (_) {}
  },

  async togglePlaybook(id, enabled) {
    try {
      await this._req('POST', `/api/soar/playbooks/${encodeURIComponent(id)}/toggle`, { enabled });
      await this.loadPlaybooks();
    } catch (err) {
      LP.error('Toggle playbook failed: ' + (err.message || err));
    }
  },

  async runPlaybook(id) {
    try {
      const res = await this._req('POST', `/api/soar/playbooks/${encodeURIComponent(id)}/run`, {});
      const results = LP.asArray(res?.data, 'results');
      const skipped = results.filter(r => r && r.skipped);
      if (skipped.length > 0 && skipped.length === results.length) {
        LP.warning(`Playbook finished, ${skipped.length} action(s) skipped (e.g. ${skipped[0].skipped}).`);
      } else if (skipped.length > 0) {
        LP.success(`SOAR playbook executed (${skipped.length} action(s) skipped).`);
      } else {
        LP.success('SOAR playbook executed.');
      }
      await this.loadSoarAll();
    } catch (err) {
      LP.error('Run playbook failed: ' + (err.message || err));
    }
  },

  async loadCases() {
    const tbody = document.getElementById('scCasesBody');
    if (!tbody) return;
    try {
      const res = await this._req('GET', '/api/soar/cases');
      const items = LP.asArray(res?.data, 'cases');
      if (!items.length) {
        tbody.innerHTML = '<tr><td colspan="4" class="text-center text-muted py-3">No incident cases opened.</td></tr>';
        return;
      }
      tbody.innerHTML = items.map(c => {
        const resH = LP.registerInlineHandler('click', () => SecurityCenter.setCaseStatus(c.id, 'resolved'));
        const stixH = LP.registerInlineHandler('click', () => SecurityCenter.downloadCaseStix(c.id));
        const sevCls = c.severity === 'critical' ? 'bg-danger' : c.severity === 'high' ? 'bg-warning text-dark' : 'bg-info text-dark';
        return `<tr style="border-bottom:1px solid rgba(255,255,255,0.04); font-size:12px;">
          <td><span class="badge ${sevCls} me-1">${LP.escHtml(c.severity)}</span>${LP.escHtml(c.title)}</td>
          <td class="font-monospace">${LP.escHtml(c.srcIp || '-')}</td>
          <td><span class="badge bg-secondary">${LP.escHtml(c.status)}</span></td>
          <td class="text-end">
            <button class="btn btn-sm btn-outline-info py-0 px-2 me-1" data-lp-on-click="${stixH}">STIX</button>
            ${c.status !== 'resolved' ? `<button class="btn btn-sm btn-outline-success py-0 px-2" data-lp-on-click="${resH}">Close</button>` : ''}
          </td>
        </tr>`;
      }).join('');
    } catch (_) {}
  },

  async createCase() {
    const title = document.getElementById('soarCaseTitle').value.trim();
    const severity = document.getElementById('soarCaseSev').value;
    const srcIp = document.getElementById('soarCaseIp').value.trim() || null;
    if (!title) return LP.warning('Enter a case title.');
    try {
      await this._req('POST', '/api/soar/cases', { title, severity, srcIp });
      document.getElementById('soarCaseTitle').value = '';
      document.getElementById('soarCaseIp').value = '';
      LP.success('Incident case created.');
      await this.loadCases();
    } catch (err) {
      LP.error('Create case failed: ' + (err.message || err));
    }
  },

  async setCaseStatus(id, status) {
    try {
      await this._req('POST', `/api/soar/cases/${encodeURIComponent(id)}/status`, { status });
      await this.loadCases();
    } catch (err) {
      LP.error('Update case failed: ' + (err.message || err));
    }
  },

  async downloadCaseStix(id) {
    try {
      const res = await this._req('GET', `/api/soar/cases/${encodeURIComponent(id)}/stix`);
      const blob = new Blob([JSON.stringify(res?.data || {}, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `case-${id}.stix.json`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
    } catch (err) {
      LP.error('STIX export failed: ' + (err.message || err));
    }
  },

  // ── V6: Fleet Mesh Bans, Interop & AI Co-Pilot ─────────────────────────────
  async loadInteropAll() {
    await Promise.allSettled([this.loadMeshBans(), this.loadSinks()]);
  },

  async loadMeshBans() {
    const tbody = document.getElementById('scMeshBansBody');
    if (!tbody) return;
    try {
      const res = await this._req('GET', '/api/fleet/mesh-bans');
      const items = LP.asArray(res?.data, 'bans');
      if (!items.length) {
        tbody.innerHTML = '<tr><td colspan="3" class="text-center text-muted py-2">No fleet mesh bans yet.</td></tr>';
        return;
      }
      tbody.innerHTML = items.map(b => `<tr style="border-bottom:1px solid rgba(255,255,255,0.04); font-size:12px;">
        <td class="font-monospace">${LP.escHtml(b.target)}</td>
        <td class="small text-muted">${LP.escHtml(b.originNode)}</td>
        <td>${b.propagatedCount ?? 0}</td>
      </tr>`).join('');
    } catch (_) {}
  },

  async createMeshBan() {
    const target = document.getElementById('meshBanTarget').value.trim();
    const reason = document.getElementById('meshBanReason').value.trim();
    if (!target) return LP.warning('Enter a public IPv4 or CIDR.');
    try {
      const res = await this._req('POST', '/api/fleet/mesh-ban', { target, reason });
      document.getElementById('meshBanTarget').value = '';
      document.getElementById('meshBanReason').value = '';
      LP.success(`Mesh ban propagated to ${res?.data?.propagatedNodes ?? 0} peer node(s).`);
      await Promise.all([this.loadMeshBans(), this.loadBlocklist()]);
    } catch (err) {
      LP.error('Mesh ban failed: ' + (err.message || err));
    }
  },

  async exportSiem(format) {
    try {
      const res = await this._req('GET', `/api/interop/export?format=${encodeURIComponent(format)}&limit=100`);
      const payload = res?.data?.payload;
      const text = typeof payload === 'string' ? payload : JSON.stringify(payload, null, 2);
      const ext = format === 'cef' ? 'cef.log' : `${format}.json`;
      const blob = new Blob([text], { type: format === 'cef' ? 'text/plain' : 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `panelku-xdr-${ext}`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      LP.success(`Exported ${format.toUpperCase()} bundle.`);
    } catch (err) {
      LP.error('Export failed: ' + (err.message || err));
    }
  },

  async loadSinks() {
    const tbody = document.getElementById('scSinksBody');
    if (!tbody) return;
    try {
      const res = await this._req('GET', '/api/interop/sinks');
      const items = LP.asArray(res?.data, 'sinks');
      if (!items.length) {
        tbody.innerHTML = '<tr><td colspan="4" class="text-center text-muted py-2">No external SIEM sinks configured.</td></tr>';
        return;
      }
      tbody.innerHTML = items.map(s => {
        const tstH = LP.registerInlineHandler('click', () => SecurityCenter.testSink(s.id));
        const delH = LP.registerInlineHandler('click', () => SecurityCenter.deleteSink(s.id));
        return `<tr style="border-bottom:1px solid rgba(255,255,255,0.04); font-size:11.5px;">
          <td>${LP.escHtml(s.name)}</td>
          <td><code>${LP.escHtml(s.sinkType)}</code></td>
          <td class="small text-muted">${LP.escHtml(s.lastStatus || 'idle')}</td>
          <td class="text-end">
            <button class="btn btn-sm btn-outline-info py-0 px-2 me-1" data-lp-on-click="${tstH}">Test</button>
            <button class="btn btn-sm btn-outline-danger py-0 px-2" data-lp-on-click="${delH}">&times;</button>
          </td>
        </tr>`;
      }).join('');
    } catch (_) {}
  },

  async addSink() {
    const name = document.getElementById('sinkName').value.trim();
    const sinkType = document.getElementById('sinkType').value;
    const endpoint = document.getElementById('sinkEndpoint').value.trim();
    if (!name || !endpoint) return LP.warning('Enter sink name and endpoint.');
    try {
      await this._req('POST', '/api/interop/sinks', { name, sinkType, endpoint, format: 'ecs' });
      document.getElementById('sinkName').value = '';
      document.getElementById('sinkEndpoint').value = '';
      LP.success('Interop sink added.');
      await this.loadSinks();
    } catch (err) {
      LP.error('Add sink failed: ' + (err.message || err));
    }
  },

  async testSink(id) {
    try {
      const res = await this._req('POST', `/api/interop/sinks/${encodeURIComponent(id)}/test`);
      if (res?.data?.ok) LP.success('Sink connectivity test passed.');
      else LP.warning('Sink test result: ' + (res?.data?.status || 'failed'));
      await this.loadSinks();
    } catch (err) {
      LP.error('Sink test failed: ' + (err.message || err));
    }
  },

  async deleteSink(id) {
    try {
      await this._req('DELETE', `/api/interop/sinks/${encodeURIComponent(id)}`);
      await this.loadSinks();
    } catch (err) {
      LP.error('Delete sink failed: ' + (err.message || err));
    }
  },

  async askCopilot() {
    const prompt = document.getElementById('aiCopilotPrompt').value.trim();
    const out = document.getElementById('aiCopilotOut');
    if (!prompt) return LP.warning('Enter a security question.');
    out.textContent = 'Analyzing XDR context (secrets redacted)...';
    try {
      const res = await this._req('POST', '/api/interop/ai-copilot', { prompt });
      out.textContent = res?.data?.answer || 'No response.';
    } catch (err) {
      out.textContent = 'Co-Pilot error: ' + (err.message || err);
    }
  },

  async _buildSecurityCenterReportConfig() {
    const [
      alertsRes,
      casesRes,
      blockedRes,
      meshRes,
      edrIncRes,
      persistRes,
      playbooksRes,
      gwStatusRes,
      canariesRes,
    ] = await Promise.all([
      this._req('GET', '/api/xdr/alerts').catch(() => null),
      this._req('GET', '/api/soar/cases').catch(() => null),
      this._req('GET', '/api/gateway/blocklist').catch(() => null),
      this._req('GET', '/api/fleet/mesh-bans').catch(() => null),
      this._req('GET', '/api/edr/incidents').catch(() => null),
      this._req('GET', '/api/hijack/persistence').catch(() => null),
      this._req('GET', '/api/soar/playbooks').catch(() => null),
      this._req('GET', '/api/gateway/status').catch(() => null),
      this._req('GET', '/api/edr/canaries').catch(() => null),
    ]);

    const alerts = LP.asArray(alertsRes?.data, 'alerts');
    const cases = LP.asArray(casesRes?.data, 'cases');
    const blocked = LP.asArray(blockedRes?.data, 'entries', 'blockedIps', 'ips');
    const meshBans = LP.asArray(meshRes?.data, 'bans', 'entries');
    const edrIncidents = LP.asArray(edrIncRes?.data, 'incidents');
    const persistItems = LP.asArray(persistRes?.data, 'items', 'findings', 'entries');
    const playbooks = LP.asArray(playbooksRes?.data, 'playbooks');
    const canaries = LP.asArray(canariesRes?.data, 'canaries');
    const gw = gwStatusRes?.data || {};
    const gwCfg = gw.config || {};

    const openAlerts = alerts.filter(a => a.status !== 'resolved' && a.status !== 'closed').length;
    const critAlerts = alerts.filter(a => String(a.severity).toLowerCase() === 'critical').length;
    const threatLevel = document.getElementById('scThreatBadge')?.textContent || 'NORMAL';
    const activePlaybooks = playbooks.filter(p => p.enabled).length;

    const preventionControls = [
      ['Edge Gateway Under-Attack Shield (PoW)', gwCfg.underAttackMode ? 'ACTIVE' : 'STANDBY', `Difficulty ${gwCfg.powDifficulty ?? 3}`],
      ['Auto-Ban HTTP 429 Flood', (gwCfg.autoBan429Threshold ?? 0) > 0 ? 'ACTIVE' : 'OFF', `Threshold ${gwCfg.autoBan429Threshold ?? 0}x / API Limit ${gwCfg.apiRateLimitPerMin ?? '-'}/m`],
      ['Kernel nftables Hardware Blocklist', gw.nftables?.available ? 'ACTIVE' : 'INACTIVE', `${gw.nftables?.totalEntries ?? blocked.length} entries synced`],
      ['Ransomware Canary Traps', canaries.length > 0 ? 'ACTIVE' : 'INACTIVE', `${canaries.length} direktori terjaga`],
      ['SOAR Automated Playbooks', activePlaybooks > 0 ? 'ACTIVE' : 'OFF', `${activePlaybooks}/${playbooks.length} playbook aktif`],
      ...playbooks.map(p => [
        `Playbook: ${p.name || p.id}`,
        p.enabled ? 'ACTIVE' : 'OFF',
        `Trigger: ${p.triggerType || '-'} | Dijalankan: ${p.runCount ?? 0}x`,
      ]),
    ];

    const allBlockedIps = [
      ...blocked.map(b => [
        b.cidr ? `${b.ip}/${b.cidr}` : (b.ip || '-'),
        b.source || 'Edge Gateway',
        b.reason || '-',
        b.expiresAt || 'Permanen',
      ]),
      ...meshBans.map(m => [
        m.target || m.ip || '-',
        'Fleet Mesh Ban',
        m.reason || '-',
        m.expiresAt || 'Permanen',
      ]),
    ];

    const threatFiles = [
      ...edrIncidents.map(inc => [
        inc.createdAt || '-',
        inc.filePath || inc.path || inc.target || '-',
        inc.kind || inc.type || 'EDR / Ransomware',
        inc.detail || inc.reason || (inc.entropy ? `Entropy ${inc.entropy}` : '-'),
        inc.status || (inc.resolved ? 'resolved' : 'open'),
      ]),
      ...persistItems.map(p => [
        p.mtime || p.detectedAt || '-',
        p.path || p.unit || p.name || '-',
        `Persistence (${p.kind || p.type || 'host'})`,
        p.detail || p.command || '-',
        p.suspicious ? 'HIGH' : 'INFO',
      ]),
    ];

    return {
      filename: 'laporan-keamanan-xdr-lengkap',
      category: 'LAPORAN KEAMANAN & INSIDEN',
      title: 'Laporan Keamanan Terpadu XDR, EDR, Anti-DDoS & SOAR',
      subtitle: 'Korelasi Ancaman, IP Diblokir, File Berbahaya, Kasus Insiden & Kontrol Pencegahan Otomatis',
      classification: 'CONFIDENTIAL — SECURITY OPERATIONS',
      summary: [
        { label: 'Level Ancaman', value: threatLevel, tone: threatLevel === 'NORMAL' ? 'success' : 'danger' },
        { label: 'Alert XDR Terbuka', value: `${openAlerts} (${critAlerts} Critical)`, tone: openAlerts > 0 ? 'warning' : 'success' },
        { label: 'IP Diblokir Total', value: allBlockedIps.length, tone: 'danger' },
        { label: 'File / Persistence Ancaman', value: threatFiles.length, tone: threatFiles.length > 0 ? 'danger' : 'success' },
        { label: 'Pencegahan Otomatis Aktif', value: `${activePlaybooks} Playbook + ${canaries.length} Canary`, tone: 'info' },
      ],
      sections: [
        {
          title: '1. Fungsi Pencegahan Otomatis yang Berjalan (Auto-Prevention & SOAR)',
          columns: ['Mekanisme / Playbook', 'Status', 'Detail Konfigurasi / Eksekusi'],
          rows: preventionControls,
        },
        {
          title: '2. Daftar IP yang Diblokir (Edge Gateway & Fleet Mesh)',
          columns: ['IP / CIDR', 'Sumber Blokir', 'Alasan Pemblokiran', 'Masa Berlaku'],
          rows: allBlockedIps.slice(0, 150),
        },
        {
          title: '3. File & Persistence yang Menjadi Ancaman (EDR / FIM / Ransomware)',
          columns: ['Waktu Deteksi', 'Path File / Unit', 'Kategori Ancaman', 'Indikator / Detail', 'Status'],
          rows: threatFiles.slice(0, 150),
        },
        {
          title: '4. Alert Korelasi XDR & Saran Penanganan (MITRE ATT&CK)',
          columns: ['Waktu', 'Rule / MITRE', 'Judul Insiden', 'IP Sumber', 'Saran Penanganan Utama', 'Severity', 'Status'],
          rows: alerts.slice(0, 100).map(a => [
            a.updatedAt || a.createdAt || '-',
            a.mitreTechnique || a.ruleId || '-',
            a.title || '-',
            a.srcIp || 'host',
            Array.isArray(a.remediation) && a.remediation.length > 0 ? a.remediation[0] : '-',
            a.severity || 'medium',
            a.status || 'open',
          ]),
        },
        {
          title: '5. Daftar Kasus Insiden (SOAR Case Management)',
          columns: ['ID Kasus', 'Judul Insiden', 'Assignee', 'Dibuat', 'Severity', 'Status'],
          rows: cases.slice(0, 100).map(c => [
            c.id || '-',
            c.title || '-',
            c.assignee || 'Unassigned',
            c.createdAt || '-',
            c.severity || 'medium',
            c.status || 'open',
          ]),
        },
      ],
    };
  },

  async exportReportPDF() {
    LP.loading(true);
    try { LP.ReportExporter.exportPDF(await this._buildSecurityCenterReportConfig()); }
    finally { LP.loading(false); }
  },

  async exportReportExcel() {
    LP.loading(true);
    try { LP.ReportExporter.exportExcel(await this._buildSecurityCenterReportConfig()); }
    finally { LP.loading(false); }
  },

  async exportReportCSV() {
    LP.loading(true);
    try { LP.ReportExporter.exportCSV(await this._buildSecurityCenterReportConfig()); }
    finally { LP.loading(false); }
  },
};

window.SecurityCenter = SecurityCenter;
document.addEventListener('DOMContentLoaded', async () => {
  await LP.init();
  SecurityCenter.refreshAll();
});
