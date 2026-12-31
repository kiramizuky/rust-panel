const WAFPage = {
  async init() {
    await this.loadRules();
    await this.loadFail2BanLogs();
    await this.scanSecurity();
  },

  async loadRules() {
    const tbody = document.getElementById('wafTableBody');
    tbody.innerHTML = '<tr><td colspan="5" style="text-align:center;padding:20px;color:var(--text-muted)">Loading...</td></tr>';
    
    try {
      const res = await LP.get('/waf/rules');
      if (res?.success) {
        const rules = LP.asArray(res.data, 'rules');

        LP.paginate(rules, 10, 'wafTableBody', 'wafPagination', r => `
          <tr>
            <td style="font-weight:500;text-transform:uppercase;">${LP.escHtml(r.type.replace('_', ' '))}</td>
            <td><span class="lp-badge lp-badge-primary" style="font-family:var(--font-mono);">${LP.escHtml(r.value)}</span></td>
            <td>
              <span class="lp-badge ${r.action === 'allow' ? 'lp-badge-success' : 'lp-badge-danger'}">
                ${LP.escHtml(r.action)}
              </span>
            </td>
            <td style="color:var(--text-secondary);font-size:12px;">${LP.escHtml(r.description || '-')}</td>
            <td style="text-align:right">
              <button class="btn-lp btn-lp-ghost btn-lp-sm" data-lp-on-click="${LP.registerInlineHandler('click', function (_event) { LP.call('WAFPage.deleteRule', (LP.encJsArg(r._id || r.id)))
    })}" style="color:var(--accent-danger)">
                <i class="bi bi-trash"></i> Delete
              </button>
            </td>
          </tr>
        `, 'No WAF rules found', 5);
      } else {
        tbody.innerHTML = `<tr><td colspan="5" style="text-align:center;padding:20px;color:var(--accent-danger)">Error: ${LP.escHtml(res?.message || 'Failed to load WAF rules')}</td></tr>`;
      }
    } catch (err) {
      tbody.innerHTML = '<tr><td colspan="5" style="text-align:center;padding:20px;color:var(--accent-danger)">Failed to load WAF rules</td></tr>';
    }
  },

  showAddModal() {
    new bootstrap.Modal(document.getElementById('addRuleModal')).show();
  },

  async addRule(e) {
    e.preventDefault();
    const type = document.getElementById('ruleType').value;
    const value = document.getElementById('ruleValue').value;
    const action = document.getElementById('ruleAction').value;
    const description = document.getElementById('ruleDescription').value;

    try {
      const res = await LP.post('/waf/rules', { type, value, action, description });
      if (res?.success) {
        LP.toast('WAF Rule added successfully', 'success');
        bootstrap.Modal.getInstance(document.getElementById('addRuleModal')).hide();
        document.getElementById('addRuleForm').reset();
        this.loadRules();
      } else {
        LP.toast(res?.message || 'Failed to add WAF rule', 'error');
      }
    } catch {
      LP.toast('Error adding WAF rule', 'error');
    }
  },

  async deleteRule(id) {
    if (!(await LP.confirm('Are you sure you want to delete this rule?', 'Delete Rule'))) return;
    
    try {
      const res = await LP.delete(`/waf/rules/${id}`);
      if (res?.success) {
        LP.toast('Rule deleted', 'success');
        this.loadRules();
      } else {
        LP.toast(res?.message || 'Failed to delete rule', 'error');
      }
    } catch (err) {
      LP.toast('Connection error', 'error');
    }
  },

  async loadFail2BanLogs() {
    const logsEl = document.getElementById('fail2banLogs');
    logsEl.textContent = 'Loading Fail2Ban logs...';
    try {
      const res = await LP.get('/waf/fail2ban/logs');
      if (res?.success) {
        const logs = Array.isArray(res.data) ? res.data : LP.asArray(res.data, 'logs');
        if (logs.length > 0) {
          logsEl.textContent = logs.join('\n');
        } else if (res.data && res.data.installed === false) {
          logsEl.textContent = 'Fail2Ban is not installed on this server.';
        } else if (res.data && res.data.active === false) {
          logsEl.textContent = 'Fail2Ban service is stopped.';
        } else {
          logsEl.textContent = (res.data?.status && res.data.status.trim()) || 'No Fail2Ban intrusion events logged yet.';
        }
      } else {
        logsEl.textContent = 'Failed to load Fail2Ban logs.';
      }
    } catch {
      logsEl.textContent = 'Error loading Fail2Ban logs.';
    }
  },

  askAILog() {
    const logs = document.getElementById('fail2banLogs').textContent;
    window.askAI("Tolong jelaskan log Fail2Ban ini dan rekomendasinya.", { logType: 'fail2ban', logText: logs });
  },

  async scanSecurity() {
    const listEl = document.getElementById('securityAdvisorList');
    listEl.innerHTML = '<p class="text-muted mb-0" style="font-size:13px;"><i class="spinner-border spinner-border-sm me-1"></i> Running comprehensive security & vulnerability scan...</p>';
    
    try {
      const res = await LP.get('/waf/security/scan');
      if (res?.success && res.data) {
        const summary = res.data.summary || {};
        const score = res.data.score ?? summary.score ?? 100;
        const findings = LP.asArray(res.data, 'findings');
        
        const scoreTextEl = document.getElementById('securityScoreText');
        scoreTextEl.textContent = score;
        
        const ringEl = document.getElementById('securityScoreRing');
        if (score >= 90) {
          ringEl.style.borderColor = '#10b981';
          scoreTextEl.style.color = '#10b981';
        } else if (score >= 75) {
          ringEl.style.borderColor = '#3b82f6';
          scoreTextEl.style.color = '#3b82f6';
        } else if (score >= 50) {
          ringEl.style.borderColor = '#f59e0b';
          scoreTextEl.style.color = '#f59e0b';
        } else {
          ringEl.style.borderColor = '#ef4444';
          scoreTextEl.style.color = '#ef4444';
        }
        
        if (findings.length === 0) {
          listEl.innerHTML = '<div class="p-3 rounded" style="background:rgba(16,185,129,0.1); border:1px solid rgba(16,185,129,0.2);"><p class="text-success mb-0" style="font-size:13px;"><i class="bi bi-shield-check me-2"></i><strong>Excellent Security Posture!</strong> No vulnerabilities or configuration flaws detected.</p></div>';
        } else {
          listEl.innerHTML = findings.map(f => {
            const sevBadge = f.severity === 'critical' ? 'badge bg-danger' : (f.severity === 'high' ? 'badge bg-warning text-dark' : 'badge bg-secondary');
            return `
              <div class="d-flex justify-content-between align-items-center p-2 rounded mb-2" style="background:rgba(255,255,255,0.02); border:1px solid rgba(255,255,255,0.06);">
                <div style="flex:1; min-width:0; padding-right:12px;">
                  <div style="display:flex; align-items:center; gap:6px; flex-wrap:wrap;">
                    <span class="${sevBadge}" style="font-size:9px; text-transform:uppercase;">${LP.escHtml(f.severity)}</span>
                    <span class="badge bg-dark" style="font-size:9px; border:1px solid rgba(255,255,255,0.1);">${LP.escHtml(f.category || 'Security')}</span>
                    <strong style="font-size:12.5px; color:var(--text-primary);">${LP.escHtml(f.title)}</strong>
                  </div>
                  <small class="text-muted d-block" style="font-size:11px; margin-top:2px;">${LP.escHtml(f.description)}</small>
                  ${(f.recommendation || f.remediation) ? `<small class="text-info d-block" style="font-size:10.5px; margin-top:2px;"><i class="bi bi-lightbulb me-1"></i>${LP.escHtml(f.recommendation || f.remediation)}</small>` : ''}
                </div>
                ${((f.canAutoFix && f.fixAction) || (f.remediable && f.id)) ? `
                  <button class="btn-lp btn-lp-primary btn-lp-sm" style="font-size:11px; padding:4px 10px; height:28px; white-space:nowrap;" data-lp-on-click="${LP.registerInlineHandler('click', function (_event) { LP.call('WAFPage.fixIssue', (LP.encJsArg(f.fixAction || f.id)))
    })}">
                    <i class="bi bi-magic me-1"></i> Auto Fix
                  </button>
                ` : ''}
              </div>
            `;
          }).join('');
        }
      } else {
        listEl.innerHTML = `<p class="text-danger mb-0" style="font-size:13px;">${LP.escHtml(res?.message || 'Failed to load security scan')}</p>`;
      }
    } catch {
      listEl.innerHTML = '<p class="text-danger mb-0" style="font-size:13px;">Failed to execute security audit scan.</p>';
    }
  },

  async fixIssue(fixAction) {
    if (!(await LP.confirm(`Apply automated remediation for this security issue?`, 'Apply Security Fix'))) return;

    LP.toast('Applying security remediation...', 'info');
    try {
      const res = await LP.post('/waf/security/fix', { findingId: fixAction, fixAction });
      if (res?.success) {
        LP.toast(res.message || 'Security fix applied successfully!', 'success');
        this.scanSecurity();
      } else {
        LP.toast(res?.message || 'Failed to apply security fix', 'error');
      }
    } catch {
      LP.toast('Error applying security fix', 'error');
    }
  },

  // ── Real-Time GeoIP Threat Map & Geo-Shield ────────────────
  async loadThreatMap() {
    try {
      const range = this._threatTimeRange || '24h';
      let url = `/waf/threat-map?range=${encodeURIComponent(range)}`;
      if (range === 'custom') {
        const startEl = document.getElementById('tmStartDate');
        const endEl = document.getElementById('tmEndDate');
        if (startEl?.value) url += `&startDate=${encodeURIComponent(startEl.value)}`;
        if (endEl?.value) url += `&endDate=${encodeURIComponent(endEl.value)}`;
      }
      const res = await LP.get(url);
      if (res?.success && res.data) {
        this.renderThreatMap(res.data);
      }
    } catch {
      LP.toast('Failed to load Threat Map data', 'error');
    }
  },

  changeThreatTimeRange(range) {
    this._threatTimeRange = range;
    const customContainer = document.getElementById('tmCustomDateContainer');
    if (customContainer) {
      if (range === 'custom') {
        customContainer.style.display = 'inline-flex';
        const startEl = document.getElementById('tmStartDate');
        const endEl = document.getElementById('tmEndDate');
        if (startEl && !startEl.value) {
          const d = new Date();
          d.setDate(d.getDate() - 7);
          startEl.value = d.toISOString().split('T')[0];
        }
        if (endEl && !endEl.value) {
          endEl.value = new Date().toISOString().split('T')[0];
        }
      } else {
        customContainer.style.display = 'none';
      }
    }
    this.loadThreatMap();
  },

  applyCustomDateRange() {
    this._threatTimeRange = 'custom';
    this.loadThreatMap();
  },

  renderThreatMap(data) {
    document.getElementById('tmTotalThreats').textContent = data.totalThreats || 0;
    document.getElementById('tmUniqueIps').textContent = data.uniqueIps || 0;
    document.getElementById('tmTopCountry').textContent = (LP.asArray(data.topAttackingCountries)[0]?.countryName) || 'None';
    document.getElementById('tmBlockedCount').textContent = data.blockedCountriesList?.length || 0;

    // Populate country select dropdown
    const selectEl = document.getElementById('geoBlockCountrySelect');
    if (selectEl && data.allCountryOptions) {
      selectEl.innerHTML = '<option value="">-- Choose Country --</option>' +
        LP.asArray(data.allCountryOptions).map(c => `<option value="${c.code}">${LP.escHtml(c.name)} (${c.code})</option>`).join('');
    }

    // Render Country Bars
    const barsEl = document.getElementById('tmCountryBars');
    if (barsEl) {
      if (LP.asArray(data.countries).length === 0) {
        barsEl.innerHTML = '<p class="text-muted" style="font-size:12px;">No intrusion events recorded yet.</p>';
      } else {
        barsEl.innerHTML = LP.asArray(data.countries).slice(0, 8).map(c => `
          <div>
            <div style="display:flex; justify-content:space-between; font-size:11.5px; margin-bottom:4px;">
              <span style="font-weight:600; color:var(--text-primary);">
                <span class="badge bg-secondary me-1" style="font-size:9px;">${LP.escHtml(c.countryCode)}</span>
                ${LP.escHtml(c.countryName)}
              </span>
              <span class="text-muted font-mono">${c.count} threats (${c.percentage}%)</span>
            </div>
            <div class="progress" style="height:6px; background:var(--pk-surface-2); border-radius:3px;">
              <div class="progress-bar bg-danger" style="width: ${c.percentage}%; border-radius:3px;"></div>
            </div>
          </div>
        `).join('');
      }
    }

    // Store threat list for pagination & filtering
    this._allThreats = LP.asArray(data.threats);
    this._filteredThreats = [...this._allThreats];
    this._threatsPage = 1;
    this.renderWorldThreatMap(data);
    this.renderThreatFeed();
  },

  _mapZoom: 1,
  _mapPanX: 0,
  _mapPanY: 0,
  _mapHeatmap: true,
  _mapPanBound: false,
  _lastThreatMapData: null,

  toggleMapAnimation() {
    const wrap = document.getElementById('wafWorldMapWrap');
    const btn = document.getElementById('btnWafMapPause');
    if (!wrap) return;
    const paused = wrap.classList.toggle('waf-map-paused');
    if (btn) {
      btn.innerHTML = paused
        ? '<i class="bi bi-play-fill"></i>'
        : '<i class="bi bi-pause-fill"></i>';
      btn.title = paused ? 'Resume Animation' : 'Pause Animation';
    }
  },

  toggleMapHeatmap() {
    this._mapHeatmap = !this._mapHeatmap;
    const btn = document.getElementById('btnWafMapHeatmap');
    if (btn) btn.classList.toggle('active', this._mapHeatmap);
    if (this._lastThreatMapData) this.renderWorldThreatMap(this._lastThreatMapData);
  },

  toggleMapFullscreen() {
    const card = document.getElementById('wafMapCard');
    const btn = document.getElementById('btnWafMapFullscreen');
    if (!card) return;
    if (!document.fullscreenElement) {
      if (card.requestFullscreen) card.requestFullscreen().catch(() => {});
      if (btn) btn.innerHTML = '<i class="bi bi-fullscreen-exit"></i>';
    } else {
      if (document.exitFullscreen) document.exitFullscreen().catch(() => {});
      if (btn) btn.innerHTML = '<i class="bi bi-fullscreen"></i>';
    }
  },

  zoomMap(dirOrDelta) {
    let factor = 1;
    if (dirOrDelta === 'in') factor = 1.35;
    else if (dirOrDelta === 'out') factor = 1 / 1.35;
    else if (typeof dirOrDelta === 'number' && Number.isFinite(dirOrDelta)) factor = dirOrDelta;
    const next = Math.max(1.0, Math.min(4.5, (this._mapZoom || 1) * factor));
    this._mapZoom = next;
    if (next <= 1.001) {
      this._mapZoom = 1;
      this._mapPanX = 0;
      this._mapPanY = 0;
    }
    this._applyMapTransform();
  },

  resetMapView() {
    this._mapZoom = 1;
    this._mapPanX = 0;
    this._mapPanY = 0;
    this._applyMapTransform();
  },

  _applyMapTransform() {
    const vp = document.getElementById('wafMapViewport');
    const lbl = document.getElementById('wafMapZoomLabel');
    const z = this._mapZoom || 1;
    if (vp) {
      const cx = 500;
      const cy = 260;
      const tx = this._mapPanX || 0;
      const ty = this._mapPanY || 0;
      vp.setAttribute('transform', `translate(${(cx + tx).toFixed(1)}, ${(cy + ty).toFixed(1)}) scale(${z.toFixed(3)}) translate(${-cx}, ${-cy})`);
    }
    if (lbl) lbl.textContent = `${z.toFixed(1)}×`;
  },

  _bindMapPanZoom() {
    if (this._mapPanBound) return;
    const wrap = document.getElementById('wafWorldMapWrap');
    if (!wrap) return;
    this._mapPanBound = true;

    let dragging = false;
    let startX = 0;
    let startY = 0;
    let originPanX = 0;
    let originPanY = 0;

    wrap.addEventListener('wheel', (ev) => {
      if (!ev.target.closest('#wafWorldMapSvg')) return;
      ev.preventDefault();
      this.zoomMap(ev.deltaY < 0 ? 1.18 : 1 / 1.18);
    }, { passive: false });

    wrap.addEventListener('mousedown', (ev) => {
      if (ev.button !== 0 || ev.target.closest('.waf-origin-pin') || ev.target.closest('.waf-map-hud')) return;
      if ((this._mapZoom || 1) <= 1.01) return;
      dragging = true;
      startX = ev.clientX;
      startY = ev.clientY;
      originPanX = this._mapPanX || 0;
      originPanY = this._mapPanY || 0;
      wrap.classList.add('waf-map-dragging');
    });

    window.addEventListener('mousemove', (ev) => {
      if (!dragging) return;
      const rect = wrap.getBoundingClientRect();
      const scaleX = rect.width ? 1000 / rect.width : 1;
      const scaleY = rect.height ? 520 / rect.height : 1;
      const maxPanX = ((this._mapZoom || 1) - 1) * 480;
      const maxPanY = ((this._mapZoom || 1) - 1) * 250;
      this._mapPanX = Math.max(-maxPanX, Math.min(maxPanX, originPanX + (ev.clientX - startX) * scaleX));
      this._mapPanY = Math.max(-maxPanY, Math.min(maxPanY, originPanY + (ev.clientY - startY) * scaleY));
      this._applyMapTransform();
    });

    window.addEventListener('mouseup', () => {
      if (!dragging) return;
      dragging = false;
      wrap.classList.remove('waf-map-dragging');
    });

    document.addEventListener('fullscreenchange', () => {
      const btn = document.getElementById('btnWafMapFullscreen');
      if (btn) {
        btn.innerHTML = document.fullscreenElement
          ? '<i class="bi bi-fullscreen-exit"></i>'
          : '<i class="bi bi-fullscreen"></i>';
      }
    });
  },

  _projectGeo(lat, lng) {
    const mapMeta = window.PANELKU_WORLD_MAP || { width: 1000, height: 520, latMin: -58, latMax: 83 };
    const latMin = mapMeta.latMin ?? -58;
    const latMax = mapMeta.latMax ?? 83;
    const w = mapMeta.width ?? 1000;
    const h = mapMeta.height ?? 520;
    const clampedLat = Math.max(latMin, Math.min(latMax, Number(lat)));
    const x = ((Number(lng) + 180) / 360) * w;
    const y = ((latMax - clampedLat) / (latMax - latMin)) * h;
    return {
      x: Math.max(6, Math.min(w - 6, x)),
      y: Math.max(6, Math.min(h - 6, y)),
    };
  },

  _threatArcColor(category) {
    const c = String(category || '').toLowerCase();
    if (c.includes('xdr') || c.includes('exploit') || c.includes('edr')) return '#ef4444';
    if (c.includes('honeypot') || c.includes('scan') || c.includes('trap')) return '#f59e0b';
    return '#38bdf8';
  },

  renderWorldThreatMap(data) {
    this._lastThreatMapData = data;
    this._bindMapPanZoom();

    const serverGeo = data.serverGeo || {
      countryCode: 'ID',
      countryName: 'Indonesia',
      city: 'Server Host',
      lat: -6.2088,
      lng: 106.8456,
    };

    // Floating HUD: Server Geo
    const lblEl = document.getElementById('tmServerGeoLabel');
    const coordEl = document.getElementById('tmServerGeoCoords');
    if (lblEl) {
      lblEl.textContent = `${serverGeo.city || 'Server Host'}, ${serverGeo.countryName || serverGeo.countryCode}`;
    }
    if (coordEl) {
      coordEl.textContent = `${Number(serverGeo.lat).toFixed(2)}, ${Number(serverGeo.lng).toFixed(2)}${serverGeo.isp ? ' · ' + serverGeo.isp : ''}`;
    }

    // Attack Vectors card
    const vecEl = document.getElementById('tmVectorBars');
    if (vecEl) {
      const vecs = LP.asArray(data.vectorCounts);
      if (!vecs.length) {
        vecEl.innerHTML = '<div class="text-muted" style="font-size:11.5px;">No attack vectors recorded.</div>';
      } else {
        vecEl.innerHTML = vecs.slice(0, 5).map(v => {
          const col = this._threatArcColor(v.category);
          return `<div>
            <div class="d-flex justify-content-between" style="font-size:11px; margin-bottom:3px;">
              <span style="color:var(--text-primary); font-weight:600;">${LP.escHtml(v.category)}</span>
              <span class="text-muted font-mono">${v.count} (${v.percentage}%)</span>
            </div>
            <div class="progress" style="height:5px; background:var(--pk-surface-2); border-radius:3px;">
              <div class="progress-bar" style="width:${v.percentage}%; background:${col}; border-radius:3px;"></div>
            </div>
          </div>`;
        }).join('');
      }
    }

    // Live Incoming Stream (Latest 8)
    const streamEl = document.getElementById('tmLiveStream');
    if (streamEl) {
      const latest = LP.asArray(data.threats).slice(0, 8);
      if (!latest.length) {
        streamEl.innerHTML = '<div class="text-muted" style="font-size:11.5px;">No recent attacks detected.</div>';
      } else {
        streamEl.innerHTML = latest.map(t => {
          const col = this._threatArcColor(t.category);
          const loc = [t.city, t.countryCode].filter(Boolean).join(', ') || 'Unknown';
          const h = LP.registerInlineHandler('click', () => {
            const s = document.getElementById('tmThreatSearchInput');
            if (s) s.value = t.ip || '';
            WAFPage.filterThreats(t.ip || '');
          });
          return `<div role="button" tabindex="0" class="p-2 rounded" data-lp-on-click="${h}" style="background:var(--pk-surface-2); border:1px solid var(--pk-border); cursor:pointer;">
            <div class="d-flex justify-content-between align-items-center mb-1">
              <span class="font-mono fw-semibold" style="font-size:11.5px; color:var(--text-primary);">
                <i class="bi bi-circle-fill me-1" style="color:${col}; font-size:7px;"></i>${LP.escHtml(t.ip)}
              </span>
              <span class="badge bg-secondary" style="font-size:9px;">${LP.escHtml(t.countryCode || 'XX')}</span>
            </div>
            <div class="d-flex justify-content-between text-muted" style="font-size:10.5px;">
              <span class="text-truncate" style="max-width:140px;">${LP.escHtml(loc)}</span>
              <span>${LP.escHtml(this._formatThreatTime(t.timestamp))}</span>
            </div>
          </div>`;
        }).join('');
      }
    }

    // Hero Stage: Authentic Natural Earth SVG World Threat Map
    const svg = document.getElementById('wafWorldMapSvg');
    const tooltip = document.getElementById('wafMapTooltip');
    const badge = document.getElementById('tmActiveArcsBadge');
    const wrap = document.getElementById('wafWorldMapWrap');
    if (!svg) return;

    // Country stats for choropleth heatmap
    const countryStats = new Map();
    LP.asArray(data.countries).forEach(c => {
      const cc = String(c.countryCode || '').toUpperCase();
      if (!cc) return;
      countryStats.set(cc, { count: Number(c.count || 0), name: c.countryName || cc, pct: Number(c.percentage || 0) });
    });
    LP.asArray(data.threats).forEach(t => {
      const cc = String(t.countryCode || '').toUpperCase();
      if (!cc || cc === 'LAN' || cc === 'HOST' || cc === 'XX') return;
      if (!countryStats.has(cc)) {
        countryStats.set(cc, { count: 0, name: t.countryName || cc, pct: 0 });
      }
      if (!LP.asArray(data.countries).length) {
        countryStats.get(cc).count += 1;
      }
    });
    const maxCountryCount = Math.max(1, ...Array.from(countryStats.values()).map(v => v.count));

    // Blocked countries (Geo-Shield)
    const blockedSet = new Set(
      LP.asArray(data.blockedCountriesList).map(x => String(typeof x === 'string' ? x : (x?.code || x?.countryCode || '')).toUpperCase()).filter(Boolean)
    );

    let out = `<defs>
      <filter id="wafGlow" x="-40%" y="-40%" width="180%" height="180%">
        <feGaussianBlur stdDeviation="2.4" result="blur" />
        <feMerge>
          <feMergeNode in="blur" />
          <feMergeNode in="SourceGraphic" />
        </feMerge>
      </filter>
      <pattern id="wafBlockedHatch" width="7" height="7" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
        <line x1="0" y1="0" x2="0" y2="7" stroke="#e11d48" stroke-width="2" stroke-opacity="0.55" />
      </pattern>
    </defs>`;

    out += `<g id="wafMapViewport">`;

    // Layer 1: Graticule (every 30 deg) + subtle Equator line
    for (let lng = -150; lng <= 150; lng += 30) {
      const gx = ((lng + 180) / 360) * 1000;
      out += `<line x1="${gx.toFixed(1)}" y1="0" x2="${gx.toFixed(1)}" y2="520" class="waf-grid-line" />`;
    }
    for (let lat = -30; lat <= 60; lat += 30) {
      const gy = ((83 - lat) / 141) * 520;
      const cls = lat === 0 ? 'waf-equator-line' : 'waf-grid-line';
      out += `<line x1="0" y1="${gy.toFixed(1)}" x2="1000" y2="${gy.toFixed(1)}" class="${cls}" />`;
    }

    // Layer 2: Authentic Natural Earth 110m countries
    const mapCountries = (window.PANELKU_WORLD_MAP && Array.isArray(window.PANELKU_WORLD_MAP.countries))
      ? window.PANELKU_WORLD_MAP.countries
      : [];

    if (mapCountries.length) {
      mapCountries.forEach((cty) => {
        const cc = String(cty.c || '').toUpperCase();
        const stat = countryStats.get(cc);
        const count = stat ? stat.count : 0;
        const isBlocked = blockedSet.has(cc);
        let cls = 'waf-country';
        if (this._mapHeatmap && count > 0) {
          const ratio = count / maxCountryCount;
          if (ratio >= 0.6) cls += ' waf-heat-3';
          else if (ratio >= 0.25) cls += ' waf-heat-2';
          else cls += ' waf-heat-1';
        }
        if (isBlocked) cls += ' waf-country-blocked';
        out += `<path class="${cls}" data-cc="${LP.escHtml(cc)}" data-cname="${LP.escHtml(cty.n || cc)}" data-count="${count}" data-blocked="${isBlocked ? '1' : '0'}" d="${cty.d}" />`;
        if (isBlocked) {
          out += `<path class="waf-country-hatch" d="${cty.d}" fill="url(#wafBlockedHatch)" pointer-events="none" />`;
        }
      });
    } else {
      // Minimal fallback if world-map-data.js failed to load
      const fallback = [
        'M 80 75 L 270 65 L 265 185 L 195 235 L 110 155 Z',
        'M 235 260 L 345 295 L 295 430 L 230 350 Z',
        'M 455 75 L 575 95 L 555 155 L 448 135 Z',
        'M 460 175 L 598 205 L 550 390 L 452 275 Z',
        'M 565 65 L 895 95 L 810 235 L 595 190 Z',
        'M 800 325 L 910 330 L 890 420 L 795 380 Z',
      ];
      fallback.forEach(d => { out += `<path class="waf-country" d="${d}" />`; });
    }

    const srv = this._projectGeo(serverGeo.lat, serverGeo.lng);

    // Group external geolocated threats into attack origins
    const originsMap = new Map();
    LP.asArray(data.threats).forEach(t => {
      const lat = Number(t.lat);
      const lng = Number(t.lng);
      if (!Number.isFinite(lat) || !Number.isFinite(lng) || (Math.abs(lat) < 0.01 && Math.abs(lng) < 0.01)) return;
      if (t.countryCode === 'LAN' || t.countryCode === 'HOST') return;
      const key = `${t.countryCode}|${t.city || ''}|${lat.toFixed(1)}|${lng.toFixed(1)}`;
      if (!originsMap.has(key)) {
        originsMap.set(key, {
          key,
          ip: t.ip,
          countryCode: t.countryCode,
          countryName: t.countryName,
          city: t.city || '',
          isp: t.isp || '',
          category: t.category,
          lat,
          lng,
          count: 0,
        });
      }
      originsMap.get(key).count += 1;
    });

    const origins = Array.from(originsMap.values())
      .sort((a, b) => b.count - a.count)
      .slice(0, 35);

    if (badge) badge.textContent = `${origins.length} Arc${origins.length === 1 ? '' : 's'}`;

    // Layer 3: Dual-stroke Glowing Attack Arcs + Luminous Comet Packets
    origins.forEach((o, idx) => {
      const p = this._projectGeo(o.lat, o.lng);
      const color = this._threatArcColor(o.category);
      const dist = Math.hypot(srv.x - p.x, srv.y - p.y);
      const lift = Math.min(145, Math.max(30, dist * 0.28));
      const mx = (p.x + srv.x) / 2;
      const my = Math.max(14, (p.y + srv.y) / 2 - lift);
      const pathD = `M ${p.x.toFixed(1)} ${p.y.toFixed(1)} Q ${mx.toFixed(1)} ${my.toFixed(1)} ${srv.x.toFixed(1)} ${srv.y.toFixed(1)}`;
      const sw = Math.min(2.8, 1.1 + Math.log2(o.count + 1) * 0.45);
      // Soft glow under-stroke
      out += `<path class="waf-arc-glow" d="${pathD}" stroke="${color}" stroke-width="${(sw + 2.4).toFixed(2)}" opacity="0.20" />`;
      // Animated dashed foreground trajectory
      out += `<path class="waf-arc" d="${pathD}" stroke="${color}" stroke-width="${sw.toFixed(2)}" opacity="0.88" />`;
      // Luminous comet packet
      if (idx < 18) {
        const dur = (2.1 + (idx % 5) * 0.35).toFixed(2);
        const begin = (-(idx * 0.27)).toFixed(2);
        out += `<g filter="url(#wafGlow)">
          <circle r="4.2" fill="${color}" opacity="0.65" />
          <circle r="2.0" fill="#ffffff" />
          <animateMotion dur="${dur}s" begin="${begin}s" repeatCount="indefinite" path="${pathD}" />
        </g>`;
      }
    });

    // Layer 4: Origin Beacons + Smart non-overlapping labels for Top 5
    const placedLabels = [];
    origins.forEach((o, idx) => {
      const p = this._projectGeo(o.lat, o.lng);
      const color = this._threatArcColor(o.category);
      const r = Math.min(7.5, 3.6 + Math.log2(o.count + 1) * 0.9);
      out += `<g class="waf-origin-pin" data-origin-idx="${idx}" style="cursor:pointer;">`;
      if (idx < 6) {
        out += `<circle class="waf-origin-pulse" cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="${(r + 2).toFixed(1)}" fill="none" stroke="${color}" stroke-width="1.2" />`;
      }
      out += `<circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="${(r + 3.5).toFixed(1)}" fill="${color}" opacity="0.2" />
        <circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="${r.toFixed(1)}" fill="${color}" stroke="#ffffff" stroke-width="1.1" />`;

      if (idx < 5) {
        const tooClose = placedLabels.some(lp => Math.hypot(lp.x - p.x, lp.y - p.y) < 54);
        if (!tooClose && Math.hypot(srv.x - p.x, srv.y - p.y) > 46) {
          placedLabels.push(p);
          const lx = p.x > 890 ? p.x - 56 : p.x + 10;
          const ly = p.y - 10;
          const labelTxt = `${o.countryCode} · ${o.count}`;
          out += `<g pointer-events="none">
            <rect x="${lx.toFixed(1)}" y="${ly.toFixed(1)}" width="48" height="15" rx="4" class="waf-label-pill" />
            <text x="${(lx + 24).toFixed(1)}" y="${(ly + 10.5).toFixed(1)}" text-anchor="middle" class="waf-label-text">${LP.escHtml(labelTxt)}</text>
          </g>`;
        }
      }
      out += `</g>`;
    });

    // Layer 5: Protected Server Beacon (dual radar rings + pill label)
    const srvLabelText = `SERVER · ${String(serverGeo.city || serverGeo.countryCode || 'HOST').toUpperCase().slice(0, 14)}`;
    const srvPillW = Math.max(76, srvLabelText.length * 6.4 + 14);
    const srvPillX = srv.x > 820 ? srv.x - srvPillW - 12 : srv.x + 12;
    out += `
      <g filter="url(#wafGlow)">
        <circle class="waf-radar-ring" cx="${srv.x.toFixed(1)}" cy="${srv.y.toFixed(1)}" r="10" fill="none" stroke="#10b981" stroke-width="2" />
        <circle class="waf-radar-ring waf-radar-ring-delay" cx="${srv.x.toFixed(1)}" cy="${srv.y.toFixed(1)}" r="10" fill="none" stroke="#34d399" stroke-width="1.5" />
        <circle cx="${srv.x.toFixed(1)}" cy="${srv.y.toFixed(1)}" r="6" fill="#10b981" stroke="#ffffff" stroke-width="2" />
      </g>
      <g pointer-events="none">
        <rect x="${srvPillX.toFixed(1)}" y="${(srv.y - 9).toFixed(1)}" width="${srvPillW.toFixed(1)}" height="18" rx="5" fill="#064e3b" fill-opacity="0.92" stroke="#10b981" stroke-width="1" />
        <text x="${(srvPillX + srvPillW / 2).toFixed(1)}" y="${(srv.y + 3.5).toFixed(1)}" text-anchor="middle" fill="#a7f3d0" font-size="9.5" font-weight="700" font-family="JetBrains Mono, monospace">${LP.escHtml(srvLabelText)}</text>
      </g>
    `;

    out += `</g>`;
    svg.innerHTML = out;
    this._applyMapTransform();

    // Bind tooltips & click interactions
    if (tooltip && wrap) {
      const moveTooltip = (ev) => {
        const rect = wrap.getBoundingClientRect();
        const left = Math.min(rect.width - 215, Math.max(8, ev.clientX - rect.left + 14));
        const top = Math.min(rect.height - 110, Math.max(8, ev.clientY - rect.top + 14));
        tooltip.style.left = `${left}px`;
        tooltip.style.top = `${top}px`;
      };

      // Country hover & click (filter + select Geo-Shield dropdown)
      svg.querySelectorAll('.waf-country[data-cc]').forEach(el => {
        el.addEventListener('mouseenter', (ev) => {
          const cc = el.getAttribute('data-cc') || 'XX';
          const cname = el.getAttribute('data-cname') || cc;
          const cnt = Number(el.getAttribute('data-count') || 0);
          const blocked = el.getAttribute('data-blocked') === '1';
          tooltip.innerHTML = `
            <div class="fw-bold mb-1">${LP.escHtml(cname)} <span class="badge bg-secondary ms-1" style="font-size:9px;">${LP.escHtml(cc)}</span></div>
            <div class="d-flex align-items-center gap-1 flex-wrap mb-1">
              <span class="badge ${cnt > 0 ? 'bg-danger' : 'bg-secondary'}">${cnt} threat${cnt === 1 ? '' : 's'}</span>
              ${blocked ? '<span class="badge bg-dark border border-danger text-danger">Geo-Blocked</span>' : ''}
            </div>
            <div class="text-muted" style="font-size:10px;">Click to filter &amp; preselect Geo-Shield</div>
          `;
          tooltip.style.display = 'block';
          moveTooltip(ev);
        });
        el.addEventListener('mousemove', moveTooltip);
        el.addEventListener('mouseleave', () => { tooltip.style.display = 'none'; });
        el.addEventListener('click', () => {
          const cc = el.getAttribute('data-cc') || '';
          const s = document.getElementById('tmThreatSearchInput');
          if (s) s.value = cc;
          this.filterThreats(cc);
          const sel = document.getElementById('geoBlockCountrySelect');
          if (sel && cc) sel.value = cc;
        });
      });

      // Origin pin hover & click
      svg.querySelectorAll('.waf-origin-pin').forEach(pin => {
        const idx = parseInt(pin.getAttribute('data-origin-idx'), 10);
        const o = origins[idx];
        if (!o) return;
        pin.addEventListener('mouseenter', (ev) => {
          tooltip.innerHTML = `
            <div class="fw-bold mb-1">${LP.escHtml(o.countryName || o.countryCode)} <span class="badge bg-secondary ms-1" style="font-size:9px;">${LP.escHtml(o.countryCode)}</span></div>
            ${o.city ? `<div class="text-muted">${LP.escHtml(o.city)}${o.isp ? ' · ' + LP.escHtml(o.isp) : ''}</div>` : ''}
            <div class="font-mono mt-1">IP: <strong>${LP.escHtml(o.ip)}</strong></div>
            <div class="mt-1"><span class="badge bg-danger">${o.count} threat${o.count === 1 ? '' : 's'}</span> <span class="text-muted">${LP.escHtml(o.category)}</span></div>
          `;
          tooltip.style.display = 'block';
          moveTooltip(ev);
        });
        pin.addEventListener('mousemove', moveTooltip);
        pin.addEventListener('mouseleave', () => { tooltip.style.display = 'none'; });
        pin.addEventListener('click', (ev) => {
          ev.stopPropagation();
          const s = document.getElementById('tmThreatSearchInput');
          if (s) s.value = o.ip || '';
          this.filterThreats(o.ip || '');
        });
      });
    }
  },

  _formatThreatTime(ts) {
    if (!ts) return 'Just now';
    try {
      const d = new Date(ts);
      if (isNaN(d.getTime())) return ts;
      const now = new Date();
      const diffSec = Math.floor((now - d) / 1000);
      if (diffSec < 60) return `${Math.max(1, diffSec)}s ago`;
      if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
      if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
      return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
    } catch {
      return ts;
    }
  },

  _formatFullTimestamp(ts) {
    if (!ts) return '-';
    try {
      const d = new Date(ts);
      if (isNaN(d.getTime())) return ts;
      return d.toLocaleString(undefined, { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' });
    } catch {
      return ts;
    }
  },

  filterThreats(keyword) {
    const q = (keyword || '').trim().toLowerCase();
    if (!q) {
      this._filteredThreats = [...this._allThreats];
    } else {
      this._filteredThreats = this._allThreats.filter(t => 
        (t.ip && t.ip.toLowerCase().includes(q)) ||
        (t.countryName && t.countryName.toLowerCase().includes(q)) ||
        (t.countryCode && t.countryCode.toLowerCase().includes(q)) ||
        (t.target && t.target.toLowerCase().includes(q)) ||
        (t.category && t.category.toLowerCase().includes(q)) ||
        (t.reason && t.reason.toLowerCase().includes(q))
      );
    }
    this._threatsPage = 1;
    this.renderThreatFeed();
  },

  changeThreatsPage(newPage) {
    const totalPages = Math.ceil(this._filteredThreats.length / (this._threatsPerPage || 10)) || 1;
    if (newPage < 1 || newPage > totalPages) return;
    this._threatsPage = newPage;
    this.renderThreatFeed();
  },

  toggleThreatDetail(id) {
    if (!this._openThreatIds) this._openThreatIds = new Set();
    const detailRow = document.getElementById(`threatDetail-${id}`);
    const chevron = document.getElementById(`threatChevron-${id}`);
    if (!detailRow) return;

    if (this._openThreatIds.has(id)) {
      this._openThreatIds.delete(id);
      detailRow.style.display = 'none';
      if (chevron) chevron.className = 'bi bi-chevron-right text-muted';
    } else {
      this._openThreatIds.add(id);
      detailRow.style.display = 'table-row';
      if (chevron) chevron.className = 'bi bi-chevron-down text-primary';
    }
  },

  renderThreatFeed() {
    const tbody = document.getElementById('tmThreatsTableBody');
    const pagContainer = document.getElementById('tmThreatsPagination');
    const countBadge = document.getElementById('tmThreatCountBadge');

    if (!this._openThreatIds) this._openThreatIds = new Set();
    const perPage = this._threatsPerPage || 10;

    if (countBadge) {
      const rangeLabels = {
        '24h': '24 JAM',
        'today': 'HARI INI',
        'yesterday': 'KEMARIN',
        '7d': '7 HARI',
        '30d': '30 HARI',
        'all': 'SEMUA WAKTU',
        'custom': 'RENTANG KHUSUS'
      };
      const rangeText = rangeLabels[this._threatTimeRange || '24h'] || '24 JAM';
      countBadge.textContent = `${rangeText}: ${this._allThreats.length} THREATS`;
    }

    if (!tbody) return;

    if (!this._filteredThreats || this._filteredThreats.length === 0) {
      tbody.innerHTML = '<tr><td colspan="8" class="text-center text-muted py-4"><i class="bi bi-shield-check text-success me-2"></i>No recent blocked attacks matching filter</td></tr>';
      if (pagContainer) pagContainer.innerHTML = '';
      return;
    }

    const totalPages = Math.ceil(this._filteredThreats.length / perPage) || 1;
    if (this._threatsPage > totalPages) this._threatsPage = totalPages;

    const start = (this._threatsPage - 1) * perPage;
    const end = start + perPage;
    const pageItems = this._filteredThreats.slice(start, end);

    tbody.innerHTML = pageItems.map(t => {
      const isOpen = this._openThreatIds.has(t.id);
      const chevronClass = isOpen ? 'bi bi-chevron-down text-primary' : 'bi bi-chevron-right text-muted';
      const detailDisplay = isOpen ? 'table-row' : 'none';

      return `
        <tr class="threat-main-row" data-lp-on-click="${LP.registerInlineHandler('click', function (_event) { if (_event?.target?.closest('button')) return; WAFPage.toggleThreatDetail((t.id))
    })}" style="cursor:pointer; transition: background .15s;">
          <td style="text-align:center; padding-left:12px; width:32px;">
            <i class="bi ${chevronClass}" id="threatChevron-${t.id}" style="font-size:12px;"></i>
          </td>
          <td class="font-mono" style="font-weight:600; color:var(--text-primary); white-space:nowrap;">
            ${LP.escHtml(t.ip)}
          </td>
          <td style="white-space:nowrap;">
            <span class="badge bg-dark border border-secondary" style="font-size:9.5px; margin-right:4px;">${LP.escHtml(t.countryCode)}</span>
            ${LP.escHtml(t.countryName)}
          </td>
          <td>
            <span class="badge" style="background:rgba(255,255,255,0.08); font-size:10.5px; max-width:140px; text-overflow:ellipsis; overflow:hidden; display:inline-block; vertical-align:middle;" title="${LP.escHtml(t.target || '')}">
              ${LP.escHtml(t.target || t.category || 'Intrusion')}
            </span>
          </td>
          <td style="font-size:11px; color:var(--text-muted); white-space:nowrap;" title="${LP.escHtml(t.timestamp || '')}">
            ${this._formatThreatTime(t.timestamp || t.lastSeen)}
          </td>
          <td class="font-mono" style="font-weight:700;">${t.count}</td>
          <td>
            <span class="lp-badge lp-badge-danger" style="font-size:10px;"><span class="lp-badge-dot"></span>${LP.escHtml(t.action || 'BLOCKED')}</span>
          </td>
          <td style="text-align:right; white-space:nowrap;" data-lp-on-click="${LP.registerInlineHandler('click', function (event) { event.stopPropagation()
    })}">
            <button class="btn-lp btn-lp-ghost btn-lp-sm text-danger" data-lp-on-click="${LP.registerInlineHandler('click', function (_event) { WAFPage.quickBlockIp((LP.escHtml(t.ip)))
    })}" style="font-size:11px; padding:2px 8px;" title="Permanent IP Block">
              <i class="bi bi-slash-circle me-1"></i> Block
            </button>
          </td>
        </tr>
        <tr id="threatDetail-${t.id}" class="threat-detail-row" style="display:${detailDisplay}; background:var(--pk-surface-2); border-left:3px solid var(--danger-color, #ef4444);">
          <td colspan="8" style="padding:16px 20px;">
            <div class="row g-3" style="font-size:11.5px;">
              <div class="col-12 col-md-4">
                <div class="text-muted mb-1" style="font-size:10.5px; text-transform:uppercase; font-weight:600;"><i class="bi bi-clock me-1 text-info"></i> Timestamp</div>
                <div class="font-mono" style="color:var(--text-primary);">${this._formatFullTimestamp(t.timestamp || t.lastSeen)}</div>
                <div class="text-muted" style="font-size:10.5px;">Relative: ${this._formatThreatTime(t.timestamp || t.lastSeen)}</div>
              </div>
              <div class="col-12 col-md-4">
                <div class="text-muted mb-1" style="font-size:10.5px; text-transform:uppercase; font-weight:600;"><i class="bi bi-crosshair me-1 text-warning"></i> Target / Probe Path</div>
                <div class="font-mono text-warning" style="word-break:break-all;">${LP.escHtml(t.target || '/')}</div>
                <div class="text-muted" style="font-size:10.5px;">Category: ${LP.escHtml(t.category || 'Intrusion')}</div>
              </div>
              <div class="col-12 col-md-4">
                <div class="text-muted mb-1" style="font-size:10.5px; text-transform:uppercase; font-weight:600;"><i class="bi bi-geo-alt me-1 text-danger"></i> Geo Origin &amp; Location</div>
                <div style="color:var(--text-primary);">${LP.escHtml(t.countryName)} (${LP.escHtml(t.countryCode)})</div>
                <div class="text-muted font-mono" style="font-size:10.5px;">Lat/Lng: ${t.lat}, ${t.lng}</div>
              </div>
              <div class="col-12 col-md-8">
                <div class="text-muted mb-1" style="font-size:10.5px; text-transform:uppercase; font-weight:600;"><i class="bi bi-laptop me-1 text-secondary"></i> Client User-Agent</div>
                <div class="font-mono" style="background:var(--pk-surface-1); padding:6px 10px; border-radius:6px; font-size:10.5px; color:var(--text-primary); border:1px solid var(--pk-border); word-break:break-all;">
                  ${LP.escHtml(t.userAgent || 'Unknown')}
                </div>
              </div>
              <div class="col-12 col-md-4">
                <div class="text-muted mb-1" style="font-size:10.5px; text-transform:uppercase; font-weight:600;"><i class="bi bi-shield-exclamation me-1 text-danger"></i> Block Reason</div>
                <div class="text-danger" style="font-weight:600;">${LP.escHtml(t.reason || 'Automated Intrusion Block')}</div>
                <div class="mt-2 d-flex gap-2">
                  <button class="btn-lp btn-lp-sm btn-lp-ghost text-info" data-lp-on-click="${LP.registerInlineHandler('click', function (_event) { LP.copy((LP.escHtml(t.ip)), 'IP Copied to clipboard!')
    })}" style="font-size:11px; padding:3px 8px;">
                    <i class="bi bi-clipboard me-1"></i> Copy IP
                  </button>
                </div>
              </div>
              ${t.payload ? `
              <div class="col-12">
                <div class="text-muted mb-1" style="font-size:10.5px; text-transform:uppercase; font-weight:600;"><i class="bi bi-file-earmark-code me-1 text-info"></i> Payload / Request Fragment</div>
                <pre class="font-mono mb-0" style="background:var(--pk-surface-1); padding:8px 12px; border-radius:6px; font-size:11px; color:var(--accent-danger, #ef4444); border:1px solid var(--pk-border); overflow-x:auto;">${LP.escHtml(t.payload)}</pre>
              </div>` : ''}
            </div>
          </td>
        </tr>
      `;
    }).join('');

    if (pagContainer) {
      if (totalPages > 1) {
        pagContainer.innerHTML = `
          <div class="d-flex justify-content-between align-items-center flex-wrap gap-2">
            <span class="text-muted" style="font-size:11.5px;">
              Showing <strong>${start + 1}</strong> to <strong>${Math.min(end, this._filteredThreats.length)}</strong> of <strong>${this._filteredThreats.length}</strong> attacks
            </span>
            <div class="btn-group" style="gap:4px;">
              <button class="btn-lp btn-lp-sm btn-lp-ghost" ${this._threatsPage === 1 ? 'disabled' : ''} data-lp-on-click="${LP.registerInlineHandler('click', function (_event) { WAFPage.changeThreatsPage((WAFPage._threatsPage - 1))
    })}">
                <i class="bi bi-chevron-left me-1"></i> Prev
              </button>
              <span class="btn-lp btn-lp-sm btn-lp-ghost" style="pointer-events:none; font-weight:600;">
                Page ${this._threatsPage} / ${totalPages}
              </span>
              <button class="btn-lp btn-lp-sm btn-lp-ghost" ${this._threatsPage === totalPages ? 'disabled' : ''} data-lp-on-click="${LP.registerInlineHandler('click', function (_event) { WAFPage.changeThreatsPage((WAFPage._threatsPage + 1))
    })}">
                Next <i class="bi bi-chevron-right ms-1"></i>
              </button>
            </div>
          </div>
        `;
      } else {
        pagContainer.innerHTML = `
          <div class="text-muted" style="font-size:11px;">
            Showing all <strong>${this._filteredThreats.length}</strong> recorded attack events
          </div>
        `;
      }
    }
  },

  async quickBlockIp(ip) {
    if (!(await LP.confirm(`Add permanent WAF block rule for ${LP.escHtml(ip)}?`, 'Block IP'))) return;
    try {
      const res = await LP.post('/waf/rules', {
        type: 'ip',
        value: ip,
        action: 'block',
        description: 'Auto-blocked from Threat Map live feed',
      });
      if (res?.success) {
        LP.toast(`IP ${ip} permanently blocked in WAF`, 'success');
        this.loadRules();
      } else {
        LP.toast(res?.message || 'Failed to block IP', 'error');
      }
    } catch {
      LP.toast('Error blocking IP', 'error');
    }
  },

  async submitGeoBlock() {
    const selectEl = document.getElementById('geoBlockCountrySelect');
    const countryCode = selectEl?.value;
    if (!countryCode) {
      LP.toast('Please select a country to block', 'warning');
      return;
    }

    if (!(await LP.confirm(`Are you sure you want to block all incoming traffic from ${LP.escHtml(countryCode)}?`, 'Confirm Geo-Block'))) return;

    try {
      const res = await LP.post('/waf/geo-block', {
        countryCode,
        description: `Geo-Shield 1-click block for ${countryCode}`,
      });
      if (res?.success) {
        LP.toast(`Country ${countryCode} blocked successfully!`, 'success');
        this.loadThreatMap();
        this.loadRules();
      } else {
        LP.toast(res?.message || 'Failed to block country', 'error');
      }
    } catch {
      LP.toast('Error blocking country', 'error');
    }
  },

  // ── CrowdSec Community Shield Logic ───────────────────────────

  async loadCrowdSec() {
    const tbody = document.getElementById('crowdsecDecisionsTableBody');
    if (tbody) tbody.innerHTML = '<tr><td colspan="6" class="text-center py-4 text-muted">Loading CrowdSec decisions...</td></tr>';

    try {
      const [statusRes, decisionsRes] = await Promise.all([
        LP.get('/waf/crowdsec/status'),
        LP.get('/waf/crowdsec/decisions'),
      ]);

      if (statusRes?.success && statusRes.data) {
        const s = statusRes.data;
        const statusBadge = document.getElementById('csStatusBadge');
        if (statusBadge) {
          statusBadge.textContent = s.running ? 'ACTIVE' : 'STOPPED';
          statusBadge.style.color = s.running ? 'var(--accent-success)' : 'var(--accent-danger)';
        }

        const countEl = document.getElementById('csCommunityCount');
        if (countEl) countEl.textContent = (s.communityBlocklistCount || 0).toLocaleString();

        const decEl = document.getElementById('csActiveDecisions');
        if (decEl) decEl.textContent = (s.activeDecisions || 0).toLocaleString();

        const bouncersEl = document.getElementById('csBouncersCount');
        if (bouncersEl && Array.isArray(s.bouncers)) {
          bouncersEl.textContent = `${s.bouncers.length} Active`;
        }
      }

      if (decisionsRes?.success && tbody) {
        const decisions = LP.asArray(decisionsRes.data, 'decisions');
        if (decisions.length === 0) {
          tbody.innerHTML = '<tr><td colspan="6" class="text-center py-4 text-muted">No active ban decisions</td></tr>';
          return;
        }

        tbody.innerHTML = decisions.map(d => `
          <tr>
            <td class="font-mono" style="font-weight:600; color:var(--text-primary);">${LP.escHtml(d.ip)}</td>
            <td><span class="lp-badge lp-badge-info" style="font-size:10px;">${LP.escHtml(d.origin)}</span></td>
            <td class="font-mono" style="font-size:11px;">${LP.escHtml(d.scenario)}</td>
            <td><span class="lp-badge lp-badge-warning" style="font-size:10px;">${LP.escHtml(d.duration)}</span></td>
            <td style="font-size:11px; color:var(--text-muted);">${LP.formatDate(d.createdAt || d.created_at)}</td>
            <td style="text-align:right;">
              <button class="btn-lp btn-lp-ghost btn-lp-sm text-danger" data-lp-on-click="${LP.registerInlineHandler('click', function (_event) { LP.call('WAFPage.deleteCrowdSecDecision', (LP.encJsArg(d.ip)))
    })}" title="Unban IP">
                <i class="bi bi-trash"></i> Unban
              </button>
            </td>
          </tr>
        `).join('');
      }
    } catch (err) {
      if (tbody) tbody.innerHTML = `<tr><td colspan="6" class="text-center py-3 text-danger">${LP.escHtml(err.message || 'Error loading CrowdSec')}</td></tr>`;
    }
  },

  showAddCrowdSecModal() {
    const modal = bootstrap.Modal.getOrCreateInstance(document.getElementById('addCrowdSecModal'));
    modal.show();
  },

  async submitAddCrowdSec(e) {
    e.preventDefault();
    const ip = document.getElementById('csBanIp').value.trim();
    const duration = document.getElementById('csBanDuration').value;
    const reason = document.getElementById('csBanReason').value.trim();

    if (!ip) {
      LP.toast('IP is required', 'warning');
      return;
    }

    try {
      const res = await LP.post('/waf/crowdsec/decisions', { ip, duration, reason });
      if (res?.success) {
        LP.toast(`IP ${ip} banned via CrowdSec`, 'success');
        bootstrap.Modal.getInstance(document.getElementById('addCrowdSecModal')).hide();
        document.getElementById('addCrowdSecForm').reset();
        this.loadCrowdSec();
        this.loadRules();
      } else {
        LP.toast(res?.message || 'Failed to add CrowdSec ban', 'error');
      }
    } catch {
      LP.toast('Error adding CrowdSec decision', 'error');
    }
  },

  async deleteCrowdSecDecision(ip) {
    const cleanIp = LP.cleanText(ip);
    if (!(await LP.confirm(`Remove ban for IP ${LP.escHtml(cleanIp)}?`, 'Unban IP'))) return;
    try {
      const res = await LP.delete(`/waf/crowdsec/decisions/${encodeURIComponent(cleanIp)}`);
      if (res?.success) {
        LP.toast(`IP ${cleanIp} unbanned`, 'success');
        this.loadCrowdSec();
        this.loadRules();
      } else {
        LP.toast(res?.message || 'Failed to unban IP', 'error');
      }
    } catch {
      LP.toast('Error unbanning IP', 'error');
    }
  },

  async syncCrowdSec() {
    LP.toast('Syncing CrowdSec Hub & Community threat blocklists...', 'info');
    try {
      const res = await LP.post('/waf/crowdsec/sync', {});
      if (res?.success) {
        LP.toast(res?.message || 'CrowdSec Hub synchronized!', 'success');
        this.loadCrowdSec();
      } else {
        LP.toast(res?.message || 'Sync failed', 'error');
      }
    } catch (err) {
      LP.toast(err.message || 'Error syncing CrowdSec', 'error');
    }
  },

  // ── Honeypot Bot Trap Logic ───────────────────────────────────

  async loadHoneypot() {
    const tbody = document.getElementById('honeypotHitsTableBody');
    const pills = document.getElementById('honeypotTrapsPills');
    if (tbody) tbody.innerHTML = '<tr><td colspan="6" class="text-center py-4 text-muted">Loading honeypot hits...</td></tr>';

    try {
      const res = await LP.get('/waf/honeypot/hits');
      if (res?.success && res.data) {
        const hits = LP.asArray(res.data, 'hits'); const traps = LP.asArray(res.data.traps);

        if (pills && traps.length > 0) {
          pills.innerHTML = traps.map(t => `
            <span class="badge bg-dark border border-secondary font-mono" style="font-size:10.5px; padding:6px 10px;">
              <i class="bi bi-shield-lock-fill text-warning me-1"></i>${LP.escHtml(t)}
            </span>
          `).join('');
        }

        if (tbody) {
          if (!hits || hits.length === 0) {
            tbody.innerHTML = '<tr><td colspan="6" class="text-center py-4 text-muted">No bot attacks recorded yet. Traps are active and monitoring.</td></tr>';
            return;
          }

          tbody.innerHTML = hits.map(h => `
            <tr>
              <td class="font-mono" style="font-weight:600; color:var(--accent-danger);">${LP.escHtml(h.ip)}</td>
              <td class="font-mono" style="font-weight:600; color:var(--text-primary);">${LP.escHtml(h.path)}</td>
              <td style="font-size:11px; color:var(--text-muted); max-width:200px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="${LP.escHtml(h.user_agent || '')}">${LP.escHtml(h.user_agent || 'Unknown')}</td>
              <td><span class="lp-badge lp-badge-danger"><span class="lp-badge-dot"></span>AUTO-BANNED</span></td>
              <td style="font-size:11px; color:var(--text-muted);">${LP.formatDate(h.createdAt || h.created_at)}</td>
              <td style="text-align:right;">
              <button class="btn-lp btn-lp-ghost btn-lp-sm text-success" data-lp-on-click="${LP.registerInlineHandler('click', function (_event) { LP.call('WAFPage.deleteCrowdSecDecision', (LP.encJsArg(h.ip)))
    })}" title="Unban this IP">
                <i class="bi bi-unlock"></i> Unban
              </button>
            </td>
            </tr>
          `).join('');
        }
      }
    } catch (err) {
      if (tbody) tbody.innerHTML = `<tr><td colspan="6" class="text-center py-3 text-danger">${LP.escHtml(err.message || 'Error loading Honeypot data')}</td></tr>`;
    }
  },

  async clearHoneypotHits() {
    if (!(await LP.confirm('Clear all recorded honeypot hits history?', 'Clear Honeypot Logs'))) return;
    try {
      const res = await LP.post('/waf/honeypot/clear', {});
      if (res?.success) {
        LP.toast('Honeypot hits cleared', 'success');
        this.loadHoneypot();
      } else {
        LP.toast(res?.message || 'Failed to clear hits', 'error');
      }
    } catch {
      LP.toast('Error clearing honeypot hits', 'error');
    }
  },

  // ── 1-Click System Hardening ──────────────────────────────────

  async applyAutoHardening() {
    if (!(await LP.confirm('Apply 1-Click System Hardening? This will enforce UFW firewall defaults, activate Fail2Ban jails, synchronize CrowdSec blocklists, and activate all WAF Core Rule Sets.', '1-Click Auto-Harden'))) return;

    LP.toast('Applying security hardening across firewall, fail2ban, and WAF CRS...', 'info');
    try {
      const res = await LP.post('/waf/harden', { profile: 'web' });
      if (res?.success) {
        LP.toast('System security hardened successfully!', 'success');
        await this.scanSecurity();
        await this.loadRules();
      } else {
        LP.toast(res?.message || 'Failed to harden system', 'error');
      }
    } catch (err) {
      LP.toast(err.message || 'Error applying hardening', 'error');
    }
  },

  async _buildWafReportConfig() {
    const [tmRes, rulesRes, csRes, f2bRes, advRes] = await Promise.all([
      LP.get('/waf/threat-map?range=24h').catch(() => null),
      LP.get('/waf/rules').catch(() => null),
      LP.get('/waf/crowdsec/decisions').catch(() => null),
      LP.get('/waf/fail2ban/logs').catch(() => null),
      LP.get('/waf/security/scan').catch(() => null),
    ]);
    const tm = tmRes?.data || {};
    const threats = LP.asArray(tm.threats);
    const countries = LP.asArray(tm.topAttackingCountries);
    const rules = LP.asArray(rulesRes?.data, 'rules');
    const decisions = LP.asArray(csRes?.data, 'decisions');
    const f2bBans = LP.asArray(f2bRes?.data, 'bannedIps', 'logs', 'jails');
    const advIssues = LP.asArray(advRes?.data, 'issues', 'findings');
    const score = advRes?.data?.score ?? (document.getElementById('securityScoreText')?.textContent || '--');

    return {
      filename: 'laporan-keamanan-waf',
      category: 'LAPORAN KEAMANAN',
      title: 'Laporan Keamanan WAF, Fail2Ban, CrowdSec & Threat Intelligence',
      subtitle: 'Analisis Intrusi, Resolusi GeoIP Penyerang, Daftar IP Diblokir & Postur Keamanan',
      classification: 'CONFIDENTIAL — SECURITY OPERATIONS',
      summary: [
        { label: 'Security Score', value: `${score}`, tone: 'info' },
        { label: 'Ancaman (24 Jam)', value: tm.totalThreats ?? threats.length, tone: 'danger' },
        { label: 'IP Penyerang Unik', value: tm.uniqueIps ?? 0, tone: 'warning' },
        { label: 'Aturan WAF Aktif', value: rules.length, tone: 'success' },
        { label: 'Ban CrowdSec & Fail2Ban', value: decisions.length + f2bBans.length, tone: 'danger' },
      ],
      sections: [
        {
          title: '1. Distribusi Negara Asal Ancaman (GeoIP)',
          columns: ['Kode Negara', 'Negara / Jaringan', 'Jumlah Serangan', 'Persentase'],
          rows: countries.map(c => [c.countryCode, c.countryName, c.count, `${c.percentage}%`]),
        },
        {
          title: '2. IP Diblokir CrowdSec & Fail2Ban',
          columns: ['IP / Target', 'Sumber Pencegahan', 'Alasan / Skenario', 'Durasi / Jail'],
          rows: [
            ...decisions.slice(0, 100).map(d => [d.ip || '-', `CrowdSec (${d.origin || 'cs'})`, d.scenario || '-', d.duration || '-']),
            ...f2bBans.slice(0, 100).map(f => [f.ip || f.target || '-', 'Fail2Ban', f.jail || f.reason || '-', f.status || 'BLOCKED']),
          ],
        },
        {
          title: '3. Log Ancaman & Honeypot Terbaru',
          columns: ['Waktu', 'IP Sumber', 'Lokasi GeoIP', 'Kategori', 'Target / Rule', 'Aksi'],
          rows: threats.slice(0, 100).map(t => [
            t.timestamp ? new Date(t.timestamp).toLocaleString('id-ID') : '-',
            t.ip || '-',
            `${t.countryName || 'Unknown'} (${t.countryCode || 'XX'})${t.city ? ' - ' + t.city : ''}`,
            t.category || '-',
            t.target || t.reason || '-',
            t.action || 'BLOCKED',
          ]),
        },
        {
          title: '4. Daftar Aturan WAF & Geo-Shield',
          columns: ['Tipe', 'Nilai / Pola', 'Deskripsi', 'Aksi'],
          rows: rules.slice(0, 100).map(r => [r.type, r.value, r.description || '-', r.action]),
        },
        {
          title: '5. Temuan Security Advisor & Hardening',
          columns: ['Judul Temuan', 'Deskripsi / Dampak', 'Severity', 'Status'],
          rows: advIssues.slice(0, 50).map(i => [i.title || i.name || '-', i.description || i.recommendation || '-', i.severity || 'medium', i.passed ? 'PASSED' : 'OPEN']),
        },
      ],
    };
  },

  async exportReportPDF() {
    LP.loading(true);
    try { LP.ReportExporter.exportPDF(await this._buildWafReportConfig()); }
    finally { LP.loading(false); }
  },

  async exportReportExcel() {
    LP.loading(true);
    try { LP.ReportExporter.exportExcel(await this._buildWafReportConfig()); }
    finally { LP.loading(false); }
  },

  async exportReportCSV() {
    LP.loading(true);
    try { LP.ReportExporter.exportCSV(await this._buildWafReportConfig()); }
    finally { LP.loading(false); }
  }
};

// [FIX] Expose to window for LP.call() resolution
window.WAFPage = WAFPage;

document.addEventListener('DOMContentLoaded', async () => {
  await LP.init();
  WAFPage.init();
});

