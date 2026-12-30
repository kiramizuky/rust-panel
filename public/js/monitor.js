/**
 * Linux Panel — monitor.js
 * Realtime system metrics and information
 */

const MonitorPage = (() => {
  let cpuChartInstance = null;
  let memChartInstance = null;

  const chartData = {
    labels: Array(30).fill(''),
    cpu: Array(30).fill(0),
    mem: Array(30).fill(0),
  };

  const chartConfig = (color, label, dataArr) => ({
    type: 'line',
    data: {
      labels: chartData.labels,
      datasets: [{
        label: label,
        data: dataArr,
        borderColor: color,
        backgroundColor: color + '20',
        fill: true,
        tension: 0.4,
        borderWidth: 2,
        pointRadius: 0,
        pointHoverRadius: 4,
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: { duration: 0 },
      plugins: { legend: { display: false } },
      scales: {
        x: { display: false },
        y: { 
          min: 0, 
          max: 100, 
          grid: { color: 'rgba(255,255,255,0.05)' },
          border: { display: false },
          ticks: { color: '#64748b' }
        }
      }
    }
  });

  async function loadSysInfo() {
    try {
      const res = await LP.get('/monitor/sysinfo');
      if (res?.success) {
        const d = res.data;
        document.getElementById('sys-hostname').textContent = d.os?.hostname || '—';
        document.getElementById('sys-os').textContent = d.os?.distro || '—';
        document.getElementById('sys-platform').textContent = d.os?.platform || '—';
        document.getElementById('sys-kernel').textContent = d.os?.kernel || '—';
        const cpuModel = [d.cpu?.manufacturer, d.cpu?.brand].filter(Boolean).join(' ');
        document.getElementById('sys-cpuModel').textContent = cpuModel || '—';
        document.getElementById('sys-cpuCores').textContent = d.cpu?.cores || '—';
        const sysRam = d.ramTotal ?? d.memory?.total ?? 0;
        const sysRamEl = document.getElementById('sys-ramTotal');
        if (sysRamEl) sysRamEl.textContent = sysRam ? LP.formatBytes(sysRam) : '—';
      }
    } catch (err) {
      console.error('Failed to load sysinfo:', err);
    }
  }

  function renderDisks(disks) {
    const container = document.getElementById('disksContainer');
    if (!container) return;
    disks = LP.asArray(disks);
    if (!disks.length) {
      container.innerHTML = '<div class="text-center text-muted">No disk data</div>';
      return;
    }
    container.innerHTML = disks.slice(0, 5).map(d => {
      const total = d.total || d.size || 0;
      const used = d.used || 0;
      const usedPct = Number.isFinite(d.usedPercent)
        ? d.usedPercent
        : (Number.isFinite(d.use) ? d.use : Math.round((used / (total || 1)) * 100));
      return `
        <div class="mb-3">
          <div class="d-flex justify-content-between mb-1" style="font-size:12px;">
            <span class="font-mono" style="color: var(--text-secondary);">${LP.escHtml(d.fs || d.mount)}</span>
            <span style="color: var(--text-primary);">${Math.round((usedPct || 0) * 10) / 10}% (${LP.formatBytes(used)} / ${LP.formatBytes(total)})</span>
          </div>
          <div class="progress" style="height:6px; background:rgba(255,255,255,0.1)">
            <div class="progress-bar ${usedPct > 80 ? 'bg-danger' : usedPct > 60 ? 'bg-warning' : 'bg-primary'}" style="width:${usedPct}%"></div>
          </div>
        </div>
      `;
    }).join('');
  }

  function renderNetwork(networks) {
    const container = document.getElementById('networkContainer');
    if (!container) return;
    if (!networks || !networks.length) {
      container.innerHTML = '<div class="text-center text-muted">No network data</div>';
      return;
    }
    container.innerHTML = networks.map(n => {
      const isUp = n.operstate === 'up' || (n.rxSec > 0 || n.txSec > 0);
      const stateBadge = isUp
        ? '<span class="badge bg-success-subtle text-success border border-success-subtle py-0 px-1" style="font-size:10px;">UP</span>'
        : '<span class="badge bg-secondary-subtle text-muted border border-secondary-subtle py-0 px-1" style="font-size:10px;">DOWN</span>';

      return `
        <div class="d-flex justify-content-between align-items-center mb-2" style="font-size:13px; padding: 9px 12px; background:rgba(255,255,255,0.03); border:1px solid rgba(255,255,255,0.05); border-radius:8px;">
          <div>
            <div class="d-flex align-items-center gap-2">
              <i class="bi bi-ethernet text-info" style="font-size:14px;"></i>
              <strong style="color:var(--text-primary); font-size:13.5px;">${LP.escHtml(n.iface)}</strong>
              ${stateBadge}
            </div>
            <div class="font-mono" style="font-size:11px; color:var(--text-secondary); margin-top:2px;">
              IP: ${LP.escHtml(n.ip4 || 'No IP')} ${n.mac ? `<span style="opacity:0.6;">(${LP.escHtml(n.mac)})</span>` : ''}
            </div>
          </div>
          <div class="text-end" style="font-size:12px; font-family:var(--font-mono);">
            <div><span class="text-info"><i class="bi bi-arrow-down-short"></i></span> ${LP.formatBytes(n.rxSec || n.rx_sec || 0)}/s</div>
            <div><span class="text-warning"><i class="bi bi-arrow-up-short"></i></span> ${LP.formatBytes(n.txSec || n.tx_sec || 0)}/s</div>
          </div>
        </div>
      `;
    }).join('');
  }

  function formatUptime(seconds) {
    const d = Math.floor(seconds / (3600 * 24));
    const h = Math.floor(seconds % (3600 * 24) / 3600);
    const m = Math.floor(seconds % 3600 / 60);
    return `${d}d ${h}h ${m}m`;
  }

  async function pollMetrics() {
    if (isPaused || document.hidden || wsHealthy()) return;
    try {
      // Pump the same normalized payload the WS namespace broadcasts. This
      // endpoint is the fallback, not a second poll that runs in parallel.
      const res = await LP.get('/monitor/current');
      if (res?.success) applyMetrics(res.data);
    } catch (err) {
      console.error('Failed to poll metrics:', err);
    }
  }

  /**
   * Apply either the flat realtime payload (WS + /monitor/current) or the
   * legacy dashboard shape. Keeps chart/UI updates in one place.
   */
  function applyMetrics(d) {
    if (!d) return;

    const cpuPct = Math.round(typeof d.cpu === 'number' ? d.cpu : (d.cpu?.usage || 0));
    const load = d.loadAvg || d.cpu?.loadAvg || [0, 0, 0];
    const memUsed = d.ramUsed ?? d.memory?.used ?? 0;
    const memTotal = d.ramTotal ?? d.memory?.total ?? 0;
    const _rawMemPct = d.ramPercent ?? d.memory?.percent
      ?? (memTotal ? ((memUsed / memTotal) * 100) : 0);
    const memPct = Math.round(_rawMemPct * 10) / 10;
    const sysRamEl = document.getElementById('sys-ramTotal');
    if (sysRamEl && memTotal) sysRamEl.textContent = LP.formatBytes(memTotal);
    const memCapEl = document.getElementById('memCapacityText');
    if (memCapEl && memTotal) memCapEl.textContent = `(${LP.formatBytes(memUsed)} / ${LP.formatBytes(memTotal)})`;
    const uptime = d.uptime ?? d.system?.uptime ?? d.os?.uptime ?? 0;
    const disks = d.disks || d.disk || [];
    const networks = d.networks || d.network || [];

    const uptimeEl = document.getElementById('sys-uptime');
    if (uptimeEl) uptimeEl.textContent = formatUptime(uptime);

    const loadEls = ['load-1m', 'load-5m', 'load-15m'].map(id => document.getElementById(id));
    loadEls.forEach((el, i) => {
      if (el) el.textContent = (load[i] || 0).toFixed(2);
    });

    const cpuEl = document.getElementById('cpuValue');
    if (cpuEl) cpuEl.textContent = cpuPct + '%';
    if (cpuChartInstance) {
      chartData.cpu.push(cpuPct);
      chartData.cpu.shift();
      cpuChartInstance.update();
    }

    const memEl = document.getElementById('memValue');
    if (memEl) memEl.textContent = memPct + '%';
    if (memChartInstance) {
      chartData.mem.push(memPct);
      chartData.mem.shift();
      memChartInstance.update();
    }

    renderDisks(disks);
    renderNetwork(Array.isArray(networks) ? networks : [networks].filter(Boolean));
  }

  let processesList = [];
  let currentSortField = 'cpu';
  let processesModalInstance = null;
  let cleanerModalInstance = null;
  let cleanerActions = [];
  let searchTerm = '';
  let showMemMB = false;
  let processFilter = 'all';

  function filterProcesses() {
    searchTerm = (document.getElementById('processSearch').value || '').toLowerCase();
    renderProcessesTable();
  }

  function setProcessFilter(mode = 'all') {
    processFilter = String(mode || 'all');
    const grp = document.getElementById('processFilterGroup');
    if (grp) {
      grp.querySelectorAll('button[data-filter]').forEach((btn) => {
        const f = btn.dataset.filter;
        const active = f === processFilter;
        const base = f === 'unused' ? 'warning' : f === 'zombie' ? 'danger' : f === 'protected' ? 'secondary' : 'primary';
        btn.className = `btn btn-${active ? '' : 'outline-'}${base} btn-sm`;
      });
    }
    renderProcessesTable();
  }

  function toggleMemFormat() {
    showMemMB = document.getElementById('memFormatToggle').checked;
    renderProcessesTable();
  }

  function _categoryBadge(cat) {
    switch (cat) {
      case 'critical':
        return '<span class="badge bg-secondary" style="font-size:10px;"><i class="bi bi-shield-lock me-1"></i>Kritis</span>';
      case 'zombie':
        return '<span class="badge bg-danger" style="font-size:10px;">Zombie</span>';
      case 'idle_heavy':
        return '<span class="badge bg-warning text-dark" style="font-size:10px;">Idle / Berat</span>';
      case 'service':
        return '<span class="badge bg-info text-dark" style="font-size:10px;">Service</span>';
      default:
        return '<span class="badge bg-dark border border-secondary text-light" style="font-size:10px;">App</span>';
    }
  }

  async function killProcess(pid, signal = 'SIGTERM') {
    const proc = processesList.find((p) => Number(p.pid) === Number(pid));
    if (proc?.protected) {
      LP.toast(`Proses kritis '${proc.name}' (PID ${pid}) dilindungi dan tidak dapat dihentikan.`, 'warning');
      return;
    }
    const safeName = LP.escHtml(proc?.name || `PID ${pid}`);
    const safeUser = LP.escHtml(proc?.user || '-');
    const safeCmd = LP.escHtml(proc?.cmd || '-');
    const memMb = proc?.memRss ? `${(proc.memRss / 1024).toFixed(1)} MB (${(proc.mem || 0).toFixed(1)}%)` : '-';
    const cpuStr = proc ? `${(proc.cpu || 0).toFixed(1)}%` : '-';
    const expl = LP.escHtml(proc?.explanation || 'Menghentikan proses ini akan menutup tugas yang sedang berjalan.');
    const sigDesc = signal === 'SIGKILL'
      ? '<strong class="text-danger">SIGKILL (-9) — Paksa Berhenti Seketika</strong>: Kernel langsung membunuh proses tanpa kesempatan menyimpan data/cache. Berisiko corrupt file jika proses sedang menulis.'
      : '<strong class="text-warning">SIGTERM (-15) — Hentikan Secara Halus</strong>: Meminta proses berhenti dengan rapi agar sempat menyimpan data dan menutup koneksi.';

    const html = `
      <div style="text-align:left;font-size:12.5px;line-height:1.55;">
        <div class="p-2 mb-2 rounded" style="background:rgba(255,255,255,0.05);border:1px solid rgba(255,255,255,0.1);">
          <div><strong>Proses:</strong> ${safeName} <code class="ms-1">PID ${Number(pid)}</code></div>
          <div><strong>User:</strong> ${safeUser} &middot; <strong>CPU:</strong> ${cpuStr} &middot; <strong>RAM:</strong> ${memMb}</div>
          <div class="text-muted text-break font-mono mt-1" style="font-size:11px;"><strong>Cmd:</strong> ${safeCmd}</div>
        </div>
        <div class="mb-2"><strong>Penjelasan &amp; Dampak:</strong><br><span class="text-light opacity-75">${expl}</span></div>
        <div class="p-2 rounded" style="background:rgba(239,68,68,0.1);border:1px solid rgba(239,68,68,0.28);font-size:11.5px;">
          ${sigDesc}
        </div>
      </div>`;

    const confirmed = await LP.confirm(html, signal === 'SIGKILL' ? `Force Kill Proses (PID ${pid})` : `Hentikan Proses (PID ${pid})`);
    if (!confirmed) return;

    try {
      const res = await LP.post(`/monitor/processes/${pid}/kill`, { signal });
      if (res?.success) {
        LP.toast(res.message || `Process ${pid} (${signal}) berhasil dijalankan`, 'success');
        setTimeout(fetchProcesses, 800);
      } else {
        LP.toast(res?.message || 'Failed to kill process', 'error');
      }
    } catch (err) {
      LP.toast('Error killing process', 'error');
    }
  }

  async function openProcessesModal(sortField = 'cpu') {
    currentSortField = sortField;
    
    if (!processesModalInstance) {
      processesModalInstance = new bootstrap.Modal(document.getElementById('processesModal'));
    }
    
    processesModalInstance.show();
    await fetchProcesses();
  }

  async function fetchProcesses() {
    const tbody = document.getElementById('processesTableBody');
    tbody.innerHTML = `<tr><td colspan="7" class="text-center py-4"><span class="spinner-border spinner-border-sm me-2" role="status"></span>Loading processes...</td></tr>`;
    
    try {
      const res = await LP.get('/monitor/processes');
      if (res?.success) {
        processesList = LP.asArray(res.data, 'processes');
        renderProcessesTable();
      } else {
        tbody.innerHTML = `<tr><td colspan="7" class="text-center text-danger py-4">Failed to fetch processes: ${LP.escHtml(res?.message || 'Unknown error')}</td></tr>`;
      }
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="7" class="text-center text-danger py-4">Error loading processes.</td></tr>`;
    }
  }

  function renderProcessesTable() {
    const tbody = document.getElementById('processesTableBody');
    if (!processesList.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="text-center py-4 text-muted">No processes running</td></tr>`;
      return;
    }

    let filtered = processesList;
    if (processFilter === 'unused') {
      filtered = filtered.filter((p) => p.unusedCandidate || p.category === 'idle_heavy');
    } else if (processFilter === 'zombie') {
      filtered = filtered.filter((p) => p.category === 'zombie' || p.state === 'zombie');
    } else if (processFilter === 'protected') {
      filtered = filtered.filter((p) => p.protected);
    }
    if (searchTerm) {
      filtered = filtered.filter((p) =>
        (p.name || '').toLowerCase().includes(searchTerm)
        || (p.cmd || '').toLowerCase().includes(searchTerm)
        || String(p.pid).includes(searchTerm)
      );
    }

    if (!filtered.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="text-center py-4 text-muted">Tidak ada proses yang cocok dengan filter</td></tr>`;
      return;
    }

    const sorted = [...filtered].sort((a, b) => {
      const valA = parseFloat(a[currentSortField]) || 0;
      const valB = parseFloat(b[currentSortField]) || 0;
      return valB - valA;
    });

    const btnSortCpu = document.getElementById('btnSortCpu');
    const btnSortMem = document.getElementById('btnSortMem');
    if (btnSortCpu && btnSortMem) {
      if (currentSortField === 'cpu') {
        btnSortCpu.className = 'btn btn-light btn-sm';
        btnSortMem.className = 'btn btn-outline-light btn-sm';
      } else {
        btnSortCpu.className = 'btn btn-outline-light btn-sm';
        btnSortMem.className = 'btn btn-light btn-sm';
      }
    }

    tbody.innerHTML = sorted.map((p) => {
      let memDisplay = (p.mem || 0).toFixed(1) + '%';
      if (showMemMB && p.memRss) {
        memDisplay = (p.memRss / 1024).toFixed(1) + ' MB';
      }
      const actionsHtml = p.protected
        ? `<span class="text-muted" style="font-size:11px;" title="${LP.escHtml(p.explanation || '')}"><i class="bi bi-lock-fill me-1"></i>Dilindungi</span>`
        : `<button type="button" class="btn btn-sm btn-outline-warning py-0 px-2 me-1 mon-kill-btn" data-pid="${Number(p.pid)}" data-sig="SIGTERM" style="font-size: 11px;" title="Hentikan halus (SIGTERM)"><i class="bi bi-stop-circle"></i> Stop</button>
           <button type="button" class="btn btn-sm btn-outline-danger py-0 px-2 mon-kill-btn" data-pid="${Number(p.pid)}" data-sig="SIGKILL" style="font-size: 11px;" title="Paksa berhenti (SIGKILL)"><i class="bi bi-x-circle"></i> Kill</button>`;
      return `
      <tr style="border-bottom: 1px solid rgba(255,255,255,0.03); vertical-align: middle;">
        <td style="font-family: monospace; font-weight: 600; color: var(--text-muted);">${Number(p.pid)}</td>
        <td style="max-width: 260px;" title="${LP.escHtml(p.cmd || p.name)}">
          <div style="font-weight: 600; color: var(--text-primary); text-overflow: ellipsis; overflow: hidden; white-space: nowrap;">${LP.escHtml(p.name)}</div>
          ${p.cmd ? `<div class="font-mono text-muted" style="font-size:10.5px; text-overflow: ellipsis; overflow: hidden; white-space: nowrap;">${LP.escHtml(p.cmd)}</div>` : ''}
        </td>
        <td title="${LP.escHtml(p.explanation || '')}">${_categoryBadge(p.category)}</td>
        <td class="font-mono ${currentSortField === 'cpu' ? 'text-success fw-bold' : ''}">${(p.cpu || 0).toFixed(1)}%</td>
        <td class="font-mono ${currentSortField === 'mem' ? 'text-info fw-bold' : ''}">${memDisplay}</td>
        <td style="color: var(--text-muted);">${LP.escHtml(p.user || 'root')}</td>
        <td class="text-end" style="white-space:nowrap;">${actionsHtml}</td>
      </tr>
      `;
    }).join('');
    tbody.querySelectorAll('.mon-kill-btn').forEach((btn) => {
      btn.addEventListener('click', () => killProcess(Number(btn.dataset.pid), btn.dataset.sig || 'SIGTERM'));
    });
  }

  function sortProcesses(field) {
    currentSortField = field;
    renderProcessesTable();
  }

  let _pollInterval = null;
  let _fallbackTimer = null;
  let _wsSocket = null;
  let _wsConnected = false;
  let _lastWsAt = 0;
  let _visibilityBound = false;
  let currentInterval = 3000;
  let isPaused = false;

  function setStreamStatus(text, color = 'text-success') {
    const badge = document.getElementById('streamStatusBadge');
    const label = document.getElementById('streamStatusText');
    if (badge) badge.className = `spinner-grow spinner-grow-sm ${color} me-2`;
    if (label) label.textContent = text;
  }

  function wsHealthy() {
    if (!_wsConnected) return false;
    const staleMs = Math.max(15000, currentInterval * 3);
    return Date.now() - _lastWsAt < staleMs;
  }

  function connectSocket() {
    if (isPaused || document.hidden || _wsSocket || typeof io === 'undefined') return;
    const token = LP.state?.accessToken
      || (typeof localStorage !== 'undefined' ? localStorage.getItem('lp_token') : null);
    if (!token) return;

    _wsSocket = io('/monitor', {
      auth: (cb) => cb({
        token: LP.state?.accessToken || localStorage.getItem('lp_token'),
      }),
      transports: ['websocket', 'polling'],
      reconnection: true,
      reconnectionDelay: 2000,
      reconnectionDelayMax: 10000,
    });

    _wsSocket.on('connect', () => {
      _wsConnected = true;
      _lastWsAt = 0;
      setStreamStatus('LIVE', 'text-success');
      _wsSocket.emit('request:metrics');
    });

    _wsSocket.on('metrics', (data) => {
      _lastWsAt = Date.now();
      setStreamStatus('LIVE', 'text-success');
      applyMetrics(data);
    });

    _wsSocket.on('disconnect', () => {
      _wsConnected = false;
      if (!isPaused && !document.hidden) setStreamStatus('RECONNECTING', 'text-warning');
    });

    _wsSocket.on('connect_error', (err) => {
      _wsConnected = false;
      if (!isPaused && !document.hidden) setStreamStatus('FALLBACK', 'text-warning');
      const message = String(err?.message || '').toLowerCase();
      if (message.includes('auth') || message.includes('token') || message.includes('unauthorized')) {
        LP.refreshToken().then((ok) => {
          if (ok && _wsSocket) {
            _wsSocket.auth = { token: LP.state.accessToken };
            _wsSocket.connect();
          }
        }).catch(() => {});
      }
    });
  }

  function disconnectSocket() {
    if (_wsSocket) {
      try { _wsSocket.disconnect(); } catch (_) {}
      _wsSocket = null;
    }
    _wsConnected = false;
    _lastWsAt = 0;
  }

  function stopUpdates() {
    if (_pollInterval) clearInterval(_pollInterval);
    if (_fallbackTimer) clearTimeout(_fallbackTimer);
    _pollInterval = null;
    _fallbackTimer = null;
  }

  function startUpdates() {
    if (isPaused || document.hidden) return;
    stopUpdates();
    connectSocket();

    // WS is the primary path. REST is only used when no metrics frame has
    // arrived yet, or when the socket has been stale/disconnected.
    _fallbackTimer = setTimeout(() => {
      if (!wsHealthy() && !isPaused && !document.hidden) pollMetrics();
    }, 2000);
    _pollInterval = setInterval(pollMetrics, currentInterval);
  }

  function handleVisibilityChange() {
    if (document.hidden) {
      stopUpdates();
      disconnectSocket();
      if (!isPaused) setStreamStatus('PAUSED', 'text-warning');
    } else if (!isPaused) {
      startUpdates();
    }
  }

  function setRefreshInterval(val) {
    if (val === 'pause') {
      isPaused = true;
      stopUpdates();
      disconnectSocket();
      setStreamStatus('PAUSED', 'text-warning');
    } else {
      isPaused = false;
      currentInterval = Math.max(1000, parseInt(val, 10) || 3000);
      if (document.hidden) {
        setStreamStatus('PAUSED', 'text-warning');
      } else {
        startUpdates();
      }
    }
  }

  async function init() {
    await LP.init();
    
    // Init Charts
    const cpuCtx = document.getElementById('cpuChart');
    if (cpuCtx) cpuChartInstance = new Chart(cpuCtx, chartConfig('#ef4444', 'CPU %', chartData.cpu));
    
    const memCtx = document.getElementById('memChart');
    if (memCtx) memChartInstance = new Chart(memCtx, chartConfig('#06b6d4', 'RAM %', chartData.mem));

    await loadSysInfo();

    if (!_visibilityBound) {
      document.addEventListener('visibilitychange', handleVisibilityChange);
      _visibilityBound = true;
    }
    startUpdates();

    // Support deep-link shortcuts from Dashboard Pro & Ctrl+K Command Palette
    const params = new URLSearchParams(window.location.search);
    const action = params.get('action');
    if (action === 'cleaner') {
      openCleanerModal();
    } else if (action === 'processes') {
      openProcessesModal();
    }
  }

  async function openCleanerModal() {
    const modalEl = document.getElementById('cleanerModal');
    if (!modalEl) return;
    if (!cleanerModalInstance) {
      cleanerModalInstance = bootstrap.Modal.getOrCreateInstance(modalEl);
    }
    cleanerModalInstance.show();
    await loadCleanerPreview();
  }

  async function loadCleanerPreview() {
    const listEl = document.getElementById('cleanerActionsList');
    if (listEl) listEl.innerHTML = '<div class="text-center text-muted py-4"><span class="spinner-border spinner-border-sm me-2"></span>Menganalisis RAM, cache &amp; proses...</div>';
    try {
      const res = await LP.get('/monitor/cleanup/preview');
      if (!res?.success || !res.data) {
        if (listEl) listEl.innerHTML = `<div class="text-center text-danger py-4">${LP.escHtml(res?.message || 'Gagal memuat preview pembersihan')}</div>`;
        return;
      }
      const m = res.data.memory || {};
      const setTxt = (id, val) => { const el = document.getElementById(id); if (el) el.textContent = val; };
      setTxt('clMemUsed', `${LP.formatBytes(Number(m.used || 0))} / ${LP.formatBytes(Number(m.total || 0))}`);
      setTxt('clMemCached', LP.formatBytes(Number(m.cached || 0)));
      setTxt('clSwapUsed', `${LP.formatBytes(Number(m.swapUsed || 0))} / ${LP.formatBytes(Number(m.swapTotal || 0))}`);
      setTxt('clProcCounts', `${Number(res.data.zombieCount || 0)} / ${Number(res.data.idleHeavyCount || 0)}`);

      cleanerActions = Array.isArray(res.data.actions) ? res.data.actions : [];
      if (listEl) {
        listEl.innerHTML = cleanerActions.map((a) => {
          const riskClass = a.risk === 'Aman' ? 'bg-success' : 'bg-warning text-dark';
          const est = Number(a.reclaimableBytes || 0) > 0
            ? `<span class="badge bg-info text-dark font-mono" style="font-size:10.5px;">Estimasi: ${LP.formatBytes(Number(a.reclaimableBytes))}</span>`
            : '';
          return `
          <div class="p-3 mb-2 rounded d-flex flex-wrap justify-content-between align-items-center gap-2" style="background:rgba(255,255,255,0.03);border:1px solid var(--glass-border);">
            <div style="flex:1;min-width:220px;">
              <div class="d-flex align-items-center gap-2 mb-1 flex-wrap">
                <strong class="text-white" style="font-size:13.5px;">${LP.escHtml(a.title || a.id)}</strong>
                <span class="badge ${riskClass}" style="font-size:10px;">Risiko: ${LP.escHtml(a.risk || 'Sedang')}</span>
                ${est}
              </div>
              <div class="text-muted" style="font-size:12px;">${LP.escHtml(a.description || '')}</div>
            </div>
            <button type="button" class="btn-lp btn-lp-primary btn-lp-sm mon-clean-btn" data-action="${LP.escHtml(a.id || '')}">
              <i class="bi bi-stars me-1"></i> Bersihkan
            </button>
          </div>`;
        }).join('');
        listEl.querySelectorAll('.mon-clean-btn').forEach((btn) => {
          btn.addEventListener('click', () => runCleanupAction(btn.dataset.action));
        });
      }
    } catch {
      if (listEl) listEl.innerHTML = '<div class="text-center text-danger py-4">Gagal menghubungi API pembersihan sistem.</div>';
    }
  }

  async function runCleanupAction(actionId) {
    const act = cleanerActions.find((a) => a.id === actionId);
    if (!act) return;
    const estText = Number(act.reclaimableBytes || 0) > 0
      ? `<div><strong>Estimasi ruang/RAM:</strong> ${LP.formatBytes(Number(act.reclaimableBytes))}</div>`
      : '';
    const html = `
      <div style="text-align:left;font-size:12.5px;line-height:1.55;">
        <div class="mb-2"><strong>Tindakan:</strong> ${LP.escHtml(act.title)}</div>
        <div class="mb-2"><strong>Tingkat Risiko:</strong> <span class="badge ${act.risk === 'Aman' ? 'bg-success' : 'bg-warning text-dark'}">${LP.escHtml(act.risk)}</span></div>
        ${estText}
        <div class="p-2 mt-2 rounded" style="background:rgba(255,255,255,0.05);border:1px solid rgba(255,255,255,0.1);">
          <strong>Penjelasan &amp; Dampak:</strong><br>
          <span class="text-light opacity-75">${LP.escHtml(act.confirmExplanation || act.description || '')}</span>
        </div>
      </div>`;
    const confirmed = await LP.confirm(html, `Konfirmasi: ${act.title}`);
    if (!confirmed) return;

    LP.toast(`Menjalankan ${act.title}...`, 'info');
    try {
      const res = await LP.post('/monitor/cleanup/run', { action: actionId });
      if (res?.success) {
        const freed = Number(res.data?.freedBytes || 0);
        const msg = freed > 0
          ? `${act.title} selesai! RAM tersedia bertambah ${LP.formatBytes(freed)}.`
          : (res.data?.output || res.message || `${act.title} selesai.`);
        LP.toast(msg, 'success');
        await loadCleanerPreview();
      } else {
        LP.toast(res?.message || `Gagal menjalankan ${act.title}`, 'error');
      }
    } catch {
      LP.toast(`Error menjalankan ${act.title}`, 'error');
    }
  }

  return {
    init,
    openProcessesModal,
    sortProcesses,
    setRefreshInterval,
    filterProcesses,
    setProcessFilter,
    toggleMemFormat,
    killProcess,
    openCleanerModal,
    loadCleanerPreview,
    runCleanupAction,
  };
})();

// [FIX] Expose to window for LP.call() resolution
window.MonitorPage = MonitorPage;

document.addEventListener('DOMContentLoaded', () => {
  MonitorPage.init();
});
