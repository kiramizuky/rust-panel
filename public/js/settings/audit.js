const AuditPage = (() => {
  let allLogs = [];
  let chartLoginsInstance = null;
  let chartCommandsInstance = null;

  async function init() {
    await LP.init();
    await loadStats();
    await loadLogs();
  }

  async function loadStats() {
    try {
      const res = await LP.get('/system/audit/stats');
      if (res?.success && res.data) {
        const data = res.data;
        
        // Sum total logins (7d)
        const logins = LP.asArray(data.logins);
        const totalLogins = logins.reduce((sum, item) => sum + (item.count || 0), 0);
        document.getElementById('statTotalLogins').textContent = totalLogins;
        
        // Sum total terminal commands (7d)
        const terminalCmds = LP.asArray(data.terminalCmds);
        const totalCmds = terminalCmds.reduce((sum, item) => sum + (item.count || 0), 0);
        document.getElementById('statTotalCmds').textContent = totalCmds;

        // Top command
        const topCmd = data.topCommands?.[0]?.cmd || '-';
        document.getElementById('statTopCmd').textContent = topCmd;

        // Render charts
        renderLoginsChart(logins);
        renderCommandsChart(terminalCmds);
      }
    } catch (err) {
      console.error('Failed to load audit stats:', err);
    }
  }

  async function loadLogs() {
    try {
      const res = await LP.get('/system/audit/logs?limit=150');
      const logs = LP.asArray(res?.data, 'logs');
      if (res?.success && logs.length >= 0) {
        allLogs = logs;
        renderLogsTable(allLogs);

        // Auto-filter if ?filter=password_policy is present in URL
        const params = new URLSearchParams(window.location.search);
        if (params.get('filter') === 'password_policy') {
          const searchInput = document.getElementById('logSearch');
          if (searchInput) {
            searchInput.value = 'PASSWORD_POLICY';
            filterLogs();
          }
        }
      }
    } catch (err) {
      console.error('Failed to load audit logs:', err);
      document.getElementById('auditLogsTableBody').innerHTML = `
        <tr>
          <td colspan="5" class="text-center py-4 text-danger">Failed to load audit logs.</td>
        </tr>
      `;
    }
  }

  function resolveType(log) {
    if (log.type) return String(log.type).toLowerCase();
    const resLow = String(log.resource || '').toLowerCase();
    const actLow = String(log.action || '').toLowerCase();
    if (resLow === 'terminal' || actLow.startsWith('terminal.') || actLow.includes('exec')) {
      return 'terminal';
    }
    return 'system';
  }

  function formatTimestamp(log) {
    const raw = log.timestamp || log.createdAt || log.created_at;
    if (!raw) return '—';
    const dt = new Date(raw);
    return Number.isNaN(dt.getTime()) ? String(raw) : dt.toLocaleString();
  }

  function formatDetails(log) {
    const raw = log.details;
    if (raw !== undefined && raw !== null && String(raw).trim() !== '' && String(raw).trim() !== '{}') {
      return String(raw);
    }
    const parts = [];
    if (log.resource) parts.push(String(log.resource));
    if (log.status) parts.push(String(log.status));
    if (log.ip) parts.push(String(log.ip));
    return parts.join(' · ') || '—';
  }

  function chartColors() {
    const isLight = document.documentElement.getAttribute('data-theme') === 'light';
    return {
      tick: isLight ? 'rgba(15,23,42,0.65)' : 'rgba(255,255,255,0.5)',
      grid: isLight ? 'rgba(15,23,42,0.08)' : 'rgba(255,255,255,0.06)',
    };
  }

  function renderLogsTable(logs) {
    logs = LP.asArray(logs);
    const tbody = document.getElementById('auditLogsTableBody');
    if (logs.length === 0) {
      tbody.innerHTML = `
        <tr>
          <td colspan="5" class="text-center py-4 text-muted">No audit logs found matching criteria.</td>
        </tr>
      `;
      return;
    }

    tbody.innerHTML = logs.map(log => {
      const isFailed = log.status === 'failure' || log.status === 'failed';
      const rowClass = isFailed ? 'class="audit-row-failed"' : '';
      const logType = resolveType(log);
      const timeStr = formatTimestamp(log);
      const detailsStr = formatDetails(log);
      return `
        <tr ${rowClass}>
          <td style="white-space:nowrap;">${escHtml(timeStr)}</td>
          <td><strong>${escHtml(log.username || 'system')}</strong></td>
          <td>
            <span class="lp-badge ${logType === 'terminal' ? 'lp-badge-info' : 'lp-badge-success'}">
              ${escHtml(logType.toUpperCase())}
            </span>
          </td>
          <td class="font-mono" style="font-size: 11px;" title="${escHtml(log.action || '')}">${escHtml(log.action || '—')}</td>
          <td title="${escHtml(detailsStr)}">${escHtml(detailsStr)}</td>
        </tr>
      `;
    }).join('');
  }

  function filterLogs() {
    const type = document.getElementById('logTypeFilter').value;
    const query = document.getElementById('logSearch').value.toLowerCase().trim();

    let filtered = LP.asArray(allLogs);
    if (type !== 'all') {
      filtered = filtered.filter(l => resolveType(l) === type);
    }
    if (query) {
      filtered = filtered.filter(l =>
        (l.username || '').toLowerCase().includes(query) ||
        formatDetails(l).toLowerCase().includes(query) ||
        (l.action || '').toLowerCase().includes(query) ||
        (l.resource || '').toLowerCase().includes(query) ||
        (l.ip || '').toLowerCase().includes(query)
      );
    }

    renderLogsTable(filtered);
  }

  function renderLoginsChart(logins) {
    const ctx = document.getElementById('chartLogins').getContext('2d');
    
    // Sort chronological for chart
    const dataSorted = LP.asArray(logins).slice().reverse();
    const labels = dataSorted.map(item => item.date);
    const dataset = dataSorted.map(item => item.count);

    if (chartLoginsInstance) chartLoginsInstance.destroy();

    const { tick, grid } = chartColors();
    chartLoginsInstance = new Chart(ctx, {
      type: 'line',
      data: {
        labels,
        datasets: [{
          label: 'Login Events',
          data: dataset,
          borderColor: '#6366f1',
          backgroundColor: 'rgba(99,102,241,0.15)',
          fill: true,
          tension: 0.4
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { grid: { display: false }, ticks: { color: tick, font: { size: 10 } } },
          y: { beginAtZero: true, grid: { color: grid }, ticks: { color: tick, font: { size: 10 }, stepSize: 1 } }
        }
      }
    });
  }

  function renderCommandsChart(commands) {
    const ctx = document.getElementById('chartCommands').getContext('2d');
    
    const dataSorted = LP.asArray(commands).slice().reverse();
    const labels = dataSorted.map(item => item.date);
    const dataset = dataSorted.map(item => item.count);

    if (chartCommandsInstance) chartCommandsInstance.destroy();

    const { tick, grid } = chartColors();
    chartCommandsInstance = new Chart(ctx, {
      type: 'bar',
      data: {
        labels,
        datasets: [{
          label: 'Commands',
          data: dataset,
          backgroundColor: '#38bdf8',
          borderRadius: 4
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { grid: { display: false }, ticks: { color: tick, font: { size: 10 } } },
          y: { beginAtZero: true, grid: { color: grid }, ticks: { color: tick, font: { size: 10 }, stepSize: 1 } }
        }
      }
    });
  }

  function escHtml(str) {
    return String(str).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }

  document.addEventListener('DOMContentLoaded', init);

  return { filterLogs };
})();

window.AuditPage = AuditPage;
