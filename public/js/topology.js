/**
 * PanelKu Rust v7-2 — Interactive Infrastructure Topology Map
 */
const TopologyPage = (() => {
  let data = { nodes: [], edges: [], summary: {} };
  let activeTier = 'all';
  let searchQuery = '';
  let zoom = 1;
  let selectedId = null;

  const TIERS = ['edge', 'proxy', 'compute', 'data'];
  const TIER_LABELS = {
    edge: 'Edge & Ingress',
    proxy: 'Proxies & Domains',
    compute: 'Compute & Containers',
    data: 'Data Layer',
  };
  const STATUS_COLOR = {
    healthy: '#10b981',
    degraded: '#f59e0b',
    stopped: '#ef4444',
  };

  async function init() {
    await LP.init();

    document.getElementById('topoRefreshBtn')?.addEventListener('click', load);
    document.getElementById('topoSearch')?.addEventListener('input', (e) => {
      searchQuery = e.target.value.trim().toLowerCase();
      render();
    });
    document.getElementById('topoZoomIn')?.addEventListener('click', () => setZoom(zoom + 0.15));
    document.getElementById('topoZoomOut')?.addEventListener('click', () => setZoom(zoom - 0.15));
    document.getElementById('topoZoomReset')?.addEventListener('click', () => setZoom(1));

    document.querySelectorAll('.topo-tier-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        activeTier = btn.dataset.tier || 'all';
        document.querySelectorAll('.topo-tier-btn').forEach(b => {
          const on = b.dataset.tier === activeTier;
          b.classList.toggle('btn-lp-primary', on);
          b.classList.toggle('btn-lp-ghost', !on);
        });
        render();
      });
    });

    await load();
  }

  function setZoom(next) {
    zoom = Math.max(0.6, Math.min(1.6, Number(next.toFixed(2))));
    const svg = document.getElementById('topoSvg');
    const lbl = document.getElementById('topoZoomReset');
    if (svg) svg.style.transform = `scale(${zoom})`;
    if (lbl) lbl.textContent = `${Math.round(zoom * 100)}%`;
  }

  async function load() {
    const loading = document.getElementById('topoLoading');
    const svg = document.getElementById('topoSvg');
    try {
      const res = await LP.get('/system/topology');
      if (!res?.success || !res.data) {
        if (loading) loading.textContent = res?.message || 'Failed to load topology.';
        return;
      }
      data = res.data;
      const s = data.summary || {};
      document.getElementById('topoStatTotal').textContent = s.totalNodes ?? data.nodes.length;
      document.getElementById('topoStatHealthy').textContent = s.healthy ?? 0;
      document.getElementById('topoStatWarn').textContent = (s.degraded ?? 0) + (s.stopped ?? 0);
      document.getElementById('topoStatEdges').textContent = s.edgeCount ?? data.edges.length;
      if (loading) loading.style.display = 'none';
      if (svg) svg.style.display = 'block';
      render();
    } catch (err) {
      if (loading) loading.textContent = `Error: ${err.message}`;
    }
  }

  function nodeMatches(n) {
    if (activeTier !== 'all' && n.tier !== activeTier) return false;
    if (!searchQuery) return true;
    const hay = `${n.label || ''} ${n.sub || ''} ${n.tier || ''} ${n.ports || ''}`.toLowerCase();
    return hay.includes(searchQuery);
  }

  function render() {
    const svg = document.getElementById('topoSvg');
    if (!svg) return;

    const allNodes = Array.isArray(data.nodes) ? data.nodes : [];
    const allEdges = Array.isArray(data.edges) ? data.edges : [];
    const visibleTiers = activeTier === 'all' ? TIERS : [activeTier];

    const colW = 240;
    const nodeW = 192;
    const nodeH = 62;
    const rowGap = 20;
    const topPad = 56;
    const leftPad = 24;

    const buckets = {};
    let maxRows = 1;
    visibleTiers.forEach(t => {
      buckets[t] = allNodes.filter(n => n.tier === t && nodeMatches(n));
      if (buckets[t].length > maxRows) maxRows = buckets[t].length;
    });

    const width = Math.max(880, leftPad * 2 + visibleTiers.length * colW);
    const height = Math.max(440, topPad + maxRows * (nodeH + rowGap) + 32);

    const pos = {};
    let out = `
      <defs>
        <marker id="topoArrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 0 L 10 5 L 0 10 z" fill="var(--pk-border-strong, #64748b)" opacity="0.8"/>
        </marker>
      </defs>
    `;

    // Column headers
    visibleTiers.forEach((tier, colIdx) => {
      const cx = leftPad + colIdx * colW + nodeW / 2;
      out += `<text x="${cx}" y="28" text-anchor="middle" fill="var(--text-muted, #94a3b8)" font-size="11" font-weight="700" letter-spacing="0.06em">${LP.escHtml((TIER_LABELS[tier] || tier).toUpperCase())}</text>`;
      buckets[tier].forEach((n, rowIdx) => {
        const x = leftPad + colIdx * colW;
        const y = topPad + rowIdx * (nodeH + rowGap);
        pos[n.id] = { x, y, cx: x + nodeW / 2, cy: y + nodeH / 2, node: n };
      });
    });

    // Edges
    allEdges.forEach(e => {
      const a = pos[e.from];
      const b = pos[e.to];
      if (!a || !b) return;
      const x1 = a.x + nodeW;
      const y1 = a.cy;
      const x2 = b.x;
      const y2 = b.cy;
      const dx = Math.max(40, Math.abs(x2 - x1) * 0.48);
      const isHighlighted = selectedId && (e.from === selectedId || e.to === selectedId);
      const stroke = isHighlighted ? 'var(--accent-primary, #38bdf8)' : 'var(--pk-border-strong, #475569)';
      const opacity = selectedId ? (isHighlighted ? '1' : '0.25') : '0.65';
      out += `<path d="M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}" fill="none" stroke="${stroke}" stroke-width="${isHighlighted ? 2.4 : 1.5}" opacity="${opacity}" marker-end="url(#topoArrow)" />`;
    });

    // Nodes
    Object.values(pos).forEach(({ x, y, node }) => {
      const color = STATUS_COLOR[node.status] || '#64748b';
      const isSelected = selectedId === node.id;
      const shortLabel = String(node.label || node.id).slice(0, 22);
      const shortSub = String(node.sub || node.tier || '').slice(0, 26);
      out += `
        <g class="topo-node" data-node-id="${LP.escHtml(node.id)}" style="cursor:pointer;">
          <rect x="${x}" y="${y}" width="${nodeW}" height="${nodeH}" rx="12"
            fill="var(--pk-surface-2, #1e293b)"
            stroke="${isSelected ? 'var(--accent-primary, #38bdf8)' : 'var(--pk-border, #334155)'}"
            stroke-width="${isSelected ? 2.4 : 1.2}" />
          <circle cx="${x + 18}" cy="${y + 22}" r="5" fill="${color}" />
          <text x="${x + 30}" y="${y + 26}" fill="var(--text-primary, #f8fafc)" font-size="12.5" font-weight="600">${LP.escHtml(shortLabel)}</text>
          <text x="${x + 14}" y="${y + 45}" fill="var(--text-muted, #94a3b8)" font-size="10.5" font-family="JetBrains Mono, monospace">${LP.escHtml(shortSub)}</text>
        </g>
      `;
    });

    svg.setAttribute('viewBox', `0 0 ${width} ${height}`);
    svg.innerHTML = out;

    svg.querySelectorAll('.topo-node').forEach(g => {
      g.addEventListener('click', () => {
        selectedId = g.getAttribute('data-node-id');
        render();
        renderInspector(selectedId);
      });
    });
  }

  function renderInspector(nodeId) {
    const body = document.getElementById('topoInspectorBody');
    if (!body) return;
    const node = (data.nodes || []).find(n => n.id === nodeId);
    if (!node) return;
    const color = STATUS_COLOR[node.status] || '#64748b';
    const upstream = (data.edges || []).filter(e => e.to === nodeId).map(e => e.from);
    const downstream = (data.edges || []).filter(e => e.from === nodeId).map(e => e.to);
    const nameOf = (id) => (data.nodes || []).find(n => n.id === id)?.label || id;

    body.innerHTML = `
      <div class="d-flex align-items-center justify-content-between mb-2">
        <span class="badge bg-secondary bg-opacity-10 text-secondary border border-secondary border-opacity-25 text-uppercase" style="font-size:10px;">${LP.escHtml(node.tier)}</span>
        <span class="lp-badge" style="background:${color}22;color:${color};border:1px solid ${color}55;font-size:10px;">${LP.escHtml(node.status)}</span>
      </div>
      <div class="fw-bold mb-1" style="font-size:15px;color:var(--text-primary);word-break:break-word;">${LP.escHtml(node.label)}</div>
      <div class="font-mono mb-3" style="font-size:11.5px;color:var(--text-muted);word-break:break-word;">${LP.escHtml(node.sub || '')}</div>
      ${node.ports ? `<div class="mb-3 p-2 rounded font-mono" style="font-size:11px;background:var(--pk-surface-2);border:1px solid var(--pk-border);"><strong>Ports:</strong> ${LP.escHtml(node.ports)}</div>` : ''}
      <div class="mb-2">
        <div class="text-muted mb-1" style="font-size:11px;font-weight:600;">Upstream (${upstream.length})</div>
        ${upstream.length ? upstream.map(id => `<div class="font-mono" style="font-size:11px;">← ${LP.escHtml(nameOf(id))}</div>`).join('') : '<div class="text-muted" style="font-size:11px;">None</div>'}
      </div>
      <div class="mb-3">
        <div class="text-muted mb-1" style="font-size:11px;font-weight:600;">Downstream (${downstream.length})</div>
        ${downstream.length ? downstream.map(id => `<div class="font-mono" style="font-size:11px;">→ ${LP.escHtml(nameOf(id))}</div>`).join('') : '<div class="text-muted" style="font-size:11px;">None</div>'}
      </div>
      ${node.href ? `<a href="${LP.escHtml(node.href)}" class="btn-lp btn-lp-primary btn-lp-sm w-100 text-center" style="text-decoration:none;"><i class="bi bi-box-arrow-up-right me-1"></i>Open Module</a>` : ''}
    `;
  }

  return { init, load };
})();

window.TopologyPage = TopologyPage;
document.addEventListener('DOMContentLoaded', () => TopologyPage.init());
