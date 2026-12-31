/**
 * API Documentation — Native OpenAPI 3.1 Explorer (Fase v8-2)
 * Consumes /api/api-docs (embedded spec generated from Rust sources by scripts/gen-openapi.js)
 */

const ApiDocsPage = (() => {
  let spec = null;
  let allOps = [];
  let opById = new Map();
  let selectedTag = 'ALL';
  let selectedMethod = 'ALL';
  let expandedOps = new Set();
  let customBearer = '';
  let customApiKey = '';

  const RENDER_LIMIT = 150;

  async function init() {
    await LP.init();
    bindMethodPills();
    await loadSpec();
  }

  function bindMethodPills() {
    const container = document.getElementById('apiMethodPills');
    if (!container) return;
    container.querySelectorAll('.api-docs-method-pill').forEach((btn) => {
      btn.addEventListener('click', () => setMethodFilter(btn.dataset.method || 'ALL'));
    });
  }

  async function loadSpec() {
    const listEl = document.getElementById('apiEndpointList');
    try {
      let loaded = null;
      const res = await LP.get('/api-docs');
      if (res && res.success && res.data && res.data.paths) {
        loaded = res.data;
      } else {
        const headers = {};
        const token = getActiveBearer();
        if (token) headers.Authorization = `Bearer ${token}`;
        const raw = await fetch('/api/api-docs/spec.json', { headers });
        if (raw.ok) loaded = await raw.json();
      }

      if (!loaded || !loaded.paths) {
        throw new Error('OpenAPI specification payload is empty or invalid');
      }

      spec = loaded;
      indexOperations();
      renderStats();
      renderTags();
      applyFilters();
    } catch (err) {
      if (listEl) {
        listEl.innerHTML = `<div class="lp-glass-card text-center py-5">
          <i class="bi bi-exclamation-triangle text-warning" style="font-size:28px;display:block;margin-bottom:8px;"></i>
          <div style="color:var(--text-primary);font-weight:600;margin-bottom:4px;">Failed to load OpenAPI 3.1 spec</div>
          <div style="font-size:12px;color:var(--text-muted);">${LP.escHtml(err.message || String(err))}</div>
        </div>`;
      }
    }
  }

  function indexOperations() {
    allOps = [];
    opById = new Map();
    const pathsObj = spec.paths || {};
    const verbs = ['get', 'post', 'put', 'patch', 'delete'];

    Object.keys(pathsObj).sort().forEach((pathStr) => {
      const item = pathsObj[pathStr] || {};
      verbs.forEach((method) => {
        const op = item[method];
        if (!op) return;
        const id = op.operationId || `${method}_${pathStr}`.replace(/[^a-zA-Z0-9_]/g, '_');
        const tags = Array.isArray(op.tags) && op.tags.length ? op.tags : ['general'];
        const rbac = Array.isArray(op['x-rbac']) ? op['x-rbac'] : [];
        const isPublic = Array.isArray(op.security) && op.security.length === 0;
        const record = {
          id,
          path: pathStr,
          method: method.toUpperCase(),
          tag: tags[0],
          tags,
          summary: op.summary || '',
          description: op.description || '',
          parameters: Array.isArray(op.parameters) ? op.parameters : [],
          requestBody: op.requestBody || null,
          responses: op.responses || {},
          security: Array.isArray(op.security) ? op.security : [],
          rbac,
          isPublic,
          handler: op['x-handler'] || '',
        };
        allOps.push(record);
        opById.set(id, record);
      });
    });
  }

  function renderStats() {
    const pathsCount = Object.keys(spec.paths || {}).length;
    const schemasCount = Object.keys((spec.components && spec.components.schemas) || {}).length;
    const tagsCount = new Set(allOps.map((o) => o.tag)).size;

    const setEl = (id, val) => {
      const el = document.getElementById(id);
      if (el) el.textContent = val;
    };
    setEl('apiStatVersion', spec.openapi || '3.1.0');
    setEl('apiStatPaths', String(pathsCount));
    setEl('apiStatOps', String(allOps.length));
    setEl('apiStatTags', String(tagsCount));
    setEl('apiStatSchemas', String(schemasCount));
  }

  function renderTags() {
    const container = document.getElementById('apiTagList');
    if (!container) return;

    const counts = new Map();
    allOps.forEach((o) => counts.set(o.tag, (counts.get(o.tag) || 0) + 1));
    const sortedTags = [...counts.keys()].sort();

    let html = `<button type="button" class="api-docs-tag-btn ${selectedTag === 'ALL' ? 'active' : ''}" data-tag="ALL">
      <span>All Endpoints</span>
      <span class="lp-badge lp-badge-ghost" style="font-size:10px;">${allOps.length}</span>
    </button>`;

    sortedTags.forEach((t) => {
      html += `<button type="button" class="api-docs-tag-btn ${selectedTag === t ? 'active' : ''}" data-tag="${LP.escHtml(t)}">
        <span>${LP.escHtml(t)}</span>
        <span class="lp-badge lp-badge-ghost" style="font-size:10px;">${counts.get(t)}</span>
      </button>`;
    });

    container.innerHTML = html;
    container.querySelectorAll('.api-docs-tag-btn').forEach((btn) => {
      btn.addEventListener('click', () => selectTag(btn.dataset.tag || 'ALL'));
    });
  }

  function selectTag(tag) {
    selectedTag = tag || 'ALL';
    const container = document.getElementById('apiTagList');
    if (container) {
      container.querySelectorAll('.api-docs-tag-btn').forEach((btn) => {
        btn.classList.toggle('active', (btn.dataset.tag || 'ALL') === selectedTag);
      });
    }
    applyFilters();
  }

  function setMethodFilter(method) {
    selectedMethod = String(method || 'ALL').toUpperCase();
    const container = document.getElementById('apiMethodPills');
    if (container) {
      container.querySelectorAll('.api-docs-method-pill').forEach((btn) => {
        btn.classList.toggle('active', (btn.dataset.method || 'ALL') === selectedMethod);
      });
    }
    applyFilters();
  }

  function applyFilters() {
    if (!spec) return;
    const searchEl = document.getElementById('apiSearchInput');
    const authEl = document.getElementById('apiAuthFilter');
    const q = (searchEl ? searchEl.value : '').trim().toLowerCase();
    const authFilter = authEl ? authEl.value : 'all';

    const filtered = allOps.filter((op) => {
      if (selectedTag !== 'ALL' && op.tag !== selectedTag) return false;
      if (selectedMethod !== 'ALL' && op.method !== selectedMethod) return false;
      if (authFilter === 'rbac' && op.rbac.length === 0) return false;
      if (authFilter === 'auth' && op.isPublic) return false;
      if (authFilter === 'public' && !op.isPublic) return false;
      if (q) {
        const hay = `${op.method} ${op.path} ${op.summary} ${op.id} ${op.tag} ${op.rbac.join(' ')}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const countEl = document.getElementById('apiResultCount');
    if (countEl) {
      const shown = Math.min(filtered.length, RENDER_LIMIT);
      countEl.textContent = filtered.length > RENDER_LIMIT
        ? `Showing ${shown} of ${filtered.length} matching operations (narrow filter to see all)`
        : `${filtered.length} operation${filtered.length === 1 ? '' : 's'}`;
    }
    const tagLabelEl = document.getElementById('apiActiveTagLabel');
    if (tagLabelEl) {
      tagLabelEl.textContent = selectedTag === 'ALL' ? '' : `Tag: ${selectedTag}`;
    }

    renderOperations(filtered.slice(0, RENDER_LIMIT));
  }

  function resolveSchema(schema, depth = 0) {
    if (!schema || depth > 5) return {};
    if (schema.$ref && spec && spec.components && spec.components.schemas) {
      const refName = schema.$ref.replace('#/components/schemas/', '');
      const target = spec.components.schemas[refName];
      return target ? resolveSchema(target, depth + 1) : {};
    }
    return schema;
  }

  function buildSampleValue(schema, depth = 0) {
    if (!schema || depth > 4) return null;
    const resolved = resolveSchema(schema, depth);
    if (resolved.example !== undefined) return resolved.example;
    if (resolved.type === 'object' || resolved.properties) {
      const out = {};
      const props = resolved.properties || {};
      Object.keys(props).forEach((k) => {
        out[k] = buildSampleValue(props[k], depth + 1);
      });
      return out;
    }
    if (resolved.type === 'array') return [];
    if (resolved.type === 'boolean') return false;
    if (resolved.type === 'integer' || resolved.type === 'number') return 0;
    return '';
  }

  function getBodyExample(op) {
    if (!op.requestBody || !op.requestBody.content) return '';
    const jsonContent = op.requestBody.content['application/json'];
    if (!jsonContent || !jsonContent.schema) return '';
    const sample = buildSampleValue(jsonContent.schema, 0);
    if (!sample || (typeof sample === 'object' && Object.keys(sample).length === 0)) return '{}';
    return JSON.stringify(sample, null, 2);
  }

  function renderOperations(ops) {
    const listEl = document.getElementById('apiEndpointList');
    if (!listEl) return;

    if (ops.length === 0) {
      listEl.innerHTML = `<div class="lp-glass-card text-center py-5">
        <i class="bi bi-search" style="font-size:28px;color:var(--text-muted);display:block;margin-bottom:8px;"></i>
        <div style="color:var(--text-primary);font-weight:600;">No matching endpoints</div>
        <div style="font-size:12px;color:var(--text-muted);">Try adjusting your search query, tag, or method filter.</div>
      </div>`;
      return;
    }

    listEl.innerHTML = ops.map((op) => {
      const isOpen = expandedOps.has(op.id);
      const mClass = `api-m-${op.method.toLowerCase()}`;
      const authBadge = op.isPublic
        ? '<span class="lp-badge lp-badge-success" style="font-size:9.5px;">Public</span>'
        : (op.rbac.length > 0
          ? `<span class="lp-badge lp-badge-warning" style="font-size:9.5px;" title="${LP.escHtml(op.rbac.join(', '))}"><i class="bi bi-shield-check me-1"></i>${LP.escHtml(op.rbac[0])}${op.rbac.length > 1 ? ` +${op.rbac.length - 1}` : ''}</span>`
          : '<span class="lp-badge lp-badge-info" style="font-size:9.5px;"><i class="bi bi-lock me-1"></i>Auth</span>');

      return `<div class="api-op-card" data-op-id="${LP.escHtml(op.id)}">
        <button type="button" class="api-op-header" data-lp-on-click="${LP.registerInlineHandler('click', function () { ApiDocsPage.toggleOperation(op.id); })}">
          <span class="api-method-badge ${mClass}">${LP.escHtml(op.method)}</span>
          <code style="font-size:12.5px;color:var(--text-primary);font-weight:600;word-break:break-all;">${LP.escHtml(op.path)}</code>
          <span style="font-size:12px;color:var(--text-muted);margin-left:6px;flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${LP.escHtml(op.summary)}</span>
          ${authBadge}
          <i class="bi ${isOpen ? 'bi-chevron-up' : 'bi-chevron-down'}" style="color:var(--text-muted);font-size:12px;"></i>
        </button>
        ${isOpen ? renderOpDetails(op) : ''}
      </div>`;
    }).join('');
  }

  function renderOpDetails(op) {
    const paramInputs = op.parameters.map((p) => {
      const reqStar = p.required ? '<span class="text-danger">*</span>' : '';
      return `<div class="col-12 col-md-6">
        <label class="lp-label" style="font-size:11.5px;">${LP.escHtml(p.name)} ${reqStar} <span class="lp-badge lp-badge-ghost" style="font-size:9px;">${LP.escHtml(p.in)}</span></label>
        <input type="text" class="lp-input font-mono api-param-input" style="font-size:12px;" data-op="${LP.escHtml(op.id)}" data-param-name="${LP.escHtml(p.name)}" data-param-in="${LP.escHtml(p.in)}" placeholder="${LP.escHtml(p.description || (p.schema && p.schema.type) || 'string')}">
      </div>`;
    }).join('');

    const hasJsonBody = !!(op.requestBody && op.requestBody.content && op.requestBody.content['application/json']);
    const bodyExample = hasJsonBody ? getBodyExample(op) : '';
    const isMultipart = !!(op.requestBody && op.requestBody.content && op.requestBody.content['multipart/form-data']);

    const respBadges = Object.keys(op.responses || {}).map((code) => {
      const cls = code.startsWith('2') ? 'lp-badge-success' : (code.startsWith('4') ? 'lp-badge-warning' : 'lp-badge-danger');
      return `<span class="lp-badge ${cls}" style="font-size:10px;">${LP.escHtml(code)}</span>`;
    }).join(' ');

    return `<div class="api-op-body">
      <div style="font-size:12px;color:var(--text-secondary);margin-bottom:10px;white-space:pre-line;">${LP.escHtml(op.description || op.summary)}</div>
      <div class="d-flex flex-wrap align-items-center gap-2 mb-3" style="font-size:11px;">
        <span style="color:var(--text-muted);">Operation ID:</span>
        <code style="color:var(--accent-primary);">${LP.escHtml(op.id)}</code>
        <span style="color:var(--text-muted);margin-left:8px;">Responses:</span>
        ${respBadges || '<span class="lp-badge lp-badge-ghost" style="font-size:10px;">200</span>'}
      </div>
      ${op.parameters.length > 0 ? `<div class="row g-2 mb-3">${paramInputs}</div>` : ''}
      ${hasJsonBody ? `<div class="mb-3">
        <label class="lp-label" style="font-size:11.5px;">Request Body (application/json)</label>
        <textarea class="lp-input font-mono" id="apiBody-${LP.escHtml(op.id)}" rows="5" style="font-size:12px;">${LP.escHtml(bodyExample)}</textarea>
      </div>` : (isMultipart ? `<div class="mb-3" style="font-size:12px;color:var(--text-muted);"><i class="bi bi-paperclip me-1"></i>This endpoint expects <code>multipart/form-data</code>.</div>` : '')}
      <div class="d-flex flex-wrap gap-2 mb-2">
        <button type="button" class="btn-lp btn-lp-primary btn-lp-sm" data-lp-on-click="${LP.registerInlineHandler('click', function () { ApiDocsPage.executeOperation(op.id); })}">
          <i class="bi bi-play-fill me-1"></i> Execute
        </button>
        <button type="button" class="btn-lp btn-lp-ghost btn-lp-sm" data-lp-on-click="${LP.registerInlineHandler('click', function () { ApiDocsPage.copyCurl(op.id); })}">
          <i class="bi bi-terminal me-1"></i> Copy cURL
        </button>
      </div>
      <div id="apiResp-${LP.escHtml(op.id)}" style="display:none;margin-top:10px;"></div>
    </div>`;
  }

  function toggleOperation(opId) {
    if (expandedOps.has(opId)) expandedOps.delete(opId);
    else expandedOps.add(opId);
    applyFilters();
  }

  function getActiveBearer() {
    if (customBearer) return customBearer;
    try {
      if (typeof LP !== 'undefined' && LP.state && LP.state.accessToken) return LP.state.accessToken;
      return sessionStorage.getItem('access_token') || localStorage.getItem('lp_token') || '';
    } catch {
      return '';
    }
  }

  function resolveRequestTarget(op) {
    let urlPath = op.path;
    const qs = new URLSearchParams();
    document.querySelectorAll(`.api-param-input[data-op="${op.id}"]`).forEach((inp) => {
      const val = (inp.value || '').trim();
      const name = inp.dataset.paramName || '';
      const loc = inp.dataset.paramIn || 'query';
      if (loc === 'path') {
        urlPath = urlPath.replace(`{${name}}`, encodeURIComponent(val || name));
      } else if (loc === 'query' && val) {
        qs.set(name, val);
      }
    });
    const queryString = qs.toString();
    return queryString ? `${urlPath}?${queryString}` : urlPath;
  }

  async function executeOperation(opId) {
    const op = opById.get(opId);
    if (!op) return;
    const respBox = document.getElementById(`apiResp-${opId}`);
    if (respBox) {
      respBox.style.display = 'block';
      respBox.innerHTML = '<div style="font-size:12px;color:var(--text-muted);"><span class="spinner-border spinner-border-sm me-1"></span>Sending request...</div>';
    }

    const target = resolveRequestTarget(op);
    const headers = { Accept: 'application/json' };
    const bearer = getActiveBearer();
    if (customApiKey) headers['X-API-Key'] = customApiKey;
    else if (bearer) headers.Authorization = `Bearer ${bearer}`;

    const fetchOpts = { method: op.method, headers };
    const bodyEl = document.getElementById(`apiBody-${opId}`);
    if (bodyEl && !['GET', 'HEAD'].includes(op.method)) {
      const rawBody = bodyEl.value.trim();
      if (rawBody) {
        headers['Content-Type'] = 'application/json';
        fetchOpts.body = rawBody;
      }
    }

    const t0 = performance.now();
    try {
      const res = await fetch(target, fetchOpts);
      const elapsed = Math.round(performance.now() - t0);
      const text = await res.text();
      let pretty = text;
      try {
        pretty = JSON.stringify(JSON.parse(text), null, 2);
      } catch {}

      const statusCls = res.ok ? 'lp-badge-success' : (res.status < 500 ? 'lp-badge-warning' : 'lp-badge-danger');
      if (respBox) {
        respBox.innerHTML = `<div class="d-flex align-items-center gap-2 mb-2">
          <span class="lp-badge ${statusCls}">HTTP ${res.status} ${LP.escHtml(res.statusText || '')}</span>
          <span style="font-size:11px;color:var(--text-muted);font-family:monospace;">${elapsed} ms</span>
          <code style="font-size:11px;color:var(--text-secondary);">${LP.escHtml(op.method)} ${LP.escHtml(target)}</code>
        </div>
        <pre class="api-op-pre">${LP.escHtml(pretty || '(empty response)')}</pre>`;
      }
    } catch (err) {
      if (respBox) {
        respBox.innerHTML = `<div class="lp-badge lp-badge-danger mb-2">Network Error</div>
        <pre class="api-op-pre">${LP.escHtml(err.message || String(err))}</pre>`;
      }
    }
  }

  async function copyCurl(opId) {
    const op = opById.get(opId);
    if (!op) return;
    const target = resolveRequestTarget(op);
    const fullUrl = `${window.location.origin}${target}`;
    const parts = [`curl -X ${op.method} "${fullUrl}"`];
    if (customApiKey) parts.push(`-H "X-API-Key: <API_KEY>"`);
    else if (!op.isPublic) parts.push(`-H "Authorization: Bearer <TOKEN>"`);

    const bodyEl = document.getElementById(`apiBody-${opId}`);
    if (bodyEl && !['GET', 'HEAD'].includes(op.method) && bodyEl.value.trim()) {
      const compact = bodyEl.value.trim().replace(/\r?\n\s*/g, ' ').replace(/'/g, "'\\''");
      parts.push(`-H "Content-Type: application/json"`);
      parts.push(`-d '${compact}'`);
    }

    const cmd = parts.join(' \\\n  ');
    try {
      await navigator.clipboard.writeText(cmd);
      LP.toast('cURL command copied to clipboard', 'success');
    } catch {
      LP.toast('Could not access clipboard', 'warning');
    }
  }

  function openAuthModal() {
    const bearerEl = document.getElementById('apiBearerInput');
    const keyEl = document.getElementById('apiKeyInput');
    if (bearerEl) bearerEl.value = customBearer;
    if (keyEl) keyEl.value = customApiKey;
    const modal = new bootstrap.Modal(document.getElementById('apiAuthModal'));
    modal.show();
  }

  function saveAuthOverride() {
    const bearerEl = document.getElementById('apiBearerInput');
    const keyEl = document.getElementById('apiKeyInput');
    customBearer = (bearerEl ? bearerEl.value : '').trim();
    customApiKey = (keyEl ? keyEl.value : '').trim();
    updateAuthLabel();
    const inst = bootstrap.Modal.getInstance(document.getElementById('apiAuthModal'));
    if (inst) inst.hide();
    LP.toast(customBearer || customApiKey ? 'Custom authorization applied' : 'Using active session token', 'success');
  }

  function clearAuthOverride() {
    customBearer = '';
    customApiKey = '';
    const bearerEl = document.getElementById('apiBearerInput');
    const keyEl = document.getElementById('apiKeyInput');
    if (bearerEl) bearerEl.value = '';
    if (keyEl) keyEl.value = '';
    updateAuthLabel();
    LP.toast('Authorization override cleared', 'info');
  }

  function updateAuthLabel() {
    const lbl = document.getElementById('apiAuthBtnLabel');
    if (!lbl) return;
    if (customApiKey) lbl.textContent = 'API Key Active';
    else if (customBearer) lbl.textContent = 'Custom JWT';
    else lbl.textContent = 'Authorize';
  }

  function toggleSchemasModal() {
    filterSchemas();
    const modal = new bootstrap.Modal(document.getElementById('apiSchemasModal'));
    modal.show();
  }

  function filterSchemas() {
    const container = document.getElementById('apiSchemasList');
    if (!container || !spec || !spec.components || !spec.components.schemas) return;
    const searchEl = document.getElementById('apiSchemaSearch');
    const q = (searchEl ? searchEl.value : '').trim().toLowerCase();
    const schemas = spec.components.schemas;
    const names = Object.keys(schemas).sort().filter((n) => !q || n.toLowerCase().includes(q));

    if (names.length === 0) {
      container.innerHTML = '<div style="text-align:center;color:var(--text-muted);padding:20px;font-size:12.5px;">No schemas match your filter.</div>';
      return;
    }

    container.innerHTML = names.slice(0, 80).map((name) => {
      const s = schemas[name] || {};
      const rustSrc = s['x-rust-type'] || '';
      return `<div style="background:var(--pk-surface-2);border:1px solid var(--pk-border);border-radius:8px;padding:10px 12px;">
        <div class="d-flex justify-content-between align-items-center flex-wrap gap-2 mb-2">
          <code style="font-size:13px;font-weight:700;color:var(--accent-primary);">${LP.escHtml(name)}</code>
          ${rustSrc ? `<span style="font-size:10.5px;color:var(--text-muted);font-family:monospace;">${LP.escHtml(rustSrc)}</span>` : ''}
        </div>
        <pre class="api-op-pre" style="max-height:180px;">${LP.escHtml(JSON.stringify(s, null, 2))}</pre>
      </div>`;
    }).join('');
  }

  function downloadSpec() {
    if (!spec) {
      LP.toast('Specification not loaded yet', 'warning');
      return;
    }
    const blob = new Blob([JSON.stringify(spec, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'panelku-openapi-3.1.json';
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    LP.toast('Downloaded panelku-openapi-3.1.json', 'success');
  }

  return {
    init,
    selectTag,
    setMethodFilter,
    applyFilters,
    toggleOperation,
    executeOperation,
    copyCurl,
    openAuthModal,
    saveAuthOverride,
    clearAuthOverride,
    toggleSchemasModal,
    filterSchemas,
    downloadSpec,
  };
})();

window.ApiDocsPage = ApiDocsPage;

document.addEventListener('DOMContentLoaded', () => {
  ApiDocsPage.init();
});
