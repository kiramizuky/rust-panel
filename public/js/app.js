/**
 * Linux Panel — app.js
 * Core JavaScript: Auth, API, Socket, UI utilities
 */

const LP = {
  // ── Config ────────────────────────────────────────────
  config: {
    apiBase: '/api',
    socketUrl: window.location.origin,
  },

  // ── State ─────────────────────────────────────────────
  state: {
    user: null,
    accessToken: typeof localStorage !== 'undefined' ? localStorage.getItem('lp_token') : null,
    sidebarCollapsed: typeof localStorage !== 'undefined' && localStorage.getItem('lp_sidebar_collapsed') === 'true',
    refreshPromise: null,
  },

  // ── CSP-safe dynamic handlers ─────────────────────────
  // Dynamic HTML built with template literals cannot use onclick attributes
  // under script-src-attr 'none'. Templates call registerInlineHandler() to
  // store a real function in memory and emit only an opaque data-lp-on-* id.
  _inlineHandlers: new Map(),
  _inlineHandlerSeq: 0,
  _inlineDelegationBound: false,

  registerInlineHandler(eventName, fn) {
    if (typeof fn !== 'function') return '';
    this._bindInlineDelegation();
    const id = `d${++this._inlineHandlerSeq}`;
    this._inlineHandlers.set(id, { eventName: String(eventName || 'click'), fn });

    // Bound the registry for long-lived tabs that render many tables.
    if (this._inlineHandlers.size > 10000) {
      const oldest = this._inlineHandlers.keys().next().value;
      this._inlineHandlers.delete(oldest);
    }
    return id;
  },

  _bindInlineDelegation() {
    if (this._inlineDelegationBound || typeof document === 'undefined') return;
    this._inlineDelegationBound = true;

    const bubblingEvents = [
      'click', 'dblclick', 'change', 'submit', 'input', 'keydown', 'keyup',
      'keypress', 'mouseover', 'mouseout', 'mousedown', 'mouseup',
      'contextmenu', 'dragstart', 'dragover', 'drop',
    ];
    const captureEvents = ['focus', 'blur', 'load', 'error'];

    for (const eventName of bubblingEvents) {
      document.addEventListener(eventName, (event) => this._dispatchInline(event), false);
    }
    for (const eventName of captureEvents) {
      document.addEventListener(eventName, (event) => this._dispatchInline(event), true);
    }
  },

  _dispatchInline(event) {
    if (!this._inlineHandlers.size) return;
    const attr = `data-lp-on-${event.type}`;

    const elements = [];
    let el = event.target;
    while (el && el !== document) {
      if (el.getAttribute && el.getAttribute(attr)) elements.push(el);
      el = el.parentElement;
    }

    // Bubble order (closest element first), matching native inline handlers.
    for (const element of elements) {
      if (event.cancelBubble) break;
      const handler = this._inlineHandlers.get(element.getAttribute(attr));
      if (!handler) continue;
      if (handler.eventName !== event.type) continue;
      try {
        const result = handler.fn.call(element, event);
        if (result === false) event.preventDefault();
      } catch (err) {
        console.error('[LP handler]', err);
      }
    }
  },

  // ── Init ──────────────────────────────────────────────
  async init() {
    if (this._initPromise) return this._initPromise;
    this._initPromise = (async () => {
      this.initSidebar();
      this.initToasts();
      this.highlightActiveNav();
      this.initTheme();
      this.initLocale();
      this.initServiceWorker();

      // Try to restore session
      const token = this.state.accessToken || (typeof localStorage !== 'undefined' ? localStorage.getItem('lp_token') : null);
      if (token) {
        this.state.accessToken = token;
        try {
          await this.fetchProfile();
          this.updateUserUI();
          this.applyRbacNavigation();
          this.enforceRouteRbac();
          this.startSessionKeepAlive();
          this.initGlobalSocket();
          this.checkPanelUpdateDaily().catch(() => {});
        } catch {
          this.logout();
        }
      } else if (!window.location.pathname.startsWith('/login') && window.location.pathname !== '/') {
        this.logout();
      }
    })();
    return this._initPromise;
  },

  // ── API ───────────────────────────────────────────────
  _cleanApiData(obj) {
    if (obj === null || obj === undefined) return obj;
    if (typeof obj === 'string') {
      let str = obj;
      if (str.includes('%22') || str.includes('%27')) {
        try { str = decodeURIComponent(str); } catch (_) {}
      }
      return str.replace(/^["']|["']$/g, '').trim();
    }
    if (Array.isArray(obj)) {
      return obj.map(item => this._cleanApiData(item));
    }
    if (typeof obj === 'object') {
      const cleaned = {};
      for (const k of Object.keys(obj)) {
        cleaned[k] = this._cleanApiData(obj[k]);
      }
      return cleaned;
    }
    return obj;
  },

  async api(method, endpoint, data = null, opts = {}) {
    // Support both LP.api(method, endpoint, data) and LP.api('/url', 'METHOD' | { method, body }, data)
    if (typeof method === 'string' && method.startsWith('/')) {
      const url = method;
      if (typeof endpoint === 'string') {
        method = endpoint.toUpperCase();
        endpoint = url;
      } else if (endpoint && typeof endpoint === 'object') {
        const init = endpoint;
        method = (init.method || 'GET').toUpperCase();
        endpoint = url;
        if (init.body !== undefined) {
          if (typeof init.body === 'string') {
            try { data = JSON.parse(init.body); } catch (_) { data = init.body; }
          } else {
            data = init.body;
          }
        }
      } else {
        method = 'GET';
        endpoint = url;
        data = null;
      }
    }
    // Strip redundant leading /api if passed (e.g., /api/plugins/...)
    let cleanEndpoint = String(endpoint || '');
    if (cleanEndpoint.startsWith('/api/')) {
      cleanEndpoint = cleanEndpoint.substring(4);
    }

    // Clean %22 and quotes from endpoint URL query parameters
    if (cleanEndpoint.includes('%22') || cleanEndpoint.includes('%27') || cleanEndpoint.includes('"')) {
      const parts = cleanEndpoint.split('?');
      if (parts.length > 1) {
        const queryParams = new URLSearchParams(parts[1]);
        const cleanedParams = new URLSearchParams();
        for (const [k, v] of queryParams.entries()) {
          let val = v;
          if (val.includes('%22') || val.includes('%27')) {
            try { val = decodeURIComponent(val); } catch (_) {}
          }
          cleanedParams.set(k, val.replace(/^["']|["']$/g, '').trim());
        }
        cleanEndpoint = `${parts[0]}?${cleanedParams.toString()}`;
      }
    }

    const url = `${this.config.apiBase}${cleanEndpoint}`;
    const cleanBodyData = data ? this._cleanApiData(data) : undefined;
    const headers = {};
    if (cleanBodyData !== undefined) {
      headers['Content-Type'] = 'application/json';
    }

    const token = this.state.accessToken || (typeof localStorage !== 'undefined' ? localStorage.getItem('lp_token') : null);
    if (token) {
      this.state.accessToken = token;
      headers['Authorization'] = `Bearer ${token}`;
    }
    headers['Accept-Language'] = (window.LP_I18N?.getLocale?.() || (typeof localStorage !== 'undefined' ? localStorage.getItem('lp_locale') : null) || 'en');

    let res;
    try {
      res = await fetch(url, {
        method: method.toUpperCase(),
        headers,
        credentials: 'include',
        body: cleanBodyData ? JSON.stringify(cleanBodyData) : undefined,
        ...opts,
      });
    } catch (netErr) {
      console.warn('Network request failed:', netErr);
      return null;
    }

    // Rate Limited (429) — Do NOT logout, inform user gracefully
    if (res.status === 429) {
      this.toast('Too many requests. Please wait a moment.', 'warning');
      return { success: false, message: 'Too many requests, please slow down.' };
    }

    // Token expired (401) — try refresh once (skip for login/2fa verification)
    if (res.status === 401 && !opts._retry && !cleanEndpoint.startsWith('/auth/login') && !cleanEndpoint.startsWith('/auth/2fa')) {
      const refreshed = await this.refreshToken();
      if (refreshed) {
        return this.api(method, endpoint, data, { ...opts, _retry: true });
      } else {
        // Only logout if refresh token was rejected by server
        this.logout();
        return null;
      }
    }

    return res.json().catch(() => null);
  },

  get: (url, opts) => LP.api('GET', url, null, opts),
  post: (url, data, opts) => LP.api('POST', url, data, opts),
  put: (url, data, opts) => LP.api('PUT', url, data, opts),
  patch: (url, data, opts) => LP.api('PATCH', url, data, opts),
  del: (url, data = null, opts = {}) => {
    if (data && (data.headers || data.signal) && !data.domain && !data.email && !data.filename && !data.name && !data.type && !data.username) {
      return LP.api('DELETE', url, null, data);
    }
    return LP.api('DELETE', url, data, opts);
  },
  delete: (url, data = null, opts = {}) => {
    if (data && (data.headers || data.signal) && !data.domain && !data.email && !data.filename && !data.name && !data.type && !data.username) {
      return LP.api('DELETE', url, null, data);
    }
    return LP.api('DELETE', url, data, opts);
  },

  // ── Auth ──────────────────────────────────────────────
  async login(username, password) {
    const res = await this.post('/auth/login', { username, password });
    if (res?.success) {
      if (res.data.requiresTwoFactor) {
        return { success: true, requiresTwoFactor: true, tempToken: res.data.tempToken };
      }
      this.state.accessToken = res.data.accessToken;
      this.state.user = res.data.user;
      localStorage.setItem('lp_token', res.data.accessToken);

      // [PASSWORD EXPIRY] If user must change their password (default or expired), redirect to settings
      if (res.data.mustChangePassword || res.data.passwordExpired) {
        return { success: true, mustChangePassword: true, passwordExpired: res.data.passwordExpired };
      }

      return { success: true };
    }
    return { success: false, message: res?.message || 'Login failed' };
  },

  async login2FA(tempToken, otp) {
    const res = await this.post('/auth/2fa/verify', { tempToken, code: otp, otp });
    if (res?.success) {
      this.state.accessToken = res.data.accessToken;
      this.state.user = res.data.user;
      localStorage.setItem('lp_token', res.data.accessToken);

      // [PASSWORD EXPIRY] If user must change their password (default or expired), redirect to settings
      if (res.data.mustChangePassword || res.data.passwordExpired) {
        return { success: true, mustChangePassword: true, passwordExpired: res.data.passwordExpired };
      }

      return { success: true };
    }
    return { success: false, message: res?.message || 'Verification failed' };
  },

  async refreshToken() {
    if (this.state.refreshPromise) {
      return this.state.refreshPromise;
    }

    this.state.refreshPromise = (async () => {
      try {
        const res = await fetch('/api/auth/refresh', {
          method: 'POST',
          credentials: 'include',
        });
        const data = await res.json();
        if (data?.success) {
          this.state.accessToken = data.data.accessToken;
          localStorage.setItem('lp_token', data.data.accessToken);
          return true;
        }
      } catch { }
      return false;
    })();

    const result = await this.state.refreshPromise;
    this.state.refreshPromise = null;
    return result;
  },

  async fetchProfile() {
    const res = await this.get('/auth/profile');
    if (res?.success) {
      this.state.user = res.data.user;
      return res.data.user;
    }
    throw new Error('Failed to fetch profile');
  },

  startSessionKeepAlive() {
    if (this._sessionKeepAliveTimer) clearInterval(this._sessionKeepAliveTimer);
    // Refresh access token silently every 10 minutes while tab is open
    this._sessionKeepAliveTimer = setInterval(async () => {
      if (this.state.accessToken) {
        try {
          await this.refreshToken();
        } catch (_) {}
      }
    }, 10 * 60 * 1000);
  },

  initGlobalSocket() {
    if (this.socket || typeof io === 'undefined') return;
    const token = this.state.accessToken || (typeof localStorage !== 'undefined' ? localStorage.getItem('lp_token') : null);
    if (!token) return;

    this.socket = io('/', {
      auth: (cb) => {
        cb({ token: this.state.accessToken || localStorage.getItem('lp_token') });
      },
      transports: ['websocket', 'polling'],
      reconnection: true,
      reconnectionDelay: 2000,
      reconnectionDelayMax: 10000,
    });

    this.socket.on('connect_error', async (err) => {
      if (err?.message && (err.message.includes('Authentication') || err.message.includes('token') || err.message.includes('Unauthorized'))) {
        const refreshed = await this.refreshToken();
        if (refreshed && this.socket) {
          this.socket.auth = { token: this.state.accessToken };
          this.socket.connect();
        }
      }
    });
  },

  logout() {
    this._initPromise = null;
    if (this._sessionKeepAliveTimer) clearInterval(this._sessionKeepAliveTimer);
    if (this.socket) {
      try { this.socket.disconnect(); } catch (_) {}
      this.socket = null;
    }
    this.post('/auth/logout').catch(() => {});
    localStorage.removeItem('lp_token');
    this.state.accessToken = null;
    this.state.user = null;
    window.location.href = '/';
  },

  // ── User UI ───────────────────────────────────────────
  updateUserUI() {
    const user = this.state.user;
    if (!user) return;
    const initials = (user.username?.[0] || user.firstName?.[0] || 'U').toUpperCase();
    document.querySelectorAll('.lp-user-initials').forEach(el => el.textContent = initials);
    document.querySelectorAll('.lp-user-name').forEach(el => el.textContent = user.username);
    document.querySelectorAll('.lp-user-role').forEach(el => el.textContent = user.role?.name || '');

    // Automatically fill profile card headers if they exist in Settings views
    const cardName = document.getElementById('profileCardName');
    const cardEmail = document.getElementById('profileCardEmail');
    const cardBadge = document.getElementById('profileCardBadge');
    if (cardName) cardName.textContent = user.username || 'User';
    if (cardEmail) cardEmail.textContent = user.email || 'No email set';
    if (cardBadge) cardBadge.textContent = (user.role?.name || 'User').toUpperCase();
  },

  // ── Sidebar ───────────────────────────────────────────
  initSidebar() {
    const sidebar = document.querySelector('.lp-sidebar');
    const main = document.querySelector('.lp-main');
    const _floatTerminal = document.querySelector('.lp-float-terminal');
    const toggleBtn = document.querySelector('#sidebarToggle');

    if (!sidebar) return;

    if (this.state.sidebarCollapsed) {
      sidebar.classList.add('collapsed');
      main?.classList.add('sidebar-collapsed');
    }

    toggleBtn?.addEventListener('click', () => {
      const collapsed = sidebar.classList.toggle('collapsed');
      main?.classList.toggle('sidebar-collapsed', collapsed);
      this.state.sidebarCollapsed = collapsed;
      localStorage.setItem('lp_sidebar_collapsed', collapsed);
    });

    // Mobile overlay toggle
    document.querySelector('#mobileMenuBtn')?.addEventListener('click', () => {
      sidebar.classList.toggle('mobile-open');
    });
  },

  MODULE_HUBS: [
    {
      parent: '/monitor',
      label: 'Monitoring Hub',
      items: [
        { href: '/monitor', label: 'Live Monitor', icon: 'bi-cpu' },
        { href: '/analytics', label: 'Analytics', icon: 'bi-bar-chart-fill' },
        { href: '/topology', label: 'Topology Map', icon: 'bi-diagram-3' },
      ],
    },
    {
      parent: '/cron',
      label: 'Automation Hub',
      items: [
        { href: '/cron', label: 'Cron Jobs', icon: 'bi-calendar3' },
        { href: '/n8n', label: 'n8n Workflows', icon: 'bi-shuffle' },
      ],
    },
    {
      parent: '/websites',
      label: 'Web Servers Hub',
      items: [
        { href: '/websites', label: 'Nginx / Sites', icon: 'bi-globe2' },
        { href: '/caddy', label: 'Caddy', icon: 'bi-shield-fill-check' },
        { href: '/apache', label: 'Apache', icon: 'bi-server' },
        { href: '/ssl', label: 'SSL Certificates', icon: 'bi-safe' },
        { href: '/deploy', label: 'GitOps Deploy', icon: 'bi-rocket-takeoff' },
      ],
    },
    {
      parent: '/nodejs',
      label: 'App Runtimes Hub',
      items: [
        { href: '/nodejs', label: 'Node.js', icon: 'bi-code-slash' },
        { href: '/python', label: 'Python', icon: 'bi-filetype-py' },
      ],
    },
    {
      parent: '/database',
      label: 'Databases Hub',
      items: [
        { href: '/database', label: 'SQL Databases', icon: 'bi-database' },
        { href: '/mongodb', label: 'MongoDB', icon: 'bi-database-fill' },
        { href: '/redis-manager', label: 'Redis', icon: 'bi-database-fill-gear' },
      ],
    },
    {
      parent: '/security-center',
      label: 'Security Center Hub',
      items: [
        { href: '/security-center', label: 'XDR / EDR / Anti-DDoS', icon: 'bi-shield-fill-check' },
        { href: '/waf', label: 'WAF & CrowdSec', icon: 'bi-shield-fill-exclamation' },
        { href: '/vulnerabilities', label: 'Vulnerabilities', icon: 'bi-shield-slash-fill' },
      ],
    },
    {
      parent: '/tailscale',
      label: 'Tunnels & VPN Hub',
      items: [
        { href: '/tailscale', label: 'Tailscale VPN', icon: 'bi-shield-shaded' },
        { href: '/cloudflare', label: 'Cloudflare Tunnel', icon: 'bi-cloud' },
      ],
    },
    {
      parent: '/autoheal',
      label: 'Alerts & Auto-Heal Hub',
      items: [
        { href: '/autoheal', label: 'Auto-Healing', icon: 'bi-heart-pulse-fill' },
        { href: '/ai-repair', label: 'AI Auto-Repair', icon: 'bi-robot' },
        { href: '/alerts', label: 'Notification Alerts', icon: 'bi-bell-fill' },
      ],
    },
  ],

  ROUTE_PERMISSIONS: {
    '/dashboard': ['dashboard'],
    '/monitor': ['monitor'],
    '/analytics': ['analytics'],
    '/topology': ['monitor', 'system'],
    '/terminal': ['terminal'],
    '/filemanager': ['filemanager'],
    '/system': ['system'],
    '/power': ['system'],
    '/gpu': ['system'],
    '/iot': ['system'],
    '/tailscale': ['system'],
    '/cloudflare': ['system'],
    '/cron': ['cron'],
    '/n8n': ['cron'],
    '/websites': ['websites'],
    '/caddy': ['websites'],
    '/deploy': ['websites'],
    '/cdn': ['websites'],
    '/apache': ['apache'],
    '/ssl': ['ssl'],
    '/docker': ['docker'],
    '/nodejs': ['nodejs'],
    '/python': ['python'],
    '/dns': ['dns'],
    '/database': ['database'],
    '/mongodb': ['mongodb'],
    '/redis-manager': ['redis'],
    '/backup': ['backup'],
    '/security-center': ['security', 'vulnerabilities'],
    '/waf': ['waf'],
    '/vulnerabilities': ['vulnerabilities'],
    '/firewall': ['firewall'],
    '/autoheal': ['autoheal'],
    '/ai-repair': ['autoheal'],
    '/alerts': ['alerts'],
    '/whatsapp': ['alerts'],
    '/mail': ['alerts'],
    '/cluster': ['cluster'],
    '/plugins': ['plugins'],
    '/updater': ['updater'],
    '/settings/users': ['users'],
    '/settings/roles': ['roles'],
    '/settings/audit': ['system'],
    '/settings/password-policy': ['settings'],
    '/settings/auth': ['settings'],
    '/settings/profile': null,
    '/settings/themes': null,
    '/settings/changelog': null,
    '/api-docs': null,
  },

  hasPermission(resource, action = 'read') {
    const user = this.state.user;
    if (!user) return true;
    if (user.isSuperAdmin === true) return true;
    const rawPerms = user.role?.permissions;
    const perms = Array.isArray(rawPerms) ? rawPerms : [];
    for (const p of perms) {
      if (typeof p === 'string') {
        const s = p.trim();
        if (s === '*' || s === `${resource}:*` || s === `${resource}:${action}`) return true;
        if (action === 'manage' && ['create', 'update', 'delete', 'execute'].some(a => s === `${resource}:${a}`)) {
          return true;
        }
      } else if (p && typeof p === 'object' && p.resource === resource && Array.isArray(p.actions)) {
        if (p.actions.includes('*') || p.actions.includes(action)) return true;
        if (action === 'manage' && ['create', 'update', 'delete', 'execute'].some(a => p.actions.includes(a))) {
          return true;
        }
      }
    }
    return false;
  },

  getRouteResources(path) {
    const p = String(path || '/').split('?')[0].split('#')[0];
    let bestPrefix = '';
    let matched = undefined;
    for (const [prefix, resources] of Object.entries(this.ROUTE_PERMISSIONS)) {
      if (p === prefix || p.startsWith(prefix + '/')) {
        if (prefix.length > bestPrefix.length) {
          bestPrefix = prefix;
          matched = resources;
        }
      }
    }
    return matched === undefined ? null : matched;
  },

  canAccessPath(path) {
    const resources = this.getRouteResources(path);
    if (resources === null) return true;
    return resources.some(r => this.hasPermission(r, 'read'));
  },

  getFirstAllowedPath() {
    const candidates = [
      '/dashboard',
      '/monitor',
      '/websites',
      '/docker',
      '/database',
      '/security-center',
      '/settings/profile',
    ];
    for (const c of candidates) {
      if (this.canAccessPath(c)) return c;
    }
    return '/settings/profile';
  },

  applyRbacNavigation() {
    if (!this.state.user) return;
    const hubs = Array.isArray(this.MODULE_HUBS) ? this.MODULE_HUBS : [];

    document.querySelectorAll('#lpDesktopSidebar a.lp-side-link, #mobileNavDrawer a.lp-nav-link, .offcanvas-body a.lp-nav-link').forEach(a => {
      const href = a.getAttribute('href');
      if (!href || href === '#') return;
      const hub = hubs.find(h => h.parent === href);
      if (hub && !this.canAccessPath(href)) {
        const firstAllowed = (hub.items || []).find(it => this.canAccessPath(it.href));
        if (firstAllowed) {
          a.setAttribute('href', firstAllowed.href);
          a.style.display = '';
        } else {
          a.style.display = 'none';
        }
      } else if (!this.canAccessPath(href)) {
        a.style.display = 'none';
      } else {
        a.style.display = '';
      }
    });

    document.querySelectorAll('#lpDesktopSidebar .lp-side-group').forEach(group => {
      const links = Array.from(group.querySelectorAll('a.lp-side-link'));
      if (links.length === 0) return;
      const anyVisible = links.some(l => l.style.display !== 'none');
      group.style.display = anyVisible ? '' : 'none';
    });

    document.querySelectorAll('#lpMobileDock a[href], #lpQuickSheet a[href], .settings-nav a[href]').forEach(a => {
      const href = a.getAttribute('href');
      if (!href || href === '#') return;
      if (!this.canAccessPath(href)) {
        a.style.display = 'none';
      } else {
        a.style.display = '';
      }
    });

    this.renderModuleHubBar(window.location.pathname);
  },

  enforceRouteRbac() {
    if (!this.state.user) return true;
    const path = window.location.pathname;
    if (this.canAccessPath(path)) return true;

    this.state.routeAccessDenied = true;
    const resources = this.getRouteResources(path) || [];
    const reqLabel = resources.map(r => `${r}:read`).join(' atau ');
    const roleName = this.state.user.role?.name || 'User';
    const fallback = this.getFirstAllowedPath();

    const hubBar = document.getElementById('lpModuleHubBar');
    if (hubBar) {
      hubBar.style.display = 'none';
      hubBar.innerHTML = '';
    }

    const container = document.querySelector('.lp-container');
    if (container) {
      container.innerHTML = `
        <div class="lp-glass-card mx-auto my-5 p-4 p-md-5 text-center" style="max-width:540px; border:1px solid var(--pk-border); background:var(--pk-surface-1); border-radius:16px;">
          <div class="mx-auto mb-3 d-flex align-items-center justify-content-center" style="width:64px; height:64px; border-radius:16px; background:rgba(239,68,68,0.12); color:#ef4444; border:1px solid rgba(239,68,68,0.28);">
            <i class="bi bi-shield-lock-fill" style="font-size:28px;"></i>
          </div>
          <div class="badge bg-danger bg-opacity-10 text-danger border border-danger border-opacity-25 mb-2">403 Forbidden</div>
          <h4 class="fw-bold mb-2" style="color:var(--text-primary);">Akses Ditolak</h4>
          <p class="mb-3" style="color:var(--text-secondary); font-size:13.5px;">
            Role Anda (<strong>${this.escHtml(roleName)}</strong>) tidak memiliki izin untuk membuka halaman ini.
          </p>
          <div class="p-2 px-3 rounded mb-4 font-mono" style="display:inline-block; font-size:12px; background:var(--pk-surface-2); border:1px solid var(--pk-border); color:var(--text-secondary);">
            Required: <strong>${this.escHtml(reqLabel)}</strong>
          </div>
          <div>
            <a href="${this.escHtml(fallback)}" class="btn-lp btn-lp-primary" style="text-decoration:none;">
              <i class="bi bi-arrow-left me-1"></i>Kembali ke Halaman yang Diizinkan
            </a>
          </div>
        </div>
      `;
    }
    return false;
  },

  renderModuleHubBar(path) {
    const bar = document.getElementById('lpModuleHubBar');
    if (!bar) return null;
    const hub = this.MODULE_HUBS.find(h =>
      h.items.some(it => path === it.href || path.startsWith(it.href + '/'))
    );
    if (!hub) {
      bar.style.display = 'none';
      bar.innerHTML = '';
      return null;
    }
    const visibleItems = hub.items.filter(it => this.canAccessPath(it.href));
    if (visibleItems.length <= 1) {
      bar.style.display = 'none';
      bar.innerHTML = '';
      return hub.parent;
    }
    bar.style.display = 'block';
    bar.innerHTML = `
      <div class="lp-glass-card d-flex align-items-center gap-2 flex-wrap px-3 py-2" style="border-radius:12px;">
        <span class="small text-muted fw-semibold me-1" style="font-size:11px; text-transform:uppercase; letter-spacing:0.4px;">${this.escHtml(hub.label)}</span>
        <div class="d-flex align-items-center gap-1 flex-wrap">
          ${visibleItems.map(it => {
            const active = path === it.href || path.startsWith(it.href + '/');
            return `<a href="${it.href}" class="btn-lp ${active ? 'btn-lp-primary' : 'btn-lp-ghost'} btn-lp-sm" style="padding:5px 12px; font-size:12px; text-decoration:none;"><i class="bi ${it.icon} me-1"></i>${this.escHtml(it.label)}</a>`;
          }).join('')}
        </div>
      </div>
    `;
    return hub.parent;
  },

  highlightActiveNav() {
    const path = window.location.pathname;
    const hubParent = this.renderModuleHubBar(path);
    const activeTarget = hubParent || (path.startsWith('/settings/') ? '/settings/profile' : path);

    document.querySelectorAll('.lp-nav-link, .lp-side-link').forEach(link => {
      const href = link.getAttribute('href');
      if (!href) return;
      const isActive =
        activeTarget === href ||
        path === href ||
        (href !== '/' && href !== '/dashboard' && path.startsWith(href + '/'));
      if (isActive) {
        link.classList.add('active');
      }
    });
  },

  // ── Toast ─────────────────────────────────────────────
  initToasts() {
    if (!document.querySelector('.lp-toasts')) {
      const el = document.createElement('div');
      el.className = 'lp-toasts';
      document.body.appendChild(el);
    }
  },

  toast(message, type = 'info', title = null, duration = 4000) {
    const icons = { success: '✅', error: '❌', warning: '⚠️', info: 'ℹ️', alert: '🚨' };
    const defaults = { success: 'Success', error: 'Error', warning: 'Warning', info: 'Info', alert: 'Alert' };

    const safeMessage = this.escHtml(message);
    const safeTitle = this.escHtml(title || defaults[type]);

    const container = document.querySelector('.lp-toasts');
    const el = document.createElement('div');
    el.className = `lp-toast ${type} fade-in`;
    el.innerHTML = `
      <span class="lp-toast-icon">${icons[type] || 'ℹ️'}</span>
      <div class="lp-toast-body">
        <div class="lp-toast-title">${safeTitle}</div>
        <div class="lp-toast-msg">${safeMessage}</div>
      </div>
      <button class="lp-toast-close" data-lp-on-click="${LP.registerInlineHandler('click', function (_event) { this.closest('.lp-toast').remove()
    })}">✕</button>
    `;

    container.appendChild(el);

    if (duration > 0) {
      setTimeout(() => {
        el.classList.add('removing');
        setTimeout(() => el.remove(), 300);
      }, duration);
    }
    return el;
  },

  success(msg, title = null) { return this.toast(msg, 'success', title); },
  error(msg, title = null) { return this.toast(msg, 'error', title); },
  warning(msg, title = null) { return this.toast(msg, 'warning', title); },
  info(msg, title = null) { return this.toast(msg, 'info', title); },

  // ── Theme ─────────────────────────────────────────────
  initTheme() {
    const saved = localStorage.getItem('lp_theme') || 'dark';
    this.applyTheme(saved);
  },

  applyTheme(theme) {
    document.documentElement.classList.remove('light-mode', 'high-contrast');

    if (theme === 'light') {
      document.documentElement.classList.add('light-mode');
      document.documentElement.style.colorScheme = 'light';
      document.documentElement.setAttribute('data-bs-theme', 'light');
    } else if (theme === 'high-contrast') {
      document.documentElement.classList.add('high-contrast');
      document.documentElement.style.colorScheme = 'dark';
      document.documentElement.setAttribute('data-bs-theme', 'dark');
    } else {
      document.documentElement.style.colorScheme = 'dark';
      document.documentElement.setAttribute('data-bs-theme', 'dark');
    }

    document.documentElement.setAttribute('data-theme', theme);

    // Update icon
    const icon = document.getElementById('themeIcon');
    if (icon) {
      if (theme === 'light') {
        icon.classList.remove('bi-moon-fill');
        icon.classList.add('bi-sun-fill');
      } else {
        icon.classList.remove('bi-sun-fill');
        icon.classList.add('bi-moon-fill');
      }
    }
  },

  toggleTheme() {
    const current = localStorage.getItem('lp_theme') || 'dark';
    const newTheme = current === 'light' ? 'dark' : 'light';
    localStorage.setItem('lp_theme', newTheme);
    this.applyTheme(newTheme);
  },

  // ── Lightweight i18n (EN / ID) ────────────────────────
  I18N: {
    en: {
      '/dashboard': 'Dashboard',
      '/monitor': 'Monitoring',
      '/terminal': 'Terminal',
      '/filemanager': 'File Manager',
      '/system': 'System & Vault',
      '/cron': 'Cron & Automation',
      '/websites': 'Web Servers',
      '/docker': 'Docker',
      '/nodejs': 'App Runtimes',
      '/dns': 'DNS Manager',
      '/database': 'Databases',
      '/backup': 'Backups',
      '/security-center': 'Security Center',
      '/firewall': 'Firewall',
      '/tailscale': 'Tunnels & VPN',
      '/autoheal': 'Alerts & Auto-Heal',
      '/cluster': 'Cluster & Fleet',
      '/plugins': 'Plugins',
      '/updater': 'Updater',
      '/settings/profile': 'Settings',
      '/api-docs': 'API Docs',
    },
    id: {
      '/dashboard': 'Dasbor',
      '/monitor': 'Pemantauan',
      '/terminal': 'Terminal',
      '/filemanager': 'Manajer File',
      '/system': 'Sistem & Vault',
      '/cron': 'Cron & Otomasi',
      '/websites': 'Web Server',
      '/docker': 'Docker',
      '/nodejs': 'Runtime App',
      '/dns': 'Manajer DNS',
      '/database': 'Basis Data',
      '/backup': 'Cadangan',
      '/security-center': 'Pusat Keamanan',
      '/firewall': 'Firewall',
      '/tailscale': 'Tunnel & VPN',
      '/autoheal': 'Alert & Auto-Heal',
      '/cluster': 'Cluster & Fleet',
      '/plugins': 'Plugin',
      '/updater': 'Pembaruan',
      '/settings/profile': 'Pengaturan',
      '/api-docs': 'Dok. API',
    },
  },

  initLocale() {
    const saved = localStorage.getItem('lp_locale') || 'en';
    this.applyLocale(saved);
  },

  setLocale(lang) {
    if (window.LP_I18N) return window.LP_I18N.setLocale(lang);
    const locale = lang === 'id' ? 'id' : 'en';
    localStorage.setItem('lp_locale', locale);
    this.applyLocale(locale);
    this.toast(locale === 'id' ? 'Bahasa diubah ke Indonesia' : 'Language switched to English', 'success');
  },

  toggleLocale() {
    if (window.LP_I18N) return window.LP_I18N.toggleLocale();
    const current = localStorage.getItem('lp_locale') || 'en';
    this.setLocale(current === 'id' ? 'en' : 'id');
  },

  t(key, paramsOrFallback = '') {
    if (window.LP_I18N) return window.LP_I18N.t(key, paramsOrFallback);
    const locale = localStorage.getItem('lp_locale') || 'en';
    if (this._i18n?.messages && typeof key === 'string' && key.includes('.')) {
      const val = key.split('.').reduce((acc, part) => (acc && acc[part] !== undefined ? acc[part] : undefined), this._i18n.messages);
      if (typeof val === 'string') {
        const params = paramsOrFallback && typeof paramsOrFallback === 'object' ? paramsOrFallback : {};
        return val.replace(/\{\{(\w+)\}\}/g, (_, tok) => (params[tok] !== undefined ? String(params[tok]) : `{{${tok}}}`));
      }
    }
    const fallback = typeof paramsOrFallback === 'string' ? paramsOrFallback : '';
    return this.I18N[locale]?.[key] || this.I18N.en[key] || fallback || key;
  },

  applyLocale(locale) {
    if (window.LP_I18N) return window.LP_I18N.applyLocale(locale);
    const dict = this.I18N[locale === 'id' ? 'id' : 'en'];
    if (!dict) return;
    document.documentElement.setAttribute('lang', locale === 'id' ? 'id' : 'en');
    document.querySelectorAll('#lpDesktopSidebar a.lp-side-link').forEach(a => {
      const href = a.getAttribute('href');
      const labelEl = a.querySelector('.lp-side-label');
      if (href && labelEl && dict[href]) {
        labelEl.textContent = dict[href];
      }
    });
  },

  // ── HTML/Js String Escape ────────────────────────────────
  escHtml(str) {
    if (str === null || str === undefined) return '';
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  },

  /**
   * Safe string for inclusion in single-quoted JS strings inside data-lp-on-* handlers.
   * Uses URI encoding which escapes ' " \ and all other special chars as %XX.
   * The handler must decode via decodeURIComponent().
   * Example: data-lp-on-click="${LP.registerInlineHandler('click', function (event) { handler(decodeURIComponent('${LP.escJsStr(val)}')) })}"
   */
  /**
   * Helper to clean any accidental %22 or outer quotes from string values
   */
  cleanText(val) {
    if (val === null || val === undefined) return '';
    let str = String(val);
    if (str.includes('%22') || str.includes('%27')) {
      try { str = decodeURIComponent(str); } catch (_) {}
    }
    return str.replace(/^["']|["']$/g, '').trim();
  },

  /**
   * Universal clipboard copy method with toast notification and quote/%22 sanitization
   */
  copy(text, msg = 'Copied to clipboard!') {
    const clean = this.cleanText(text);
    if (!clean) return;

    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(clean).then(() => {
        this.toast(msg, 'success');
      }).catch(() => {
        this._fallbackCopy(clean, msg);
      });
    } else {
      this._fallbackCopy(clean, msg);
    }
  },

  _fallbackCopy(text, msg = 'Copied to clipboard!') {
    try {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.focus();
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
      this.toast(msg, 'success');
    } catch {
      this.toast('Failed to copy to clipboard', 'warning');
    }
  },

  /**
   * Encode a value for safe injection into a JS single-quoted string inside a
   * data-lp-on-* handler. Uses JSON.stringify + encodeURIComponent so output
   * contains NO raw single-quotes, double-quotes, backslashes, or other
   * JS/HTML-special characters. Decode with decodeURIComponent(JSON.parse(...))
   * — handled automatically by LP.call().
   */
  encJsArg(val) {
    return encodeURIComponent(JSON.stringify(val));
  },

  /**
   * Call a namespaced function with URI-encoded JSON arguments.
   * Automatically decodes and parses all arguments.
   * Usage in template literal:
   *   data-lp-on-click="${LP.registerInlineHandler('click', function (event) { LP.call('Module.method', '${LP.encJsArg(val1)}', '${LP.encJsArg(val2)}') })}"
   * The module method receives the decoded values directly — no changes needed to handlers.
   */
  _resolveFn(fnPath) {
    const resolvePath = (path) => {
      const parts = String(path || '').split('.');
      let owner = window;
      let value = window;
      for (const part of parts) {
        if (!value || (typeof value !== 'object' && typeof value !== 'function')) return null;
        owner = value;
        value = value[part];
      }
      return typeof value === 'function' ? { fn: value, owner } : null;
    };

    const resolved = resolvePath(fnPath);
    let fn = resolved ? resolved.fn.bind(resolved.owner) : null;

    // Fallback resolution for aliases & underscored method names
    if (typeof fn !== 'function') {
      const parts = String(fnPath || '').split('.');
      if (parts.length === 2) {
        const [modName, methName] = parts;
        const modCandidates = [
          modName,
          modName + 'Page',
          modName.replace(/Page$/, ''),
          modName.toUpperCase(),
          modName.toLowerCase()
        ];
        const methCandidates = [
          methName,
          methName.startsWith('_') ? methName.slice(1) : '_' + methName
        ];

        for (const mName of modCandidates) {
          const mod = window[mName];
          if (mod && (typeof mod === 'object' || typeof mod === 'function')) {
            for (const fName of methCandidates) {
              if (typeof mod[fName] === 'function') {
                fn = mod[fName].bind(mod);
                break;
              }
            }
          }
          if (fn) break;
        }
      }
    }

    return typeof fn === 'function' ? fn : null;
  },

  callRaw(fnPath, ...args) {
    const fn = this._resolveFn(fnPath);
    if (!fn) {
      console.warn(`LP.callRaw: ${fnPath} is not a function`);
      return;
    }
    return fn(...args);
  },

  call(fnPath, ...args) {
    const fn = this._resolveFn(fnPath);
    if (!fn) {
      console.warn(`LP.call: ${fnPath} is not a function`);
      return;
    }

    // Decode string args (which were encJsArg'd), pass non-strings through unchanged
    const decoded = args.map(a => {
      if (typeof a !== 'string') return a;
      try {
        let val = a;
        if (val.includes('%22') || val.includes('%27')) {
          try { val = decodeURIComponent(val); } catch (_) {}
        }
        val = val.replace(/^["']|["']$/g, '').trim();
        return JSON.parse(val);
      } catch {
        let str = a;
        if (str.includes('%22') || str.includes('%27')) {
          try { str = decodeURIComponent(str); } catch (_) {}
        }
        return str.replace(/^["']|["']$/g, '').trim();
      }
    });

    return fn(...decoded);
  },

  // ── Util ──────────────────────────────────────────────
  formatDate(val, fallback = '—') {
    if (val === undefined || val === null || val === '') return fallback;
    const num = typeof val === 'number' ? val : (/^\d+$/.test(String(val).trim()) ? Number(val) : NaN);
    const dt = Number.isFinite(num)
      ? new Date(num < 1e12 ? num * 1000 : num)
      : new Date(val);
    return Number.isNaN(dt.getTime()) ? fallback : dt.toLocaleString();
  },

  formatDateOnly(val, fallback = '—') {
    if (val === undefined || val === null || val === '') return fallback;
    const num = typeof val === 'number' ? val : (/^\d+$/.test(String(val).trim()) ? Number(val) : NaN);
    const dt = Number.isFinite(num)
      ? new Date(num < 1e12 ? num * 1000 : num)
      : new Date(val);
    return Number.isNaN(dt.getTime()) ? fallback : dt.toLocaleDateString();
  },

  formatTimeOnly(val, fallback = '—') {
    if (val === undefined || val === null || val === '') return fallback;
    const num = typeof val === 'number' ? val : (/^\d+$/.test(String(val).trim()) ? Number(val) : NaN);
    const dt = Number.isFinite(num)
      ? new Date(num < 1e12 ? num * 1000 : num)
      : new Date(val);
    return Number.isNaN(dt.getTime()) ? fallback : dt.toLocaleTimeString();
  },

  formatBytes(bytes, decimals = 2) {
    if (!bytes || bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return `${parseFloat((bytes / Math.pow(k, i)).toFixed(decimals))} ${sizes[i]}`;
  },

  formatUptime(seconds) {
    const d = Math.floor(seconds / 86400);
    const h = Math.floor((seconds % 86400) / 3600);
    const m = Math.floor((seconds % 3600) / 60);
    const parts = [];
    if (d) parts.push(`${d}d`);
    if (h) parts.push(`${h}h`);
    if (m || !d) parts.push(`${m}m`);
    return parts.join(' ') || '0m';
  },

  progressColor(pct) {
    if (pct >= 90) return 'danger';
    if (pct >= 70) return 'warning';
    return 'success';
  },

  sanitizeHtml(html) {
    if (html == null) return '';
    let raw = String(html);
    if (!/<(br|div|p|ul|ol|li|table)\b/i.test(raw)) {
      raw = raw.replace(/\n/g, '<br>');
    }

    const ALLOWED_TAGS = new Set([
      'strong', 'b', 'em', 'i', 'u', 'small', 'code', 'pre', 'br', 'hr',
      'p', 'div', 'span', 'ul', 'ol', 'li', 'table', 'thead', 'tbody', 'tr', 'th', 'td',
    ]);
    const DROP_TAGS = new Set([
      'script', 'style', 'iframe', 'object', 'embed', 'svg', 'math',
      'template', 'link', 'meta', 'base', 'form', 'input', 'textarea', 'select', 'button',
    ]);
    const ALLOWED_STYLE_PROPS = new Set([
      'text-align', 'font-size', 'font-weight', 'font-family', 'line-height',
      'color', 'background', 'background-color', 'border', 'border-radius',
      'padding', 'margin', 'margin-top', 'margin-bottom', 'margin-left', 'margin-right',
      'display', 'gap', 'opacity', 'max-height', 'overflow', 'overflow-y',
      'white-space', 'word-break',
    ]);
    const UNSAFE_STYLE_VALUE_RE = /url\s*\(|expression\s*\(|javascript:|vbscript:|@import|\\|behavior\s*:/i;

    const doc = new DOMParser().parseFromString(raw, 'text/html');
    const out = document.createElement('div');

    const sanitizeNode = (node, target) => {
      if (node.nodeType === Node.TEXT_NODE) {
        target.appendChild(document.createTextNode(node.nodeValue || ''));
        return;
      }
      if (node.nodeType !== Node.ELEMENT_NODE) return;

      const tag = node.tagName.toLowerCase();
      if (DROP_TAGS.has(tag)) return;

      if (!ALLOWED_TAGS.has(tag)) {
        for (const child of node.childNodes) {
          sanitizeNode(child, target);
        }
        return;
      }

      const el = document.createElement(tag);
      const cls = node.getAttribute('class');
      if (cls) {
        const cleanCls = cls.replace(/[^a-zA-Z0-9_\-\s]/g, '').trim();
        if (cleanCls) el.setAttribute('class', cleanCls);
      }

      const style = node.getAttribute('style');
      if (style) {
        const safeDecls = [];
        for (const decl of style.split(';')) {
          const colonIdx = decl.indexOf(':');
          if (colonIdx === -1) continue;
          const prop = decl.slice(0, colonIdx).trim().toLowerCase();
          const val = decl.slice(colonIdx + 1).trim();
          if (!ALLOWED_STYLE_PROPS.has(prop) || !val) continue;
          if (UNSAFE_STYLE_VALUE_RE.test(val)) continue;
          safeDecls.push(`${prop}: ${val}`);
        }
        if (safeDecls.length > 0) {
          el.setAttribute('style', safeDecls.join('; '));
        }
      }

      for (const child of node.childNodes) {
        sanitizeNode(child, el);
      }
      target.appendChild(el);
    };

    for (const child of doc.body.childNodes) {
      sanitizeNode(child, out);
    }
    return out.innerHTML;
  },

  confirm(message, title = 'Confirm') {
    return new Promise(resolve => {
      const id = 'lp_confirm_' + Date.now();
      const safeTitle = this.escHtml(title);
      const safeMessage = this.sanitizeHtml(message);
      const modal = document.createElement('div');
      modal.innerHTML = `
        <div class="modal fade" id="${id}" tabindex="-1">
          <div class="modal-dialog modal-dialog-centered">
            <div class="modal-content" style="background: var(--bg-secondary); border: 1px solid var(--border-color); color: var(--text-primary);">
              <div class="modal-header border-0">
                <h5 class="modal-title">${safeTitle}</h5>
                <button type="button" class="btn-close btn-close-white" data-bs-dismiss="modal"></button>
              </div>
              <div class="modal-body">${safeMessage}</div>
              <div class="modal-footer border-0">
                <button class="btn-lp btn-lp-ghost" data-bs-dismiss="modal">Cancel</button>
                <button class="btn-lp btn-lp-danger" id="${id}_ok">Confirm</button>
              </div>
            </div>
          </div>
        </div>`;
      document.body.appendChild(modal);
      const bsModal = new bootstrap.Modal(document.getElementById(id));
      bsModal.show();
      document.getElementById(`${id}_ok`).addEventListener('click', () => {
        bsModal.hide();
        resolve(true);
      });
      document.getElementById(id).addEventListener('hidden.bs.modal', () => {
        modal.remove();
        resolve(false);
      });
    });
  },

  prompt(message, defaultValueOrType = '', title = 'Input Required', inputType = 'text') {
    return new Promise(resolve => {
      const id = 'lp_prompt_' + Date.now();
      const safeTitle = this.escHtml(title);
      let inputVal = '';
      let type = inputType || 'text';
      const knownTypes = ['text', 'password', 'email', 'number'];
      if (knownTypes.includes(defaultValueOrType) && (!inputType || inputType === 'text') && arguments.length <= 3 && defaultValueOrType !== 'text') {
        type = defaultValueOrType;
      } else {
        inputVal = defaultValueOrType || '';
      }

      const safeMessage = this.sanitizeHtml(message);
      const safeType = this.escHtml(type);
      const modal = document.createElement('div');
      modal.innerHTML = `
        <div class="modal fade" id="${id}" tabindex="-1">
          <div class="modal-dialog modal-dialog-centered">
            <div class="modal-content" style="background: var(--bg-secondary); border: 1px solid var(--border-color); color: var(--text-primary); border-radius:12px;">
              <div class="modal-header border-0 pb-0">
                <h5 class="modal-title font-sans" style="font-size:15px; font-weight:600;">${safeTitle}</h5>
                <button type="button" class="btn-close btn-close-white" data-bs-dismiss="modal"></button>
              </div>
              <div class="modal-body pb-0">
                <p style="font-size:13px; color:var(--text-muted); margin-bottom:12px;">${safeMessage}</p>
                <input type="${safeType}" id="${id}_input" class="lp-input w-100" style="height:38px;" value="${this.escHtml(String(inputVal))}">
              </div>
              <div class="modal-footer border-0">
                <button class="btn-lp btn-lp-ghost" data-bs-dismiss="modal">Cancel</button>
                <button class="btn-lp btn-lp-primary" id="${id}_ok">Submit</button>
              </div>
            </div>
          </div>
        </div>`;
      document.body.appendChild(modal);
      const bsModal = new bootstrap.Modal(document.getElementById(id));
      bsModal.show();
      const inputEl = document.getElementById(`${id}_input`);
      setTimeout(() => { inputEl.focus(); inputEl.select(); }, 150);
      inputEl.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          e.preventDefault();
          document.getElementById(`${id}_ok`).click();
        }
      });
      document.getElementById(`${id}_ok`).addEventListener('click', () => {
        const val = inputEl.value;
        bsModal.hide();
        resolve(val);
      });
      document.getElementById(id).addEventListener('hidden.bs.modal', () => {
        modal.remove();
        resolve(null);
      });
    });
  },

  alert(message, title = 'Info') {
    return new Promise(resolve => {
      const id = 'lp_alert_' + Date.now();
      const safeTitle = this.escHtml(title);
      const safeMessage = this.sanitizeHtml(message);
      const modal = document.createElement('div');
      modal.innerHTML = `
        <div class="modal fade" id="${id}" tabindex="-1">
          <div class="modal-dialog modal-dialog-centered">
            <div class="modal-content" style="background: var(--bg-secondary); border: 1px solid var(--border-color); color: var(--text-primary);">
              <div class="modal-header border-0">
                <h5 class="modal-title">${safeTitle}</h5>
                <button type="button" class="btn-close btn-close-white" data-bs-dismiss="modal"></button>
              </div>
              <div class="modal-body">${safeMessage}</div>
              <div class="modal-footer border-0">
                <button class="btn-lp btn-lp-primary" id="${id}_ok">OK</button>
              </div>
            </div>
          </div>
        </div>`;
      document.body.appendChild(modal);
      const bsModal = new bootstrap.Modal(document.getElementById(id));
      bsModal.show();
      document.getElementById(`${id}_ok`).addEventListener('click', () => {
        bsModal.hide();
        resolve(true);
      });
      document.getElementById(id).addEventListener('hidden.bs.modal', () => {
        modal.remove();
        resolve(true);
      });
    });
  },

  // ── Manual Installation Modal Helper ──────────────────
  showManualInstallModal(name, errorMsg = '', customCmd = '') {
    const safeName = this.escHtml(name || 'Package/Plugin');
    const safeError = this.escHtml(errorMsg || 'Installation failed or timed out.');
    const modalId = `manual_install_${Date.now()}`;
    const cleanPkg = (name || '').toLowerCase().trim();

    let cmd = customCmd;
    if (!cmd) {
      if (cleanPkg.includes('rclone')) {
        cmd = 'sudo apt update && sudo apt install -y rclone';
      } else if (cleanPkg.includes('docker')) {
        cmd = 'sudo apt update && sudo apt install -y docker.io docker-compose';
      } else if (cleanPkg.includes('postgres')) {
        cmd = 'sudo apt update && sudo apt install -y postgresql postgresql-contrib';
      } else if (cleanPkg.includes('mysql') || cleanPkg.includes('mariadb')) {
        cmd = 'sudo apt update && sudo apt install -y mariadb-server mariadb-client';
      } else if (cleanPkg.includes('redis')) {
        cmd = 'sudo apt update && sudo apt install -y redis-server';
      } else if (cleanPkg.includes('nginx')) {
        cmd = 'sudo apt update && sudo apt install -y nginx';
      } else if (cleanPkg.includes('python')) {
        cmd = 'sudo apt update && sudo apt install -y python3 python3-pip python3-venv';
      } else if (cleanPkg.includes('node') || cleanPkg.includes('npm')) {
        cmd = 'curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash - && sudo apt install -y nodejs';
      } else {
        const sanitizedPkg = name.toLowerCase().replace(/[^a-z0-9_-]/g, '');
        cmd = `sudo apt update && sudo apt install -y ${sanitizedPkg}`;
      }
    }

    const safeCmd = this.escHtml(cmd);

    const modalHtml = `
      <div class="modal fade" id="${modalId}" tabindex="-1" style="z-index: 1060;">
        <div class="modal-dialog modal-dialog-centered modal-lg">
          <div class="modal-content lp-glass-card" style="background: var(--bg-secondary); border: 1px solid var(--glass-border, rgba(255,255,255,0.15)); color: var(--text-primary); border-radius: 16px; box-shadow: 0 20px 40px rgba(0,0,0,0.5);">
            <div class="modal-header" style="border-bottom: 1px solid var(--glass-border, rgba(255,255,255,0.1)); padding: 18px 24px;">
              <h5 class="modal-title font-mono" style="font-size: 16px; font-weight: 700;">
                <i class="bi bi-terminal-fill text-warning me-2"></i>Petunjuk Instalasi Manual: ${safeName}
              </h5>
              <button type="button" class="btn-close btn-close-white" data-bs-dismiss="modal"></button>
            </div>
            <div class="modal-body" style="padding: 24px;">
              <div class="alert alert-danger d-flex align-items-start gap-3 mb-4" style="background: rgba(239, 68, 68, 0.12); border: 1px solid rgba(239, 68, 68, 0.3); color: #f87171; border-radius: 10px; padding: 14px 18px;">
                <i class="bi bi-exclamation-triangle-fill fs-5 flex-shrink-0 mt-1"></i>
                <div style="font-size: 13px;">
                  <strong style="font-size: 14px;">Automatic Installation Failed:</strong>
                  <div style="margin-top: 6px; font-family: monospace; word-break: break-all; opacity: 0.95; font-size: 12px; background: var(--pk-surface-2); color: var(--text-primary); border: 1px solid var(--pk-border); padding: 8px 12px; border-radius: 6px;">${safeError}</div>
                </div>
              </div>

              <p style="font-size: 13px; color: var(--text-muted); margin-bottom: 12px;">
                You can install <strong>${safeName}</strong> manually by opening the <strong>Server Terminal</strong> (or SSH) and running the command below:
              </p>

              <div style="position: relative; background: var(--pk-surface-2); border: 1px solid var(--pk-border); border-radius: 10px; padding: 16px; margin-bottom: 20px;">
                <button type="button" class="btn-lp btn-lp-ghost btn-lp-sm" id="${modalId}_copyBtn" style="position: absolute; right: 12px; top: 12px; font-size: 11px; color: #58a6ff; background: rgba(88, 166, 255, 0.1); border: 1px solid rgba(88, 166, 255, 0.2); border-radius: 6px; padding: 4px 10px;">
                  <i class="bi bi-clipboard me-1"></i>Copy Command
                </button>
                <div style="font-size: 10px; text-transform: uppercase; color: #8b949e; margin-bottom: 8px; font-weight: 600; letter-spacing: 0.5px;">Terminal Bash Command</div>
                <code id="${modalId}_code" style="color: #58a6ff; font-family: monospace; font-size: 13px; white-space: pre-wrap; word-break: break-all;">${safeCmd}</code>
              </div>

              <div class="p-3" style="background: rgba(99,102,241,0.06); border: 1px solid rgba(99,102,241,0.2); border-radius: 10px; font-size: 12px; color: var(--text-muted);">
                <i class="bi bi-info-circle text-info me-1"></i> Once the command above finishes executing on the server, please refresh this page or click <strong>Refresh Page</strong>.
              </div>
            </div>
            <div class="modal-footer" style="border-top: 1px solid var(--glass-border, rgba(255,255,255,0.1)); padding: 14px 24px;">
              <button type="button" class="btn-lp btn-lp-ghost" data-bs-dismiss="modal">Close</button>
              <button type="button" class="btn-lp btn-lp-primary" data-lp-on-click="${LP.registerInlineHandler('click', function (_event) { location.reload()
    })}">
                <i class="bi bi-arrow-clockwise me-1"></i>Refresh Halaman
              </button>
            </div>
          </div>
        </div>
      </div>
    `;

    const container = document.createElement('div');
    container.innerHTML = modalHtml;
    document.body.appendChild(container.firstElementChild);

    const bsModal = new bootstrap.Modal(document.getElementById(modalId));
    bsModal.show();

    const copyBtn = document.getElementById(`${modalId}_copyBtn`);
    if (copyBtn) {
      copyBtn.addEventListener('click', () => {
        const ok = LP.copy(cmd, 'Command copied to clipboard!');
        if (ok) {
          copyBtn.innerHTML = '<i class="bi bi-check2 me-1"></i>Copied!';
          setTimeout(() => {
            copyBtn.innerHTML = '<i class="bi bi-clipboard me-1"></i>Copy Command';
          }, 3000);
        }
      });
    }

    document.getElementById(modalId).addEventListener('hidden.bs.modal', function () {
      this.remove();
    });
  },

  // ── Live Process Modal (Steps + Real-Time Terminal Stream) ──
  ProcessModal: {
    open(processId, opts = {}) {
      if (!processId) return;
      const modalId = `lp_proc_${Date.now()}`;
      const title = LP.escHtml(opts.title || 'Running Process');
      const pollUrl = opts.pollUrl || `/plugins/process/${encodeURIComponent(processId)}`;

      const wrapper = document.createElement('div');
      wrapper.innerHTML = `
        <div class="modal fade" id="${modalId}" tabindex="-1" data-bs-backdrop="static" style="z-index:1065;">
          <div class="modal-dialog modal-dialog-centered modal-lg">
            <div class="modal-content lp-glass-card" style="background:var(--bg-secondary);border:1px solid var(--glass-border);color:var(--text-primary);border-radius:16px;">
              <div class="modal-header" style="border-bottom:1px solid var(--glass-border);padding:16px 22px;">
                <div class="d-flex align-items-center gap-2">
                  <span id="${modalId}_spinner" class="spinner-border spinner-border-sm text-primary"></span>
                  <div>
                    <h5 id="${modalId}_title" class="modal-title" style="font-size:15px;font-weight:700;margin:0;">${title}</h5>
                    <div id="${modalId}_sub" style="font-size:11.5px;color:var(--text-muted);">Initializing live stream...</div>
                  </div>
                </div>
                <span id="${modalId}_badge" class="lp-badge lp-badge-info" style="font-size:10px;">RUNNING</span>
              </div>
              <div class="modal-body" style="padding:18px 22px;">
                <div class="lp-proc-progress-wrap mb-3">
                  <div class="lp-proc-progress-bar" id="${modalId}_bar" style="width:8%;"></div>
                </div>
                <div id="${modalId}_steps" class="lp-proc-steps mb-3"></div>
                <div class="d-flex justify-content-between align-items-center mb-1">
                  <span style="font-size:11px;font-weight:600;color:var(--text-muted);text-transform:uppercase;letter-spacing:0.05em;">
                    <i class="bi bi-terminal me-1"></i>Live Process Output
                  </span>
                  <button type="button" class="btn-lp btn-lp-ghost btn-lp-sm" id="${modalId}_copy" style="font-size:11px;padding:2px 8px;">
                    <i class="bi bi-clipboard me-1"></i>Copy Logs
                  </button>
                </div>
                <pre id="${modalId}_logs" class="lp-proc-console">Waiting for output...</pre>
              </div>
              <div class="modal-footer" style="border-top:1px solid var(--glass-border);padding:12px 22px;">
                <button type="button" class="btn-lp btn-lp-ghost" id="${modalId}_close" data-bs-dismiss="modal">Close</button>
              </div>
            </div>
          </div>
        </div>`;

      document.body.appendChild(wrapper);
      const modalEl = document.getElementById(modalId);
      const bsModal = new bootstrap.Modal(modalEl);
      bsModal.show();

      let closed = false;
      let finished = false;
      let pollTimer = null;

      const render = (state) => {
        if (!state || state.id !== processId || closed) return;
        const titleEl = document.getElementById(`${modalId}_title`);
        const subEl = document.getElementById(`${modalId}_sub`);
        const barEl = document.getElementById(`${modalId}_bar`);
        const stepsEl = document.getElementById(`${modalId}_steps`);
        const logsEl = document.getElementById(`${modalId}_logs`);
        const badgeEl = document.getElementById(`${modalId}_badge`);
        const spinEl = document.getElementById(`${modalId}_spinner`);

        if (titleEl && state.title) titleEl.textContent = state.title;
        if (subEl && state.subtitle) subEl.textContent = state.subtitle;
        if (barEl) barEl.style.width = `${state.progress || 0}%`;

        if (stepsEl && Array.isArray(state.steps)) {
          stepsEl.innerHTML = state.steps.map((s) => {
            let icon = '<i class="bi bi-circle text-muted"></i>';
            if (s.status === 'running') icon = '<i class="bi bi-arrow-repeat spin text-primary"></i>';
            else if (s.status === 'done') icon = '<i class="bi bi-check-circle-fill text-success"></i>';
            else if (s.status === 'failed') icon = '<i class="bi bi-x-circle-fill text-danger"></i>';
            return `<div class="lp-proc-step lp-proc-step--${LP.escHtml(s.status)}">
              ${icon}
              <span class="lp-proc-step-label">${LP.escHtml(s.label)}</span>
              ${s.detail ? `<span class="lp-proc-step-detail">${LP.escHtml(s.detail)}</span>` : ''}
            </div>`;
          }).join('');
        }

        if (logsEl && Array.isArray(state.logs) && state.logs.length > 0) {
          logsEl.textContent = state.logs.map((l) => `[${l.ts}] ${l.text}`).join('\n');
          logsEl.scrollTop = logsEl.scrollHeight;
        }

        if ((state.status === 'completed' || state.status === 'failed') && !finished) {
          finished = true;
          if (pollTimer) clearInterval(pollTimer);
          if (spinEl) spinEl.classList.add('d-none');
          if (badgeEl) {
            badgeEl.textContent = state.status === 'completed' ? 'COMPLETED' : 'FAILED';
            badgeEl.className = `lp-badge ${state.status === 'completed' ? 'lp-badge-success' : 'lp-badge-danger'}`;
          }
          if (typeof opts.onComplete === 'function') opts.onComplete(state);
        }
      };

      const onSocketState = (state) => render(state);
      if (LP.socket) LP.socket.on('process:state', onSocketState);

      const pollOnce = async () => {
        if (closed || finished) return;
        try {
          const res = await LP.get(pollUrl);
          if (res?.success && res.data) render(res.data);
        } catch (_) {}
      };
      pollOnce();
      pollTimer = setInterval(pollOnce, 1200);

      document.getElementById(`${modalId}_copy`)?.addEventListener('click', () => {
        const txt = document.getElementById(`${modalId}_logs`)?.textContent || '';
        LP.copy(txt, 'Process logs copied');
      });

      modalEl.addEventListener('hidden.bs.modal', () => {
        closed = true;
        if (pollTimer) clearInterval(pollTimer);
        if (LP.socket) LP.socket.off('process:state', onSocketState);
        wrapper.remove();
      });
    },
  },

  // Format numbers
  num(n) {
    return typeof n === 'number' ? n.toLocaleString() : n;
  },

  escapeHtml(str) {
    return this.escHtml(str);
  },

  _loadingCount: 0,
  loading(show, text = 'Processing...') {
    if (typeof document === 'undefined') return;
    const id = 'lpGlobalLoadingOverlay';
    if (show) {
      this._loadingCount++;
      let el = document.getElementById(id);
      if (!el) {
        el = document.createElement('div');
        el.id = id;
        el.style.cssText = 'position:fixed;inset:0;z-index:2050;background:rgba(5,9,20,0.55);backdrop-filter:blur(4px);display:flex;align-items:center;justify-content:center;';
        el.innerHTML = `
          <div class="lp-glass-card d-flex align-items-center gap-3 px-4 py-3" style="border-radius:14px;background:var(--pk-surface-1);border:1px solid var(--pk-border);box-shadow:0 20px 40px rgba(0,0,0,0.25);">
            <span class="spinner-border spinner-border-sm text-primary"></span>
            <span class="lp-loading-text" style="font-size:13px;font-weight:600;color:var(--text-primary);">${this.escHtml(text)}</span>
          </div>`;
        document.body.appendChild(el);
      } else {
        const txt = el.querySelector('.lp-loading-text');
        if (txt) txt.textContent = text;
        el.style.display = 'flex';
      }
    } else {
      this._loadingCount = Math.max(0, this._loadingCount - 1);
      if (this._loadingCount === 0) {
        const el = document.getElementById(id);
        if (el) el.style.display = 'none';
      }
    }
  },

  modal(opts = {}) {
    const id = `lp_modal_${Date.now()}`;
    const safeTitle = this.escHtml(opts.title || 'Details');
    const sizeClass = opts.size ? `modal-${this.escHtml(opts.size)}` : '';
    const wrapper = document.createElement('div');
    wrapper.innerHTML = `
      <div class="modal fade" id="${id}" tabindex="-1">
        <div class="modal-dialog modal-dialog-centered ${sizeClass}">
          <div class="modal-content lp-glass-card" style="background:var(--bg-secondary);border:1px solid var(--glass-border);color:var(--text-primary);border-radius:14px;">
            <div class="modal-header" style="border-bottom:1px solid var(--glass-border);">
              <h5 class="modal-title" style="font-size:15px;font-weight:600;">${safeTitle}</h5>
              <button type="button" class="btn-close btn-close-white" data-bs-dismiss="modal"></button>
            </div>
            <div class="modal-body">${opts.body || ''}</div>
            <div class="modal-footer" style="border-top:1px solid var(--glass-border);">
              <button type="button" class="btn-lp btn-lp-ghost" data-bs-dismiss="modal">Close</button>
            </div>
          </div>
        </div>
      </div>`;
    document.body.appendChild(wrapper);
    const modalEl = document.getElementById(id);
    const bsModal = new bootstrap.Modal(modalEl);
    bsModal.show();
    modalEl.addEventListener('hidden.bs.modal', () => wrapper.remove());
    return bsModal;
  },

  // Array Normalization Helper
  asArray(val, ...keys) {
    if (Array.isArray(val)) return val;
    if (!val || typeof val !== 'object') return [];
    for (const k of keys) {
      if (Array.isArray(val[k])) return val[k];
    }
    const commonKeys = [
      'items', 'data', 'list', 'rows', 'results', 'entries', 'records',
      'findings', 'patterns', 'fixPatterns', 'backups', 'snapshots', 'nodes',
      'zones', 'providers', 'services', 'processes', 'containers', 'images',
      'certificates', 'certs', 'rules', 'websites', 'domains', 'accounts',
      'users', 'roles', 'logs', 'history', 'tasks', 'plugins', 'sessions',
      'passkeys', 'keys', 'files', 'databases', 'tables', 'collections',
      'migrations', 'jobs', 'alerts', 'notifications', 'devices', 'gpus',
      'profiles', 'fans', 'hits', 'traps', 'ips', 'versions', 'packages',
      'venvs', 'apps', 'programs', 'sites', 'vhosts', 'queue'
    ];
    for (const k of commonKeys) {
      if (Array.isArray(val[k])) return val[k];
    }
    const arrVals = Object.values(val).filter(v => Array.isArray(v));
    if (arrVals.length === 1) return arrVals[0];
    return [];
  },

  // Pagination Helper
  _paginationState: {},
  paginate(data, itemsPerPage, tbodyId, paginationContainerId, renderRowFn, emptyMessage, colspan) {
    data = this.asArray(data);
    const tbody = document.getElementById(tbodyId);
    const pagContainer = document.getElementById(paginationContainerId);
    const safeColspan = this.escHtml(String(colspan || 1));
    const safeEmpty = this.escHtml(emptyMessage || '');
    
    if (data.length === 0) {
      if (tbody) tbody.innerHTML = `<tr><td colspan="${safeColspan}" class="text-center text-muted">${safeEmpty}</td></tr>`;
      if (pagContainer) pagContainer.innerHTML = '';
      return;
    }
    
    const totalPages = Math.ceil(data.length / itemsPerPage);

    LP._paginationState[paginationContainerId] = { 
      currentPage: 1, 
      totalPages, 
      render: function() {
        const state = LP._paginationState[paginationContainerId];
        const start = (state.currentPage - 1) * itemsPerPage;
        const end = start + itemsPerPage;
        const pageData = data.slice(start, end);
        
        if (tbody) tbody.innerHTML = pageData.map(renderRowFn).join('');
        
        if (pagContainer) {
          if (state.totalPages > 1) {
            pagContainer.innerHTML = `
              <div class="lp-pagination mt-3 d-flex justify-content-between align-items-center">
                <span class="text-muted" style="font-size:12px">Showing ${start + 1} to ${Math.min(end, data.length)} of ${data.length}</span>
                <div class="btn-group">
                  <button class="btn-lp btn-lp-sm btn-lp-ghost" ${state.currentPage === 1 ? 'disabled' : ''} data-lp-on-click="${LP.registerInlineHandler('click', function (_event) { LP._pageChange((paginationContainerId), -1)
    })}"><i class="bi bi-chevron-left"></i></button>
                  <button class="btn-lp btn-lp-sm btn-lp-ghost" ${state.currentPage === state.totalPages ? 'disabled' : ''} data-lp-on-click="${LP.registerInlineHandler('click', function (_event) { LP._pageChange((paginationContainerId), 1)
    })}"><i class="bi bi-chevron-right"></i></button>
                </div>
              </div>
            `;
          } else {
            pagContainer.innerHTML = '';
          }
        }
      }
    };
    
    LP._paginationState[paginationContainerId].render();
  },

  async checkPanelUpdateDaily() {
    try {
      const now = Date.now();
      const lastCheck = parseInt(localStorage.getItem('lp_panel_update_last_check')) || 0;
      const cachedHasUpdate = localStorage.getItem('lp_panel_has_update') === 'true';

      // 24 hours = 86400000 milliseconds
      if (now - lastCheck < 86400000 && lastCheck > 0) {
        const navBtn = document.getElementById('panelUpdateNavbarBtn');
        const mobBtn = document.getElementById('panelUpdateMobileBtn');
        if (navBtn) navBtn.style.setProperty('display', cachedHasUpdate ? 'flex' : 'none', cachedHasUpdate ? '' : 'important');
        if (mobBtn) mobBtn.style.setProperty('display', cachedHasUpdate ? 'block' : 'none', cachedHasUpdate ? '' : 'important');
        return;
      }

      // Perform a fresh check
      const res = await this.get('/system/panel/check-update');
      if (res?.success && res.data) {
        const hasUpdate = res.data.hasUpdate;
        localStorage.setItem('lp_panel_update_last_check', now.toString());
        localStorage.setItem('lp_panel_has_update', hasUpdate.toString());

        const navBtn = document.getElementById('panelUpdateNavbarBtn');
        const mobBtn = document.getElementById('panelUpdateMobileBtn');
        if (navBtn) navBtn.style.setProperty('display', hasUpdate ? 'flex' : 'none', hasUpdate ? '' : 'important');
        if (mobBtn) mobBtn.style.setProperty('display', hasUpdate ? 'block' : 'none', hasUpdate ? '' : 'important');
      }
    } catch (e) {
      console.warn('Failed to perform automated panel update check:', e);
    }
  },

  initServiceWorker() {
    if ('serviceWorker' in navigator) {
      window.addEventListener('load', () => {
        navigator.serviceWorker.register('/public/sw.js').then((reg) => {
          // Check for SW updates
          reg.onupdatefound = () => {
            const installingWorker = reg.installing;
            if (installingWorker) {
              installingWorker.onstatechange = () => {
                if (installingWorker.state === 'installed' && navigator.serviceWorker.controller) {
                  console.info('[PWA] New version available in background.');
                }
              };
            }
          };
        }).catch((err) => {
          console.warn('[PWA] Service worker registration failed:', err);
        });
      });
    }
  },

  _i18n: { locale: 'en', messages: {} },

  async loadLocale(lang) {
    try {
      const q = lang ? `?lang=${encodeURIComponent(lang)}` : '';
      const res = await this.get(`/system/locale${q}`);
      if (res?.success && res.data?.messages) {
        this._i18n = { locale: res.data.locale || 'en', messages: res.data.messages };
      }
    } catch (_) {}
    return this._i18n;
  },

  _pageChange(containerId, dir) {
    const state = LP._paginationState[containerId];
    if (!state) return;
    state.currentPage += dir;
    if (state.currentPage < 1) state.currentPage = 1;
    if (state.currentPage > state.totalPages) state.currentPage = state.totalPages;
    state.render();
  }
};

// Auto-init on DOM ready
document.addEventListener('DOMContentLoaded', () => LP.init());

window.LP = LP;

// Declarative CSP-safe event delegation for static templates
(() => {
  const dispatch = (el, attr, ev) => {
    const fn = el.getAttribute(attr);
    if (!fn) return;
    if (el.hasAttribute('data-lp-pass-files')) return LP.callRaw(fn, el.files);
    if (el.hasAttribute('data-lp-pass-self')) return LP.callRaw(fn, el);
    if (el.hasAttribute('data-lp-pass-value')) return LP.callRaw(fn, el.value);
    if (el.hasAttribute('data-lp-arg')) return LP.call(fn, el.getAttribute('data-lp-arg'));
    if (attr === 'data-lp-submit') return LP.callRaw(fn, ev);
    return LP.call(fn);
  };
  document.addEventListener('click', (e) => {
    const hrefEl = e.target.closest('[data-lp-href]');
    if (hrefEl) {
      const url = (hrefEl.getAttribute('data-lp-href') || '').trim();
      if (url && /^(\/(?!\/)|https?:\/\/)/i.test(url)) {
        window.location.href = url;
      }
      return;
    }
    const trig = e.target.closest('[data-lp-trigger-click]');
    if (trig) {
      document.getElementById(trig.getAttribute('data-lp-trigger-click'))?.click();
      return;
    }
    const el = e.target.closest('[data-lp-click]');
    if (el) dispatch(el, 'data-lp-click', e);
  });
  document.addEventListener('change', (e) => {
    const el = e.target.closest('[data-lp-change]');
    if (el) dispatch(el, 'data-lp-change', e);
  });
  document.addEventListener('input', (e) => {
    const el = e.target.closest('[data-lp-input]');
    if (el) dispatch(el, 'data-lp-input', e);
  });
  document.addEventListener('submit', (e) => {
    const el = e.target.closest('[data-lp-submit]');
    if (el) dispatch(el, 'data-lp-submit', e);
  });
  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Enter') return;
    if (e.ctrlKey || e.metaKey) {
      const ctrlEl = e.target.closest('[data-lp-ctrl-enter]');
      if (ctrlEl) {
        e.preventDefault();
        dispatch(ctrlEl, 'data-lp-ctrl-enter', e);
        return;
      }
    }
    const el = e.target.closest('[data-lp-enter]');
    if (el) dispatch(el, 'data-lp-enter', e);
  });
})();

/* ── Fase UI-1: Mobile Floating Dock & Quick Action Sheet Controller ── */
LP.MobileDock = {
  _lastScrollY: 0,
  _inited: false,

  init() {
    if (this._inited) return;
    const dock = document.getElementById('pkMobileDock');
    if (!dock) return;
    this._inited = true;

    const path = window.location.pathname || '/';
    dock.querySelectorAll('.pk-dock-item[data-dock-match]').forEach((el) => {
      const prefixes = (el.getAttribute('data-dock-match') || '').split(',').map((s) => s.trim()).filter(Boolean);
      const isActive = prefixes.some((p) => path === p || path.startsWith(p + '/'));
      el.classList.toggle('active', isActive);
    });

    const bcStrong = document.querySelector('#lpNavbarBreadcrumb strong');
    if (bcStrong && (!bcStrong.textContent || bcStrong.textContent.trim() === 'Dashboard') && path !== '/dashboard') {
      const clean = (document.title || '').replace(/\s*[—–-]\s*Panelku.*$/i, '').trim();
      if (clean) bcStrong.textContent = clean;
    }

    window.addEventListener('scroll', () => {
      const sheet = document.getElementById('pkQuickSheet');
      if (sheet?.classList.contains('open')) return;
      const y = window.scrollY || 0;
      if (y > 90 && y > this._lastScrollY + 8) {
        dock.classList.add('pk-dock-hidden');
      } else if (y < this._lastScrollY - 8 || y < 50) {
        dock.classList.remove('pk-dock-hidden');
      }
      this._lastScrollY = y;
    }, { passive: true });

    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') this.closeSheet();
    });
  },

  toggleSheet() {
    const sheet = document.getElementById('pkQuickSheet');
    if (!sheet) return;
    if (sheet.classList.contains('open')) this.closeSheet();
    else {
      sheet.classList.add('open');
      document.getElementById('pkQuickBackdrop')?.classList.add('open');
      document.getElementById('pkDockFab')?.classList.add('open');
      document.getElementById('pkMobileDock')?.classList.remove('pk-dock-hidden');
    }
  },

  closeSheet() {
    document.getElementById('pkQuickSheet')?.classList.remove('open');
    document.getElementById('pkQuickBackdrop')?.classList.remove('open');
    document.getElementById('pkDockFab')?.classList.remove('open');
  },

  openFullMenu() {
    this.closeSheet();
    const el = document.getElementById('mobileSidebar');
    if (el && window.bootstrap?.Offcanvas) {
      window.bootstrap.Offcanvas.getOrCreateInstance(el).show();
    }
  },

  openSearch() {
    this.closeSheet();
    if (window.LPCommandPalette?.open) window.LPCommandPalette.open();
  },

  openCopilot() {
    this.closeSheet();
    if (typeof window.toggleAIChat === 'function') window.toggleAIChat();
  },
};

document.addEventListener('DOMContentLoaded', () => {
  LP.MobileDock.init();
});
