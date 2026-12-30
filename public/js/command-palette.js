/**
 * PanelKu — Design System v2.0 Shell Controller
 * Handles collapsible desktop sidebar, active link highlighting, and Ctrl+K Command Palette Pro.
 */
const LPCommandPalette = (() => {
  const RECENT_KEY = 'lp_cp_recent';
  const MAX_RECENT = 4;
  const ENTITY_TTL_MS = 60_000;

  let modalEl = null;
  let inputEl = null;
  let listEl = null;
  let baseItems = [];
  let entityItems = [];
  let lastEntityFetch = 0;
  let entityFetchInFlight = false;
  let filtered = [];
  let activeIndex = 0;

  function safeArray(val) {
    if (Array.isArray(val)) return val;
    if (window.LP?.asArray) return window.LP.asArray(val);
    return [];
  }

  function loadRecent() {
    try {
      const raw = localStorage.getItem(RECENT_KEY);
      const parsed = raw ? JSON.parse(raw) : [];
      return Array.isArray(parsed) ? parsed.slice(0, MAX_RECENT) : [];
    } catch (_) {
      return [];
    }
  }

  function saveRecent(item) {
    if (!item || !item.key) return;
    try {
      const entry = {
        key: item.key,
        label: item.label,
        sub: item.sub || '',
        href: item.href || '',
        iconClass: item.iconClass || 'bi bi-clock-history',
      };
      const existing = loadRecent().filter((r) => r.key !== entry.key);
      existing.unshift(entry);
      localStorage.setItem(RECENT_KEY, JSON.stringify(existing.slice(0, MAX_RECENT)));
    } catch (_) {}
  }

  function collectNavigationItems() {
    const collected = [];
    const seen = new Set();

    // 1. Primary sidebar routes
    document.querySelectorAll('#lpDesktopSidebar a.lp-side-link, #mobileSidebar a.lp-nav-link').forEach((a) => {
      const href = a.getAttribute('href');
      if (!href || href === '#' || seen.has(href)) return;
      if (a.style.display === 'none') return;
      if (typeof window.LP?.canAccessPath === 'function' && !window.LP.canAccessPath(href)) return;
      seen.add(href);
      const iconEl = a.querySelector('i');
      const iconClass = iconEl ? iconEl.className : 'bi bi-arrow-right-circle';
      const label = (a.textContent || '').trim();
      const group = a.closest('[data-nav-group]')?.getAttribute('data-nav-group') || 'Navigation';
      if (label) {
        collected.push({
          key: `route:${href}`,
          type: 'route',
          label,
          sub: href,
          href,
          iconClass,
          group,
        });
      }
    });

    // 2. All sub-module routes from LP.MODULE_HUBS
    const hubs = window.LP?.MODULE_HUBS;
    if (Array.isArray(hubs)) {
      hubs.forEach((hub) => {
        if (!Array.isArray(hub?.items)) return;
        hub.items.forEach((it) => {
          if (!it?.href || seen.has(it.href)) return;
          if (typeof window.LP?.canAccessPath === 'function' && !window.LP.canAccessPath(it.href)) return;
          seen.add(it.href);
          const icon = it.icon ? `bi ${it.icon}` : 'bi bi-grid';
          collected.push({
            key: `route:${it.href}`,
            type: 'route',
            label: it.label || it.href,
            sub: it.href,
            href: it.href,
            iconClass: icon,
            group: hub.label || 'Modules',
          });
        });
      });
    }

    // 3. Operational Quick Actions
    collected.push(
      {
        key: 'action:cleaner',
        type: 'route',
        label: 'Open RAM & System Cleaner',
        sub: '/monitor?action=cleaner',
        href: '/monitor?action=cleaner',
        group: 'Quick Actions',
        iconClass: 'bi bi-stars',
      },
      {
        key: 'action:processes',
        type: 'route',
        label: 'Open Process Manager (Kill Process)',
        sub: '/monitor?action=processes',
        href: '/monitor?action=processes',
        group: 'Quick Actions',
        iconClass: 'bi bi-cpu-fill',
      },
      {
        key: 'action:vuln-scan',
        type: 'route',
        label: 'Run Security & Vulnerability Scan',
        sub: '/vulnerabilities',
        href: '/vulnerabilities',
        group: 'Quick Actions',
        iconClass: 'bi bi-shield-exclamation',
      },
      {
        key: 'action:firewall',
        type: 'route',
        label: 'Open Firewall Rules',
        sub: '/firewall',
        href: '/firewall',
        group: 'Quick Actions',
        iconClass: 'bi bi-bricks',
      },
      {
        key: 'action:updater',
        type: 'route',
        label: 'Check Panel Updates',
        sub: '/updater',
        href: '/updater',
        group: 'Quick Actions',
        iconClass: 'bi bi-arrow-up-circle',
      },
      {
        key: 'action:backup',
        type: 'route',
        label: 'Create / Manage Backups',
        sub: '/backup',
        href: '/backup',
        group: 'Quick Actions',
        iconClass: 'bi bi-cloud-arrow-down',
      },
      {
        key: 'action:theme',
        type: 'action',
        label: 'Toggle Dark / Light Theme',
        group: 'Quick Actions',
        iconClass: 'bi bi-moon-stars',
        run: () => window.LP?.toggleTheme?.(),
      },
      {
        key: 'action:high-contrast',
        type: 'action',
        label: 'Enable High-Contrast Theme (WCAG AAA)',
        group: 'Quick Actions',
        iconClass: 'bi bi-contrast',
        run: () => {
          localStorage.setItem('lp_theme', 'high-contrast');
          window.LP?.applyTheme?.('high-contrast');
          window.LP?.toast?.('High-Contrast WCAG AAA theme enabled', 'success');
        },
      },
      {
        key: 'action:locale',
        type: 'action',
        label: 'Switch Language (Indonesia / English)',
        group: 'Quick Actions',
        iconClass: 'bi bi-translate',
        run: () => window.LP?.toggleLocale?.(),
      },
      {
        key: 'action:shortcuts',
        type: 'action',
        label: 'Show Keyboard Shortcuts (?)',
        group: 'Quick Actions',
        iconClass: 'bi bi-keyboard',
        run: () => showShortcutsHelp(),
      },
      {
        key: 'action:sidebar',
        type: 'action',
        label: 'Toggle Sidebar Collapse',
        group: 'Quick Actions',
        iconClass: 'bi bi-layout-sidebar-inset',
        run: () => toggleSidebar(),
      },
      {
        key: 'action:tasks',
        type: 'action',
        label: 'Open Background Tasks Drawer',
        group: 'Quick Actions',
        iconClass: 'bi bi-stack',
        run: () => window.LP?.TaskDrawer?.toggle?.(),
      },
      {
        key: 'action:ai',
        type: 'action',
        label: 'Open AI Copilot Assistant',
        group: 'Quick Actions',
        iconClass: 'bi bi-robot',
        run: () => window.toggleAIChat?.(),
      }
    );

    return collected;
  }

  function buildAllItems(query) {
    const combined = [...baseItems, ...entityItems];
    if (query) return combined;

    const recent = loadRecent();
    const recentItems = recent
      .map((r) => {
        if (!r.href) return null;
        return {
          key: r.key,
          type: 'route',
          label: r.label,
          sub: r.sub || r.href,
          href: r.href,
          iconClass: r.iconClass || 'bi bi-clock-history',
          group: 'Recent',
        };
      })
      .filter(Boolean);

    const recentKeys = new Set(recentItems.map((r) => r.key));
    return [...recentItems, ...combined.filter((it) => !recentKeys.has(it.key))];
  }

  async function refreshEntitiesIfNeeded() {
    if (entityFetchInFlight) return;
    if (Date.now() - lastEntityFetch < ENTITY_TTL_MS && entityItems.length > 0) return;
    if (!window.LP?.get || !window.LP?.state?.accessToken) return;

    entityFetchInFlight = true;
    try {
      const [sitesRes, dockerRes, dbRes] = await Promise.allSettled([
        window.LP.get('/websites'),
        window.LP.get('/docker/containers'),
        window.LP.get('/database'),
      ]);

      const nextEntities = [];

      if (sitesRes.status === 'fulfilled' && sitesRes.value?.success) {
        const sites = safeArray(sitesRes.value.data?.websites || sitesRes.value.data);
        sites.slice(0, 40).forEach((s) => {
          const domain = s.domain || s.name || s.serverName;
          if (!domain) return;
          nextEntities.push({
            key: `website:${domain}`,
            type: 'route',
            label: domain,
            sub: `website · ${s.status || (s.enabled === false ? 'disabled' : 'active')}`,
            href: '/websites',
            iconClass: 'bi bi-globe2',
            group: 'Websites',
            keywords: `site nginx domain ${domain} ${s.root || ''} ${s.upstream || ''}`,
          });
        });
      }

      if (dockerRes.status === 'fulfilled' && dockerRes.value?.success) {
        const containers = safeArray(dockerRes.value.data?.containers || dockerRes.value.data);
        containers.slice(0, 40).forEach((c) => {
          const name = (c.name || (Array.isArray(c.names) ? c.names[0] : '') || c.id || '').toString().replace(/^\//, '');
          if (!name) return;
          const state = c.state || c.status || 'unknown';
          const image = c.image || '';
          nextEntities.push({
            key: `docker:${name}`,
            type: 'route',
            label: name,
            sub: `${state}${image ? ` · ${image}` : ''}`,
            href: '/docker',
            iconClass: 'bi bi-box-seam',
            group: 'Docker Containers',
            keywords: `container docker ${name} ${image} ${state}`,
          });
        });
      }

      if (dbRes.status === 'fulfilled' && dbRes.value?.success) {
        const dbs = safeArray(dbRes.value.data?.databases || dbRes.value.data);
        dbs.slice(0, 40).forEach((d) => {
          const name = d.name || d.database || d.dbName;
          if (!name) return;
          const engine = d.engine || d.type || 'sql';
          nextEntities.push({
            key: `db:${engine}:${name}`,
            type: 'route',
            label: name,
            sub: `${engine} database`,
            href: '/database',
            iconClass: 'bi bi-database',
            group: 'Databases',
            keywords: `database db ${engine} ${name}`,
          });
        });
      }

      entityItems = nextEntities;
      lastEntityFetch = Date.now();

      if (modalEl?.classList.contains('open')) {
        applyFilter(inputEl?.value || '');
      }
    } finally {
      entityFetchInFlight = false;
    }
  }

  function applyFilter(rawQuery) {
    const q = String(rawQuery || '').trim().toLowerCase();
    const pool = buildAllItems(q);
    filtered = !q
      ? pool
      : pool.filter((it) => {
          const hay = `${it.label} ${it.group} ${it.href || ''} ${it.sub || ''} ${it.keywords || ''}`.toLowerCase();
          return hay.includes(q);
        });
    activeIndex = 0;
    renderResults();
  }

  function highlightActiveSidebarLink() {
    const path = window.location.pathname;
    document.querySelectorAll('#lpDesktopSidebar a.lp-side-link').forEach((a) => {
      const href = a.getAttribute('href');
      if (!href) return;
      const isMatch = href === '/dashboard' ? (path === '/' || path === '/dashboard') : (path === href || path.startsWith(href + '/'));
      a.classList.toggle('active', isMatch);
    });
  }

  function initSidebarGroups() {
    const storageKey = 'lp_sidebar_collapsed_groups';
    let collapsedGroups = [];
    try {
      const raw = localStorage.getItem(storageKey);
      if (raw) collapsedGroups = JSON.parse(raw);
      if (!Array.isArray(collapsedGroups)) collapsedGroups = [];
    } catch (_) {
      collapsedGroups = [];
    }

    const saveGroups = () => {
      try {
        localStorage.setItem(storageKey, JSON.stringify(collapsedGroups));
      } catch (_) {}
    };

    document.querySelectorAll('#lpDesktopSidebar .lp-side-group[data-nav-group]').forEach((group) => {
      const groupName = group.getAttribute('data-nav-group');
      const title = group.querySelector('.lp-side-group-title');
      if (!groupName || !title) return;

      if (!title.querySelector('.lp-side-group-chevron')) {
        const chevron = document.createElement('i');
        chevron.className = 'bi bi-chevron-down lp-side-group-chevron';
        chevron.setAttribute('aria-hidden', 'true');
        title.appendChild(chevron);
      }

      const hasActiveLink = Boolean(group.querySelector('.lp-side-link.active'));
      const shouldCollapse = !hasActiveLink && collapsedGroups.includes(groupName);
      group.classList.toggle('is-collapsed', shouldCollapse);
      title.setAttribute('role', 'button');
      title.setAttribute('tabindex', '0');
      title.setAttribute('aria-expanded', shouldCollapse ? 'false' : 'true');

      const toggleGroup = () => {
        const isCollapsed = group.classList.toggle('is-collapsed');
        title.setAttribute('aria-expanded', isCollapsed ? 'false' : 'true');
        if (isCollapsed) {
          if (!collapsedGroups.includes(groupName)) collapsedGroups.push(groupName);
        } else {
          collapsedGroups = collapsedGroups.filter((g) => g !== groupName);
        }
        saveGroups();
      };

      title.addEventListener('click', toggleGroup);
      title.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          toggleGroup();
        }
      });
    });
  }

  function applySidebarState(collapsed) {
    const shell = document.getElementById('lpAppShell');
    if (!shell) return;
    shell.classList.toggle('lp-sidebar-collapsed', collapsed);
    try {
      localStorage.setItem('lp_sidebar_collapsed', collapsed ? '1' : '0');
    } catch (_) {}
  }

  function toggleSidebar() {
    const shell = document.getElementById('lpAppShell');
    if (!shell) return;
    applySidebarState(!shell.classList.contains('lp-sidebar-collapsed'));
  }

  function renderResults() {
    if (!listEl) return;
    if (filtered.length === 0) {
      listEl.innerHTML = '<div class="lp-cp-empty"><i class="bi bi-search me-2"></i>No matching modules, entities, or actions found.</div>';
      return;
    }

    const visible = filtered.slice(0, 16);
    listEl.innerHTML = visible.map((item, idx) => {
      const activeClass = idx === activeIndex ? 'active' : '';
      const subHtml = item.sub ? `<span class="lp-cp-item-sub">${escapeHtml(item.sub)}</span>` : '';
      return `
        <button type="button" class="lp-cp-item ${activeClass}" data-cp-idx="${idx}">
          <span class="lp-cp-item-icon"><i class="${escapeHtml(item.iconClass)}"></i></span>
          <span class="lp-cp-item-main">
            <span class="lp-cp-item-label">${escapeHtml(item.label)}</span>
            ${subHtml}
          </span>
          <span class="lp-cp-item-group">${escapeHtml(item.group)}</span>
        </button>
      `;
    }).join('');

    listEl.querySelectorAll('.lp-cp-item').forEach((btn) => {
      btn.addEventListener('click', () => {
        const idx = parseInt(btn.getAttribute('data-cp-idx'), 10);
        executeItem(visible[idx]);
      });
    });

    const activeBtn = listEl.querySelector('.lp-cp-item.active');
    if (activeBtn && typeof activeBtn.scrollIntoView === 'function') {
      activeBtn.scrollIntoView({ block: 'nearest' });
    }
  }

  function executeItem(item) {
    if (!item) return;
    if (item.type === 'route' && item.href) {
      saveRecent(item);
      close();
      window.location.href = item.href;
    } else if (typeof item.run === 'function') {
      close();
      item.run();
    }
  }

  function open() {
    if (!modalEl) return;
    if (baseItems.length === 0) baseItems = collectNavigationItems();
    modalEl.classList.add('open');
    if (inputEl) {
      inputEl.value = '';
      setTimeout(() => inputEl.focus(), 20);
    }
    applyFilter('');
    refreshEntitiesIfNeeded();
  }

  function close() {
    if (!modalEl) return;
    modalEl.classList.remove('open');
  }

  function escapeHtml(str) {
    return String(str || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function init() {
    highlightActiveSidebarLink();
    initSidebarGroups();

    try {
      if (localStorage.getItem('lp_sidebar_collapsed') === '1') {
        applySidebarState(true);
      }
    } catch (_) {}

    const sidebarToggleBtn = document.getElementById('lpSidebarToggleBtn');
    if (sidebarToggleBtn) {
      sidebarToggleBtn.addEventListener('click', toggleSidebar);
    }

    modalEl = document.getElementById('lpCommandPalette');
    inputEl = document.getElementById('lpCommandPaletteInput');
    listEl = document.getElementById('lpCommandPaletteList');

    const triggerBtn = document.getElementById('lpCommandPaletteTrigger');
    if (triggerBtn) {
      triggerBtn.addEventListener('click', open);
    }

    if (modalEl) {
      modalEl.addEventListener('click', (e) => {
        if (e.target === modalEl) close();
      });
    }

    if (inputEl) {
      inputEl.addEventListener('input', () => {
        applyFilter(inputEl.value);
      });

      inputEl.addEventListener('keydown', (e) => {
        const visibleLen = Math.min(filtered.length, 16);
        if (e.key === 'ArrowDown') {
          e.preventDefault();
          const max = Math.max(0, visibleLen - 1);
          activeIndex = activeIndex < max ? activeIndex + 1 : 0;
          renderResults();
        } else if (e.key === 'ArrowUp') {
          e.preventDefault();
          const max = Math.max(0, visibleLen - 1);
          activeIndex = activeIndex > 0 ? activeIndex - 1 : max;
          renderResults();
        } else if (e.key === 'Enter') {
          e.preventDefault();
          executeItem(filtered[activeIndex]);
        } else if (e.key === 'Escape') {
          e.preventDefault();
          close();
        }
      });
    }

    const CHORD_ROUTES = {
      d: '/dashboard',
      m: '/monitor',
      t: '/terminal',
      f: '/filemanager',
      s: '/security-center',
      k: '/docker',
      b: '/database',
      w: '/websites',
      r: '/settings/roles',
    };
    let pendingG = false;
    let pendingGTimer = null;

    function isTypingTarget(el) {
      if (!el) return false;
      const tag = (el.tagName || '').toUpperCase();
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || el.isContentEditable) return true;
      return Boolean(el.closest && el.closest('.xterm, .CodeMirror, [contenteditable="true"]'));
    }

    function showShortcutsHelp() {
      const html = `
        <div class="font-mono" style="font-size:12px;line-height:1.9;">
          <div><strong>Ctrl+K</strong> — Command Palette</div>
          <div><strong>g d</strong> — Dashboard &nbsp;|&nbsp; <strong>g m</strong> — Monitoring</div>
          <div><strong>g t</strong> — Terminal &nbsp;|&nbsp; <strong>g f</strong> — File Manager</div>
          <div><strong>g s</strong> — Security Center &nbsp;|&nbsp; <strong>g k</strong> — Docker</div>
          <div><strong>g b</strong> — Databases &nbsp;|&nbsp; <strong>g w</strong> — Web Servers</div>
          <div><strong>g r</strong> — Roles &amp; RBAC &nbsp;|&nbsp; <strong>?</strong> — Shortcuts Help</div>
        </div>`;
      if (window.LP?.alert) window.LP.alert(html, 'Keyboard Shortcuts');
    }

    document.addEventListener('keydown', (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        if (modalEl?.classList.contains('open')) close();
        else open();
        return;
      }
      if (e.key === 'Escape' && modalEl?.classList.contains('open')) {
        close();
        return;
      }
      if (e.ctrlKey || e.metaKey || e.altKey || modalEl?.classList.contains('open')) return;
      if (isTypingTarget(e.target)) return;

      const k = e.key.toLowerCase();
      if (e.key === '?') {
        e.preventDefault();
        showShortcutsHelp();
        return;
      }
      if (pendingG) {
        pendingG = false;
        if (pendingGTimer) { clearTimeout(pendingGTimer); pendingGTimer = null; }
        const target = CHORD_ROUTES[k];
        if (target) {
          e.preventDefault();
          if (typeof window.LP?.canAccessPath === 'function' && !window.LP.canAccessPath(target)) {
            window.LP?.toast?.('Akses ditolak untuk menu ini', 'warning');
          } else {
            window.location.href = target;
          }
        }
        return;
      }
      if (k === 'g') {
        pendingG = true;
        pendingGTimer = setTimeout(() => { pendingG = false; pendingGTimer = null; }, 900);
      }
    });
  }

  return { init, open, close, toggleSidebar };
})();

window.LPCommandPalette = LPCommandPalette;

if (typeof document !== 'undefined') {
  document.addEventListener('DOMContentLoaded', () => {
    LPCommandPalette.init();
  });
}
