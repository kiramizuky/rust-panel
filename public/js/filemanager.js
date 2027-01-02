/**
 * Linux Panel — filemanager.js
 * Full-featured file manager with grid/list view, context menu, upload, etc.
 */

const FMPage = (() => {
  let currentPath = '/';
  let selectedItem = null;
  let viewMode = localStorage.getItem('lp_fm_view') || 'grid';
  let _clipboard = null;
  let _editingPath = null;
  let _treeBasePath = null;
  let _openTabs = [];
  let _activeTab = null;
  let _tabContents = {};
  let _previewTabs = {}; // { path: 'image' | 'audio' | 'video' | 'pdf' }
  let _previewZoom = { level: 100, mode: 'fit' }; // zoom state: 'fit' | 'width' | 'custom'
  let _zoomWheelInited = false;
  const ZOOM_LEVELS = [25, 33, 50, 67, 75, 80, 90, 100, 110, 125, 150, 175, 200, 250, 300, 400, 500];

  const ARCHIVE_EXTENSIONS = ['.zip', '.tar', '.gz', '.tgz', '.bz2', '.tbz2', '.xz', '.txz', '.tar.gz', '.tar.bz2', '.tar.xz', '.rar', '.7z', '.z'];
  function isArchive(name) {
    if (!name) return false;
    const lower = name.toLowerCase();
    return ARCHIVE_EXTENSIONS.some(ext => lower.endsWith(ext));
  }

  const FILE_ICONS = {
    dir: '📁',
    // Images
    jpg: '🖼️', jpeg: '🖼️', png: '🖼️', gif: '🖼️', svg: '🖼️', webp: '🖼️',
    // Video
    mp4: '🎬', avi: '🎬', mkv: '🎬', mov: '🎬',
    // Audio
    mp3: '🎵', wav: '🎵', ogg: '🎵',
    // Code
    js: '📜', ts: '📜', py: '🐍', php: '🐘', html: '🌐', css: '🎨',
    json: '📋', yaml: '📋', yml: '📋', xml: '📋',
    sh: '⚙️', bash: '⚙️', zsh: '⚙️',
    // Archives
    zip: '📦', tar: '📦', gz: '📦', bz2: '📦',
    // Docs
    pdf: '📄', doc: '📄', docx: '📄', txt: '📄', md: '📄',
    // DB
    sql: '🗄️', db: '🗄️', sqlite: '🗄️',
    // Default
    default: '📄',
  };

  function getIcon(item) {
    if (item.type === 'dir') return FILE_ICONS.dir;
    const ext = item.name.split('.').pop()?.toLowerCase();
    return FILE_ICONS[ext] || FILE_ICONS.default;
  }

  // ── Navigation ────────────────────────────────────
  async function navigate(path, updateUrl = true) {
    if (!path || typeof path !== 'string') path = '/';
    try {
      const res = await LP.get(`/filemanager/list?path=${encodeURIComponent(path)}`);
      if (!res?.success) {
        LP.toast(res?.message || 'Failed to list directory: ' + path, 'error');
        if (path !== '/') {
          navigate('/', updateUrl);
        }
        return;
      }

      currentPath = res.data?.path || path;
      const pathInput = document.getElementById('currentPath');
      if (pathInput) pathInput.value = currentPath;
      const upBtn = document.getElementById('upBtn');
      if (upBtn) upBtn.disabled = (currentPath === '/' || currentPath === '');
      selectedItem = null;

      if (updateUrl) {
        const newUrl = `/filemanager?path=${encodeURIComponent(currentPath)}`;
        const currentUrl = window.location.pathname + window.location.search;
        if (currentUrl !== newUrl) {
          window.history.pushState({ path: currentPath }, '', newUrl);
        }
      }

      renderItems(res.data.items || []);
    } catch (err) {
      LP.toast('Navigation failed: ' + err.message, 'error');
      if (path !== '/') {
        navigate('/', updateUrl);
      }
    }
  }

  let _currentItems = [];
  let _sortField = 'name';
  let _sortAsc = true;

  function formatDateTime(dateVal) {
    if (!dateVal) return '-';
    const d = new Date(dateVal);
    if (isNaN(d.getTime())) return '-';
    const pad = (n) => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
  }

  function formatShortDate(dateVal) {
    if (!dateVal) return '';
    const d = new Date(dateVal);
    if (isNaN(d.getTime())) return '';
    const pad = (n) => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
  }

  function sortBy(field) {
    if (_sortField === field) {
      _sortAsc = !_sortAsc;
    } else {
      _sortField = field;
      _sortAsc = true;
    }
    renderItems(_currentItems);
  }

  function getSortIcon(field) {
    if (_sortField !== field) return '<i class="bi bi-arrow-down-up opacity-25 ms-1" style="font-size:10px;"></i>';
    return _sortAsc
      ? '<i class="bi bi-chevron-up text-primary ms-1" style="font-size:11px;"></i>'
      : '<i class="bi bi-chevron-down text-primary ms-1" style="font-size:11px;"></i>';
  }

  function renderItems(items) {
    const grid = document.getElementById('fmGrid');

    // Set view class
    if (viewMode === 'list') {
      document.getElementById('fmWrapper').classList.add('fm-list-view');
    } else {
      document.getElementById('fmWrapper').classList.remove('fm-list-view');
    }

    _currentItems = items || [];
    if (!_currentItems.length) {
      grid.innerHTML = '<div style="grid-column:1/-1;padding:40px;text-align:center;color:var(--text-muted)"><i class="bi bi-folder-x" style="font-size:40px;display:block;margin-bottom:8px"></i>Empty directory</div>';
      return;
    }

    const dir = _sortAsc ? 1 : -1;
    const sorted = [..._currentItems].sort((a, b) => {
      if (a.type !== b.type) return a.type === 'dir' ? -1 : 1;
      if (_sortField === 'name') return a.name.localeCompare(b.name) * dir;
      if (_sortField === 'size') return ((a.size || 0) - (b.size || 0)) * dir;
      if (_sortField === 'modified') {
        const timeA = a.modified ? new Date(a.modified).getTime() : 0;
        const timeB = b.modified ? new Date(b.modified).getTime() : 0;
        return (timeA - timeB) * dir;
      }
      if (_sortField === 'created') {
        const timeA = a.created ? new Date(a.created).getTime() : 0;
        const timeB = b.created ? new Date(b.created).getTime() : 0;
        return (timeA - timeB) * dir;
      }
      if (_sortField === 'permissions') return (a.permissions || '').localeCompare(b.permissions || '') * dir;
      if (_sortField === 'owner') return (a.owner || '').localeCompare(b.owner || '') * dir;
      return 0;
    });

    let html = '';
    if (viewMode === 'list') {
      html += `
        <div class="fm-header-row" style="display:flex; align-items:center; gap:12px; padding:6px 12px; border-bottom:1px solid var(--glass-border); font-size:11px; font-weight:600; color:var(--text-muted); margin-bottom:4px; text-transform:uppercase; letter-spacing:0.5px;">
          <div style="width:18px; display:flex; align-items:center; justify-content:center;">
            <input type="checkbox" id="selectAllCheckbox" data-lp-on-click="${LP.registerInlineHandler('click', function (_event) { FMPage.toggleSelectAll(this)
    })}" style="width:14px; height:14px; cursor:pointer;">
          </div>
          <div style="width:18px;"></div>
          <div class="fm-sort-th" data-lp-on-click="${LP.registerInlineHandler('click', function (_event) { FMPage.sortBy('name')
    })}" style="flex:1; min-width:140px; cursor:pointer; user-select:none; display:flex; align-items:center;">Name ${getSortIcon('name')}</div>
          <div class="fm-sort-th fm-header-modified" data-lp-on-click="${LP.registerInlineHandler('click', function (_event) { FMPage.sortBy('modified')
    })}" style="width:130px; cursor:pointer; user-select:none; display:flex; align-items:center;">Modified ${getSortIcon('modified')}</div>
          <div class="fm-sort-th fm-header-created" data-lp-on-click="${LP.registerInlineHandler('click', function (_event) { FMPage.sortBy('created')
    })}" style="width:130px; cursor:pointer; user-select:none; display:flex; align-items:center;">Created ${getSortIcon('created')}</div>
          <div class="fm-sort-th fm-header-size" data-lp-on-click="${LP.registerInlineHandler('click', function (_event) { FMPage.sortBy('size')
    })}" style="width:90px; text-align:right; cursor:pointer; user-select:none; display:flex; align-items:center; justify-content:flex-end;">Size ${getSortIcon('size')}</div>
          <div class="fm-sort-th fm-header-permissions" data-lp-on-click="${LP.registerInlineHandler('click', function (_event) { FMPage.sortBy('permissions')
    })}" style="width:75px; cursor:pointer; user-select:none; display:flex; align-items:center;">Perms ${getSortIcon('permissions')}</div>
          <div class="fm-sort-th fm-header-owner" data-lp-on-click="${LP.registerInlineHandler('click', function (_event) { FMPage.sortBy('owner')
    })}" style="width:100px; cursor:pointer; user-select:none; display:flex; align-items:center;">Owner ${getSortIcon('owner')}</div>
        </div>
      `;
    }

    html += sorted.map(item => {
      const tooltip = `${item.name}\nType: ${item.type === 'dir' ? 'Folder' : 'File'}\nSize: ${item.type === 'dir' ? 'Folder' : LP.formatBytes(item.size) + ' (' + (item.size || 0).toLocaleString() + ' bytes)'}\nModified: ${formatDateTime(item.modified)}\nCreated: ${formatDateTime(item.created)}\nPermissions: ${item.permissions || '-'}\nOwner: ${item.owner || '-'}`;
      return `
      <div class="fm-item fade-in"
        data-path="${escHtml(item.path)}"
        data-type="${escHtml(item.type)}"
        data-name="${escHtml(item.name)}"
        data-size="${escHtml(item.size || 0)}"
        data-modified="${escHtml(item.modified || '')}"
        data-created="${escHtml(item.created || '')}"
        data-permissions="${escHtml(item.permissions || '-')}"
        data-owner="${escHtml(item.owner || '-')}"
        data-lp-on-click="${LP.registerInlineHandler('click', function (event) { FMPage.selectItem(this, event)
    })}"
        data-lp-on-dblclick="${LP.registerInlineHandler('dblclick', function (_event) { FMPage.openItem(this)
    })}"
        data-lp-on-contextmenu="${LP.registerInlineHandler('contextmenu', function (event) { FMPage.showContextMenu(event, this)
    })}"
        title="${escHtml(tooltip)}">
        <div class="fm-checkbox-wrapper" data-lp-on-click="${LP.registerInlineHandler('click', function (event) { event.stopPropagation()
    })}">
          <input type="checkbox" class="fm-checkbox" data-path="${escHtml(item.path)}" data-lp-on-change="${LP.registerInlineHandler('change', function (_event) { FMPage.updateBulkBar()
    })}" style="margin:0;">
        </div>
        <div class="fm-item-icon">${getIcon(item)}</div>
        <div class="fm-item-name" title="${escHtml(item.name)}">${escHtml(item.name)}</div>
        <div class="fm-item-modified">${formatDateTime(item.modified)}</div>
        <div class="fm-item-created">${formatDateTime(item.created)}</div>
        <div class="fm-item-size">${item.type === 'dir' ? 'Folder' : LP.formatBytes(item.size)}</div>
        <div class="fm-item-date" title="Modified: ${formatDateTime(item.modified)}">${formatShortDate(item.modified)}</div>
        <div class="fm-item-permissions font-mono">${item.permissions || '-'}</div>
        <div class="fm-item-owner">${item.owner || '-'}</div>
      </div>
    `;
    }).join('');

    grid.innerHTML = html;
    
    // Update breadcrumbs
    renderBreadcrumbs(currentPath);

    // Hide bulk bar on every navigate/refresh
    const bulkBar = document.getElementById('fmBulkBar');
    if (bulkBar) bulkBar.style.display = 'none';
  }

  function renderBreadcrumbs(path) {
    const container = document.getElementById('fmBreadcrumbs');
    if (!container) return;
    
    if (path === '/') {
      container.innerHTML = `<span style="cursor:pointer; color:var(--accent-primary);" data-lp-on-click="${LP.registerInlineHandler('click', function (_event) { LP.call('FMPage.navigate', '/')
    })}">/</span>`;
      return;
    }

    const parts = path.split('/').filter(Boolean);
    let html = `<span style="cursor:pointer; transition:color 0.2s;" data-lp-on-mouseover="${LP.registerInlineHandler('mouseover', function (_event) { this.style.color='var(--accent-primary)'
    })}" data-lp-on-mouseout="${LP.registerInlineHandler('mouseout', function (_event) { this.style.color=''
    })}" data-lp-on-click="${LP.registerInlineHandler('click', function (_event) { LP.call('FMPage.navigate', '/')
    })}">/</span>`;
    let accum = '';
    
    parts.forEach((p, idx) => {
      accum += '/' + p;
      const isLast = idx === parts.length - 1;
      if (isLast) {
        html += `<span class="mx-1">/</span><span style="color:var(--text-primary); font-weight:600;">${escHtml(p)}</span>`;
      } else {
        html += `<span class="mx-1">/</span><span style="cursor:pointer; transition:color 0.2s;" data-lp-on-mouseover="${LP.registerInlineHandler('mouseover', function (_event) { this.style.color='var(--accent-primary)'
    })}" data-lp-on-mouseout="${LP.registerInlineHandler('mouseout', function (_event) { this.style.color=''
    })}" data-lp-on-click="${LP.registerInlineHandler('click', function (_event) { LP.call('FMPage.navigate', (LP.encJsArg(accum)))
    })}">${escHtml(p)}</span>`;
      }
    });

    container.innerHTML = html;
    container.scrollLeft = container.scrollWidth;
  }

  async function searchFiles(query) {
    if (!query) {
      navigate(currentPath);
      return;
    }
    try {
      LP.loading(true);
      const res = await LP.get(`/filemanager/search?path=${encodeURIComponent(currentPath)}&query=${encodeURIComponent(query)}`);
      LP.loading(false);
      
      if (!res?.success) {
        LP.toast('Search failed: ' + res?.message, 'error');
        return;
      }
      
      const items = LP.asArray(res.data, 'results', 'items');
      // To re-use renderItems, we need to map paths properly
      renderItems(items.map(item => ({
        ...item,
        size: 0, // Not provided by search API currently
        owner: '-',
        permissions: '-'
      })));
      
      const subTitleEl = document.querySelector('.lp-page-subtitle');
      if (subTitleEl) subTitleEl.innerHTML = `Search results for "${escHtml(query)}" in <code class="text-info" style="font-size:12px;">${escHtml(currentPath)}</code>`;
      
    } catch (err) {
      LP.loading(false);
      LP.toast('Search error: ' + err.message, 'error');
    }
  }

  // ── Context Menu ──────────────────────────────────
  function showContextMenu(e, el) {
    e.preventDefault();
    selectItem(el);

    const isArch = selectedItem && selectedItem.type !== 'dir' && isArchive(selectedItem.name);
    const previewArchItem = document.getElementById('fmCtxPreviewArchive');
    if (previewArchItem) {
      previewArchItem.style.display = isArch ? 'flex' : 'none';
    }
    const extractItem = document.getElementById('fmCtxExtract');
    if (extractItem) {
      extractItem.style.display = isArch ? 'flex' : 'none';
    }
    const shareItem = document.getElementById('fmCtxShare');
    const isFile = !!(selectedItem && selectedItem.type !== 'dir');
    if (shareItem) shareItem.style.display = isFile ? 'flex' : 'none';
    const tailItem = document.getElementById('fmCtxTail');
    if (tailItem) tailItem.style.display = isFile ? 'flex' : 'none';
    const diffItem = document.getElementById('fmCtxDiff');
    if (diffItem) diffItem.style.display = isFile ? 'flex' : 'none';
    const checksumItem = document.getElementById('fmCtxChecksum');
    if (checksumItem) checksumItem.style.display = isFile ? 'flex' : 'none';

    const pasteEl = document.getElementById('fmCtxPaste');
    if (pasteEl) {
      pasteEl.style.display = _clipboard ? 'flex' : 'none';
    }

    const menu = document.getElementById('fmContextMenu');
    if (!menu) return;
    if (menu.parentElement !== document.body) {
      document.body.appendChild(menu);
    }

    menu.style.visibility = 'hidden';
    menu.style.display = 'block';
    const rect = menu.getBoundingClientRect();
    const pad = 8;
    const maxX = Math.max(pad, window.innerWidth - rect.width - pad);
    const maxY = Math.max(pad, window.innerHeight - rect.height - pad);
    const x = Math.max(pad, Math.min(e.clientX, maxX));
    const y = Math.max(pad, Math.min(e.clientY, maxY));
    menu.style.left = `${x}px`;
    menu.style.top = `${y}px`;
    menu.style.visibility = 'visible';

    const closeMenu = () => { menu.style.display = 'none'; };
    document.addEventListener('click', closeMenu, { once: true });
  }

  function selectItem(el, e = null) {
    // If user clicks directly on input or checkbox wrapper, don't trigger normal single select
    if (e && (e.target.classList.contains('fm-checkbox') || e.target.closest('.fm-checkbox-wrapper'))) {
      return;
    }

    document.querySelectorAll('.fm-item.selected').forEach(i => i.classList.remove('selected'));
    if (el) {
      el.classList.add('selected');
      selectedItem = {
        path: el.dataset.path,
        type: el.dataset.type,
        name: el.dataset.name,
        size: parseInt(el.dataset.size || '0', 10),
        modified: el.dataset.modified || '',
        created: el.dataset.created || '',
        permissions: el.dataset.permissions || '-',
        owner: el.dataset.owner || '-',
        el,
      };
    }
  }

  async function showProperties() {
    if (!selectedItem) return;
    const path = selectedItem.path;
    const modalEl = document.getElementById('propertiesModal');
    if (!modalEl) return;

    const name = selectedItem.name || path.split('/').pop() || '/';
    document.getElementById('propName').textContent = name;
    document.getElementById('propPath').textContent = path;
    document.getElementById('propTypeBadge').textContent = selectedItem.type === 'dir' ? 'Folder' : 'File';
    document.getElementById('propIcon').textContent = getIcon(selectedItem);
    document.getElementById('propSize').textContent = selectedItem.type === 'dir' ? 'Folder' : `${LP.formatBytes(selectedItem.size || 0)} (${(selectedItem.size || 0).toLocaleString()} bytes)`;
    document.getElementById('propModified').textContent = formatDateTime(selectedItem.modified);
    document.getElementById('propCreated').textContent = formatDateTime(selectedItem.created);
    document.getElementById('propPermissions').textContent = selectedItem.permissions || '-';
    document.getElementById('propOwner').textContent = selectedItem.owner || '-';
    const chmodInput = document.getElementById('propChmodInput');
    const chownInput = document.getElementById('propChownInput');
    const recCheck = document.getElementById('propRecursiveCheck');
    const recWrap = document.getElementById('propRecursiveWrap');
    if (chmodInput) chmodInput.value = selectedItem.permissions || '';
    if (chownInput) chownInput.value = selectedItem.owner && selectedItem.owner !== '-' ? selectedItem.owner : '';
    if (recCheck) recCheck.checked = false;
    if (recWrap) recWrap.style.display = selectedItem.type === 'dir' ? '' : 'none';

    const bsModal = new bootstrap.Modal(modalEl);
    bsModal.show();

    try {
      const res = await LP.get(`/filemanager/info?path=${encodeURIComponent(path)}`);
      if (res?.success && res.data) {
        const info = res.data;
        if (info.name) document.getElementById('propName').textContent = info.name;
        document.getElementById('propPath').textContent = info.path || path;
        document.getElementById('propTypeBadge').textContent = info.isDirectory ? 'Directory' : 'File';
        document.getElementById('propSize').textContent = info.isDirectory ? 'Directory' : `${LP.formatBytes(info.size || 0)} (${(info.size || 0).toLocaleString()} bytes)`;
        if (info.modified) document.getElementById('propModified').textContent = formatDateTime(info.modified);
        if (info.created) document.getElementById('propCreated').textContent = formatDateTime(info.created);
        document.getElementById('propPermissions').textContent = info.permissions ? `${info.permissions} (Octal)` : '-';
        const ownerDisplay = info.ownerGroup || (info.owner ? `${info.owner}${info.group ? ':' + info.group : ''}` : '');
        if (ownerDisplay) document.getElementById('propOwner').textContent = ownerDisplay;
        if (chmodInput && info.permissions) chmodInput.value = info.permissions;
        if (chownInput && ownerDisplay) chownInput.value = ownerDisplay;
        if (recWrap) recWrap.style.display = (info.isDirectory || info.isDir) ? '' : 'none';
      }
    } catch (_) {}
  }

  function copyPropPath() {
    const path = document.getElementById('propPath')?.textContent;
    if (path) {
      LP.copy(path, 'Path copied to clipboard');
    }
  }

  function updateBulkBar() {
    const checkboxes = document.querySelectorAll('.fm-checkbox:checked');
    const bulkBar = document.getElementById('fmBulkBar');
    const countSpan = document.getElementById('bulkSelectedCount');
    const extractBtn = document.getElementById('fmBulkExtractBtn');
    
    if (checkboxes.length > 0) {
      if (bulkBar) bulkBar.style.display = 'flex';
      if (countSpan) countSpan.textContent = checkboxes.length;

      const hasArchive = Array.from(checkboxes).some(chk => isArchive(chk.dataset.path));
      if (extractBtn) extractBtn.style.display = hasArchive ? 'inline-flex' : 'none';
    } else {
      if (bulkBar) bulkBar.style.display = 'none';
    }

    // Toggle active background visual class for checked parent items
    document.querySelectorAll('.fm-item').forEach(item => {
      const chk = item.querySelector('.fm-checkbox');
      if (chk && chk.checked) {
        item.classList.add('selected');
      } else if (selectedItem?.path !== item.dataset.path) {
        item.classList.remove('selected');
      }
    });
  }

  function toggleSelectAll(masterChk) {
    const isChecked = masterChk.checked;
    document.querySelectorAll('.fm-checkbox').forEach(chk => {
      chk.checked = isChecked;
    });
    updateBulkBar();
  }

  // ── Bulk Actions Implementations ───────────────────
  function getSelectedPaths() {
    return Array.from(document.querySelectorAll('.fm-checkbox:checked')).map(chk => chk.dataset.path);
  }

  async function bulkCompress() {
    const paths = getSelectedPaths();
    if (paths.length === 0) return;
    const _output = currentPath + '/archive-' + Date.now() + '.zip';
    
    LP.toast('Compressing files...', 'info');
    
    // Process compression sequentially or via bulk API
    let successCount = 0;
    for (const p of paths) {
      try {
        const itemOutput = p + '.zip';
        const res = await LP.post('/filemanager/zip', { path: p, output: itemOutput });
        if (res?.success) successCount++;
      } catch {}
    }

    LP.toast(`Compressed ${successCount}/${paths.length} items.`, 'success');
    refresh();
  }

  async function bulkDownload() {
    const paths = getSelectedPaths();
    if (paths.length === 0) return;
    
    LP.toast('Downloading selected files...', 'info');
    
    // Download files concurrently using short-lived download tokens
    paths.forEach(async p => {
      const url = await _getDownloadUrl(p);
      const frame = document.createElement('iframe');
      frame.src = url;
      frame.style.display = 'none';
      document.body.appendChild(frame);
      setTimeout(() => frame.remove(), 5000);
    });
  }

  async function bulkChmod() {
    const paths = getSelectedPaths();
    if (paths.length === 0) return;
    const perm = await LP.prompt('Enter permissions octal (e.g. 755 or 644):', '644', 'Change Permissions');
    if (!perm || !/^[0-7]{3,4}$/.test(perm)) {
      LP.toast('Invalid permission octal code', 'error');
      return;
    }

    LP.toast('Chmod permissions...', 'info');

    // Make chmod API call if supported, else loop
    let successCount = 0;
    for (const p of paths) {
      try {
        const res = await LP.post('/filemanager/chmod', { path: p, mode: perm });
        if (res?.success) successCount++;
      } catch {}
    }

    LP.toast(`Updated permissions for ${successCount}/${paths.length} items`, 'success');
    refresh();
  }

  async function bulkDelete() {
    const paths = getSelectedPaths();
    if (paths.length === 0) return;
    const confirmed = await LP.confirm(
      `Move <strong>${paths.length}</strong> selected items to Recycle Bin?<br><small class="text-muted">You can restore them later from Trash.</small>`,
      'Move to Recycle Bin'
    );
    if (!confirmed) return;

    LP.toast('Moving selected items to Recycle Bin...', 'info');

    let successCount = 0;
    for (const p of paths) {
      try {
        const delRes = await LP.del(`/filemanager/delete?path=${encodeURIComponent(p)}`);
        if (delRes?.success) successCount++;
      } catch {}
    }

    LP.toast(`Moved ${successCount}/${paths.length} items to Recycle Bin`, 'success');
    loadTrashCount();
    refresh();
  }

  // ── Actions ───────────────────────────────────────
  async function openItem(el = null) {
    const item = el ? {
      path: el.dataset.path,
      type: el.dataset.type,
      name: el.dataset.name,
    } : selectedItem;

    if (!item) return;

    if (item.type === 'dir') {
      navigate(item.path);
    } else {
      const ext = item.name.split('.').pop()?.toLowerCase();
      
      // 1. Image preview — open in split view
      if (['png', 'jpg', 'jpeg', 'gif', 'webp', 'svg', 'ico'].includes(ext)) {
        await openSplitView(item.path, 'image');
        return;
      }

      // 2. Audio preview — open in split view
      if (['mp3', 'wav', 'ogg', 'aac', 'flac', 'm4a'].includes(ext)) {
        await openSplitView(item.path, 'audio');
        return;
      }

      // 3. Video preview — open in split view
      if (['mp4', 'avi', 'mkv', 'mov', 'webm', 'wmv', 'flv'].includes(ext)) {
        await openSplitView(item.path, 'video');
        return;
      }

      // 4. PDF preview — open in split view
      if (ext === 'pdf') {
        await openSplitView(item.path, 'pdf');
        return;
      }

      // 5. Archive file extraction modal on open
      if (isArchive(item.name)) {
        showExtractModal(item.path);
        return;
      }

      // 6. Binary file blocker (exe, db, etc.)
      const isText = ['txt', 'md', 'js', 'ts', 'json', 'html', 'css', 'py', 'php', 'sh', 'bash', 'zsh', 'env', 'yml', 'yaml', 'xml', 'log', 'htaccess', 'conf', 'ini'].includes(ext);
      if (!isText && ext) {
        await LP.alert(`File <strong>${escHtml(item.name)}</strong> is a binary file (.${escHtml(ext)}) and cannot be opened directly in the Text Editor. Please download the file to open it.`, 'Cannot Open File');
        return;
      }

      // Default fallback: text editor
      await openFileEditor(item.path);
    }
  }

  // ── Split View: File Tree + Editor ──────────────────────
  async function openSplitView(path, previewType = null) {
    if (previewType) {
      // Preview mode (image/pdf) — no need to read file content
      document.getElementById('fmFileArea').style.display = 'none';
      document.getElementById('fmSplitView').style.display = 'flex';

      // Hide editor elements, show preview container
      const editorBody = document.querySelector('.fm-editor-body');
      if (editorBody) editorBody.classList.add('fm-showing-preview');
      const footer = document.getElementById('fmEditorFooter');
      const toggle = document.getElementById('fmThemeToggle');
      if (footer) footer.style.display = 'none';
      if (toggle) toggle.style.display = 'none';

      // Add tab
      addTab(path);
      _previewTabs[path] = previewType;

      // Load tree positioned at file's parent directory
      await loadFileTree(path);

      // Render preview
      renderPreview(path, previewType);
      return;
    }
    const res = await LP.get(`/filemanager/read?path=${encodeURIComponent(path)}`);
    if (!res?.success) { LP.toast('Cannot read file: ' + res?.message, 'error'); return; }

    // Show split view, hide grid
    document.getElementById('fmFileArea').style.display = 'none';
    document.getElementById('fmSplitView').style.display = 'flex';

    // Add tab
    addTab(path);
    _tabContents[path] = res.data.content;

    // Load tree positioned at file's parent directory
    await loadFileTree(path);

    // Render editor
    renderSplitEditor(path, res.data.content);
  }

  // ── Tab Management ─────────────────────────────────
  function addTab(path) {
    const name = path.split('/').pop();
    _openTabs = _openTabs.filter(t => t.path !== path);
    _openTabs.push({ path, name });
    _activeTab = path;
    renderTabs();
  }

  function getTabIcon(path) {
    const previewType = _previewTabs[path];
    if (previewType === 'image') return 'bi bi-file-image-fill';
    if (previewType === 'audio') return 'bi bi-file-music-fill';
    if (previewType === 'video') return 'bi bi-file-play-fill';
    if (previewType === 'pdf') return 'bi bi-file-pdf-fill';
    return 'bi bi-file-code-fill';
  }

  function renderTabs() {
    const container = document.getElementById('fmSplitTabs');
    if (!container) return;
    container.innerHTML = _openTabs.map(t => `
      <div class="fm-split-tab${t.path === _activeTab ? ' active' : ''}"
           data-lp-on-click="${LP.registerInlineHandler('click', function (_event) { LP.call('FM.switchTab', (LP.encJsArg(t.path)))
    })}">
        <i class="${getTabIcon(t.path)}" style="font-size:11px;"></i>
        ${escHtml(t.name)}
        <span class="fm-split-tab-close" data-lp-on-click="${LP.registerInlineHandler('click', function (event) { event.stopPropagation(); LP.call('FM.closeTab', (LP.encJsArg(t.path)))
    })}">
          <i class="bi bi-x"></i>
        </span>
      </div>
    `).join('');
  }

  async function switchTab(path) {
    // Save current editor content before switching
    if (_cm && _editingPath && !_previewTabs[_editingPath]) {
      _tabContents[_editingPath] = _cm.getValue();
    }

    _activeTab = path;
    renderTabs();

    // Show/hide editor vs preview based on tab type
    const editorBody = document.querySelector('.fm-editor-body');
    const editorFooter = document.getElementById('fmEditorFooter');
    const themeToggle = document.getElementById('fmThemeToggle');

    if (_previewTabs[path]) {
      // Preview tab — hide editor (CodeMirror), show preview container
      if (editorBody) editorBody.classList.add('fm-showing-preview');
      if (editorFooter) editorFooter.style.display = 'none';
      if (themeToggle) themeToggle.style.display = 'none';
      // Load preview if not yet rendered
      renderPreview(path, _previewTabs[path]);
    } else {
      // Editor tab — show editor, hide preview
      if (editorBody) editorBody.classList.remove('fm-showing-preview');
      if (editorFooter) editorFooter.style.display = 'flex';
      if (themeToggle) themeToggle.style.display = '';

      // Fetch content if not cached
      if (!_tabContents[path]) {
        try {
          const res = await LP.get(`/filemanager/read?path=${encodeURIComponent(path)}`);
          if (res?.success) _tabContents[path] = res.data.content;
        } catch (err) {
          LP.toast('Failed to load file: ' + err.message, 'error');
          return;
        }
      }

      renderSplitEditor(path, _tabContents[path] || '');
    }

    highlightTreeItem(path);
  }

  // ── Zoom Controls ─────────────────────────────────
  function zoomIn() {
    const current = _previewZoom.level;
    const next = ZOOM_LEVELS.find(l => l > current) || ZOOM_LEVELS[ZOOM_LEVELS.length - 1];
    _previewZoom.mode = 'custom';
    _previewZoom.level = next;
    applyZoom();
  }

  function zoomOut() {
    const current = _previewZoom.level;
    const prev = [...ZOOM_LEVELS].reverse().find(l => l < current) || ZOOM_LEVELS[0];
    _previewZoom.mode = 'custom';
    _previewZoom.level = prev;
    applyZoom();
  }

  function zoomReset() {
    _previewZoom.mode = 'fit';
    _previewZoom.level = 100;
    applyZoom();
  }

  function zoomFitWidth() {
    _previewZoom.mode = 'width';
    _previewZoom.level = 100;
    applyZoom();
  }

  function zoomFitPage() {
    _previewZoom.mode = 'fit';
    _previewZoom.level = 100;
    applyZoom();
  }

  function applyZoom() {
    const wrapper = document.getElementById('fmZoomWrapper');
    const display = document.getElementById('fmZoomLevel');
    if (!wrapper) return;

    // Remove all mode classes
    wrapper.classList.remove('fm-zoom-mode-fit', 'fm-zoom-mode-width', 'fm-zoom-mode-custom');

    const img = wrapper.querySelector('img');
    if (!img) return;

    // Reset inline styles
    img.style.width = '';
    img.style.height = '';

    if (_previewZoom.mode === 'fit') {
      wrapper.classList.add('fm-zoom-mode-fit');
      if (display) display.textContent = 'Fit';
    } else if (_previewZoom.mode === 'width') {
      wrapper.classList.add('fm-zoom-mode-width');
      const content = document.getElementById('fmPreviewContent');
      if (content && img.naturalWidth > 0) {
        // Account for scrollbar (~16px) and some padding
        const containerWidth = content.clientWidth - 24;
        img.style.width = containerWidth + 'px';
        img.style.height = 'auto';
        if (display) display.textContent = `W: ${Math.round((containerWidth / img.naturalWidth) * 100)}%`;
      } else {
        img.style.width = '100%';
        img.style.height = 'auto';
        if (display) display.textContent = 'Fit W';
      }
    } else {
      // Custom zoom mode
      wrapper.classList.add('fm-zoom-mode-custom');
      const scale = _previewZoom.level / 100;
      if (img.naturalWidth > 0 && img.naturalHeight > 0) {
        img.style.width = Math.round(img.naturalWidth * scale) + 'px';
        img.style.height = Math.round(img.naturalHeight * scale) + 'px';
      } else {
        // Fallback for SVGs or images without natural dimensions yet
        img.style.width = (100 * scale) + '%';
        img.style.height = 'auto';
      }
      if (display) display.textContent = `${_previewZoom.level}%`;
    }
  }

  function updateZoomDisplay(text) {
    const display = document.getElementById('fmZoomLevel');
    if (display) display.textContent = text;
  }

  function initZoomWheel() {
    if (_zoomWheelInited) return;
    const content = document.getElementById('fmPreviewContent');
    if (!content) return;
    _zoomWheelInited = true;
    content.addEventListener('wheel', (e) => {
      if (e.ctrlKey || e.metaKey) {
        e.preventDefault();
        if (e.deltaY < 0) zoomIn();
        else zoomOut();
      }
    }, { passive: false });
  }

  function renderPreview(path, type) {
    closeSearchBar();
    const container = document.getElementById('fmPreviewContent');
    const loading = document.getElementById('fmPreviewLoading');
    const headerPath = document.getElementById('fmEditorPath');
    const unsavedBadge = document.getElementById('fmEditorUnsaved');
    const zoomToolbar = document.getElementById('fmZoomToolbar');

    if (!container) return;

    // Update header
    if (headerPath) headerPath.textContent = path;
    if (unsavedBadge) unsavedBadge.style.display = 'none';

    // Show loading
    if (loading) loading.style.display = '';
    container.innerHTML = '';

    // Show/hide zoom toolbar based on type
    if (zoomToolbar) {
      zoomToolbar.style.display = type === 'image' ? 'flex' : 'none';
    }

    // Reset zoom state for new image
    if (type === 'image') {
      _previewZoom = { level: 100, mode: 'fit' };
    }

    _getDownloadUrl(path).then(url => {
      if (loading) loading.style.display = 'none';

      if (type === 'image') {
        container.innerHTML = `<div class="fm-zoom-wrapper fm-zoom-mode-fit" id="fmZoomWrapper">
          <img src="${url}" alt="${escHtml(path)}" data-lp-on-error="${LP.registerInlineHandler('error', function (_event) { this.closest('.fm-preview-content').innerHTML=`<div class=&quot;fm-preview-error&quot;><i class=&quot;bi bi-exclamation-triangle-fill&quot;></i>Failed to load image: ${escHtml(path)}</div>`
    })}">
        </div>`;
        // Set up zoom controls when image loads
        const img = container.querySelector('img');
        if (img) {
          img.onload = () => {
            updateZoomDisplay('Fit');
            initZoomWheel();
          };
        }
      } else      if (type === 'audio') {
        const fileName = path.split('/').pop() || path;
        const audioType = _getMediaMime(path, 'audio');
        container.innerHTML = `<div class="fm-media-player fm-audio-player">
          <div class="fm-media-info">
            <i class="bi bi-file-music-fill fm-media-icon"></i>
            <span class="fm-media-name">${escHtml(fileName)}</span>
            <span class="fm-media-path">${escHtml(path)}</span>
          </div>
          <audio controls autoplay>
            <source src="${url}" type="${audioType}">
            Your browser does not support the audio element.
          </audio>
        </div>`;
      } else if (type === 'video') {
        const videoType = _getMediaMime(path, 'video');
        container.innerHTML = `<div class="fm-media-player fm-video-player">
          <video controls autoplay>
            <source src="${url}" type="${videoType}">
            Your browser does not support the video element.
          </video>
        </div>`;
      } else if (type === 'pdf') {
        container.innerHTML = `<iframe src="${url}#toolbar=1" sandbox="allow-same-origin"></iframe>`;
      }
    }).catch(err => {
      if (loading) loading.style.display = 'none';
      container.innerHTML = `<div class="fm-preview-error"><i class="bi bi-exclamation-triangle-fill"></i>Failed to load preview: ${escHtml(err?.message || 'Unknown error')}</div>`;
    });
  }

  function closeTab(path) {
    _openTabs = _openTabs.filter(t => t.path !== path);
    delete _tabContents[path];
    delete _previewTabs[path];

    if (_activeTab === path) {
      if (_openTabs.length > 0) {
        switchTab(_openTabs[_openTabs.length - 1].path);
      } else {
        closeSplitView();
        return;
      }
    } else {
      renderTabs();
    }
  }

  // ── File Tree ──────────────────────────────────────
  async function loadFileTree(activeFilePath) {
    const dir = activeFilePath.substring(0, activeFilePath.lastIndexOf('/')) || '/';
    _treeBasePath = dir;

    const titleEl = document.getElementById('fmTreeTitle');
    if (titleEl) titleEl.textContent = dir === '/' ? '/' : dir.split('/').pop();

    const res = await LP.get(`/filemanager/list?path=${encodeURIComponent(dir)}`);
    if (!res?.success) {
      const container = document.getElementById('fmTreeContainer');
      if (container) container.innerHTML = '<div class="fm-tree-empty">Failed to load directory</div>';
      return;
    }

    renderTree(res.data.items, dir, activeFilePath);
  }

  function renderTree(items, basePath, activeFilePath) {
    const container = document.getElementById('fmTreeContainer');
    if (!container) return;

    let html = '';

    // Parent directory entry (..)
    if (basePath !== '/') {
      html += `<div class="fm-tree-item fm-tree-dir" data-path="${escHtml(basePath)}" data-type="parent" data-level="0">
        <span class="fm-tree-toggle"><i class="bi bi-arrow-up-short" style="font-size:12px;"></i></span>
        <span class="fm-tree-icon">📂</span>
        <span class="fm-tree-name" style="color:var(--text-muted);font-style:italic;">..</span>
      </div>`;
    }

    // Sort: dirs first, then alphabetical
    const sorted = [...items].sort((a, b) => {
      if (a.type !== b.type) return a.type === 'dir' ? -1 : 1;
      return a.name.localeCompare(b.name);
    });

    html += sorted.map(item => {
      const isActive = item.path === activeFilePath;
      const icon = item.type === 'dir' ? '📁' : getIcon(item);
      const typeClass = item.type === 'dir' ? 'fm-tree-dir' : '';
      const activeClass = isActive ? 'fm-tree-active' : '';

      if (item.type === 'dir') {
        return `<div class="fm-tree-item ${typeClass} ${activeClass}" data-path="${escHtml(item.path)}" data-type="dir" data-level="0">
          <span class="fm-tree-toggle">▶</span>
          <span class="fm-tree-icon">📁</span>
          <span class="fm-tree-name">${escHtml(item.name)}</span>
        </div>
        <div class="fm-tree-children" data-parent="${escHtml(item.path)}"></div>`;
      } else {
        return `<div class="fm-tree-item ${activeClass}" data-path="${escHtml(item.path)}" data-type="file" data-level="0" draggable="true" data-lp-on-dragstart="${LP.registerInlineHandler('dragstart', function (event) { FMPage.onTreeDragStart(event)
    })}">
          <span class="fm-tree-toggle" style="visibility:hidden;">▶</span>
          <span class="fm-tree-icon">${icon}</span>
          <span class="fm-tree-name">${escHtml(item.name)}</span>
        </div>`;
      }
    }).join('');

    container.innerHTML = html;

    // Event delegation for tree clicks
    container.onclick = (e) => {
      const item = e.target.closest('.fm-tree-item');
      if (!item) return;
      const path = item.dataset.path;
      const type = item.dataset.type;
      if (type === 'dir') {
        toggleTreeDir(item, path);
      } else if (type === 'parent') {
        goTreeUp();
      } else {
        openTreeFile(path);
      }
    };
  }

  async function toggleTreeDir(el, path) {
    const childrenContainer = el.nextElementSibling;
    if (!childrenContainer || !childrenContainer.classList.contains('fm-tree-children')) return;

    const toggle = el.querySelector('.fm-tree-toggle');

    if (childrenContainer.classList.contains('open')) {
      childrenContainer.classList.remove('open');
      if (toggle) {
        toggle.classList.remove('expanded');
        toggle.textContent = '▶';
      }
      return;
    }

    // Loading state
    if (toggle) toggle.innerHTML = '<div class="spinner-border spinner-border-sm" style="width:10px;height:10px;border-width:1.5px;"></div>';

    try {
      const res = await LP.get(`/filemanager/list?path=${encodeURIComponent(path)}`);
      if (!res?.success) {
        if (toggle) {
          toggle.textContent = '▶';
          toggle.classList.remove('expanded');
        }
        return;
      }

      const items = res.data.items;
      const sorted = [...items].sort((a, b) => {
        if (a.type !== b.type) return a.type === 'dir' ? -1 : 1;
        return a.name.localeCompare(b.name);
      });

      const parentLevel = parseInt(el.dataset.level || '0', 10);
      const childLevel = parentLevel + 1;

      let html = '';
      if (sorted.length === 0) {
        html = `<div class="fm-tree-empty-folder">(folder kosong)</div>`;
      } else {
        sorted.forEach(item => {
          const icon = item.type === 'dir' ? '📁' : getIcon(item);
          const isActive = item.path === _activeTab;
          const activeClass = isActive ? 'fm-tree-active' : '';

          if (item.type === 'dir') {
            html += `<div class="fm-tree-item fm-tree-dir ${activeClass}" data-path="${escHtml(item.path)}" data-type="dir" data-level="${childLevel}" draggable="true" data-lp-on-dragstart="${LP.registerInlineHandler('dragstart', function (event) { FMPage.onTreeDragStart(event)
      })}">
              <span class="fm-tree-toggle">▶</span>
              <span class="fm-tree-icon">📁</span>
              <span class="fm-tree-name">${escHtml(item.name)}</span>
            </div>
            <div class="fm-tree-children" data-parent="${escHtml(item.path)}"></div>`;
          } else {
            html += `<div class="fm-tree-item ${activeClass}" data-path="${escHtml(item.path)}" data-type="file" data-level="${childLevel}" draggable="true" data-lp-on-dragstart="${LP.registerInlineHandler('dragstart', function (event) { FMPage.onTreeDragStart(event)
      })}">
              <span class="fm-tree-toggle" style="visibility:hidden;">▶</span>
              <span class="fm-tree-icon">${icon}</span>
              <span class="fm-tree-name">${escHtml(item.name)}</span>
            </div>`;
          }
        });
      }

      childrenContainer.innerHTML = html;
      childrenContainer.classList.add('open');
      if (toggle) {
        toggle.textContent = '▶';
        toggle.classList.add('expanded');
      }
    } catch (err) {
      if (toggle) {
        toggle.textContent = '▶';
        toggle.classList.remove('expanded');
      }
    }
  }

  async function openTreeFile(path) {
    if (path === _editingPath) return;

    // Save current content to cache
    if (_cm && _editingPath) {
      _tabContents[_editingPath] = _cm.getValue();
    }

    // Add tab
    addTab(path);

    // Fetch if not cached
    if (!_tabContents[path]) {
      try {
        const res = await LP.get(`/filemanager/read?path=${encodeURIComponent(path)}`);
        if (!res?.success) { LP.toast('Cannot read file: ' + res?.message, 'error'); return; }
        _tabContents[path] = res.data.content;
      } catch (err) {
        LP.toast('Failed to load file: ' + err.message, 'error');
        return;
      }
    }

    renderSplitEditor(path, _tabContents[path]);
    highlightTreeItem(path);
  }

  async function goTreeUp() {
    if (!_treeBasePath || _treeBasePath === '/') return;
    const parent = _treeBasePath.substring(0, _treeBasePath.lastIndexOf('/')) || '/';
    _treeBasePath = parent;

    const titleEl = document.getElementById('fmTreeTitle');
    if (titleEl) titleEl.textContent = parent === '/' ? '/' : parent.split('/').pop();

    const res = await LP.get(`/filemanager/list?path=${encodeURIComponent(parent)}`);
    if (!res?.success) return;
    renderTree(res.data.items, parent, _activeTab);
  }

  async function refreshTree() {
    if (!_treeBasePath) return;
    const res = await LP.get(`/filemanager/list?path=${encodeURIComponent(_treeBasePath)}`);
    if (!res?.success) return;
    renderTree(res.data.items, _treeBasePath, _activeTab);
  }

  function highlightTreeItem(path) {
    // Use iteration instead of CSS selector to avoid escaping issues with paths containing " or special chars
    document.querySelectorAll('.fm-tree-item.fm-tree-active').forEach(el => {
      el.classList.remove('fm-tree-active');
    });
    document.querySelectorAll('.fm-tree-item').forEach(el => {
      if (el.dataset.path === path) {
        el.classList.add('fm-tree-active');
      }
    });
  }

  // ── Tree Search/Filter ───────────────────────────
  function filterTree(query) {
    const container = document.getElementById('fmTreeContainer');
    const clearBtn = document.getElementById('fmTreeFilterClear');
    if (!container) return;

    const q = query.trim().toLowerCase();

    // Show/hide clear button
    if (clearBtn) clearBtn.style.display = q.length > 0 ? 'flex' : 'none';

    // Toggle filtering class on container
    container.classList.toggle('fm-tree-filtering', q.length > 0);

    if (!q) {
      // Reset: show all items
      container.querySelectorAll('.fm-tree-item').forEach(el => el.classList.remove('fm-tree-hidden'));
      return;
    }

    // Filter items: hide those whose name doesn't match
    container.querySelectorAll('.fm-tree-item').forEach(el => {
      const nameEl = el.querySelector('.fm-tree-name');
      if (!nameEl) return;
      const name = nameEl.textContent.toLowerCase();
      el.classList.toggle('fm-tree-hidden', !name.includes(q));
    });

    // Show parent directories that have visible children
    container.querySelectorAll('.fm-tree-children').forEach(ch => {
      const hasVisible = Array.from(ch.querySelectorAll('.fm-tree-item')).some(item => !item.classList.contains('fm-tree-hidden'));
      // If has visible children, also show the parent dir item
      if (hasVisible) {
        const prevItem = ch.previousElementSibling;
        if (prevItem && prevItem.classList.contains('fm-tree-item')) {
          prevItem.classList.remove('fm-tree-hidden');
        }
      }
    });
  }

  function clearTreeFilter() {
    const input = document.getElementById('fmTreeFilterInput');
    if (input) {
      input.value = '';
      filterTree('');
      input.focus();
    }
  }

  // ── Draggable Split Divider ────────────────────────
  let _splitDividerInitialized = false;

  function initSplitDivider() {
    if (_splitDividerInitialized) return;
    _splitDividerInitialized = true;

    const divider = document.getElementById('fmSplitDivider');
    const treePanel = document.getElementById('fmTreePanel');
    if (!divider || !treePanel) return;

    // Restore saved width
    const savedWidth = localStorage.getItem('lp_fm_tree_width');
    if (savedWidth) {
      const w = parseInt(savedWidth, 10);
      if (w >= 180 && w <= 600) {
        treePanel.style.width = w + 'px';
      }
    }

    let isDragging = false;
    let startX = 0;
    let startWidth = 0;

    function onMouseDown(e) {
      // Only left click
      if (e.button !== 0) return;
      // Disable on small screens
      if (window.innerWidth <= 768) return;

      isDragging = true;
      startX = e.clientX;
      startWidth = treePanel.offsetWidth;

      divider.classList.add('dragging');
      document.body.classList.add('fm-resizing');

      document.addEventListener('mousemove', onMouseMove);
      document.addEventListener('mouseup', onMouseUp);

      // Prevent text selection while dragging
      e.preventDefault();
    }

    function onMouseMove(e) {
      if (!isDragging) return;

      const delta = e.clientX - startX;
      let newWidth = startWidth + delta;

      // Clamp between 180px and 50% of container
      const container = divider.parentElement;
      if (container) {
        const maxWidth = container.offsetWidth * 0.5;
        newWidth = Math.max(180, Math.min(newWidth, maxWidth));
      } else {
        newWidth = Math.max(180, Math.min(newWidth, 600));
      }

      treePanel.style.width = newWidth + 'px';
    }

    function onMouseUp() {
      if (!isDragging) return;
      isDragging = false;

      divider.classList.remove('dragging');
      document.body.classList.remove('fm-resizing');

      // Persist to localStorage
      localStorage.setItem('lp_fm_tree_width', treePanel.offsetWidth);
      if (_cm) _cm.refresh();

      document.removeEventListener('mousemove', onMouseMove);
      document.removeEventListener('mouseup', onMouseUp);
    }

    divider.addEventListener('mousedown', onMouseDown);

    // Cleanup on window resize (switch to mobile layout)
    window.addEventListener('resize', () => {
      if (_cm) _cm.refresh();
      if (window.innerWidth <= 768) {
        treePanel.style.width = ''; // Reset to CSS default
      } else if (!treePanel.style.width) {
        // Restore saved width when going back to desktop
        const saved = localStorage.getItem('lp_fm_tree_width');
        if (saved) treePanel.style.width = saved + 'px';
      }
    });
  }

  // ── Editor: Theme Toggle (syncs with global Light/Dark theme) ──
  function getPanelTheme() {
    const attr = document.documentElement.getAttribute('data-theme');
    if (attr === 'light') return 'light';
    if (attr === 'dark' || attr === 'high-contrast') return 'dark';
    return localStorage.getItem('lp_theme') === 'light' ? 'light' : 'dark';
  }

  let _editorTheme = localStorage.getItem('lp_fm_editor_theme') || getPanelTheme();

  function toggleEditorTheme() {
    _editorTheme = _editorTheme === 'dark' ? 'light' : 'dark';
    localStorage.setItem('lp_fm_editor_theme', _editorTheme);
    applyEditorTheme();
  }

  function applyEditorTheme() {
    const splitContainer = document.getElementById('fmSplitView');
    if (!splitContainer) return;

    if (_editorTheme === 'light') {
      splitContainer.classList.add('fm-editor-light');
    } else {
      splitContainer.classList.remove('fm-editor-light');
    }

    // Update CodeMirror theme ('default' is light, 'material-darker' is dark)
    if (_cm) {
      _cm.setOption('theme', _editorTheme === 'light' ? 'default' : 'material-darker');
      _cm.refresh();
    }

    // Update toggle icon
    const icon = document.getElementById('fmThemeIcon');
    if (icon) {
      icon.className = _editorTheme === 'light' ? 'bi bi-moon-fill' : 'bi bi-sun-fill';
    }

    // Update toggle button title
    const btn = document.getElementById('fmThemeToggle');
    if (btn) {
      btn.title = _editorTheme === 'light' ? 'Switch to Dark Theme' : 'Switch to Light Theme';
    }
  }

  // Keep editor theme in sync when the global navbar theme toggles
  if (typeof MutationObserver !== 'undefined') {
    const _fmThemeObserver = new MutationObserver(() => {
      const next = getPanelTheme();
      if (_editorTheme !== next) {
        _editorTheme = next;
        localStorage.setItem('lp_fm_editor_theme', _editorTheme);
        applyEditorTheme();
      }
    });
    _fmThemeObserver.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ['data-theme'],
    });
  }

  // ── Drag & Drop from Tree to Editor ──────────────
  function onTreeDragStart(e) {
    const item = e.target.closest('.fm-tree-item');
    if (!item) return;
    const path = item.dataset.path;
    const name = item.querySelector('.fm-tree-name')?.textContent || path;
    e.dataTransfer.setData('text/plain', path);
    e.dataTransfer.effectAllowed = 'copy';
    // Set a custom drag image
    const dragImg = document.createElement('div');
    dragImg.textContent = '📄 ' + name;
    dragImg.style.cssText = 'padding:4px 10px;background:#1e293b;color:#e2e8f0;border:1px solid rgba(99,102,241,0.5);border-radius:6px;font-size:12px;font-family:monospace;white-space:nowrap;position:absolute;top:-1000px;left:-1000px;';
    document.body.appendChild(dragImg);
    e.dataTransfer.setDragImage(dragImg, 10, 10);
    // Clean up after drag ends — not on a timeout, to avoid race with setDragImage clone
    document.addEventListener('dragend', () => dragImg.remove(), { once: true });
  }

  let _editorDropInited = false;

  function initEditorDropTarget() {
    if (_editorDropInited) return;
    const editorPanel = document.getElementById('fmEditorPanel');
    if (!editorPanel) return;
    _editorDropInited = true;

    let dragCounter = 0;

    editorPanel.addEventListener('dragenter', (_e) => {
      if (!_cm || _previewTabs[_activeTab]) return; // only in text editor mode
      dragCounter++;
      editorPanel.classList.add('fm-drag-over');
    });

    editorPanel.addEventListener('dragover', (e) => {
      if (!_cm || _previewTabs[_activeTab]) return;
      e.preventDefault();
      e.dataTransfer.dropEffect = 'copy';
    });

    editorPanel.addEventListener('dragleave', (_e) => {
      if (!_cm || _previewTabs[_activeTab]) return;
      dragCounter--;
      if (dragCounter <= 0) {
        dragCounter = 0;
        editorPanel.classList.remove('fm-drag-over');
      }
    });

    editorPanel.addEventListener('drop', (e) => {
      if (!_cm || _previewTabs[_activeTab]) return;
      e.preventDefault();
      dragCounter = 0;
      editorPanel.classList.remove('fm-drag-over');

      const path = e.dataTransfer.getData('text/plain');
      if (!path) return;

      // Insert path at cursor position
      const cursor = _cm.getCursor();
      _cm.replaceRange(path, cursor);
      _cm.focus();
      // Move cursor to end of inserted path
      const newPos = { line: cursor.line, ch: cursor.ch + path.length };
      _cm.setCursor(newPos);
    });
  }

  // ── Editor (CodeMirror) ───────────────────────────
  let _cm = null;
  let _cmInitialized = false;

  /** Map file extensions to CodeMirror modes */
  function getModeByExtension(path) {
    const ext = path.split('.').pop()?.toLowerCase();
    const map = {
      js: 'javascript', jsx: 'javascript', mjs: 'javascript', cjs: 'javascript',
      ts: 'javascript', tsx: 'javascript',
      json: 'application/json',
      html: 'htmlmixed', htm: 'htmlmixed',
      css: 'css', scss: 'text/x-scss', less: 'text/x-less',
      xml: 'xml', svg: 'xml', xhtml: 'xml',
      py: 'python', pyw: 'python',
      php: 'php', phtml: 'php',
      sh: 'shell', bash: 'shell', zsh: 'shell', fish: 'shell',
      sql: 'sql',
      yaml: 'yaml', yml: 'yaml',
      md: 'markdown', markdown: 'markdown',
      java: 'text/x-java', c: 'text/x-csrc', cpp: 'text/x-c++src',
      cs: 'text/x-csharp', go: 'text/x-go', rs: 'text/x-rustsrc',
      rb: 'text/x-ruby', pl: 'text/x-perl',
      swift: 'text/x-swift', kt: 'text/x-kotlin',
      nginx: 'text/x-nginx-conf', conf: 'text', ini: 'text',
      env: 'text', htaccess: 'text', log: 'text', txt: 'text',
    };
    return map[ext] || 'text';
  }

  // ── Find & Replace & Editor Shortcuts ──────────────
  let _searchState = {
    isOpen: false,
    isReplace: false,
    query: '',
    replaceText: '',
    caseSensitive: false,
    wholeWord: false,
    isRegex: false,
    matches: [],
    currentIndex: -1,
    markedSpans: [],
  };

  function clearSearchMarks() {
    if (_searchState.markedSpans && _searchState.markedSpans.length) {
      _searchState.markedSpans.forEach(m => {
        try { m.clear(); } catch (_) {}
      });
    }
    _searchState.markedSpans = [];
  }

  function openSearchBar(showReplace = false) {
    if (!_cm) return;
    const bar = document.getElementById('fmSearchBar');
    const findInput = document.getElementById('fmFindInput');
    const replaceRow = document.getElementById('fmReplaceRow');
    const toggleReplaceIcon = document.getElementById('fmSearchToggleReplaceIcon');
    const toggleBtn = document.getElementById('fmSearchToggleReplace');
    if (!bar || !findInput) return;

    _searchState.isOpen = true;
    _searchState.isReplace = (showReplace === true || showReplace === 'true');
    bar.style.display = 'flex';

    if (replaceRow) {
      replaceRow.style.display = showReplace ? 'flex' : 'none';
    }
    if (toggleBtn) {
      toggleBtn.classList.toggle('expanded', showReplace);
    }
    if (toggleReplaceIcon) {
      toggleReplaceIcon.className = showReplace ? 'bi bi-chevron-down' : 'bi bi-chevron-right';
    }

    // Auto-fill selected text from editor if any
    const selection = _cm.getSelection();
    if (selection && !selection.includes('\n') && selection.length < 100) {
      findInput.value = selection;
      _searchState.query = selection;
    }

    setTimeout(() => {
      if (showReplace && findInput.value) {
        const replaceInput = document.getElementById('fmReplaceInput');
        if (replaceInput) {
          replaceInput.focus();
          replaceInput.select();
        }
      } else {
        findInput.focus();
        findInput.select();
      }
      runSearch();
    }, 50);
  }

  function closeSearchBar() {
    const bar = document.getElementById('fmSearchBar');
    if (bar) bar.style.display = 'none';
    _searchState.isOpen = false;
    clearSearchMarks();
    if (_cm) _cm.focus();
  }

  function toggleReplaceMode() {
    openSearchBar(!_searchState.isReplace);
  }

  function toggleSearchOption(opt) {
    if (opt === 'case') _searchState.caseSensitive = !_searchState.caseSensitive;
    if (opt === 'word') _searchState.wholeWord = !_searchState.wholeWord;
    if (opt === 'regex') _searchState.isRegex = !_searchState.isRegex;

    document.getElementById('fmOptCase')?.classList.toggle('active', _searchState.caseSensitive);
    document.getElementById('fmOptWord')?.classList.toggle('active', _searchState.wholeWord);
    document.getElementById('fmOptRegex')?.classList.toggle('active', _searchState.isRegex);

    runSearch();
  }

  function runSearch() {
    if (!_cm) return;
    const findInput = document.getElementById('fmFindInput');
    const countEl = document.getElementById('fmSearchCount');
    const query = findInput ? findInput.value : '';
    _searchState.query = query;

    clearSearchMarks();
    _searchState.matches = [];
    _searchState.currentIndex = -1;

    if (!query) {
      if (countEl) {
        countEl.textContent = 'No results';
        countEl.className = 'fm-search-count';
      }
      return;
    }

    let regex = null;
    try {
      if (_searchState.isRegex) {
        regex = new RegExp(query, _searchState.caseSensitive ? 'g' : 'gi');
      } else if (_searchState.wholeWord) {
        const escaped = query.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        regex = new RegExp('\\b' + escaped + '\\b', _searchState.caseSensitive ? 'g' : 'gi');
      }
    } catch (_) {
      if (countEl) {
        countEl.textContent = 'Invalid regex';
        countEl.className = 'fm-search-count no-matches';
      }
      return;
    }

    const matches = [];
    const lineCount = _cm.lineCount();
    const cursor = _cm.getCursor();

    for (let i = 0; i < lineCount; i++) {
      const lineText = _cm.getLine(i);
      if (!lineText) continue;

      if (regex) {
        regex.lastIndex = 0;
        let match;
        while ((match = regex.exec(lineText)) !== null) {
          matches.push({
            from: { line: i, ch: match.index },
            to: { line: i, ch: match.index + match[0].length }
          });
          if (!match[0].length) break;
        }
      } else {
        const target = _searchState.caseSensitive ? lineText : lineText.toLowerCase();
        const q = _searchState.caseSensitive ? query : query.toLowerCase();
        let start = 0;
        let idx;
        while ((idx = target.indexOf(q, start)) !== -1) {
          matches.push({
            from: { line: i, ch: idx },
            to: { line: i, ch: idx + query.length }
          });
          start = idx + (query.length || 1);
        }
      }
    }

    _searchState.matches = matches;

    // Mark all matches in CodeMirror
    matches.forEach((m) => {
      const mark = _cm.markText(m.from, m.to, { className: 'cm-searching' });
      _searchState.markedSpans.push(mark);
    });

    if (matches.length === 0) {
      if (countEl) {
        countEl.textContent = 'No results';
        countEl.className = 'fm-search-count no-matches';
      }
      return;
    }

    // Find closest match after current cursor position
    let targetIndex = matches.findIndex(m => m.from.line > cursor.line || (m.from.line === cursor.line && m.from.ch >= cursor.ch));
    if (targetIndex === -1) targetIndex = 0;

    jumpToMatch(targetIndex);
  }

  function jumpToMatch(index) {
    const matches = _searchState.matches;
    if (!matches || !matches.length) return;

    if (index < 0) index = matches.length - 1;
    if (index >= matches.length) index = 0;
    _searchState.currentIndex = index;

    const m = matches[index];

    // Highlight current match uniquely
    clearSearchMarks();
    matches.forEach((matchItem, idx) => {
      const isCurrent = idx === index;
      const mark = _cm.markText(matchItem.from, matchItem.to, {
        className: isCurrent ? 'cm-searching-current' : 'cm-searching'
      });
      _searchState.markedSpans.push(mark);
    });

    _cm.setSelection(m.from, m.to);
    _cm.scrollIntoView(m, 80);

    const countEl = document.getElementById('fmSearchCount');
    if (countEl) {
      countEl.textContent = `${index + 1} of ${matches.length}`;
      countEl.className = 'fm-search-count has-matches';
    }
  }

  function findNext() {
    if (!_searchState.matches.length) {
      runSearch();
      return;
    }
    jumpToMatch(_searchState.currentIndex + 1);
  }

  function findPrev() {
    if (!_searchState.matches.length) {
      runSearch();
      return;
    }
    jumpToMatch(_searchState.currentIndex - 1);
  }

  function replaceCurrent() {
    if (!_cm || _searchState.currentIndex === -1 || !_searchState.matches.length) return;
    const replaceInput = document.getElementById('fmReplaceInput');
    const replacement = replaceInput ? replaceInput.value : '';
    const m = _searchState.matches[_searchState.currentIndex];

    _cm.replaceRange(replacement, m.from, m.to);
    runSearch();
  }

  function replaceAll() {
    if (!_cm || !_searchState.matches.length) return;
    const replaceInput = document.getElementById('fmReplaceInput');
    const replacement = replaceInput ? replaceInput.value : '';
    const matches = _searchState.matches;
    const count = matches.length;

    _cm.operation(() => {
      // Replace in reverse order so line/ch don't shift
      for (let i = matches.length - 1; i >= 0; i--) {
        const m = matches[i];
        _cm.replaceRange(replacement, m.from, m.to);
      }
    });

    LP.toast(`Replaced ${count} occurrences`, 'success');
    runSearch();
  }

  function jumpToLinePrompt() {
    if (!_cm) return;
    const lineCount = _cm.lineCount();
    const current = _cm.getCursor().line + 1;
    const target = window.prompt(`Jump to line (1 - ${lineCount}):`, current);
    if (!target) return;
    const lineNum = parseInt(target, 10);
    if (!isNaN(lineNum) && lineNum >= 1 && lineNum <= lineCount) {
      _cm.setCursor({ line: lineNum - 1, ch: 0 });
      _cm.scrollIntoView({ line: lineNum - 1, ch: 0 }, 100);
      _cm.focus();
    } else {
      LP.toast(`Line must be between 1 and ${lineCount}`, 'warning');
    }
  }

  function initSearchEvents() {
    const findInput = document.getElementById('fmFindInput');
    const replaceInput = document.getElementById('fmReplaceInput');

    if (findInput) {
      findInput.addEventListener('input', () => runSearch());
      findInput.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          e.preventDefault();
          if (e.shiftKey) findPrev();
          else findNext();
        } else if (e.key === 'Escape') {
          e.preventDefault();
          closeSearchBar();
        } else if (e.altKey && (e.key === 'c' || e.key === 'C')) {
          e.preventDefault();
          toggleSearchOption('case');
        } else if (e.altKey && (e.key === 'w' || e.key === 'W')) {
          e.preventDefault();
          toggleSearchOption('word');
        } else if (e.altKey && (e.key === 'r' || e.key === 'R')) {
          e.preventDefault();
          toggleSearchOption('regex');
        }
      });
    }

    if (replaceInput) {
      replaceInput.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          e.preventDefault();
          if (e.ctrlKey || e.altKey) replaceAll();
          else replaceCurrent();
        } else if (e.key === 'Escape') {
          e.preventDefault();
          closeSearchBar();
        }
      });
    }

    // Global keyboard shortcuts for editor
    window.addEventListener('keydown', (e) => {
      const splitView = document.getElementById('fmSplitView');
      if (!splitView || splitView.style.display === 'none') return;
      if (_previewTabs[_activeTab]) return;

      const activeModal = document.querySelector('.modal.show');
      if (activeModal) return;

      const isMac = navigator.platform.toUpperCase().indexOf('MAC') >= 0;
      const cmdOrCtrl = isMac ? e.metaKey : e.ctrlKey;

      if (cmdOrCtrl && (e.key === 'f' || e.key === 'F')) {
        e.preventDefault();
        openSearchBar(false);
      } else if (cmdOrCtrl && (e.key === 'h' || e.key === 'H')) {
        e.preventDefault();
        openSearchBar(true);
      } else if ((cmdOrCtrl && (e.key === 'g' || e.key === 'G')) || (e.altKey && (e.key === 'g' || e.key === 'G'))) {
        e.preventDefault();
        jumpToLinePrompt();
      } else if (e.key === 'F3') {
        e.preventDefault();
        if (e.shiftKey) findPrev();
        else findNext();
      } else if (e.key === 'Escape') {
        if (_searchState.isOpen) {
          e.preventDefault();
          closeSearchBar();
        }
      }
    });
  }

  function initCodeMirror() {
    if (_cmInitialized) return;
    const textarea = document.getElementById('fmEditorTextarea');
    if (!textarea || typeof CodeMirror === 'undefined') return;
    _cmInitialized = true;

    _cm = CodeMirror.fromTextArea(textarea, {
      lineNumbers: true,
      indentUnit: 2,
      tabSize: 2,
      indentWithTabs: false,
      lineWrapping: false,
      theme: _editorTheme === 'light' ? 'default' : 'material-darker',
      styleActiveLine: true,
      matchBrackets: true,
      autoCloseBrackets: true,
      extraKeys: {
        'Ctrl-S': () => saveSplitEditor(),
        'Cmd-S': () => saveSplitEditor(),
        'Ctrl-F': () => openSearchBar(false),
        'Cmd-F': () => openSearchBar(false),
        'Ctrl-H': () => openSearchBar(true),
        'Cmd-H': () => openSearchBar(true),
        'Ctrl-G': () => jumpToLinePrompt(),
        'Cmd-G': () => jumpToLinePrompt(),
        'Alt-G': () => jumpToLinePrompt(),
        'F3': () => findNext(),
        'Shift-F3': () => findPrev(),
        'Esc': () => closeSearchBar(),
        Tab: (cm) => {
          // Custom 2-space tab
          cm.replaceSelection('  ');
        },
      },
      // Default to plain text until a file is opened
      mode: 'text',
    });

    // Track unsaved changes
    _cm.on('change', () => {
      const badge = document.getElementById('fmEditorUnsaved');
      if (badge) badge.style.display = 'inline';
      updateCodeMirrorStats();
    });

    // Cursor position tracking (attached once here, not per renderSplitEditor)
    _cm.on('cursorActivity', updateCodeMirrorStats);

    // Init drop target for tree-to-editor drag & drop
    initEditorDropTarget();

    // Apply current light/dark theme immediately on init
    applyEditorTheme();

    // Initial stats
    updateCodeMirrorStats();
  }

  function updateCodeMirrorStats() {
    if (!_cm) return;
    const stats = document.getElementById('fmEditorStats');
    if (!stats) return;
    const value = _cm.getValue();
    const lineCount = value.split('\n').length;
    const ch = value.length;
    const cursor = _cm.getCursor();
    stats.textContent = `Ln ${cursor.line + 1}, Col ${cursor.ch + 1} | ${lineCount} lines | ${ch} chars`;
  }

  function renderSplitEditor(path, content) {
    _editingPath = path;

    // Update header
    const headerPath = document.getElementById('fmEditorPath');
    const unsavedBadge = document.getElementById('fmEditorUnsaved');
    if (headerPath) headerPath.textContent = path;
    if (_cm) {
      // Suppress the unsaved badge during programmatic setValue
      _cm.setValue(content);
      _cm.clearHistory();

      // Hide badge AFTER setValue (which fires 'change' event)
      if (unsavedBadge) unsavedBadge.style.display = 'none';

      // Set mode based on file extension
      const mode = getModeByExtension(path);
      _cm.setOption('mode', mode);

      // Refresh to ensure proper sizing
      setTimeout(() => _cm.refresh(), 50);

      updateCodeMirrorStats();

      if (_searchState.isOpen) {
        runSearch();
      } else {
        clearSearchMarks();
      }
    }

    // Highlight in tree
    highlightTreeItem(path);
    renderTabs();
  }

  async function saveSplitEditor() {
    if (!_cm || !_editingPath) return;

    const content = _cm.getValue();
    try {
      const res = await LP.post('/filemanager/write', { path: _editingPath, content });
      if (res?.success) {
        LP.toast('File saved successfully', 'success');
        const badge = document.getElementById('fmEditorUnsaved');
        if (badge) badge.style.display = 'none';
        _tabContents[_editingPath] = content;
      } else {
        LP.toast('Failed to save: ' + res?.message, 'error');
      }
    } catch (err) {
      LP.toast('Failed to save: ' + err.message, 'error');
    }
  }

  function closeSplitView() {
    closeSearchBar();
    document.getElementById('fmSplitView').style.display = 'none';
    document.getElementById('fmFileArea').style.display = 'block';
    _editingPath = null;
    _openTabs = [];
    _activeTab = null;
    _tabContents = {};
    _previewTabs = {};
    _previewZoom = { level: 100, mode: 'fit' };
    // Reset CodeMirror
    if (_cm) {
      _cm.setValue('');
      _cm.clearHistory();
    }
    // Reset preview
    const editorBody = document.querySelector('.fm-editor-body');
    if (editorBody) editorBody.classList.remove('fm-showing-preview');
    const editorFooter = document.getElementById('fmEditorFooter');
    if (editorFooter) editorFooter.style.display = 'flex';
    const themeToggle = document.getElementById('fmThemeToggle');
    if (themeToggle) themeToggle.style.display = '';
    refresh();
  }

  // Override openFileEditor to use split view
  async function openFileEditor(path) {
    await openSplitView(path);
  }

  // Backward compat alias — the old modal-based editor is removed,
  // but this stays in the public API in case plugins reference it.
  async function _saveFile(_path, _modalId, _keepOpen) {
    if (_editingPath) {
      await saveSplitEditor();
    } else {
      LP.toast('No file is currently open in the editor', 'error');
    }
  }

  async function renameSelected() {
    if (!selectedItem) return;
    const newName = await LP.prompt('New name:', selectedItem.name, 'Rename Item');
    if (!newName || newName === selectedItem.name) return;

    const res = await LP.post('/filemanager/rename', { path: selectedItem.path, newName });
    if (res?.success) {
      LP.toast('Renamed successfully', 'success');
      refresh();
    } else {
      LP.toast(res?.message || 'Rename failed', 'error');
    }
  }

  async function deleteSelected() {
    if (!selectedItem) return;
    const confirmed = await LP.confirm(
      `Move <strong>${escHtml(selectedItem.name)}</strong> to Recycle Bin?<br><small class="text-muted">You can restore it later from Trash.</small>`,
      'Move to Recycle Bin'
    );
    if (!confirmed) return;

    try {
      const delRes = await LP.del(`/filemanager/delete?path=${encodeURIComponent(selectedItem.path)}`);
      if (delRes?.success) {
        LP.toast(delRes.message || 'Moved to Recycle Bin', 'success');
        loadTrashCount();
        refresh();
      } else {
        LP.toast(delRes?.message || 'Delete failed', 'error');
      }
    } catch {
      LP.toast('Error deleting file', 'error');
    }
  }

  function openSelected() {
    if (selectedItem) openItem(selectedItem.el);
  }

  // ── Extract Archive Actions ───────────────────────
  let _extractTargetPaths = [];

  function showExtractModal(pathOrPaths) {
    const paths = Array.isArray(pathOrPaths) ? pathOrPaths : [pathOrPaths];
    if (!paths.length) return;

    _extractTargetPaths = paths;
    const firstPath = paths[0];
    const parentDir = firstPath.substring(0, firstPath.lastIndexOf('/')) || '/';

    const nameEl = document.getElementById('extractArchiveName');
    if (nameEl) {
      nameEl.textContent = paths.length === 1 ? firstPath.split('/').pop() : `${paths.length} archive files`;
    }

    const destInput = document.getElementById('extractDestPath');
    if (destInput) {
      destInput.value = parentDir;
    }

    const modalEl = document.getElementById('extractModal');
    if (modalEl) {
      const modal = bootstrap.Modal.getOrCreateInstance(modalEl);
      modal.show();
    }
  }

  function extractSelected() {
    if (!selectedItem || selectedItem.type === 'dir' || !isArchive(selectedItem.name)) return;
    showExtractModal(selectedItem.path);
  }

  async function confirmExtract() {
    if (!_extractTargetPaths.length) return;

    const destInput = document.getElementById('extractDestPath');
    const destination = destInput ? destInput.value.trim() || currentPath : currentPath;

    const btn = document.getElementById('btnStartExtract');
    if (btn) {
      btn.disabled = true;
      btn.innerHTML = '<span class="spinner-border spinner-border-sm me-1"></span> Extracting...';
    }

    LP.toast(`Extracting ${_extractTargetPaths.length} archive(s)...`, 'info', null, 2500);

    let successCount = 0;
    try {
      for (const p of _extractTargetPaths) {
        const res = await LP.post('/filemanager/unzip', { path: p, destination });
        if (res?.success) {
          if (res.data?.processId) LP.ProcessModal.open(res.data.processId, { title: 'Extracting Archive', onComplete: () => refresh() });
          successCount++;
        } else {
          LP.toast(res?.message || `Failed to extract ${p.split('/').pop()}`, 'error');
        }
      }

      if (successCount > 0) {
        LP.toast(`Extracted ${successCount} archive(s) successfully`, 'success');
        const modalEl = document.getElementById('extractModal');
        if (modalEl) {
          bootstrap.Modal.getInstance(modalEl)?.hide();
        }
        refresh();
      }
    } catch (e) {
      LP.toast('Extraction failed: ' + e.message, 'error');
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.innerHTML = '<i class="bi bi-box-arrow-up-right me-1"></i> Extract';
      }
    }
  }

  async function bulkExtract() {
    const paths = getSelectedPaths().filter(p => isArchive(p));
    if (paths.length === 0) {
      LP.toast('No archive files selected to extract', 'warning');
      return;
    }
    showExtractModal(paths);
  }

  async function pasteItem() {
    if (!_clipboard) return;
    const dest = currentPath;
    const srcName = _clipboard.path.split('/').pop();
    const destPath = (dest === '/' ? '' : dest) + '/' + srcName;
    
    if (_clipboard.action === 'move') {
      const res = await LP.post('/filemanager/move', { source: _clipboard.path, destination: destPath });
      if (res?.success) {
        LP.toast(`Moved to ${destPath}`, 'success');
        _clipboard = null;
        refresh();
      } else {
        LP.toast(res?.message || 'Move failed', 'error');
      }
    } else {
      const res = await LP.post('/filemanager/copy', { source: _clipboard.path, destination: destPath });
      if (res?.success) {
        LP.toast(`Copied to ${destPath}`, 'success');
        refresh();
      } else {
        LP.toast(res?.message || 'Copy failed', 'error');
      }
    }
  }

  function copySelected() {
    if (!selectedItem) return;
    _clipboard = { ...selectedItem, action: 'copy' };
    LP.toast(`${selectedItem.name} copied to clipboard`, 'info');
  }

  function moveSelected() {
    if (!selectedItem) return;
    _clipboard = { ...selectedItem, action: 'move' };
    LP.toast(`${selectedItem.name} cut to clipboard`, 'info');
  }

  async function createFile() {
    const name = await LP.prompt('Enter new file name (e.g. index.html, script.js, .env):', 'text', 'Create New File');
    if (!name || !name.trim()) return;
    const fileName = name.trim();
    const filePath = (currentPath === '/' ? '' : currentPath) + '/' + fileName;

    const res = await LP.post('/filemanager/write', { path: filePath, content: '' });
    if (res?.success) {
      LP.toast(`File "${fileName}" created successfully`, 'success');
      refresh();
      // Auto open text editor for newly created file
      openItem({ path: filePath, type: 'file', name: fileName });
    } else {
      LP.toast(res?.message || 'Failed to create file', 'error');
    }
  }

  async function createFolder() {
    const name = await LP.prompt('Enter new folder name:', 'text', 'Create New Folder');
    if (!name || !name.trim()) return;
    const folderName = name.trim();
    const folderPath = (currentPath === '/' ? '' : currentPath) + '/' + folderName;
    const res = await LP.post('/filemanager/mkdir', { path: folderPath });
    if (res?.success) { LP.toast(`Folder "${folderName}" created`, 'success'); refresh(); }
    else LP.toast(res?.message || 'Failed to create folder', 'error');
  }

  async function mkdir() {
    return createFolder();
  }

  function openTerminal() {
    let target = currentPath || '/';
    if (selectedItem && selectedItem.path) {
      target = selectedItem.type === 'dir' ? selectedItem.path : (currentPath || '/');
    }
    window.location.href = `/terminal?path=${encodeURIComponent(target)}`;
  }

  // ── Upload & Drag-and-Drop Folder Upload ───────────
  function _getUploadRelPath(file) {
    return file?._relativePath || file?.webkitRelativePath || file?.name || '';
  }

  async function _readEntryRecursive(entry, prefix = '') {
    if (!entry) return [];
    if (entry.isFile) {
      return await new Promise((resolve) => {
        entry.file(
          (file) => {
            const rel = prefix ? `${prefix}/${file.name}` : file.name;
            try {
              file._relativePath = rel;
            } catch {}
            resolve([file]);
          },
          () => resolve([])
        );
      });
    }
    if (entry.isDirectory) {
      const reader = entry.createReader();
      const collected = [];
      const nextPrefix = prefix ? `${prefix}/${entry.name}` : entry.name;
      while (true) {
        const batch = await new Promise((resolve) => {
          reader.readEntries(resolve, () => resolve([]));
        });
        if (!batch || !batch.length) break;
        for (const child of batch) {
          const childFiles = await _readEntryRecursive(child, nextPrefix);
          collected.push(...childFiles);
        }
      }
      return collected;
    }
    return [];
  }

  async function collectDataTransferFiles(dataTransfer) {
    if (!dataTransfer) return [];
    const items = dataTransfer.items ? Array.from(dataTransfer.items) : [];
    const entries = items
      .filter((it) => it.kind === 'file' && typeof it.webkitGetAsEntry === 'function')
      .map((it) => it.webkitGetAsEntry())
      .filter(Boolean);
    if (entries.length > 0) {
      const results = [];
      for (const entry of entries) {
        const sub = await _readEntryRecursive(entry, '');
        results.push(...sub);
      }
      return results;
    }
    return dataTransfer.files ? Array.from(dataTransfer.files) : [];
  }

  async function upload(files) {
    if (!files?.length) return;
    const list = Array.from(files);
    const formData = new FormData();
    for (const file of list) {
      const rel = _getUploadRelPath(file);
      formData.append('relpath', rel);
      formData.append('files', file, file.name);
    }

    LP.toast(`Uploading ${list.length} file(s)...`, 'info', null, 2500);

    const res = await fetch(`/api/filemanager/upload?path=${encodeURIComponent(currentPath || '/')}`, {
      method: 'POST',
      headers: { 'Authorization': `Bearer ${LP.state.accessToken}` },
      credentials: 'include',
      body: formData,
    }).then(r => r.json());

    if (res?.success) {
      LP.toast(`Uploaded ${res.data?.count ?? list.length} file(s)`, 'success');
      refresh();
    } else {
      LP.toast(res?.message || 'Upload failed', 'error');
    }
  }

  let selectedUploadFiles = [];

  function showUploadModal() {
    selectedUploadFiles = [];
    document.getElementById('modalUploadFilesList').innerHTML = '';
    document.getElementById('btnStartUpload').disabled = true;
    const fileInput = document.getElementById('modalFileInput');
    const folderInput = document.getElementById('modalFolderInput');
    if (fileInput) fileInput.value = '';
    if (folderInput) folderInput.value = '';

    const modalEl = document.getElementById('uploadModal');
    const uModal = bootstrap.Modal.getOrCreateInstance(modalEl);
    uModal.show();

    // Hook drag-drop events once for the modal zone
    const zone = document.getElementById('modalDragZone');
    if (zone && !zone.dataset.bound) {
      zone.dataset.bound = '1';
      zone.addEventListener('dragover', (e) => {
        e.preventDefault();
        zone.style.borderColor = 'var(--accent-primary)';
        zone.style.background = 'rgba(59,130,246,0.1)';
      });
      zone.addEventListener('dragleave', () => {
        zone.style.borderColor = 'rgba(255,255,255,0.25)';
        zone.style.background = 'rgba(0,0,0,0.3)';
      });
      zone.addEventListener('drop', async (e) => {
        e.preventDefault();
        e.stopPropagation();
        zone.style.borderColor = 'rgba(255,255,255,0.25)';
        zone.style.background = 'rgba(0,0,0,0.3)';
        const dropped = await collectDataTransferFiles(e.dataTransfer);
        if (dropped.length) {
          handleSelectedUploads(dropped);
        }
      });
    }
  }

  function handleSelectedUploads(files) {
    if (!files || files.length === 0) return;
    for (const f of files) {
      const rel = _getUploadRelPath(f);
      // Avoid duplication by relative path + size
      if (!selectedUploadFiles.some(existing => _getUploadRelPath(existing) === rel && existing.size === f.size)) {
        selectedUploadFiles.push(f);
      }
    }
    renderSelectedUploadsQueue();
  }

  function renderSelectedUploadsQueue() {
    const list = document.getElementById('modalUploadFilesList');
    const btn = document.getElementById('btnStartUpload');
    if (!list) return;

    if (selectedUploadFiles.length === 0) {
      list.innerHTML = '';
      if (btn) btn.disabled = true;
      return;
    }

    if (btn) btn.disabled = false;

    list.innerHTML = selectedUploadFiles.map((f, index) => {
      const display = _getUploadRelPath(f);
      return `
      <div style="background: rgba(255,255,255,0.03); border: 1px solid var(--glass-border); border-radius: 8px; padding: 8px 12px; display: flex; justify-content: space-between; align-items: center;">
        <div style="display:flex; flex-direction:column; overflow:hidden; max-width: 80%;">
          <span class="text-white text-truncate font-mono" style="font-size: 12px; font-weight: 500;" title="${escHtml(display)}">${escHtml(display)}</span>
          <span style="font-size: 10px; color: var(--text-muted);">${LP.formatBytes(f.size)}</span>
        </div>
        <button type="button" class="btn-lp btn-lp-ghost btn-lp-sm" data-lp-on-click="${LP.registerInlineHandler('click', function (_event) { LP.call('FMPage.removeSelectedUpload', (LP.encJsArg(index)))
    })}" style="width:28px; height:28px; padding:0; display:flex; align-items:center; justify-content:center; border-radius: 6px; color:#ef4444;" title="Remove">
          <i class="bi bi-trash"></i>
        </button>
      </div>`;
    }).join('');
  }

  function removeSelectedUpload(index) {
    selectedUploadFiles.splice(index, 1);
    renderSelectedUploadsQueue();
  }

  async function startSelectedUploads() {
    if (selectedUploadFiles.length === 0) return;
    const btn = document.getElementById('btnStartUpload');
    if (btn) {
      btn.disabled = true;
      btn.innerHTML = '<span class="spinner-border spinner-border-sm me-2"></span> Uploading...';
    }

    try {
      await upload(selectedUploadFiles);
      selectedUploadFiles = [];
      renderSelectedUploadsQueue();
      bootstrap.Modal.getInstance(document.getElementById('uploadModal'))?.hide();
    } catch (e) {
      LP.toast('Upload failed: ' + e.message, 'error');
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.innerHTML = '<i class="bi bi-upload me-1"></i> Start Upload';
      }
    }
  }

  async function downloadSelected() {
    if (!selectedItem) return;
    const url = await _getDownloadUrl(selectedItem.path);
    window.open(url, '_blank');
  }

  async function zipSelected() {
    if (!selectedItem) return;
    const output = currentPath + '/' + selectedItem.name + '.zip';
    const res = await LP.post('/filemanager/zip', { path: selectedItem.path, output });
    if (res?.success) {
      if (res.data?.processId) LP.ProcessModal.open(res.data.processId, { title: 'Compressing Files', onComplete: () => refresh() });
      LP.toast('Zipped: ' + output, 'success');
      refresh();
    }
    else LP.toast(res?.message || 'Zip failed', 'error');
  }

  function toggleView() {
    viewMode = viewMode === 'grid' ? 'list' : 'grid';
    localStorage.setItem('lp_fm_view', viewMode);
    const btn = document.getElementById('toggleViewBtn');
    if (btn) btn.innerHTML = viewMode === 'grid' ? '<i class="bi bi-grid"></i>' : '<i class="bi bi-list-ul"></i>';
    refresh();
  }

  function refresh() {
    navigate(currentPath);
    const splitView = document.getElementById('fmSplitView');
    if (splitView && splitView.style.display !== 'none') {
      refreshTree();
    }
  }

  function goUp() {
    const parts = currentPath.split('/').filter(Boolean);
    if (!parts.length) return;
    parts.pop();
    navigate('/' + parts.join('/') || '/');
  }

  // ── Drag & Drop ───────────────────────────────────
  function initDragDrop() {
    const overlay = document.getElementById('dropOverlay');
    const container = document.querySelector('.lp-card-body'); // use parent container for drag

    if (!container) return; // guard: filemanager not on page

    container.addEventListener('dragover', (e) => {
      e.preventDefault();
      if (overlay) overlay.classList.add('visible');
    });
    container.addEventListener('dragleave', () => {
      if (overlay) overlay.classList.remove('visible');
    });
    container.addEventListener('drop', async (e) => {
      e.preventDefault();
      e.stopPropagation();
      if (overlay) overlay.classList.remove('visible');
      const dropped = await collectDataTransferFiles(e.dataTransfer);
      if (dropped.length) {
        upload(dropped);
      }
    });
  }

  // ── Media MIME Type Helper ───────────────────────
  function _getMediaMime(path, type) {
    const ext = path.split('.').pop()?.toLowerCase();
    if (type === 'audio') {
      const map = {
        mp3: 'audio/mpeg', wav: 'audio/wav', ogg: 'audio/ogg',
        aac: 'audio/aac', flac: 'audio/flac', m4a: 'audio/mp4',
      };
      return map[ext] || 'audio/mpeg';
    }
    if (type === 'video') {
      const map = {
        mp4: 'video/mp4', avi: 'video/x-msvideo', mkv: 'video/x-matroska',
        mov: 'video/quicktime', webm: 'video/webm', wmv: 'video/x-ms-wmv',
        flv: 'video/x-flv',
      };
      return map[ext] || 'video/mp4';
    }
    return '';
  }

  // ── Download Token Cache ─────────────────────────
  let _downloadTokenCache = {};

  async function _getDownloadUrl(path) {
    // Check cache first (tokens are valid for 60s)
    if (_downloadTokenCache[path] && _downloadTokenCache[path].expires > Date.now()) {
      return _downloadTokenCache[path].url;
    }
    try {
      const res = await LP.post('/filemanager/generate-download-token', { path });
      if (res?.success && res.data?.url) {
        _downloadTokenCache[path] = {
          url: res.data.url,
          expires: Date.now() + 55000, // slightly under 60s to be safe
        };
        return res.data.url;
      }
    } catch {}
    LP.toast('Could not generate a secure download link', 'error');
    return null;
  }

  function escHtml(str) {
    return String(str).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }

  // ── Public ────────────────────────────────────────
  // Drag and Drop global overlay
  function initDragAndDrop() {
    const overlay = document.getElementById('dropOverlay');
    if (!overlay) return;

    let dragCounter = 0;

    document.addEventListener('dragenter', (e) => {
      e.preventDefault();
      dragCounter++;
      if (dragCounter === 1) {
        overlay.classList.add('visible');
      }
    });

    document.addEventListener('dragleave', (e) => {
      e.preventDefault();
      dragCounter--;
      if (dragCounter === 0) {
        overlay.classList.remove('visible');
      }
    });

    document.addEventListener('dragover', (e) => {
      e.preventDefault();
    });

    document.addEventListener('drop', async (e) => {
      e.preventDefault();
      dragCounter = 0;
      overlay.classList.remove('visible');
      if (e.target && typeof e.target.closest === 'function' && e.target.closest('#modalDragZone')) {
        return;
      }

      const dropped = await collectDataTransferFiles(e.dataTransfer);
      if (dropped.length > 0) {
        const modalEl = document.getElementById('uploadModal');
        if (modalEl) {
          bootstrap.Modal.getOrCreateInstance(modalEl).show();
          setTimeout(() => {
            handleSelectedUploads(dropped);
          }, 200);
        }
      }
    });
  }

  // ── Paket 1: Recycle Bin / Trash ───────────────────
  async function loadTrashCount() {
    try {
      const res = await LP.get('/filemanager/trash');
      const count = res?.data?.count ?? (Array.isArray(res?.data?.items) ? res.data.items.length : 0);
      const badge = document.getElementById('fmTrashCount');
      if (badge) {
        badge.textContent = String(count);
        badge.style.display = count > 0 ? 'inline-block' : 'none';
      }
      return Array.isArray(res?.data?.items) ? res.data.items : [];
    } catch {
      return [];
    }
  }

  async function renderTrashList() {
    const listEl = document.getElementById('fmTrashList');
    if (!listEl) return;
    listEl.innerHTML = '<div class="text-center text-muted py-4">Loading Recycle Bin...</div>';
    const items = await loadTrashCount();
    if (!items.length) {
      listEl.innerHTML = '<div class="text-center text-muted py-5"><i class="bi bi-trash3 fs-2 d-block mb-2 opacity-50"></i>Recycle Bin is empty.</div>';
      return;
    }
    listEl.innerHTML = `
      <div class="table-responsive">
        <table class="table table-dark table-hover align-middle mb-0" style="font-size:12.5px;background:transparent;">
          <thead>
            <tr class="text-muted" style="font-size:11px;">
              <th>Name</th>
              <th>Original Path</th>
              <th style="width:90px;">Size</th>
              <th style="width:150px;">Deleted</th>
              <th class="text-end" style="width:170px;">Actions</th>
            </tr>
          </thead>
          <tbody>
            ${items.map((item) => `
              <tr>
                <td class="text-white">
                  <i class="bi ${item.isDir ? 'bi-folder-fill text-warning' : 'bi-file-earmark text-info'} me-1"></i>
                  ${escHtml(item.name || '-')}
                </td>
                <td class="font-mono text-muted text-break" style="font-size:11.5px;">${escHtml(item.originalPath || '-')}</td>
                <td class="text-muted">${LP.formatBytes(Number(item.size || 0))}</td>
                <td class="text-muted" style="font-size:11.5px;">${formatDateTime(item.deletedAt)}</td>
                <td class="text-end" style="white-space:nowrap;">
                  <button type="button" class="btn-lp btn-lp-ghost btn-lp-sm text-success me-1 fm-trash-restore" data-id="${escHtml(item.id || '')}" title="Restore"><i class="bi bi-arrow-counterclockwise"></i> Restore</button>
                  <button type="button" class="btn-lp btn-lp-ghost btn-lp-sm text-danger fm-trash-delete" data-id="${escHtml(item.id || '')}" data-name="${escHtml(item.name || '')}" title="Delete Forever"><i class="bi bi-x-lg"></i></button>
                </td>
              </tr>
            `).join('')}
          </tbody>
        </table>
      </div>`;
    listEl.querySelectorAll('.fm-trash-restore').forEach((btn) => {
      btn.addEventListener('click', () => restoreTrashItem(btn.dataset.id));
    });
    listEl.querySelectorAll('.fm-trash-delete').forEach((btn) => {
      btn.addEventListener('click', () => deleteTrashItem(btn.dataset.id, btn.dataset.name));
    });
  }

  async function openTrashModal() {
    const modalEl = document.getElementById('fmTrashModal');
    if (!modalEl) return;
    bootstrap.Modal.getOrCreateInstance(modalEl).show();
    await renderTrashList();
  }

  async function restoreTrashItem(id) {
    if (!id) return;
    try {
      const res = await LP.post('/filemanager/trash/restore', { id });
      if (res?.success) {
        LP.toast(`Restored to ${res.data?.path || 'original path'}`, 'success');
        await renderTrashList();
        refresh();
      } else {
        LP.toast(res?.message || 'Restore failed', 'error');
      }
    } catch {
      LP.toast('Restore failed', 'error');
    }
  }

  async function deleteTrashItem(id, name = '') {
    if (!id) return;
    const confirmed = await LP.confirm(
      `Permanently delete <strong>${escHtml(name || 'this item')}</strong>?<br><small class="text-danger">This cannot be undone.</small>`,
      'Delete Permanently'
    );
    if (!confirmed) return;
    try {
      const res = await LP.del(`/filemanager/trash/${encodeURIComponent(id)}`);
      if (res?.success) {
        LP.toast('Permanently deleted', 'success');
        await renderTrashList();
      } else {
        LP.toast(res?.message || 'Delete failed', 'error');
      }
    } catch {
      LP.toast('Delete failed', 'error');
    }
  }

  async function emptyTrash() {
    const confirmed = await LP.confirm(
      'Permanently delete <strong>ALL</strong> items in the Recycle Bin?<br><small class="text-danger">This cannot be undone.</small>',
      'Empty Recycle Bin'
    );
    if (!confirmed) return;
    try {
      const res = await LP.post('/filemanager/trash/empty', {});
      if (res?.success) {
        LP.toast('Recycle Bin emptied', 'success');
        await renderTrashList();
      } else {
        LP.toast(res?.message || 'Failed to empty Recycle Bin', 'error');
      }
    } catch {
      LP.toast('Failed to empty Recycle Bin', 'error');
    }
  }

  // ── Paket 1: Custom Bookmarks / Pinned Folders ─────
  function renderBookmarks(list) {
    const container = document.getElementById('fmCustomBookmarks');
    if (!container) return;
    const items = Array.isArray(list) ? list : [];
    if (!items.length) {
      container.innerHTML = '';
      return;
    }
    container.innerHTML = items.map((b) => `
      <li class="d-flex align-items-center justify-content-between px-2">
        <button type="button" class="dropdown-item flex-grow-1 text-truncate fm-bookmark-go" data-path="${escHtml(b.path || '/')}" title="${escHtml(b.path || '/')}" style="padding-left:8px;padding-right:4px;">
          <i class="bi bi-bookmark-fill text-warning me-2"></i>${escHtml(b.label || b.path || '/')}
        </button>
        <button type="button" class="btn btn-link btn-sm text-muted p-1 fm-bookmark-del" data-path="${escHtml(b.path || '')}" title="Unpin" style="line-height:1;">
          <i class="bi bi-x"></i>
        </button>
      </li>
    `).join('');
    container.querySelectorAll('.fm-bookmark-go').forEach((btn) => {
      btn.addEventListener('click', () => navigate(btn.dataset.path));
    });
    container.querySelectorAll('.fm-bookmark-del').forEach((btn) => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        unpinBookmark(btn.dataset.path);
      });
    });
  }

  async function loadBookmarks() {
    try {
      const res = await LP.get('/filemanager/bookmarks');
      if (res?.success) {
        renderBookmarks(res.data?.bookmarks || []);
      }
    } catch {}
  }

  async function pinCurrentFolder() {
    const p = currentPath || '/';
    try {
      const res = await LP.post('/filemanager/bookmarks', { path: p });
      if (res?.success) {
        renderBookmarks(res.data?.bookmarks || []);
        LP.toast(`Pinned ${p}`, 'success');
      } else {
        LP.toast(res?.message || 'Failed to pin folder', 'error');
      }
    } catch {
      LP.toast('Failed to pin folder', 'error');
    }
  }

  async function unpinBookmark(path) {
    if (!path) return;
    try {
      const res = await LP.del(`/filemanager/bookmarks?path=${encodeURIComponent(path)}`);
      if (res?.success) {
        renderBookmarks(res.data?.bookmarks || []);
        LP.toast('Bookmark removed', 'info');
      }
    } catch {}
  }

  // ── Paket 1: Global Content Search (grep) ──────────
  function openGrepModal() {
    const modalEl = document.getElementById('fmGrepModal');
    if (!modalEl) return;
    const scopeEl = document.getElementById('fmGrepScope');
    if (scopeEl) scopeEl.textContent = currentPath || '/';
    bootstrap.Modal.getOrCreateInstance(modalEl).show();
    setTimeout(() => document.getElementById('fmGrepQuery')?.focus(), 250);
  }

  async function runGrepSearch() {
    const query = (document.getElementById('fmGrepQuery')?.value || '').trim();
    const resEl = document.getElementById('fmGrepResults');
    if (!query) {
      LP.toast('Enter a search query', 'warning');
      return;
    }
    const regex = !!document.getElementById('fmGrepRegex')?.checked;
    const caseSensitive = !!document.getElementById('fmGrepCase')?.checked;
    const scope = currentPath || '/';
    if (resEl) resEl.innerHTML = '<div class="text-center text-muted py-4"><span class="spinner-border spinner-border-sm me-2"></span>Searching inside files...</div>';
    try {
      const qs = new URLSearchParams({
        path: scope,
        query,
        regex: regex ? 'true' : 'false',
        caseSensitive: caseSensitive ? 'true' : 'false',
        maxResults: '100',
      });
      const res = await LP.get(`/filemanager/grep?${qs.toString()}`);
      const matches = Array.isArray(res?.data?.matches) ? res.data.matches : [];
      if (!res?.success) {
        if (resEl) resEl.innerHTML = `<div class="text-center text-danger py-4">${escHtml(res?.message || 'Search failed')}</div>`;
        return;
      }
      if (!matches.length) {
        if (resEl) resEl.innerHTML = `<div class="text-center text-muted py-4">No matches found for <code>${escHtml(query)}</code> in <code>${escHtml(scope)}</code>.</div>`;
        return;
      }
      if (resEl) {
        resEl.innerHTML = `
          <div class="text-muted mb-2" style="font-size:11.5px;">Found <strong>${matches.length}</strong> match${matches.length === 1 ? '' : 'es'} in <code>${escHtml(scope)}</code></div>
          <div class="list-group list-group-flush">
            ${matches.map((m) => `
              <button type="button" class="list-group-item list-group-item-action bg-transparent text-start border-secondary border-opacity-25 px-2 py-2 fm-grep-hit" data-path="${escHtml(m.path || '')}" data-line="${Number(m.line || 1)}">
                <div class="d-flex justify-content-between align-items-center mb-1">
                  <span class="font-mono text-info" style="font-size:12px;">${escHtml(m.path || '')}</span>
                  <span class="badge bg-secondary bg-opacity-50 font-mono" style="font-size:10px;">:${Number(m.line || 1)}</span>
                </div>
                <div class="font-mono text-light opacity-75 text-truncate" style="font-size:11.5px;">${escHtml(m.preview || '')}</div>
              </button>
            `).join('')}
          </div>`;
        resEl.querySelectorAll('.fm-grep-hit').forEach((btn) => {
          btn.addEventListener('click', () => openGrepMatch(btn.dataset.path, Number(btn.dataset.line || 1)));
        });
      }
    } catch {
      if (resEl) resEl.innerHTML = '<div class="text-center text-danger py-4">Error running content search.</div>';
    }
  }

  async function openGrepMatch(path, line) {
    if (!path) return;
    const modalEl = document.getElementById('fmGrepModal');
    if (modalEl) {
      bootstrap.Modal.getInstance(modalEl)?.hide();
    }
    await openSplitView(path);
    const targetLine = Math.max(0, (Number(line) || 1) - 1);
    setTimeout(() => {
      if (_cm && _activeTab === path) {
        _cm.focus();
        _cm.setCursor({ line: targetLine, ch: 0 });
        _cm.scrollIntoView({ line: targetLine, ch: 0 }, 120);
      }
    }, 220);
  }

  // ── Paket 1: Inline chmod / chown (Recursive) ──────
  async function applyPropertiesPermissions() {
    const path = (document.getElementById('propPath')?.textContent || '').trim();
    if (!path || path === '-') return;
    const mode = (document.getElementById('propChmodInput')?.value || '').trim();
    const ownerGroup = (document.getElementById('propChownInput')?.value || '').trim();
    const recursive = !!document.getElementById('propRecursiveCheck')?.checked;

    if (!mode && !ownerGroup) {
      LP.toast('Enter a chmod mode or owner:group', 'warning');
      return;
    }

    let okCount = 0;
    const errors = [];

    if (mode) {
      try {
        const res = await LP.post('/filemanager/chmod', { path, mode, recursive });
        if (res?.success) okCount++;
        else errors.push(res?.message || 'chmod failed');
      } catch {
        errors.push('chmod request failed');
      }
    }

    if (ownerGroup) {
      const [ownerRaw, groupRaw] = ownerGroup.split(':', 2);
      const owner = (ownerRaw || '').trim() || undefined;
      const group = (groupRaw || '').trim() || undefined;
      try {
        const res = await LP.post('/filemanager/chown', { path, owner, group, recursive });
        if (res?.success) okCount++;
        else errors.push(res?.message || 'chown failed');
      } catch {
        errors.push('chown request failed');
      }
    }

    if (errors.length) {
      LP.toast(errors.join(' | '), 'error');
    } else if (okCount > 0) {
      LP.toast(`Updated permissions/ownership${recursive ? ' (recursive)' : ''}`, 'success');
    }

    try {
      const infoRes = await LP.get(`/filemanager/info?path=${encodeURIComponent(path)}`);
      if (infoRes?.success && infoRes.data) {
        const info = infoRes.data;
        if (info.permissions) document.getElementById('propPermissions').textContent = `${info.permissions} (Octal)`;
        const ownerDisplay = info.ownerGroup || (info.owner ? `${info.owner}${info.group ? ':' + info.group : ''}` : '');
        if (ownerDisplay) document.getElementById('propOwner').textContent = ownerDisplay;
      }
    } catch {}
    refresh();
  }

  // ── Paket 1: Config Auto-Backup & Rollback ─────────
  async function openBackupsModal() {
    const filePath = _activeTab || _editingPath || '';
    if (!filePath) {
      LP.toast('Open a file in the editor first', 'warning');
      return;
    }
    const modalEl = document.getElementById('fmBackupsModal');
    if (!modalEl) return;
    const pathEl = document.getElementById('fmBackupsFilePath');
    const listEl = document.getElementById('fmBackupsList');
    if (pathEl) pathEl.textContent = filePath;
    if (listEl) listEl.innerHTML = '<div class="text-center text-muted py-4">Loading backup history...</div>';
    bootstrap.Modal.getOrCreateInstance(modalEl).show();

    try {
      const res = await LP.get(`/filemanager/backups?path=${encodeURIComponent(filePath)}`);
      const backups = Array.isArray(res?.data?.backups) ? res.data.backups : [];
      if (!backups.length) {
        if (listEl) {
          listEl.innerHTML = '<div class="text-center text-muted py-4"><i class="bi bi-clock-history fs-2 d-block mb-2 opacity-50"></i>No auto-backup snapshots yet for this file.<br><small>Sensitive config files (<code>/etc/*</code>, <code>.conf</code>, <code>.env</code>, <code>.yaml</code>, <code>.json</code>, etc.) are automatically backed up on save.</small></div>';
        }
        return;
      }
      if (listEl) {
        listEl.innerHTML = `
          <div class="table-responsive">
            <table class="table table-dark table-hover align-middle mb-0" style="font-size:12.5px;background:transparent;">
              <thead>
                <tr class="text-muted" style="font-size:11px;">
                  <th>Snapshot Time</th>
                  <th style="width:100px;">Size</th>
                  <th style="width:130px;">Saved By</th>
                  <th class="text-end" style="width:120px;">Action</th>
                </tr>
              </thead>
              <tbody>
                ${backups.map((b) => `
                  <tr>
                    <td class="text-white">${formatDateTime(b.createdAt)}</td>
                    <td class="text-muted">${LP.formatBytes(Number(b.size || 0))}</td>
                    <td class="text-muted font-mono">${escHtml(b.createdBy || '-')}</td>
                    <td class="text-end">
                      <button type="button" class="btn-lp btn-lp-ghost btn-lp-sm text-warning fm-backup-restore" data-id="${escHtml(b.id || '')}" data-time="${escHtml(formatDateTime(b.createdAt))}">
                        <i class="bi bi-arrow-counterclockwise me-1"></i>Restore
                      </button>
                    </td>
                  </tr>
                `).join('')}
              </tbody>
            </table>
          </div>`;
        listEl.querySelectorAll('.fm-backup-restore').forEach((btn) => {
          btn.addEventListener('click', () => restoreFileBackup(btn.dataset.id, btn.dataset.time));
        });
      }
    } catch {
      if (listEl) listEl.innerHTML = '<div class="text-center text-danger py-4">Failed to load backup history.</div>';
    }
  }

  async function restoreFileBackup(id, timeLabel = '') {
    if (!id) return;
    const confirmed = await LP.confirm(
      `Restore config file from snapshot <strong>${escHtml(timeLabel || id)}</strong>?<br><small class="text-warning">The current file content on disk will be overwritten.</small>`,
      'Restore Config Backup'
    );
    if (!confirmed) return;
    try {
      const res = await LP.post('/filemanager/backups/restore', { id });
      if (res?.success) {
        const restoredPath = res.data?.path;
        if (restoredPath && typeof res.data?.content === 'string') {
          _tabContents[restoredPath] = res.data.content;
          if (_cm && (_activeTab === restoredPath || _editingPath === restoredPath)) {
            _cm.setValue(res.data.content);
          }
        }
        const modalEl = document.getElementById('fmBackupsModal');
        if (modalEl) bootstrap.Modal.getInstance(modalEl)?.hide();
        LP.toast('Config restored from backup', 'success');
      } else {
        LP.toast(res?.message || 'Restore failed', 'error');
      }
    } catch {
      LP.toast('Restore failed', 'error');
    }
  }

  // ── Paket 2: Disk Usage Analyzer ───────────────────
  async function openDiskUsageModal() {
    const modalEl = document.getElementById('fmDiskUsageModal');
    if (!modalEl) return;
    bootstrap.Modal.getOrCreateInstance(modalEl).show();
    await loadDiskUsage(currentPath || '/');
  }

  async function loadDiskUsage(path) {
    const targetPath = path || currentPath || '/';
    const pathEl = document.getElementById('fmDiskUsagePath');
    const totalEl = document.getElementById('fmDiskUsageTotal');
    const listEl = document.getElementById('fmDiskUsageList');
    if (pathEl) pathEl.textContent = targetPath;
    if (totalEl) totalEl.textContent = 'Calculating...';
    if (listEl) listEl.innerHTML = '<div class="text-center text-muted py-4"><span class="spinner-border spinner-border-sm me-2"></span>Analyzing disk usage...</div>';

    try {
      const res = await LP.get(`/filemanager/disk-usage?path=${encodeURIComponent(targetPath)}`);
      if (!res?.success || !res.data) {
        if (totalEl) totalEl.textContent = '-';
        if (listEl) listEl.innerHTML = `<div class="text-center text-danger py-4">${escHtml(res?.message || 'Disk usage analysis failed')}</div>`;
        return;
      }
      const total = Number(res.data.totalBytes || 0);
      const items = Array.isArray(res.data.items) ? res.data.items : [];
      if (totalEl) totalEl.textContent = LP.formatBytes(total);
      if (!items.length) {
        if (listEl) listEl.innerHTML = '<div class="text-center text-muted py-4">Directory is empty.</div>';
        return;
      }
      if (listEl) {
        listEl.innerHTML = items.map((item) => {
          const pct = Math.max(0, Math.min(100, Number(item.percent || 0)));
          const barColor = pct >= 50 ? 'bg-danger' : pct >= 20 ? 'bg-warning' : 'bg-primary';
          return `
          <div class="p-2 mb-2 rounded fm-du-row" data-path="${escHtml(item.path || '')}" data-isdir="${item.isDir ? '1' : '0'}" style="background:rgba(255,255,255,0.03);border:1px solid rgba(255,255,255,0.06);cursor:${item.isDir ? 'pointer' : 'default'};">
            <div class="d-flex justify-content-between align-items-center mb-1" style="font-size:12.5px;">
              <span class="text-white text-truncate" style="max-width:65%;">
                <i class="bi ${item.isDir ? 'bi-folder-fill text-warning' : 'bi-file-earmark text-info'} me-2"></i>${escHtml(item.name || '-')}
              </span>
              <span class="font-mono text-muted" style="font-size:11.5px;">
                <strong class="text-white">${LP.formatBytes(Number(item.size || 0))}</strong> (${pct.toFixed(1)}%)
              </span>
            </div>
            <div class="progress" style="height:6px;background:rgba(255,255,255,0.08);">
              <div class="progress-bar ${barColor}" style="width:${pct}%;"></div>
            </div>
          </div>`;
        }).join('');
        listEl.querySelectorAll('.fm-du-row').forEach((row) => {
          if (row.dataset.isdir === '1') {
            row.addEventListener('click', () => loadDiskUsage(row.dataset.path));
          }
        });
      }
    } catch {
      if (totalEl) totalEl.textContent = '-';
      if (listEl) listEl.innerHTML = '<div class="text-center text-danger py-4">Failed to analyze disk usage.</div>';
    }
  }

  // ── Paket 2: Remote URL Fetch ──────────────────────
  function openFetchUrlModal() {
    const modalEl = document.getElementById('fmFetchUrlModal');
    if (!modalEl) return;
    const destEl = document.getElementById('fmFetchTargetPath');
    const urlInput = document.getElementById('fmFetchUrlInput');
    const nameInput = document.getElementById('fmFetchFilenameInput');
    if (destEl) destEl.textContent = currentPath || '/';
    if (urlInput) urlInput.value = '';
    if (nameInput) nameInput.value = '';
    bootstrap.Modal.getOrCreateInstance(modalEl).show();
    setTimeout(() => urlInput?.focus(), 250);
  }

  async function submitFetchUrl() {
    const url = (document.getElementById('fmFetchUrlInput')?.value || '').trim();
    const filename = (document.getElementById('fmFetchFilenameInput')?.value || '').trim();
    const btn = document.getElementById('btnStartFetchUrl');
    if (!url) {
      LP.toast('Please enter a valid http/https URL', 'warning');
      return;
    }
    if (btn) {
      btn.disabled = true;
      btn.innerHTML = '<span class="spinner-border spinner-border-sm me-2"></span>Downloading...';
    }
    try {
      const payload = { url, path: currentPath || '/' };
      if (filename) payload.filename = filename;
      const res = await LP.post('/filemanager/fetch-url', payload);
      if (res?.success) {
        LP.toast(`Downloaded ${res.data?.filename || 'file'} (${LP.formatBytes(Number(res.data?.size || 0))})`, 'success');
        bootstrap.Modal.getInstance(document.getElementById('fmFetchUrlModal'))?.hide();
        refresh();
      } else {
        LP.toast(res?.message || 'Remote download failed', 'error');
      }
    } catch {
      LP.toast('Remote download failed', 'error');
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.innerHTML = '<i class="bi bi-download me-1"></i> Download to Folder';
      }
    }
  }

  // ── Paket 2: Archive Contents Preview ──────────────
  let _previewArchivePath = '';
  let _previewArchiveEntries = [];

  async function previewArchiveSelected() {
    if (!selectedItem || selectedItem.type === 'dir') return;
    _previewArchivePath = selectedItem.path;
    _previewArchiveEntries = [];

    const modalEl = document.getElementById('fmArchiveModal');
    if (!modalEl) return;
    const nameEl = document.getElementById('fmArchiveName');
    const metaEl = document.getElementById('fmArchiveMeta');
    const filterEl = document.getElementById('fmArchiveFilter');
    const listEl = document.getElementById('fmArchiveEntries');
    if (nameEl) nameEl.textContent = selectedItem.name || selectedItem.path;
    if (metaEl) metaEl.textContent = 'Reading archive contents...';
    if (filterEl) {
      filterEl.value = '';
      if (!filterEl.dataset.bound) {
        filterEl.dataset.bound = '1';
        filterEl.addEventListener('input', () => renderArchiveEntries());
      }
    }
    if (listEl) listEl.innerHTML = '<div class="text-center text-muted py-4"><span class="spinner-border spinner-border-sm me-2"></span>Listing archive entries...</div>';
    bootstrap.Modal.getOrCreateInstance(modalEl).show();

    try {
      const res = await LP.get(`/filemanager/archive-list?path=${encodeURIComponent(_previewArchivePath)}`);
      if (!res?.success || !res.data) {
        if (metaEl) metaEl.textContent = 'Preview failed';
        if (listEl) listEl.innerHTML = `<div class="text-center text-danger py-4">${escHtml(res?.message || 'Unable to inspect archive')}</div>`;
        return;
      }
      _previewArchiveEntries = Array.isArray(res.data.entries) ? res.data.entries : [];
      const total = Number(res.data.totalEntries ?? _previewArchiveEntries.length);
      const kind = (res.data.archiveType || 'archive').toUpperCase();
      if (metaEl) {
        metaEl.textContent = `${kind} · ${total} entries${res.data.truncated ? ' (showing first 500)' : ''}`;
      }
      renderArchiveEntries();
    } catch {
      if (metaEl) metaEl.textContent = 'Preview error';
      if (listEl) listEl.innerHTML = '<div class="text-center text-danger py-4">Failed to load archive contents.</div>';
    }
  }

  function renderArchiveEntries() {
    const listEl = document.getElementById('fmArchiveEntries');
    if (!listEl) return;
    const filter = (document.getElementById('fmArchiveFilter')?.value || '').trim().toLowerCase();
    const filtered = filter
      ? _previewArchiveEntries.filter((e) => (e.name || '').toLowerCase().includes(filter))
      : _previewArchiveEntries;
    if (!filtered.length) {
      listEl.innerHTML = '<div class="text-center text-muted py-4">No matching entries found.</div>';
      return;
    }
    listEl.innerHTML = `
      <table class="table table-dark table-hover align-middle mb-0" style="font-size:12px;background:transparent;">
        <thead>
          <tr class="text-muted" style="font-size:11px;">
            <th>Entry Name</th>
            <th style="width:100px;" class="text-end">Size</th>
            <th style="width:140px;">Modified</th>
          </tr>
        </thead>
        <tbody>
          ${filtered.map((e) => `
            <tr>
              <td class="font-mono text-break ${e.isDir ? 'text-warning' : 'text-light'}">
                <i class="bi ${e.isDir ? 'bi-folder-fill text-warning' : 'bi-file-earmark text-muted'} me-1"></i>${escHtml(e.name || '')}
              </td>
              <td class="text-end text-muted font-mono">${e.isDir ? '-' : LP.formatBytes(Number(e.size || 0))}</td>
              <td class="text-muted" style="font-size:11px;">${escHtml(e.modified || '-')}</td>
            </tr>
          `).join('')}
        </tbody>
      </table>`;
  }

  function extractPreviewedArchive() {
    if (!_previewArchivePath) return;
    bootstrap.Modal.getInstance(document.getElementById('fmArchiveModal'))?.hide();
    showExtractModal(_previewArchivePath);
  }

  // ── Paket 2: Temporary Share Links ─────────────────
  let _shareTargetPath = '';

  async function openShareModal(forFilePath) {
    const modalEl = document.getElementById('fmShareModal');
    if (!modalEl) return;
    const isFileMode = typeof forFilePath === 'string' && forFilePath.trim().length > 0;
    _shareTargetPath = isFileMode ? forFilePath.trim() : '';

    const createSec = document.getElementById('fmShareCreateSection');
    const pathEl = document.getElementById('fmShareFilePath');
    const resBox = document.getElementById('fmShareResultBox');
    if (createSec) createSec.style.display = isFileMode ? 'block' : 'none';
    if (pathEl) pathEl.textContent = _shareTargetPath || '-';
    if (resBox) resBox.style.display = 'none';

    bootstrap.Modal.getOrCreateInstance(modalEl).show();
    await loadActiveShares();
  }

  function shareSelected() {
    if (!selectedItem || selectedItem.type === 'dir') {
      LP.toast('Select a file to share', 'warning');
      return;
    }
    openShareModal(selectedItem.path);
  }

  async function createShareLink() {
    if (!_shareTargetPath) return;
    const ttlMinutes = parseInt(document.getElementById('fmShareTtlSelect')?.value || '60', 10) || 60;
    const maxDownloads = parseInt(document.getElementById('fmShareMaxDownloads')?.value || '0', 10) || 0;
    try {
      const res = await LP.post('/filemanager/share', {
        path: _shareTargetPath,
        ttlMinutes,
        maxDownloads,
      });
      if (res?.success && res.data?.url) {
        const fullUrl = `${window.location.origin}${res.data.url}`;
        const urlInput = document.getElementById('fmShareGeneratedUrl');
        const resBox = document.getElementById('fmShareResultBox');
        if (urlInput) urlInput.value = fullUrl;
        if (resBox) resBox.style.display = 'block';
        LP.toast('Temporary share link created', 'success');
        await loadActiveShares();
      } else {
        LP.toast(res?.message || 'Failed to create share link', 'error');
      }
    } catch {
      LP.toast('Failed to create share link', 'error');
    }
  }

  function copyGeneratedShareUrl() {
    const val = document.getElementById('fmShareGeneratedUrl')?.value || '';
    if (val) LP.copy(val, 'Share link copied to clipboard');
  }

  async function loadActiveShares() {
    const listEl = document.getElementById('fmActiveSharesList');
    if (!listEl) return;
    listEl.innerHTML = '<div class="text-center text-muted py-3">Loading active share links...</div>';
    try {
      const res = await LP.get('/filemanager/shares');
      const shares = Array.isArray(res?.data?.shares) ? res.data.shares : [];
      if (!shares.length) {
        listEl.innerHTML = '<div class="text-center text-muted py-4">No active share links. Right-click any file &rarr; <strong>Share Link</strong> to create one.</div>';
        return;
      }
      listEl.innerHTML = `
        <div class="table-responsive">
          <table class="table table-dark table-hover align-middle mb-0" style="font-size:12px;background:transparent;">
            <thead>
              <tr class="text-muted" style="font-size:11px;">
                <th>File</th>
                <th style="width:140px;">Expires</th>
                <th style="width:90px;">Downloads</th>
                <th class="text-end" style="width:130px;">Actions</th>
              </tr>
            </thead>
            <tbody>
              ${shares.map((s) => {
                const fullUrl = s.url ? `${window.location.origin}${s.url}` : '';
                const dlLimit = Number(s.maxDownloads || 0);
                const dlText = dlLimit > 0 ? `${Number(s.downloads || 0)}/${dlLimit}` : `${Number(s.downloads || 0)}/∞`;
                return `
                <tr>
                  <td>
                    <div class="text-white text-truncate" style="max-width:240px;">${escHtml(s.name || s.path || '-')}</div>
                    <div class="font-mono text-muted text-truncate" style="font-size:10.5px;max-width:240px;">${escHtml(s.path || '')}</div>
                  </td>
                  <td class="text-muted" style="font-size:11px;">${formatDateTime(s.expiresAt)}</td>
                  <td class="font-mono text-info">${dlText}</td>
                  <td class="text-end" style="white-space:nowrap;">
                    <button type="button" class="btn-lp btn-lp-ghost btn-lp-sm text-primary me-1 fm-share-copy" data-url="${escHtml(fullUrl)}" title="Copy URL"><i class="bi bi-clipboard"></i></button>
                    <button type="button" class="btn-lp btn-lp-ghost btn-lp-sm text-danger fm-share-revoke" data-id="${escHtml(s.id || '')}" title="Revoke"><i class="bi bi-trash"></i></button>
                  </td>
                </tr>`;
              }).join('')}
            </tbody>
          </table>
        </div>`;
      listEl.querySelectorAll('.fm-share-copy').forEach((btn) => {
        btn.addEventListener('click', () => LP.copy(btn.dataset.url, 'Share link copied'));
      });
      listEl.querySelectorAll('.fm-share-revoke').forEach((btn) => {
        btn.addEventListener('click', () => revokeShareLink(btn.dataset.id));
      });
    } catch {
      listEl.innerHTML = '<div class="text-center text-danger py-4">Failed to load share links.</div>';
    }
  }

  async function revokeShareLink(id) {
    if (!id) return;
    const confirmed = await LP.confirm('Revoke this temporary share link? Anyone with the URL will no longer be able to download it.', 'Revoke Share Link');
    if (!confirmed) return;
    try {
      const res = await LP.del(`/filemanager/share/${encodeURIComponent(id)}`);
      if (res?.success) {
        LP.toast('Share link revoked', 'success');
        await loadActiveShares();
      } else {
        LP.toast(res?.message || 'Revoke failed', 'error');
      }
    } catch {
      LP.toast('Revoke failed', 'error');
    }
  }

  // ── Paket 3: Live Log Tail ─────────────────────────
  let _tailPath = '';
  let _tailTimer = null;

  function _stopTailTimer() {
    if (_tailTimer) {
      clearInterval(_tailTimer);
      _tailTimer = null;
    }
  }

  async function openTailModal(filePath) {
    const p = typeof filePath === 'string' && filePath.trim() ? filePath.trim() : '';
    if (!p) {
      LP.toast('Select a file to tail', 'warning');
      return;
    }
    _tailPath = p;
    const modalEl = document.getElementById('fmTailModal');
    if (!modalEl) return;
    document.getElementById('fmTailPath').textContent = p;
    const autoToggle = document.getElementById('fmTailAutoToggle');
    if (autoToggle) autoToggle.checked = false;
    _stopTailTimer();

    if (!modalEl.dataset.tailBound) {
      modalEl.dataset.tailBound = '1';
      modalEl.addEventListener('hidden.bs.modal', () => {
        _stopTailTimer();
        const t = document.getElementById('fmTailAutoToggle');
        if (t) t.checked = false;
      });
      document.getElementById('fmTailAutoToggle')?.addEventListener('change', (e) => {
        toggleTailAuto(e.target.checked);
      });
      document.getElementById('fmTailLines')?.addEventListener('change', () => fetchTailOnce());
      document.getElementById('fmTailFilter')?.addEventListener('input', () => fetchTailOnce());
    }

    bootstrap.Modal.getOrCreateInstance(modalEl).show();
    await fetchTailOnce();
  }

  function tailSelected() {
    if (!selectedItem || selectedItem.type === 'dir') {
      LP.toast('Select a file to tail', 'warning');
      return;
    }
    openTailModal(selectedItem.path);
  }

  async function fetchTailOnce() {
    if (!_tailPath) return;
    const lines = parseInt(document.getElementById('fmTailLines')?.value || '200', 10) || 200;
    const filter = (document.getElementById('fmTailFilter')?.value || '').trim();
    const outEl = document.getElementById('fmTailOutput');
    const metaEl = document.getElementById('fmTailMeta');
    try {
      const qs = new URLSearchParams({ path: _tailPath, lines: String(lines) });
      if (filter) qs.set('filter', filter);
      const res = await LP.get(`/filemanager/tail?${qs.toString()}`);
      if (!res?.success || !res.data) {
        if (outEl) outEl.textContent = res?.message || 'Failed to read log tail.';
        return;
      }
      const arr = Array.isArray(res.data.lines) ? res.data.lines : [];
      if (metaEl) {
        metaEl.textContent = `${res.data.count ?? arr.length} line(s) · ${LP.formatBytes(Number(res.data.size || 0))} · updated ${new Date().toLocaleTimeString()}`;
      }
      if (outEl) {
        const wasAtBottom = outEl.scrollHeight - outEl.scrollTop - outEl.clientHeight < 60;
        outEl.textContent = arr.length ? arr.join('\n') : '(No matching lines)';
        if (wasAtBottom || !_tailTimer) outEl.scrollTop = outEl.scrollHeight;
      }
    } catch {
      if (outEl) outEl.textContent = 'Error fetching tail.';
    }
  }

  function toggleTailAuto(enabled) {
    _stopTailTimer();
    if (enabled) {
      fetchTailOnce();
      _tailTimer = setInterval(fetchTailOnce, 2000);
    }
  }

  // ── Paket 3: Side-by-Side Diff ─────────────────────
  function _renderSideBySideDiff(leftText, rightText, leftLabel, rightLabel) {
    const leftLines = String(leftText || '').replace(/\r\n/g, '\n').split('\n');
    const rightLines = String(rightText || '').replace(/\r\n/g, '\n').split('\n');
    const maxLen = Math.max(leftLines.length, rightLines.length);
    const limit = Math.min(maxLen, 2000);
    let same = 0;
    let changed = 0;
    const rows = [];
    for (let i = 0; i < limit; i++) {
      const l = i < leftLines.length ? leftLines[i] : null;
      const r = i < rightLines.length ? rightLines[i] : null;
      const isSame = l === r;
      if (isSame) same++;
      else changed++;
      const lBg = l === null ? 'rgba(100,116,139,0.12)' : !isSame ? 'rgba(239,68,68,0.14)' : 'transparent';
      const rBg = r === null ? 'rgba(100,116,139,0.12)' : !isSame ? 'rgba(16,185,129,0.14)' : 'transparent';
      rows.push(`
        <tr>
          <td class="text-muted text-end px-2 select-none" style="width:42px;font-size:10.5px;background:${lBg};">${l !== null ? i + 1 : ''}</td>
          <td class="font-mono px-2" style="width:46%;background:${lBg};white-space:pre-wrap;word-break:break-all;font-size:11.5px;color:#e2e8f0;">${l !== null ? escHtml(l) : ''}</td>
          <td class="text-muted text-end px-2 select-none" style="width:42px;font-size:10.5px;border-left:1px solid rgba(255,255,255,0.12);background:${rBg};">${r !== null ? i + 1 : ''}</td>
          <td class="font-mono px-2" style="width:46%;background:${rBg};white-space:pre-wrap;word-break:break-all;font-size:11.5px;color:#e2e8f0;">${r !== null ? escHtml(r) : ''}</td>
        </tr>`);
    }
    return {
      stats: `${same} identical · ${changed} differing${maxLen > limit ? ` (showing first ${limit}/${maxLen} lines)` : ''}`,
      html: `
        <table class="table table-dark table-sm mb-0" style="background:transparent;table-layout:fixed;width:100%;">
          <thead>
            <tr style="font-size:11px;background:rgba(255,255,255,0.04);">
              <th style="width:42px;">#</th>
              <th>${escHtml(leftLabel)}</th>
              <th style="width:42px;border-left:1px solid rgba(255,255,255,0.12);">#</th>
              <th>${escHtml(rightLabel)}</th>
            </tr>
          </thead>
          <tbody>${rows.join('')}</tbody>
        </table>`,
    };
  }

  function openDiffModal(leftPath) {
    const modalEl = document.getElementById('fmDiffModal');
    if (!modalEl) return;
    const lp = typeof leftPath === 'string' && leftPath.trim() ? leftPath.trim() : '';
    const leftInput = document.getElementById('fmDiffLeftPath');
    const rightInput = document.getElementById('fmDiffRightPath');
    if (lp && leftInput) leftInput.value = lp;
    if (lp && rightInput && !rightInput.value) rightInput.value = lp + '.bak';
    bootstrap.Modal.getOrCreateInstance(modalEl).show();
  }

  function diffSelected() {
    if (!selectedItem || selectedItem.type === 'dir') {
      LP.toast('Select a file to compare', 'warning');
      return;
    }
    openDiffModal(selectedItem.path);
  }

  async function runDiffCompare() {
    const leftPath = (document.getElementById('fmDiffLeftPath')?.value || '').trim();
    const rightPath = (document.getElementById('fmDiffRightPath')?.value || '').trim();
    const statsEl = document.getElementById('fmDiffStats');
    const contEl = document.getElementById('fmDiffContainer');
    if (!leftPath || !rightPath) {
      LP.toast('Enter both left and right file paths', 'warning');
      return;
    }
    if (statsEl) statsEl.textContent = 'Comparing files...';
    if (contEl) contEl.innerHTML = '<div class="text-center text-muted py-4"><span class="spinner-border spinner-border-sm me-2"></span>Loading diff...</div>';
    try {
      const res = await LP.post('/filemanager/diff', { leftPath, rightPath });
      if (!res?.success || !res.data) {
        if (statsEl) statsEl.textContent = res?.message || 'Diff failed';
        if (contEl) contEl.innerHTML = `<div class="text-center text-danger py-4">${escHtml(res?.message || 'Failed to compare files')}</div>`;
        return;
      }
      const rendered = _renderSideBySideDiff(
        res.data.leftContent,
        res.data.rightContent,
        res.data.leftPath || leftPath,
        res.data.rightLabel || rightPath
      );
      if (statsEl) statsEl.textContent = rendered.stats;
      if (contEl) contEl.innerHTML = rendered.html;
    } catch {
      if (statsEl) statsEl.textContent = 'Diff error';
      if (contEl) contEl.innerHTML = '<div class="text-center text-danger py-4">Failed to load diff.</div>';
    }
  }

  // ── Paket 3: Git Status / Diff / Pull ──────────────
  async function openGitModal() {
    const modalEl = document.getElementById('fmGitModal');
    if (!modalEl) return;
    document.getElementById('fmGitDiffWrap').style.display = 'none';
    bootstrap.Modal.getOrCreateInstance(modalEl).show();
    await refreshGitModal();
  }

  async function refreshGitModal() {
    const p = currentPath || '/';
    document.getElementById('fmGitPathLabel').textContent = p;
    const branchEl = document.getElementById('fmGitBranch');
    const statusEl = document.getElementById('fmGitStatusBody');
    const commitsEl = document.getElementById('fmGitCommitsBody');
    const pullBtn = document.getElementById('btnFmGitPull');
    if (statusEl) statusEl.innerHTML = '<div class="text-center text-muted py-4"><span class="spinner-border spinner-border-sm me-2"></span>Reading git status...</div>';
    if (commitsEl) commitsEl.innerHTML = '';

    try {
      const res = await LP.get(`/filemanager/git/status?path=${encodeURIComponent(p)}`);
      if (!res?.success || !res.data) {
        if (statusEl) statusEl.innerHTML = `<div class="text-center text-danger py-4">${escHtml(res?.message || 'Failed to read git status')}</div>`;
        return;
      }
      if (!res.data.isRepo) {
        if (branchEl) branchEl.textContent = 'not a repo';
        if (pullBtn) pullBtn.disabled = true;
        if (statusEl) statusEl.innerHTML = `<div class="text-center text-muted py-4"><i class="bi bi-git fs-2 d-block mb-2 opacity-50"></i><code>${escHtml(p)}</code> is not inside a Git repository.</div>`;
        return;
      }
      if (pullBtn) pullBtn.disabled = false;
      if (branchEl) branchEl.textContent = res.data.branch || 'HEAD';
      const files = Array.isArray(res.data.files) ? res.data.files : [];
      if (!files.length) {
        if (statusEl) statusEl.innerHTML = '<div class="p-3 rounded text-success" style="background:rgba(16,185,129,0.1);border:1px solid rgba(16,185,129,0.3);font-size:12.5px;"><i class="bi bi-check-circle me-1"></i>Working tree clean — no uncommitted changes.</div>';
      } else if (statusEl) {
        statusEl.innerHTML = `
          <div class="text-white fw-semibold mb-1" style="font-size:12px;">Changed Files (${files.length})</div>
          <div class="table-responsive" style="max-height:180px;overflow:auto;">
            <table class="table table-dark table-sm mb-0" style="font-size:12px;background:transparent;">
              <tbody>
                ${files.map((f) => `
                  <tr>
                    <td style="width:48px;"><span class="badge bg-warning text-dark font-mono">${escHtml(f.status || '?')}</span></td>
                    <td class="font-mono text-light">${escHtml(f.file || '')}</td>
                  </tr>
                `).join('')}
              </tbody>
            </table>
          </div>`;
      }
      const commits = Array.isArray(res.data.commits) ? res.data.commits : [];
      if (commits.length && commitsEl) {
        commitsEl.innerHTML = `
          <div class="text-white fw-semibold mb-1" style="font-size:12px;">Recent Commits</div>
          <div class="table-responsive">
            <table class="table table-dark table-sm align-middle mb-0" style="font-size:11.5px;background:transparent;">
              <tbody>
                ${commits.map((c) => `
                  <tr>
                    <td class="font-mono text-info" style="width:76px;">${escHtml(c.hash || '')}</td>
                    <td class="text-white">${escHtml(c.subject || '')}</td>
                    <td class="text-muted" style="width:140px;">${escHtml(c.author || '')}</td>
                    <td class="text-muted text-end" style="width:110px;">${escHtml(c.relativeDate || '')}</td>
                  </tr>
                `).join('')}
              </tbody>
            </table>
          </div>`;
      }
    } catch {
      if (statusEl) statusEl.innerHTML = '<div class="text-center text-danger py-4">Failed to query git status.</div>';
    }
  }

  async function loadGitDiff() {
    const p = currentPath || '/';
    const wrap = document.getElementById('fmGitDiffWrap');
    const pre = document.getElementById('fmGitDiffPre');
    if (wrap) wrap.style.display = 'block';
    if (pre) pre.textContent = 'Loading diff...';
    try {
      const res = await LP.get(`/filemanager/git/diff?path=${encodeURIComponent(p)}`);
      const diff = res?.data?.diff || '';
      if (pre) pre.textContent = diff.trim() || '(No unstaged diff)';
    } catch {
      if (pre) pre.textContent = 'Failed to load git diff.';
    }
  }

  async function runGitPull() {
    const p = currentPath || '/';
    const btn = document.getElementById('btnFmGitPull');
    if (btn) {
      btn.disabled = true;
      btn.innerHTML = '<span class="spinner-border spinner-border-sm me-1"></span> Pulling...';
    }
    try {
      const res = await LP.post('/filemanager/git/pull', { path: p });
      if (res?.success) {
        LP.toast(res.data?.output || 'Git pull completed', 'success');
        await refreshGitModal();
        refresh();
      } else {
        LP.toast(res?.message || 'Git pull failed', 'error');
      }
    } catch {
      LP.toast('Git pull failed', 'error');
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.innerHTML = '<i class="bi bi-cloud-arrow-down me-1"></i> Git Pull';
      }
    }
  }

  // ── Paket 3: SHA-256 Checksum ──────────────────────
  let _currentSha256 = '';

  async function openChecksumModal(filePath) {
    const p = typeof filePath === 'string' && filePath.trim() ? filePath.trim() : '';
    if (!p) return;
    _currentSha256 = '';
    const modalEl = document.getElementById('fmChecksumModal');
    if (!modalEl) return;
    const pathEl = document.getElementById('fmChecksumPath');
    const sizeEl = document.getElementById('fmChecksumSize');
    const hashEl = document.getElementById('fmChecksumSha256');
    const verifyInput = document.getElementById('fmChecksumVerifyInput');
    const verifyRes = document.getElementById('fmChecksumVerifyResult');
    if (pathEl) pathEl.textContent = p;
    if (sizeEl) sizeEl.textContent = 'Calculating...';
    if (hashEl) hashEl.value = 'Computing SHA-256...';
    if (verifyInput) {
      verifyInput.value = '';
      if (!verifyInput.dataset.bound) {
        verifyInput.dataset.bound = '1';
        verifyInput.addEventListener('input', () => {
          const expected = verifyInput.value.trim().toLowerCase();
          const out = document.getElementById('fmChecksumVerifyResult');
          if (!out) return;
          if (!expected || !_currentSha256) {
            out.innerHTML = '';
          } else if (expected === _currentSha256.toLowerCase()) {
            out.innerHTML = '<span class="text-success"><i class="bi bi-check-circle-fill me-1"></i>Match! File integrity verified.</span>';
          } else {
            out.innerHTML = '<span class="text-danger"><i class="bi bi-x-circle-fill me-1"></i>Mismatch! Expected hash does not match.</span>';
          }
        });
      }
    }
    if (verifyRes) verifyRes.innerHTML = '';
    bootstrap.Modal.getOrCreateInstance(modalEl).show();

    try {
      const res = await LP.get(`/filemanager/checksum?path=${encodeURIComponent(p)}`);
      if (res?.success && res.data?.sha256) {
        _currentSha256 = res.data.sha256;
        if (hashEl) hashEl.value = _currentSha256;
        if (sizeEl) sizeEl.textContent = LP.formatBytes(Number(res.data.size || 0));
      } else {
        if (hashEl) hashEl.value = '';
        if (sizeEl) sizeEl.textContent = res?.message || 'Failed';
      }
    } catch {
      if (hashEl) hashEl.value = '';
      if (sizeEl) sizeEl.textContent = 'Error computing checksum';
    }
  }

  function checksumSelected() {
    if (!selectedItem || selectedItem.type === 'dir') {
      LP.toast('Select a file to compute SHA-256', 'warning');
      return;
    }
    openChecksumModal(selectedItem.path);
  }

  function copyChecksum() {
    if (_currentSha256) LP.copy(_currentSha256, 'SHA-256 copied to clipboard');
  }

  // --- Initialize ---
  initDragAndDrop();

  return {
    async init() {
      await LP.init();
      if (!LP.state.accessToken) return;
      initDragDrop();
      initCodeMirror();
      initSearchEvents();
      initSplitDivider();
      applyEditorTheme();

      // Read target path from URL query parameters (e.g. /filemanager?path=%2Fvar%2Fwww%2Fn8n.pcstudio.my.id)
      const urlParams = new URLSearchParams(window.location.search);
      let targetPath = urlParams.get('path');
      if (targetPath) {
        try {
          targetPath = decodeURIComponent(targetPath);
        } catch {}
      }
      targetPath = targetPath || '/';

      // Support browser back/forward buttons
      window.addEventListener('popstate', (e) => {
        const params = new URLSearchParams(window.location.search);
        const p = e.state?.path || params.get('path') || '/';
        navigate(p, false);
      });

      // Close context menu on scroll or Escape
      window.addEventListener('scroll', () => {
        const menu = document.getElementById('fmContextMenu');
        if (menu) menu.style.display = 'none';
      }, true);
      document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') {
          const menu = document.getElementById('fmContextMenu');
          if (menu) menu.style.display = 'none';
        }
      });

      navigate(targetPath, false);
      loadBookmarks();
      loadTrashCount();
    },

    navigate,
    refresh,
    goUp,
    toggleView,
    selectItem,
    openItem,
    renameSelected,
    deleteSelected,
    copySelected,
    moveSelected,
    createFile,
    createFolder,
    mkdir,
    openTerminal,
    upload,
    showUploadModal,
    handleSelectedUploads,
    removeSelectedUpload,
    startSelectedUploads,
    downloadSelected,
    zipSelected,
    extractSelected,
    showExtractModal,
    confirmExtract,
    bulkExtract,
    openSelected,
    pasteItem,
    showContextMenu,
    saveFile: _saveFile,
    _saveFile,
    updateBulkBar,
    toggleSelectAll,
    bulkCompress,
    bulkDownload,
    bulkChmod,
    bulkDelete,
    searchFiles,
    sortBy,
    showProperties,
    copyPropPath,

    // Split view / editor
    openSplitView,
    switchTab,
    closeTab,
    openTreeFile,
    goTreeUp,
    refreshTree,
    saveSplitEditor,
    closeSplitView,
    filterTree,
    clearTreeFilter,
    toggleEditorTheme,
    onTreeDragStart,
    zoomIn,
    zoomOut,
    zoomReset,
    zoomFitWidth,
    zoomFitPage,

    // Editor Search & Navigation
    openSearchBar,
    closeSearchBar,
    toggleReplaceMode,
    toggleSearchOption,
    findNext,
    findPrev,
    replaceCurrent,
    replaceAll,
    jumpToLinePrompt,

    // Paket 1: Trash, Bookmarks, Grep, Perms/Ownership, Auto-Backup History
    loadTrashCount,
    openTrashModal,
    restoreTrashItem,
    deleteTrashItem,
    emptyTrash,
    loadBookmarks,
    pinCurrentFolder,
    unpinBookmark,
    openGrepModal,
    runGrepSearch,
    openGrepMatch,
    applyPropertiesPermissions,
    openBackupsModal,
    restoreFileBackup,

    // Paket 2: Disk Usage, Remote URL Fetch, Archive Preview, Share Links
    openDiskUsageModal,
    loadDiskUsage,
    openFetchUrlModal,
    submitFetchUrl,
    previewArchiveSelected,
    extractPreviewedArchive,
    openShareModal,
    shareSelected,
    createShareLink,
    copyGeneratedShareUrl,
    loadActiveShares,
    revokeShareLink,

    // Paket 3: Live Tail, Side-by-Side Diff, Git Status/Diff/Pull, Checksum SHA-256
    openTailModal,
    tailSelected,
    fetchTailOnce,
    toggleTailAuto,
    openDiffModal,
    diffSelected,
    runDiffCompare,
    openGitModal,
    refreshGitModal,
    loadGitDiff,
    runGitPull,
    openChecksumModal,
    checksumSelected,
    copyChecksum,
  };
})();

document.addEventListener('DOMContentLoaded', () => FMPage.init());
window.FMPage = FMPage;
window.FM = FMPage;
window.FileManager = FMPage;
