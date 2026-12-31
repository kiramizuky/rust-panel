/**
 * Linux Panel — terminal.js
 * Single-tab xterm.js + Socket.IO Web Terminal
 */

const TerminalPage = (() => {
  let socket = null;
  let tabs = {};
  let activeTabId = null;
  let tabCounter = 0;
  let selectedOsUser = '';
  let loginModal = null;
  let nodeId = null;

  let initialCwd = null;
  let lastOutputBuffer = []; // Shared buffer for AI analysis (uses active tab)

  let heartbeatTimer = null;
  let pendingTabsQueue = [];
  let themeObserver = null;

  const TERM_THEMES = {
    dark: {
      background: '#0b0f19',
      foreground: '#f1f5f9',
      cursor: '#6366f1',
      cursorAccent: '#0b0f19',
      selectionBackground: 'rgba(99, 102, 241, 0.32)',
      black: '#1e293b',
      red: '#f87171',
      green: '#4ade80',
      yellow: '#facc15',
      blue: '#60a5fa',
      magenta: '#c084fc',
      cyan: '#22d3ee',
      white: '#e2e8f0',
      brightBlack: '#64748b',
      brightRed: '#fca5a5',
      brightGreen: '#86efac',
      brightYellow: '#fde047',
      brightBlue: '#93c5fd',
      brightMagenta: '#d8b4fe',
      brightCyan: '#67e8f9',
      brightWhite: '#ffffff',
    },
    light: {
      background: '#ffffff',
      foreground: '#0f172a',
      cursor: '#4f46e5',
      cursorAccent: '#ffffff',
      selectionBackground: 'rgba(79, 70, 229, 0.22)',
      black: '#0f172a',
      red: '#dc2626',
      green: '#15803d',
      yellow: '#a16207',
      blue: '#1d4ed8',
      magenta: '#7e22ce',
      cyan: '#0e7490',
      white: '#1e293b',
      brightBlack: '#475569',
      brightRed: '#b91c1c',
      brightGreen: '#166534',
      brightYellow: '#854d0e',
      brightBlue: '#1e40af',
      brightMagenta: '#6b21a8',
      brightCyan: '#155e75',
      brightWhite: '#020617',
    },
    hc: {
      background: '#000000',
      foreground: '#ffffff',
      cursor: '#fde047',
      cursorAccent: '#000000',
      selectionBackground: 'rgba(253, 224, 71, 0.35)',
      black: '#000000',
      red: '#ff6b6b',
      green: '#4ade80',
      yellow: '#fde047',
      blue: '#60a5fa',
      magenta: '#e879f9',
      cyan: '#22d3ee',
      white: '#ffffff',
      brightBlack: '#cbd5e1',
      brightRed: '#fca5a5',
      brightGreen: '#86efac',
      brightYellow: '#fef08a',
      brightBlue: '#93c5fd',
      brightMagenta: '#f0abfc',
      brightCyan: '#67e8f9',
      brightWhite: '#ffffff',
    },
  };

  function getTermPref() {
    try {
      const v = localStorage.getItem('lp_term_theme');
      if (v === 'dark' || v === 'light') return v;
    } catch (_) {}
    return 'auto';
  }

  function resolveEffectiveTermMode() {
    const pref = getTermPref();
    if (pref === 'dark' || pref === 'light') return pref;
    const root = document.documentElement;
    if (root && (root.classList.contains('high-contrast') || root.getAttribute('data-theme') === 'high-contrast')) {
      return 'hc';
    }
    if (root && (root.classList.contains('light-mode') || root.getAttribute('data-theme') === 'light')) {
      return 'light';
    }
    return 'dark';
  }

  function applyThemeToAllTabs() {
    const mode = resolveEffectiveTermMode();
    const palette = TERM_THEMES[mode] || TERM_THEMES.dark;
    const pref = getTermPref();

    const lbl = document.getElementById('termThemeLabel');
    if (lbl) {
      lbl.textContent = pref === 'auto' ? 'Auto' : (pref === 'light' ? 'Light' : 'Dark');
    }

    const container = document.getElementById('terminalsContainer');
    if (container) {
      container.style.backgroundColor = palette.background;
      container.setAttribute('data-term-mode', mode);
    }

    Object.keys(tabs).forEach(id => {
      const tab = tabs[id];
      if (tab && tab.term) {
        tab.term.options.theme = palette;
        tab.term.options.minimumContrastRatio = (mode === 'hc' || mode === 'light') ? 7 : 4.5;
        if (typeof tab.term.refresh === 'function' && tab.term.rows > 0) {
          tab.term.refresh(0, tab.term.rows - 1);
        }
      }
    });
  }

  function cycleTermTheme() {
    const current = getTermPref();
    const next = current === 'auto' ? 'dark' : (current === 'dark' ? 'light' : 'auto');
    try {
      localStorage.setItem('lp_term_theme', next);
    } catch (_) {}
    applyThemeToAllTabs();
  }

  function startHeartbeat() {
    stopHeartbeat();
    heartbeatTimer = setInterval(() => {
      if (socket && socket.connected) {
        socket.emit('terminal:ping');
      }
    }, 20000);
  }

  function stopHeartbeat() {
    if (heartbeatTimer) {
      clearInterval(heartbeatTimer);
      heartbeatTimer = null;
    }
  }

  function updateStatusUI(status, customMsg = null) {
    const badge = document.getElementById('terminalStatusBadge');
    const textEl = document.getElementById('terminalStatusText');
    const reconnectBtn = document.getElementById('terminalReconnectBtn');
    if (!badge || !textEl) return;

    badge.className = 'badge d-inline-flex align-items-center gap-1 ' +
      (status === 'connected' ? 'bg-success-subtle text-success border border-success-subtle' :
       status === 'reconnecting' ? 'bg-warning-subtle text-warning border border-warning-subtle' :
       'bg-danger-subtle text-danger border border-danger-subtle');

    textEl.textContent = customMsg || (
      status === 'connected' ? 'Connected' :
      status === 'reconnecting' ? 'Reconnecting...' :
      'Disconnected'
    );

    if (reconnectBtn) {
      if (status === 'connected') {
        reconnectBtn.classList.add('d-none');
      } else {
        reconnectBtn.classList.remove('d-none');
      }
    }
  }

  async function init() {
    await LP.init();
    if (!LP.state.accessToken) return;

    applyThemeToAllTabs();
    if (!themeObserver && typeof MutationObserver !== 'undefined') {
      themeObserver = new MutationObserver(() => applyThemeToAllTabs());
      themeObserver.observe(document.documentElement, { attributes: true, attributeFilter: ['class', 'data-theme'] });
    }

    const urlParams = new URLSearchParams(window.location.search);
    nodeId = urlParams.get('nodeId');
    initialCwd = urlParams.get('path') || urlParams.get('cwd');

    if (nodeId) {
      const titleEl = document.querySelector('.lp-page-title');
      if (titleEl) titleEl.innerHTML = '<i class="bi bi-terminal me-2"></i>Web Terminal (Remote Node)';
    }

    if (initialCwd) {
      const subTitleEl = document.querySelector('.lp-page-subtitle');
      if (subTitleEl) subTitleEl.innerHTML = `Direct shell access to <code class="text-info" style="font-size:12px;">${LP.escHtml(initialCwd)}</code>`;
    }

    const savedUser = sessionStorage.getItem('lp_terminal_user');
    if (savedUser) {
      // Set the input value just in case
      const inputEl = document.getElementById('osUser');
      if (inputEl) inputEl.value = savedUser;
    } else {
      // Show modal
      loginModal = new bootstrap.Modal(document.getElementById('terminalLoginModal'));
      loginModal.show();
      
      // Auto focus input
      document.getElementById('terminalLoginModal').addEventListener('shown.bs.modal', () => {
        document.getElementById('osUser').focus();
      });
    }

    // Init Socket with dynamic auth token and proxy/Cloudflare-friendly polling-first upgrade
    socket = io('/terminal', {
      auth: (cb) => {
        const token = LP.state.accessToken || localStorage.getItem('lp_token');
        cb({ token });
      },
      transports: ['polling', 'websocket'],
      upgrade: true,
      reconnection: true,
      reconnectionAttempts: Infinity,
      reconnectionDelay: 1000,
      reconnectionDelayMax: 5000,
      timeout: 30000,
    });

    socket.on('connect', () => {
      updateStatusUI('connected');
      startHeartbeat();

      // Reattach existing sessions or create new ones for uninitialized tabs
      Object.keys(tabs).forEach(id => {
        const tab = tabs[id];
        if (tab && tab.term) {
          if (tab.sessionId && !tab.needsRecreate) {
            socket.emit('terminal:attach', {
              sessionId: tab.sessionId,
              cols: tab.term.cols || 80,
              rows: tab.term.rows || 24,
              lastOffset: tab.lastOffset || 0,
            });
          } else if (!tab.creating) {
            tab.needsRecreate = false;
            tab.sessionId = null;
            tab.lastOffset = 0;
            tab.creating = true;
            if (!pendingTabsQueue.includes(id)) pendingTabsQueue.push(id);
            tab.term.write('\r\n\x1b[32m[Connected. Initializing shell session...]\x1b[0m\r\n');
            socket.emit('terminal:create', {
              tabId: id,
              cols: tab.term.cols || 80,
              rows: tab.term.rows || 24,
              shell: 'bash',
              osUser: tab.osUser || selectedOsUser,
              nodeId: nodeId,
              cwd: initialCwd
            });
          }
        }
      });

      if (activeTabId && tabs[activeTabId]) {
        setTimeout(() => {
          try {
            tabs[activeTabId].fitAddon.fit();
            tabs[activeTabId].term.focus();
          } catch (_) {}
        }, 50);
      }
    });

    socket.on('terminal:created', (data) => {
      const targetTabId = (data.tabId && tabs[data.tabId])
        ? data.tabId
        : (pendingTabsQueue.shift() || Object.keys(tabs).find(id => !tabs[id].sessionId));
      if (targetTabId && tabs[targetTabId]) {
        const idx = pendingTabsQueue.indexOf(targetTabId);
        if (idx !== -1) pendingTabsQueue.splice(idx, 1);
        tabs[targetTabId].sessionId = data.sessionId;
        tabs[targetTabId].creating = false;
        tabs[targetTabId].needsRecreate = false;
        tabs[targetTabId].lastOffset = 0;
      }
    });

    socket.on('terminal:attached', (data) => {
      const tabId = Object.keys(tabs).find(id => tabs[id].sessionId === data.sessionId);
      if (tabId && tabs[tabId]) {
        const tab = tabs[tabId];
        tab.needsRecreate = false;
        if (data.missedOutput) {
          tab.term.write(data.missedOutput);
        }
        if (typeof data.offset === 'number') {
          tab.lastOffset = data.offset;
        }
        tab.term.write('\r\n\x1b[32m[Connection restored. Session resumed.]\x1b[0m\r\n');
      }
    });

    socket.on('terminal:pong', () => {
      // Heartbeat acknowledged
    });

    socket.on('terminal:data', (data) => {
      const tabId = Object.keys(tabs).find(id => tabs[id].sessionId === data.sessionId);
      if (tabId) {
        const tab = tabs[tabId];
        tab.term.write(data.data);
        if (typeof data.offset === 'number') {
          tab.lastOffset = data.offset;
        }
        if (tabId === activeTabId) {
          lastOutputBuffer.push(data.data);
          if (lastOutputBuffer.length > 500) lastOutputBuffer.shift();

          const lowerData = data.data.toLowerCase();
          if (lowerData.includes('command not found') || 
              lowerData.includes('permission denied') || 
              lowerData.includes('no such file or directory') || 
              lowerData.includes('error:') || 
              lowerData.includes('failed:')) {
            const btn = document.getElementById('aiTerminalFixBtn');
            if (btn) btn.classList.remove('d-none');
          }
        }
      }
    });

    socket.on('terminal:exit', (data) => {
      const tabId = Object.keys(tabs).find(id => tabs[id].sessionId === data.sessionId);
      if (tabId) {
        const tab = tabs[tabId];
        tab.term.write(`\r\n\x1b[33m[Process exited with code ${data.exitCode ?? 0}]\x1b[0m\r\n`);
        tab.sessionId = null;
        tab.needsRecreate = true;
        tab.lastOffset = 0;
      }
    });

    socket.on('terminal:error', (data) => {
      console.error('Terminal Error:', data);
      if (data && data.code === 'SESSION_NOT_FOUND') {
        const targetTabId = Object.keys(tabs).find(id => tabs[id].sessionId === data.sessionId) || activeTabId;
        if (targetTabId && tabs[targetTabId]) {
          const tab = tabs[targetTabId];
          tab.sessionId = null;
          tab.needsRecreate = false;
          tab.lastOffset = 0;
          if (!pendingTabsQueue.includes(targetTabId)) pendingTabsQueue.push(targetTabId);
          tab.term.write('\r\n\x1b[33m[Previous session expired. Starting a new session...]\x1b[0m\r\n');
          if (socket && socket.connected) {
            tab.creating = true;
            socket.emit('terminal:create', {
              tabId: targetTabId,
              cols: tab.term.cols || 80,
              rows: tab.term.rows || 24,
              shell: 'bash',
              osUser: tab.osUser || selectedOsUser,
              nodeId: nodeId,
              cwd: initialCwd
            });
          }
        }
        return;
      }
      const tabId = Object.keys(tabs).find(id => tabs[id].sessionId === data.sessionId) || activeTabId;
      if (tabId && tabs[tabId]) {
        tabs[tabId].term.write(`\r\n\x1b[31mTerminal Error: ${data.message || 'Unknown error'}\x1b[0m\r\n`);
      }
    });

    socket.on('disconnect', async (reason) => {
      stopHeartbeat();
      updateStatusUI('reconnecting', `Disconnected (${reason})`);
      Object.keys(tabs).forEach(id => {
        const tab = tabs[id];
        if (tab && tab.term) {
          tab.term.write('\r\n\x1b[33m[Connection lost. Attempting to resume session...]\x1b[0m\r\n');
        }
      });
      // Socket.IO does not auto-reconnect after server-initiated disconnect (e.g. expired 15m JWT)
      if (reason === 'io server disconnect' && socket) {
        try {
          await LP.refreshToken();
        } catch (_) {}
        setTimeout(() => {
          if (socket && !socket.connected) socket.connect();
        }, 1000);
      }
    });

    socket.on('connect_error', async (err) => {
      console.warn('Terminal WS Connect Error:', err.message);
      updateStatusUI('reconnecting', 'Authenticating / Reconnecting...');
      try {
        const refreshed = await LP.refreshToken();
        if (refreshed && socket && !socket.connected) {
          socket.connect();
        }
      } catch (_) {}
    });

    // Handle tab wake / visibility change
    document.addEventListener('visibilitychange', () => {
      if (!document.hidden) {
        if (socket && !socket.connected) {
          updateStatusUI('reconnecting', 'Waking connection...');
          socket.connect();
        } else if (activeTabId && tabs[activeTabId]) {
          try {
            tabs[activeTabId].fitAddon.fit();
            tabs[activeTabId].term.focus();
          } catch (_) {}
        }
      }
    });

    if (savedUser) {
      connect(savedUser);
    }
  }

  function connect(osUser) {
    if (!osUser) return;
    selectedOsUser = osUser;
    sessionStorage.setItem('lp_terminal_user', osUser);
    if (loginModal) loginModal.hide();
    addTab();
  }

  function addTab() {
    tabCounter++;
    const tabId = `tab-${tabCounter}`;
    
    // Create UI elements
    const tabList = document.getElementById('tabList');
    const btn = document.createElement('button');
    btn.className = 'btn btn-sm btn-outline-secondary';
    btn.id = `btn-${tabId}`;
    btn.innerHTML = `Tab ${tabCounter} <i class="bi bi-x" data-lp-on-click="${LP.registerInlineHandler('click', function (event) { event.stopPropagation(); TerminalPage.closeTab((tabId))
    })}"></i>`;
    btn.addEventListener('click', () => switchTab(tabId));
    btn.style.fontSize = '12px';
    tabList.appendChild(btn);

    const container = document.getElementById('terminalsContainer');
    const termDiv = document.createElement('div');
    termDiv.id = `term-${tabId}`;
    termDiv.style.width = '100%';
    termDiv.style.height = '100%';
    termDiv.style.display = 'none';
    container.appendChild(termDiv);

    // Initialize xterm with opaque canvas (sharp subpixel font rendering) & theme-synced ANSI palette
    const mode = resolveEffectiveTermMode();
    const palette = TERM_THEMES[mode] || TERM_THEMES.dark;
    if (container) {
      container.style.backgroundColor = palette.background;
      container.setAttribute('data-term-mode', mode);
    }
    const term = new Terminal({
      fontFamily: '"JetBrains Mono", "Fira Code", "Cascadia Code", Consolas, monospace',
      fontSize: 14,
      lineHeight: 1.3,
      fontWeight: '400',
      fontWeightBold: '600',
      theme: palette,
      minimumContrastRatio: mode === 'hc' ? 7 : 4.5,
      cursorBlink: true,
      allowTransparency: false,
      scrollback: 10000,
    });
    const fitAddon = new FitAddon.FitAddon();
    term.loadAddon(fitAddon);
    
    // Store in tabs
    tabs[tabId] = { term, fitAddon, sessionId: null, osUser: selectedOsUser, div: termDiv, btn: btn };

    term.open(termDiv);
    
    // Important: fit needs the div to be visible
    switchTab(tabId);

    term.onData((data) => {
      const tab = tabs[tabId];
      if (socket && tab.sessionId) {
        socket.emit('terminal:input', { sessionId: tab.sessionId, data });
      }
    });

    term.onResize((size) => {
      const tab = tabs[tabId];
      if (socket && tab.sessionId) {
        socket.emit('terminal:resize', { sessionId: tab.sessionId, cols: size.cols, rows: size.rows });
      }
    });

    if (socket && socket.connected) {
      tabs[tabId].creating = true;
      pendingTabsQueue.push(tabId);
      socket.emit('terminal:create', {
        tabId,
        cols: term.cols,
        rows: term.rows,
        shell: 'bash',
        osUser: selectedOsUser,
        nodeId: nodeId,
        cwd: initialCwd
      });
    }
  }

  function switchTab(tabId) {
    if (!tabs[tabId]) return;
    
    // Hide all
    Object.keys(tabs).forEach(id => {
      tabs[id].div.style.display = 'none';
      tabs[id].btn.classList.remove('active');
    });

    activeTabId = tabId;
    tabs[tabId].div.style.display = 'block';
    tabs[tabId].btn.classList.add('active');
    
    // Fit and focus
    setTimeout(() => {
      tabs[tabId].fitAddon.fit();
      tabs[tabId].term.focus();
    }, 10);
  }

  function closeTab(tabId) {
    if (!tabs[tabId]) return;
    if (Object.keys(tabs).length <= 1) {
      LP.toast('Cannot close the last tab', 'warning');
      return;
    }

    const tab = tabs[tabId];
    if (tab.sessionId && socket) {
      socket.emit('terminal:kill', { sessionId: tab.sessionId });
    }
    
    tab.term.dispose();
    tab.div.remove();
    tab.btn.remove();
    delete tabs[tabId];

    if (activeTabId === tabId) {
      const remainingIds = Object.keys(tabs);
      switchTab(remainingIds[remainingIds.length - 1]);
    }
  }

  window.addEventListener('resize', () => {
    if (activeTabId && tabs[activeTabId]) {
      try { tabs[activeTabId].fitAddon.fit(); } catch (e) {}
    }
  });

  function insertSnippet(cmd) {
    if (activeTabId && tabs[activeTabId]) {
      const tab = tabs[activeTabId];
      if (socket && tab.sessionId) {
        socket.emit('terminal:input', { sessionId: tab.sessionId, data: cmd + '\n' });
        tab.term.focus();
      }
    }
  }

  function sendKey(keyName) {
    if (!activeTabId || !tabs[activeTabId]) return;
    const tab = tabs[activeTabId];
    if (!socket || !tab.sessionId) return;
    const map = {
      tab: '\t',
      esc: '\x1b',
      'ctrl-c': '\x03',
      'ctrl-d': '\x04',
      'ctrl-l': '\x0c',
      up: '\x1b[A',
      down: '\x1b[B',
      right: '\x1b[C',
      left: '\x1b[D',
      pipe: '|',
      slash: '/',
      sudo: 'sudo ',
    };
    const seq = map[String(keyName || '').toLowerCase()];
    if (!seq) return;
    socket.emit('terminal:input', { sessionId: tab.sessionId, data: seq });
    tab.term.focus();
  }

  function cleanAnsi(str) {
    if (!str) return '';
    return str.replace(/\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])/g, '');
  }

  function getLatestOutputText() {
    const raw = lastOutputBuffer.join('');
    return cleanAnsi(raw).trim();
  }

  function askAIFix() {
    openCopilotModal('fix');
  }

  let copilotModal = null;
  let currentGeneratedCommand = '';
  let currentFixCommand = '';

  function openCopilotModal(activeTab = 'generate') {
    if (!copilotModal) {
      copilotModal = new bootstrap.Modal(document.getElementById('terminalCopilotModal'));
    }

    const btn = document.getElementById('aiTerminalFixBtn');
    if (btn) btn.classList.add('d-none');

    copilotModal.show();

    setTimeout(() => {
      if (activeTab === 'fix') {
        const fixTabTrigger = document.getElementById('tab-fix-btn');
        if (fixTabTrigger) {
          const tab = new bootstrap.Tab(fixTabTrigger);
          tab.show();
        }
        const logInput = document.getElementById('fixLogInput');
        if (logInput) {
          logInput.value = getLatestOutputText();
          analyzeTerminalError();
        }
      } else if (activeTab === 'chat') {
        const chatTabTrigger = document.getElementById('tab-chat-btn');
        if (chatTabTrigger) {
          const tab = new bootstrap.Tab(chatTabTrigger);
          tab.show();
        }
        const chatInput = document.getElementById('modalChatInput');
        if (chatInput) chatInput.focus();
      } else {
        const genTabTrigger = document.getElementById('tab-generate-btn');
        if (genTabTrigger) {
          const tab = new bootstrap.Tab(genTabTrigger);
          tab.show();
        }
        const input = document.getElementById('copilotPromptInput');
        if (input) input.focus();
      }
    }, 250);
  }

  function setQuickPrompt(promptText) {
    const input = document.getElementById('copilotPromptInput');
    if (input) {
      input.value = promptText;
      generateCopilotCommand();
    }
  }

  async function generateCopilotCommand() {
    const input = document.getElementById('copilotPromptInput');
    const prompt = input?.value?.trim();
    if (!prompt) return;

    try {
      LP.loading(true);
      const res = await LP.api('/terminal/copilot/generate', {
        method: 'POST',
        body: JSON.stringify({ prompt, context: { cwd: initialCwd } }),
      });
      LP.loading(false);

      if (res && res.data) {
        currentGeneratedCommand = res.data.command;
        const resultBox = document.getElementById('copilotResultBox');
        const cmdOutput = document.getElementById('copilotCommandOutput');
        const explOutput = document.getElementById('copilotExplanation');
        const riskBadge = document.getElementById('copilotRiskBadge');

        if (resultBox) resultBox.classList.remove('d-none');
        if (cmdOutput) cmdOutput.textContent = res.data.command;
        if (explOutput) explOutput.textContent = res.data.explanation;
        if (riskBadge) {
          const r = res.data.safety?.riskLevel || 'low';
          riskBadge.className = `lp-badge lp-badge-${r === 'critical' ? 'danger' : r === 'medium' ? 'warning' : 'success'}`;
          riskBadge.textContent = r.toUpperCase();
        }
      }
    } catch (err) {
      LP.loading(false);
      LP.toast(err.message || 'Failed to generate command', 'error');
    }
  }

  function isSystemModifyingCommand(cmd) {
    if (!cmd) return false;
    return /\b(?:systemctl|service|apt|apt-get|yum|dnf|pacman|rm|kill|pkill|killall|chown|chmod|sed|docker\s+(?:rm|stop|restart|kill)|ufw|iptables|reboot|shutdown|mkfs|dd|truncate)\b/i.test(cmd);
  }

  async function confirmAndExecuteInTerminal(cmd, title = 'Confirm Command Execution') {
    if (!cmd) return;
    const cleanCmd = cmd.trim();
    const isModifying = isSystemModifyingCommand(cleanCmd);

    const safeCmdHtml = LP.escHtml ? LP.escHtml(cleanCmd) : cleanCmd.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    const msg = isModifying
      ? `<div class="text-warning mb-2"><i class="bi bi-exclamation-triangle-fill me-1"></i><strong>Warning:</strong> This command modifies system configuration or server services.</div><code>${safeCmdHtml}</code><br><br>Are you sure you want to execute this command in the active terminal?`
      : `Execute the following command in the active terminal session?<br><br><code>${safeCmdHtml}</code>`;

    const confirmed = await LP.confirm(msg, title);
    if (!confirmed) return;

    if (socket && activeTabId && tabs[activeTabId] && tabs[activeTabId].sessionId) {
      socket.emit('terminal:input', { sessionId: tabs[activeTabId].sessionId, data: cleanCmd + '\n' });
      if (copilotModal) copilotModal.hide();
      LP.toast('Command sent to terminal session', 'info');
    } else {
      LP.toast('Terminal session is not connected', 'warning');
    }
  }

  function copyCopilotCommand() {
    if (!currentGeneratedCommand) return;
    LP.copy(currentGeneratedCommand, 'Command copied to clipboard');
  }

  async function runCopilotCommand() {
    if (!currentGeneratedCommand) return;
    await confirmAndExecuteInTerminal(currentGeneratedCommand, 'Confirm AI Copilot Command');
  }

  async function analyzeTerminalError() {
    const logInput = document.getElementById('fixLogInput');
    const logText = logInput?.value?.trim() || getLatestOutputText();
    if (!logText) {
      LP.toast('No error log detected', 'warning');
      return;
    }

    try {
      LP.loading(true);
      const res = await LP.post('/ai/chat', {
        message: 'Please provide a brief analysis of this terminal error and include 1 actionable fix command.',
        context: { logType: 'terminal_error', logText, cwd: initialCwd },
      });
      LP.loading(false);

      if (res?.success && res.data) {
        const text = res.data.answer || '';
        const fixResultBox = document.getElementById('fixResultBox');
        const fixExplanationOutput = document.getElementById('fixExplanationOutput');
        const fixCmdContainer = document.getElementById('fixCmdContainer');
        const fixCommandOutput = document.getElementById('fixCommandOutput');

        if (fixResultBox) fixResultBox.classList.remove('d-none');

        // Extract code block if any
        const codeMatch = text.match(/`{3}(?:bash|sh)?\n?([\s\S]+?)`{3}/) || text.match(/`([^`\n]+)`/);
        if (codeMatch && codeMatch[1]) {
          currentFixCommand = codeMatch[1].trim();
          if (fixCmdContainer) fixCmdContainer.classList.remove('d-none');
          if (fixCommandOutput) fixCommandOutput.textContent = currentFixCommand;

          const fixRiskBadge = document.getElementById('fixRiskBadge');
          if (fixRiskBadge) {
            const isMod = isSystemModifyingCommand(currentFixCommand);
            fixRiskBadge.className = `lp-badge lp-badge-${isMod ? 'warning' : 'success'}`;
            fixRiskBadge.textContent = isMod ? 'MODIFIES SYSTEM' : 'SAFE / READ-ONLY';
          }
        } else {
          currentFixCommand = '';
          if (fixCmdContainer) fixCmdContainer.classList.add('d-none');
        }

        // Format explanation
        let formatted = text
          .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
          .replace(/`{3}([\s\S]+?)`{3}/g, '<pre style="background:var(--pk-surface-2); border:1px solid var(--pk-border); color:var(--text-primary); padding:8px; border-radius:6px; font-family:monospace; margin-top:5px; white-space:pre-wrap;">$1</pre>')
          .replace(/`([^`]+)`/g, '<code style="background:var(--pk-surface-2); border:1px solid var(--pk-border); padding:2px 4px; border-radius:4px; font-family:monospace;">$1</code>')
          .replace(/\*\*([^\*]+)\*\*/g, '<strong>$1</strong>')
          .replace(/\n/g, '<br>');

        if (fixExplanationOutput) fixExplanationOutput.innerHTML = formatted;
      }
    } catch (err) {
      LP.loading(false);
      LP.toast('Failed to analyze error: ' + err.message, 'error');
    }
  }

  function copyFixCommand() {
    if (!currentFixCommand) return;
    LP.copy(currentFixCommand, 'Solution command copied to clipboard');
  }

  async function runFixCommand() {
    if (!currentFixCommand) return;
    await confirmAndExecuteInTerminal(currentFixCommand, 'Confirm AI Solution Command');
  }

  async function sendModalChatMessage() {
    const input = document.getElementById('modalChatInput');
    const message = input?.value?.trim();
    if (!message) return;
    input.value = '';

    const container = document.getElementById('modalChatMessages');
    if (!container) return;

    // Append user message
    const userDiv = document.createElement('div');
    userDiv.style.cssText = 'background:rgba(99,102,241,0.18); padding:10px 14px; border-radius:12px; max-width:85%; align-self:flex-end; color:var(--text-primary); word-break:break-word; line-height:1.4; border:1px solid rgba(99,102,241,0.3);';
    userDiv.textContent = message;
    container.appendChild(userDiv);
    container.scrollTop = container.scrollHeight;

    // Typing indicator
    const typingDiv = document.createElement('div');
    typingDiv.style.cssText = 'background:var(--pk-surface-1); padding:10px 14px; border-radius:12px; max-width:85%; align-self:flex-start; color:var(--text-muted); font-style:italic; border:1px solid var(--pk-border);';
    typingDiv.innerHTML = '<span class="spinner-border spinner-border-sm text-primary me-2"></span>AI is analyzing...';
    container.appendChild(typingDiv);
    container.scrollTop = container.scrollHeight;

    try {
      const res = await LP.post('/ai/chat', {
        message,
        context: { logType: 'terminal_chat', logText: getLatestOutputText(), cwd: initialCwd },
      });
      typingDiv.remove();

      if (res?.success && res.data) {
        const aiDiv = document.createElement('div');
        aiDiv.style.cssText = 'background:var(--pk-surface-1); padding:12px 14px; border-radius:12px; max-width:90%; align-self:flex-start; color:var(--text-secondary); line-height:1.5; border:1px solid var(--pk-border);';

        let text = res.data.answer || '';
        text = text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
        text = text.replace(/`{3}(?:bash|sh)?\n?([\s\S]+?)`{3}/g, (match, code) => {
          const cleanCode = code.replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"');
          let b64 = '';
          try {
            b64 = btoa(unescape(encodeURIComponent(cleanCode.trim())));
          } catch (_) {
            b64 = '';
          }
          return `<div class="position-relative my-2">
            <div class="d-flex justify-content-between align-items-center mb-1 px-1">
              <span class="text-muted" style="font-size:11px; font-family:monospace;">bash</span>
              <button class="btn btn-sm btn-primary py-0 px-2" style="font-size:11px;" data-lp-on-click="${LP.registerInlineHandler('click', function (_event) { TerminalPage.insertCodeFromB64((b64))
    })}"><i class="bi bi-play-fill"></i> Run in Terminal</button>
            </div>
            <pre style="background:var(--pk-surface-2); color:var(--text-primary); padding:10px; border-radius:6px; font-family:'JetBrains Mono', monospace; font-size:12.5px; border:1px solid var(--pk-border); white-space:pre-wrap; margin:0;">${code}</pre>
          </div>`;
        });
        text = text.replace(/`([^`]+)`/g, '<code style="background:var(--pk-surface-2); border:1px solid var(--pk-border); padding:2px 4px; border-radius:4px; font-family:monospace;">$1</code>');
        text = text.replace(/\*\*([^\*]+)\*\*/g, '<strong>$1</strong>');
        text = text.replace(/\n/g, '<br>');

        aiDiv.innerHTML = text;
        container.appendChild(aiDiv);
      } else {
        const errDiv = document.createElement('div');
        errDiv.style.cssText = 'background:rgba(239,68,68,0.1); padding:10px 14px; border-radius:12px; max-width:85%; align-self:flex-start; color:var(--accent-danger);';
        errDiv.textContent = 'Failed to reach AI assistant.';
        container.appendChild(errDiv);
      }
    } catch (err) {
      typingDiv.remove();
      const errDiv = document.createElement('div');
      errDiv.style.cssText = 'background:rgba(239,68,68,0.1); padding:10px 14px; border-radius:12px; max-width:85%; align-self:flex-start; color:var(--accent-danger);';
      errDiv.textContent = 'AI connection error: ' + err.message;
      container.appendChild(errDiv);
    }
    container.scrollTop = container.scrollHeight;
  }

  async function insertCodeToTerminal(cmd) {
    if (!cmd) return;
    await confirmAndExecuteInTerminal(cmd, 'Confirm Run in Terminal');
  }

  async function insertCodeFromB64(b64) {
    try {
      const code = decodeURIComponent(escape(atob(b64)));
      await confirmAndExecuteInTerminal(code, 'Confirm Run in Terminal');
    } catch (e) {
      LP.toast('Invalid command format', 'error');
    }
  }

  async function reconnect() {
    updateStatusUI('reconnecting', 'Reconnecting...');
    LP.toast('Reconnecting terminal session...', 'info');
    try {
      await LP.refreshToken();
    } catch (_) {}

    if (socket) {
      socket.auth = { token: LP.state.accessToken || localStorage.getItem('lp_token') };
      if (socket.connected) {
        socket.disconnect();
      }
      socket.connect();
    }
  }

  function submitLogin(e) {
    if (e && e.preventDefault) e.preventDefault();
    const osUser = document.getElementById('osUser')?.value || '';
    return connect(osUser);
  }

  return {
    init,
    connect,
    submitLogin,
    reconnect,
    askAIFix,
    openCopilotModal,
    setQuickPrompt,
    generateCopilotCommand,
    copyCopilotCommand,
    runCopilotCommand,
    analyzeTerminalError,
    copyFixCommand,
    runFixCommand,
    sendModalChatMessage,
    addTab,
    switchTab,
    closeTab,
    cycleTermTheme,
    insertSnippet,
    sendKey,
    insertCodeToTerminal,
    insertCodeFromB64,
  };
})();

// [FIX] Expose to window for LP.call() resolution
window.TerminalPage = TerminalPage;

document.addEventListener('DOMContentLoaded', () => {
  TerminalPage.init();
});
