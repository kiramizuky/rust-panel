/**
 * Settings - Profile logic
 */

const ProfilePage = (() => {
  async function init() {
    await LP.init();
    await loadProfile();
    await loadAiSettings();
    await loadPasskeys();
    await loadPushStatus();
  }

  // ── WebAuthn / Passkey Helper Functions ──
  function b64urlToBuf(b64url) {
    const padding = '='.repeat((4 - (b64url.length % 4)) % 4);
    const base64 = (b64url + padding).replace(/\-/g, '+').replace(/_/g, '/');
    const rawData = window.atob(base64);
    const arr = new Uint8Array(rawData.length);
    for (let i = 0; i < rawData.length; ++i) arr[i] = rawData.charCodeAt(i);
    return arr.buffer;
  }

  function bufToB64url(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = '';
    for (let i = 0; i < bytes.byteLength; i++) binary += String.fromCharCode(bytes[i]);
    return window.btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
  }

  async function loadPasskeys() {
    const container = document.getElementById('passkeyList');
    if (!container) return;

    try {
      const res = await LP.get('/auth/passkey/list');
      if (LP.asArray(res?.data, 'passkeys').length > 0) {
        container.innerHTML = LP.asArray(res.data, 'passkeys').map(k => `
          <div class="d-flex align-items-center justify-content-between p-2 rounded" style="background:var(--pk-surface-2); border:1px solid var(--pk-border);">
            <div style="display:flex; align-items:center; gap:8px; overflow:hidden;">
              <i class="bi bi-shield-check text-primary" style="font-size:16px;"></i>
              <div style="min-width:0;">
                <div style="font-size:12px; font-weight:600; color:var(--text-primary); text-overflow:ellipsis; overflow:hidden; white-space:nowrap;">${LP.escHtml(k.deviceName)}</div>
                <small class="text-muted" style="font-size:10px;">Added: ${LP.formatDateOnly(k.createdAt || k.created_at)}</small>
              </div>
            </div>
            <button class="btn-lp btn-lp-ghost text-danger btn-lp-sm" data-lp-on-click="${LP.registerInlineHandler('click', function (_event) { ProfilePage.deletePasskey((k.id))
    })}" title="Delete Passkey" style="padding:2px 6px;">
              <i class="bi bi-trash"></i>
            </button>
          </div>
        `).join('');
      } else {
        container.innerHTML = '<p class="text-muted mb-0" style="font-size:11.5px;">No passkeys registered yet.</p>';
      }
    } catch {
      container.innerHTML = '<p class="text-danger mb-0" style="font-size:11px;">Failed to load passkeys.</p>';
    }
  }

  async function registerPasskey() {
    if (!window.PublicKeyCredential) {
      LP.toast('Passkeys / WebAuthn is not supported on this browser.', 'error');
      return;
    }

    const deviceName = await LP.prompt('Enter a friendly name for this passkey (e.g. MacBook Touch ID, YubiKey 5):', 'Security Key / Device', 'Register Passkey');
    if (!deviceName) return;

    LP.toast('Follow your device prompt to register passkey...', 'info');

    try {
      const optRes = await LP.get('/auth/passkey/register-options');
      if (!optRes?.data) throw new Error(optRes?.message || 'Failed to get registration options');

      const options = optRes.data;
      const publicKeyOpts = {
        ...options,
        challenge: b64urlToBuf(options.challenge),
        user: {
          ...options.user,
          id: b64urlToBuf(options.user.id),
        },
      };
      if (Array.isArray(publicKeyOpts.excludeCredentials)) {
        publicKeyOpts.excludeCredentials = publicKeyOpts.excludeCredentials.map(c => ({
          ...c,
          id: b64urlToBuf(c.id),
        }));
      }

      const credential = await navigator.credentials.create({ publicKey: publicKeyOpts });
      if (!credential) throw new Error('Passkey registration cancelled');

      const responsePayload = {
        id: credential.id,
        rawId: bufToB64url(credential.rawId),
        type: credential.type,
        response: {
          clientDataJSON: bufToB64url(credential.response.clientDataJSON),
          attestationObject: bufToB64url(credential.response.attestationObject),
          transports: credential.response.getTransports ? credential.response.getTransports() : ['internal'],
        },
      };

      const verifyRes = await LP.post('/auth/passkey/register-verify', {
        response: responsePayload,
        deviceName,
      });

      if (verifyRes?.success) {
        LP.toast('Passkey registered successfully!', 'success');
        loadPasskeys();
      } else {
        throw new Error(verifyRes?.message || 'Verification failed');
      }
    } catch (err) {
      if (err.name !== 'NotAllowedError') {
        LP.toast(err.message || 'Error registering passkey', 'error');
      }
    }
  }

  async function deletePasskey(id) {
    if (!(await LP.confirm('Delete this passkey? You will no longer be able to log in with this device.', 'Delete Passkey'))) return;

    try {
      const res = await LP.del(`/auth/passkey/${id}`);
      if (res?.success) {
        LP.toast('Passkey deleted', 'success');
        loadPasskeys();
      } else {
        LP.toast(res?.message || 'Failed to delete passkey', 'error');
      }
    } catch {
      LP.toast('Error deleting passkey', 'error');
    }
  }

  // ── WebPush Notification Management ──
  async function loadPushStatus() {
    const badge = document.getElementById('pushBadge');
    const btnToggle = document.getElementById('btnTogglePush');
    const btnTest = document.getElementById('btnTestPush');
    if (!badge || !btnToggle) return;

    if (!('serviceWorker' in navigator) || !('PushManager' in window)) {
      badge.textContent = 'Unsupported';
      badge.className = 'lp-badge lp-badge-secondary';
      btnToggle.disabled = true;
      btnToggle.textContent = 'Push Not Supported';
      return;
    }

    try {
      const reg = await navigator.serviceWorker.ready;
      const sub = await reg.pushManager.getSubscription();

      if (sub) {
        badge.textContent = 'Active';
        badge.className = 'lp-badge lp-badge-success';
        btnToggle.textContent = 'Disable Push Alerts';
        btnToggle.className = 'btn-lp btn-lp-ghost text-danger flex-1';
        if (btnTest) btnTest.style.display = 'inline-flex';
      } else {
        badge.textContent = 'Disabled';
        badge.className = 'lp-badge lp-badge-secondary';
        btnToggle.textContent = 'Enable Push Alerts';
        btnToggle.className = 'btn-lp btn-lp-primary flex-1';
        if (btnTest) btnTest.style.display = 'none';
      }
    } catch {
      badge.textContent = 'Error';
    }
  }

  async function togglePushSubscription() {
    const reg = await navigator.serviceWorker.ready;
    const sub = await reg.pushManager.getSubscription();

    if (sub) {
      // Unsubscribe
      try {
        await LP.post('/alerts/webpush/unsubscribe', { endpoint: sub.endpoint });
        await sub.unsubscribe();
        LP.toast('Push alerts disabled on this device', 'info');
        loadPushStatus();
      } catch (err) {
        LP.toast('Failed to unsubscribe', 'error');
      }
    } else {
      // Subscribe
      if (!window.Notification) {
        LP.toast('Notifications are not supported by this browser', 'error');
        return;
      }
      const perm = await window.Notification.requestPermission();
      if (perm !== 'granted') {
        LP.toast('Notification permission was denied in browser settings', 'error');
        return;
      }

      try {
        const keyRes = await LP.get('/alerts/webpush/vapid-public-key');
        if (!keyRes?.data?.publicKey) {
          throw new Error('VAPID public key not available from server');
        }

        const applicationServerKey = b64urlToBuf(keyRes.data.publicKey);
        const newSub = await reg.pushManager.subscribe({
          userVisibleOnly: true,
          applicationServerKey,
        });

        const subJson = newSub.toJSON();
        const saveRes = await LP.post('/alerts/webpush/subscribe', {
          subscription: subJson,
        });

        if (saveRes?.success) {
          LP.toast('Push notifications enabled successfully!', 'success');
          loadPushStatus();
        } else {
          throw new Error(saveRes?.message || 'Failed to save push subscription');
        }
      } catch (err) {
        LP.toast(err.message || 'Failed to subscribe to push notifications', 'error');
      }
    }
  }

  async function sendTestPush() {
    try {
      LP.toast('Dispatching test push notification...', 'info');
      const res = await LP.post('/alerts/test');
      if (res?.success) {
        LP.toast('Test notification dispatched!', 'success');
      } else {
        LP.toast(res?.message || 'Failed to send test alert', 'error');
      }
    } catch {
      LP.toast('Error sending test notification', 'error');
    }
  }

  async function loadProfile() {
    try {
      const res = await LP.get('/auth/profile');
      if (res.data && res.data.user) {
        const user = res.data.user;
        document.getElementById('profUsername').value = user.username || '';
        document.getElementById('profEmail').value = user.email || '';
        document.getElementById('profRole').value = (user.role?.name || '').toUpperCase();

        // [LOW-2 FIX] Show must-change-password banner if user hasn't changed default password
        const banner = document.getElementById('mustChangePwBanner');
        if (banner && user.mustChangePassword) {
          banner.style.display = 'block';
          banner.scrollIntoView({ behavior: 'smooth', block: 'center' });
        }

        // Update live avatar card elements
        document.getElementById('profileCardName').textContent = user.username || 'User';
        document.getElementById('profileCardEmail').textContent = user.email || 'No email set';
        document.getElementById('profileCardBadge').textContent = (user.role?.name || 'User').toUpperCase();

        // Update 2FA state
        const badge = document.getElementById('2faBadge');
        const btnToggle = document.getElementById('btnToggle2FA');
        const setupContainer = document.getElementById('2faSetupContainer');
        
        if (user.twoFactorEnabled) {
          badge.textContent = 'Enabled';
          badge.className = 'lp-badge lp-badge-success mt-1';
          btnToggle.textContent = 'Disable 2FA';
          btnToggle.className = 'btn-lp btn-lp-ghost text-danger';
          setupContainer.style.display = 'none';
        } else {
          badge.textContent = 'Disabled';
          badge.className = 'lp-badge lp-badge-danger mt-1';
          btnToggle.textContent = 'Enable 2FA';
          btnToggle.className = 'btn-lp btn-lp-primary';
        }
        ProfilePage.twoFactorEnabled = user.twoFactorEnabled;
      }
    } catch (err) {
      LP.toast('Failed to load profile details.', 'error');
    }
  }

  // [LOW-1 FIX] Password strength checker with visual progress bar
  function checkPasswordStrength() {
    const pw = document.getElementById('newPassword').value;
    const bar = document.getElementById('pwStrengthFill');
    const text = document.getElementById('pwStrengthText');
    if (!bar || !text) return;

    let score = 0;
    if (pw.length >= 12) score += 25;
    else if (pw.length >= 8) score += 10;
    if (/[A-Z]/.test(pw)) score += 25;
    if (/[a-z]/.test(pw)) score += 20;
    if (/[0-9]/.test(pw)) score += 15;
    if (/[^A-Za-z0-9]/.test(pw)) score += 15;

    bar.style.width = Math.min(score, 100) + '%';
    if (score < 40) {
      bar.className = 'progress-bar bg-danger';
      text.textContent = 'Weak — need uppercase, lowercase, number & special character (12+ chars)';
      text.style.color = '#f87171';
    } else if (score < 70) {
      bar.className = 'progress-bar bg-warning';
      text.textContent = 'Moderate — add more character variety or length';
      text.style.color = '#fbbf24';
    } else {
      bar.className = 'progress-bar bg-success';
      text.textContent = 'Strong password!';
      text.style.color = '#34d399';
    }
  }

  async function changePassword(e) {
    e.preventDefault();
    const currentPassword = document.getElementById('currentPassword').value;
    const newPassword = document.getElementById('newPassword').value;
    const confirmPassword = document.getElementById('confirmPassword').value;

    if (newPassword !== confirmPassword) {
      LP.toast('New passwords do not match.', 'error');
      return;
    }

    if (newPassword.length < 12) {
      LP.toast('Password must be at least 12 characters long.', 'error');
      return;
    }

    try {
      const res = await LP.post('/users/me/password', {
        currentPassword,
        newPassword
      });

      if (res?.success) {
        LP.toast('Password updated successfully', 'success');
        e.target.reset(); // Clear the form
      } else {
        LP.toast(res?.message || 'Failed to update password', 'error');
      }
    } catch (err) {
      LP.toast(err.message || 'Error updating password', 'error');
    }
  }

  let rawApiKey = '';

  async function regenerateApiKey() {
    if (!(await LP.confirm('Are you sure you want to generate a new API key? Any apps using the old key will lose access.', 'Generate API Key'))) return;
    
    const btn = document.getElementById('btnRegenApiKey');
    const oldHtml = btn.innerHTML;
    btn.innerHTML = '<i class="bi bi-arrow-clockwise spin"></i> ...';
    btn.disabled = true;

    try {
      const res = await LP.post('/users/me/api-key');
      if (res?.success && res.data?.apiKey) {
        rawApiKey = res.data.apiKey;
        
        const input = document.getElementById('profApiKey');
        input.value = rawApiKey;
        input.type = 'text'; // Show it initially
        
        // Enable visibility and copy buttons
        document.getElementById('btnToggleApiKey').disabled = false;
        document.getElementById('btnCopyApiKey').disabled = false;
        
        // Update eye icon state
        const eyeIcon = document.getElementById('btnToggleApiKey').querySelector('i');
        eyeIcon.className = 'bi bi-eye-slash';

        LP.toast('New API key generated successfully!', 'success');
      } else {
        LP.toast(res?.message || 'Failed to generate API key', 'error');
      }
    } catch (err) {
      LP.toast('Error generating API key', 'error');
    } finally {
      btn.innerHTML = oldHtml;
      btn.disabled = false;
    }
  }

  function toggleApiKeyVisibility() {
    const input = document.getElementById('profApiKey');
    const eyeIcon = document.getElementById('btnToggleApiKey').querySelector('i');
    
    if (input.type === 'password') {
      input.type = 'text';
      input.value = rawApiKey;
      eyeIcon.className = 'bi bi-eye-slash';
    } else {
      input.type = 'password';
      input.value = '••••••••••••••••••••••••••••••••';
      eyeIcon.className = 'bi bi-eye';
    }
  }

  async function copyApiKey() {
    if (!rawApiKey) return;
    LP.copy(rawApiKey, 'API Key copied to clipboard');
    const btn = document.getElementById('btnCopyApiKey');
    if (btn) {
      const oldHtml = btn.innerHTML;
      btn.innerHTML = '<i class="bi bi-check2"></i>';
      setTimeout(() => {
        btn.innerHTML = oldHtml;
      }, 2000);
    }
  }

  async function toggle2FA() {
    const setupContainer = document.getElementById('2faSetupContainer');
    
    if (ProfilePage.twoFactorEnabled) {
      const password = await LP.prompt('Enter your current password to disable 2FA:', '', 'Disable 2FA');
      if (!password) return;
      const code = await LP.prompt('Enter your current 6-digit 2FA Authenticator code:', '', 'Verify 2FA Code');
      if (!code) return;

      try {
        const res = await LP.post('/auth/2fa/disable', { password, code: code.trim(), otp: code.trim() });
        if (res?.success) {
          LP.toast('2FA has been disabled.', 'success');
          loadProfile();
        } else {
          LP.toast(res?.message || 'Failed to disable 2FA', 'error');
        }
      } catch (err) {
        LP.toast('Error disabling 2FA', 'error');
      }
    } else {
      if (setupContainer.style.display === 'none') {
        try {
          const res = await LP.post('/auth/2fa/setup');
          if (res?.success && res.data) {
            document.getElementById('2faQrCode').src = res.data.qrCode;
            document.getElementById('2faSecretKey').value = res.data.secret;
            setupContainer.style.display = 'block';
          } else {
            LP.toast(res?.message || 'Failed to initiate 2FA setup', 'error');
          }
        } catch (err) {
          LP.toast('Error initiating 2FA setup', 'error');
        }
      } else {
        setupContainer.style.display = 'none';
      }
    }
  }

  async function confirmEnable2FA() {
    const otp = document.getElementById('2faOtpCode').value.trim();
    if (!otp) {
      LP.toast('Please enter the authenticator OTP code.', 'error');
      return;
    }
    
    try {
      const res = await LP.post('/auth/2fa/enable', { code: otp, otp });
      if (res?.success) {
        LP.toast('2FA has been successfully enabled!', 'success');
        document.getElementById('2faOtpCode').value = '';
        loadProfile();
      } else {
        LP.toast(res?.message || 'Failed to verify OTP', 'error');
      }
    } catch (err) {
      LP.toast('Error verifying OTP', 'error');
    }
  }

  let aiKeys = [];

  async function loadAiSettings() {
    try {
      const res = await LP.get('/users/me/ai');
      const settings = res?.data?.aiSettings || res?.data;
      if (res?.success && settings) {
        document.getElementById('aiProvider').value = settings.provider || 'built-in';
        document.getElementById('aiApiKey').value = settings.apiKey || '';
        document.getElementById('aiModel').value = settings.model || '';
        if (Array.isArray(settings.keys) && settings.keys.length > 0) {
          aiKeys = settings.keys;
        } else if (settings.provider && settings.provider !== 'built-in' && (settings.hasApiKey || settings.apiKey)) {
          aiKeys = [{
            id: 'primary',
            label: `${settings.provider.toUpperCase()} Primary`,
            provider: settings.provider,
            model: settings.model || '',
            apiKey: settings.apiKey || '********',
            hasApiKey: true,
            enabled: true,
            isDefault: true,
          }];
        } else {
          aiKeys = [];
        }
        toggleAiFields();
        renderAiKeys();
      }
    } catch (e) {
      console.error('Failed to load AI settings', e);
    }
  }

  function renderAiKeys() {
    const el = document.getElementById('aiKeysList');
    if (!el) return;
    if (!aiKeys.length) {
      el.innerHTML = '<small class="text-muted">Belum ada AI key tersimpan.</small>';
      return;
    }
    el.innerHTML = aiKeys.map((k, idx) => {
      const hDef = LP.registerInlineHandler('click', () => ProfilePage.setDefaultAiKey(k.id));
      const hTog = LP.registerInlineHandler('click', () => ProfilePage.toggleAiKeyEnabled(k.id));
      const hUp = LP.registerInlineHandler('click', () => ProfilePage.moveAiKey(k.id, -1));
      const hDn = LP.registerInlineHandler('click', () => ProfilePage.moveAiKey(k.id, 1));
      const hDel = LP.registerInlineHandler('click', () => ProfilePage.deleteAiKey(k.id));
      return `
        <div class="d-flex justify-content-between align-items-center p-2 rounded" style="background:rgba(255,255,255,0.03); border:1px solid ${k.isDefault ? 'rgba(99,102,241,0.5)' : 'var(--glass-border)'}; font-size:11.5px;">
          <div style="min-width:0;">
            <div class="d-flex align-items-center gap-1 flex-wrap">
              <span class="badge bg-secondary" style="font-size:9px; text-transform:uppercase;">${LP.escHtml(k.provider)}</span>
              <strong class="text-truncate">${LP.escHtml(k.label || k.provider)}</strong>
              ${k.isDefault ? '<span class="badge bg-primary" style="font-size:9px;">DEFAULT</span>' : `<span class="badge bg-dark border border-secondary" style="font-size:9px;">FALLBACK #${idx}</span>`}
              ${k.enabled === false ? '<span class="badge bg-danger" style="font-size:9px;">OFF</span>' : ''}
            </div>
            <div class="text-muted font-mono text-truncate" style="font-size:10px;">${LP.escHtml(k.model || '(default model)')}</div>
          </div>
          <div class="d-flex align-items-center gap-1 flex-shrink-0 ms-2">
            ${!k.isDefault ? `<button type="button" class="btn btn-sm btn-outline-primary py-0 px-1" style="font-size:10px;" data-lp-on-click="${hDef}" title="Jadikan Default">Default</button>` : ''}
            <button type="button" class="btn btn-sm btn-outline-secondary py-0 px-1" style="font-size:10px;" data-lp-on-click="${hUp}" title="Naikkan prioritas"><i class="bi bi-arrow-up"></i></button>
            <button type="button" class="btn btn-sm btn-outline-secondary py-0 px-1" style="font-size:10px;" data-lp-on-click="${hDn}" title="Turunkan prioritas"><i class="bi bi-arrow-down"></i></button>
            <button type="button" class="btn btn-sm ${k.enabled === false ? 'btn-outline-warning' : 'btn-outline-success'} py-0 px-1" style="font-size:10px;" data-lp-on-click="${hTog}">${k.enabled === false ? 'Off' : 'On'}</button>
            <button type="button" class="btn btn-sm btn-outline-danger py-0 px-1" style="font-size:10px;" data-lp-on-click="${hDel}" title="Hapus"><i class="bi bi-trash"></i></button>
          </div>
        </div>
      `;
    }).join('');
  }

  function toggleAiFields() {
    const provider = document.getElementById('aiProvider').value;
    const keyGroup = document.getElementById('aiKeyGroup');
    const modelGroup = document.getElementById('aiModelGroup');
    const labelGroup = document.getElementById('aiLabelGroup');

    if (provider === 'built-in') {
      keyGroup.style.display = 'none';
      modelGroup.style.display = 'none';
      if (labelGroup) labelGroup.style.display = 'none';
    } else {
      keyGroup.style.display = 'block';
      modelGroup.style.display = 'block';
      if (labelGroup) labelGroup.style.display = 'block';
      
      const modelInput = document.getElementById('aiModel');
      const keyInput = document.getElementById('aiApiKey');
      if (provider === 'openai') {
        modelInput.placeholder = 'gpt-4o-mini';
        if (keyInput) keyInput.placeholder = 'sk-...';
      } else if (provider === 'gemini') {
        modelInput.placeholder = 'gemini-2.0-flash';
        if (keyInput) keyInput.placeholder = 'AIza...';
      } else if (provider === 'groq') {
        modelInput.placeholder = 'llama-3.3-70b-versatile';
        if (keyInput) keyInput.placeholder = 'gsk_...';
      } else if (provider === 'openrouter') {
        modelInput.placeholder = 'google/gemini-2.5-flash';
        if (keyInput) keyInput.placeholder = 'sk-or-...';
      }
    }
  }

  async function _persistAiKeys(toastMsg) {
    try {
      const res = await LP.put('/users/me/ai', { keys: aiKeys });
      if (res?.success) {
        LP.toast(toastMsg || 'AI keys updated successfully', 'success');
        await loadAiSettings();
      } else {
        LP.toast(res?.message || 'Failed to save AI keys', 'error');
      }
    } catch (err) {
      LP.toast('Error saving AI settings', 'error');
    }
  }

  async function saveAiSettings() {
    const provider = document.getElementById('aiProvider').value;
    if (provider === 'built-in') {
      aiKeys = [];
      return _persistAiKeys('Built-in mode activated');
    }
    const apiKey = document.getElementById('aiApiKey').value.trim();
    const model = document.getElementById('aiModel').value.trim() || document.getElementById('aiModel').placeholder;
    const label = document.getElementById('aiKeyLabel')?.value.trim() || `${provider.toUpperCase()} Default`;
    if (!apiKey) {
      return LP.toast('API Key wajib diisi', 'warning');
    }

    aiKeys = aiKeys.map(k => ({ ...k, isDefault: false }));
    const existingIdx = aiKeys.findIndex(k => k.provider === provider && k.label === label);
    const entry = {
      id: existingIdx >= 0 ? aiKeys[existingIdx].id : ('k_' + Date.now().toString(36)),
      label,
      provider,
      model,
      apiKey,
      enabled: true,
      isDefault: true,
    };
    if (existingIdx >= 0) aiKeys[existingIdx] = entry;
    else aiKeys.unshift(entry);
    return _persistAiKeys('Default AI key saved');
  }

  async function addFallbackAiKey() {
    const provider = document.getElementById('aiProvider').value;
    if (provider === 'built-in') {
      return LP.toast('Pilih provider AI (Groq, OpenAI, Gemini, OpenRouter) untuk fallback', 'warning');
    }
    const apiKey = document.getElementById('aiApiKey').value.trim();
    const model = document.getElementById('aiModel').value.trim() || document.getElementById('aiModel').placeholder;
    const label = document.getElementById('aiKeyLabel')?.value.trim() || `${provider.toUpperCase()} Fallback`;
    if (!apiKey || apiKey === '********') {
      return LP.toast('Masukkan API Key baru untuk fallback', 'warning');
    }
    aiKeys.push({
      id: 'k_' + Date.now().toString(36),
      label,
      provider,
      model,
      apiKey,
      enabled: true,
      isDefault: aiKeys.length === 0,
    });
    if (document.getElementById('aiKeyLabel')) document.getElementById('aiKeyLabel').value = '';
    document.getElementById('aiApiKey').value = '';
    return _persistAiKeys('Fallback AI key added');
  }

  async function setDefaultAiKey(id) {
    aiKeys = aiKeys.map(k => ({ ...k, isDefault: k.id === id }));
    await _persistAiKeys('Default AI key updated');
  }

  async function toggleAiKeyEnabled(id) {
    aiKeys = aiKeys.map(k => k.id === id ? { ...k, enabled: k.enabled === false } : k);
    await _persistAiKeys('AI key status updated');
  }

  async function moveAiKey(id, dir) {
    const idx = aiKeys.findIndex(k => k.id === id);
    const next = idx + dir;
    if (idx < 0 || next < 0 || next >= aiKeys.length) return;
    const tmp = aiKeys[idx];
    aiKeys[idx] = aiKeys[next];
    aiKeys[next] = tmp;
    await _persistAiKeys('Fallback priority updated');
  }

  async function deleteAiKey(id) {
    aiKeys = aiKeys.filter(k => k.id !== id);
    await _persistAiKeys('AI key removed');
  }

  async function updateProfile(e) {
    e.preventDefault();
    const btn = document.getElementById('btnSaveProfile');
    if (btn) {
      btn.disabled = true;
      btn.innerHTML = '<span class="spinner-border spinner-border-sm me-1"></span> Saving...';
    }
    const username = document.getElementById('profUsername').value.trim();
    const email = document.getElementById('profEmail').value.trim();

    try {
      const res = await LP.put('/users/me/profile', { username, email });
      if (res?.success) {
        LP.toast('Account details updated successfully!', 'success');
        loadProfile();
      } else {
        LP.toast(res?.message || 'Failed to update profile', 'error');
      }
    } catch (err) {
      LP.toast(err.message || 'Error updating profile', 'error');
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.innerHTML = '<i class="bi bi-check-lg me-1"></i> Save Account Details';
      }
    }
  }

  async function generateMobilePairing() {
    const btn = document.getElementById('btnGenMobilePair');
    const input = document.getElementById('mobilePairingUri');
    const copyBtn = document.getElementById('btnCopyPairingUri');
    if (btn) btn.disabled = true;
    const baseUrl = window.location.origin;
    const label = window.location.hostname || 'PanelKu Server';
    const tag = 'production';
    const applyUri = (uri) => {
      if (input) input.value = uri;
      if (copyBtn) copyBtn.disabled = false;
      const qrBox = document.getElementById('mobilePairingQrBox');
      const qrImg = document.getElementById('mobilePairingQrImg');
      if (qrBox && qrImg && window.PanelKuQR) {
        try {
          qrImg.src = window.PanelKuQR.toSvgDataUrl(uri, 4, 4);
          qrBox.style.display = 'block';
        } catch (err) {
          qrBox.style.display = 'none';
          console.warn('QR render skipped:', err);
        }
      }
      LP.toast('Mobile pairing link generated', 'success');
    };
    try {
      let res = await LP.post('/auth/mobile-pairing', { baseUrl, label, tag }).catch(() => null);
      if (res?.success && res.data?.pairingUri) {
        applyUri(res.data.pairingUri);
        return;
      }
      // Fallback for older server binaries without /api/auth/mobile-pairing
      const tokenName = `PanelKu Mobile (${new Date().toISOString().slice(0, 16).replace('T', ' ')})`;
      let tokRes = await LP.post('/auth/tokens', { name: tokenName, scopes: ['*:*'], expiresDays: 365 }).catch(() => null);
      if (!tokRes?.success || !tokRes.data?.token) {
        tokRes = await LP.post('/auth/tokens', {
          name: tokenName,
          scopes: ['system:read', 'monitor:read'],
          expiresDays: 365,
        }).catch(() => null);
      }
      if (tokRes?.success && tokRes.data?.token) {
        const uri = `panelku://pair?url=${encodeURIComponent(baseUrl)}&key=${encodeURIComponent(tokRes.data.token)}&label=${encodeURIComponent(label)}&tag=${encodeURIComponent(tag)}`;
        applyUri(uri);
        return;
      }
      LP.toast(res?.message || tokRes?.message || 'Failed to generate pairing link', 'error');
    } catch (err) {
      LP.toast(err.message || 'Error generating pairing link', 'error');
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  function copyPairingUri() {
    const input = document.getElementById('mobilePairingUri');
    if (!input || !input.value) return;
    LP.copy(input.value, 'Pairing link copied to clipboard');
  }

  return {
    init,
    updateProfile,
    changePassword,
    checkPasswordStrength,
    regenerateApiKey,
    toggleApiKeyVisibility,
    copyApiKey,
    generateMobilePairing,
    copyPairingUri,
    toggle2FA,
    confirmEnable2FA,
    toggleAiFields,
    saveAiSettings,
    addFallbackAiKey,
    setDefaultAiKey,
    toggleAiKeyEnabled,
    moveAiKey,
    deleteAiKey,
    loadAiSettings,
    registerPasskey,
    deletePasskey,
    loadPasskeys,
    togglePushSubscription,
    sendTestPush,
  };
})();

window.ProfilePage = ProfilePage;

document.addEventListener('DOMContentLoaded', () => {
  ProfilePage.init();
});
