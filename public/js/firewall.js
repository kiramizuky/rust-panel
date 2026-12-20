const FirewallPage = {
  allRules: [],
  localSubnets: [],
  async init() {
    await this.loadStatus();
  },

  async loadStatus() {
    const tbody = document.getElementById('firewallTableBody');
    tbody.innerHTML = '<tr><td colspan="5" style="text-align:center;padding:20px;color:var(--text-muted)">Loading...</td></tr>';
    
    try {
      const res = await LP.get('/firewall/status');
      if (res?.success) {
        const { isActive, rules, localSubnets } = res.data;
        this.localSubnets = LP.asArray(localSubnets);
        const lanOpt = document.getElementById('ruleLanOption');
        if (lanOpt) {
          lanOpt.textContent = this.localSubnets.length
            ? `Local Network (${this.localSubnets[0]})`
            : 'Local Network (192.168.0.0/16)';
        }
        
        const toggle = document.getElementById('firewallToggle');
        const text = document.getElementById('firewallStatusText');
        toggle.checked = isActive;
        
        if (isActive) {
          text.textContent = 'Active';
          text.style.color = 'var(--accent-success)';
        } else {
          text.textContent = 'Disabled';
          text.style.color = 'var(--text-muted)';
        }

        this.allRules = LP.asArray(rules);
        this.renderRules(this.allRules);
        
        // Reset search field if it exists
        const searchInput = document.getElementById('firewallSearch');
        if (searchInput) searchInput.value = '';
        
      } else {
        tbody.innerHTML = `<tr><td colspan="5" style="text-align:center;padding:20px;color:var(--accent-danger)">Error: ${LP.escHtml(res?.message || 'Failed to load firewall status')}</td></tr>`;
      }
    } catch (err) {
      tbody.innerHTML = '<tr><td colspan="5" style="text-align:center;padding:20px;color:var(--accent-danger)">Failed to load firewall status</td></tr>';
    }
  },

  async toggleFirewall(el) {
    const enable = el.checked;
    if (!(await LP.confirm(`Are you sure you want to ${enable ? 'enable' : 'disable'} the firewall?`, 'Toggle Firewall'))) {
      el.checked = !enable;
      return;
    }
    try {
      const res = await LP.post('/firewall/toggle', { enable });
      if (res?.success) {
        LP.toast(`Firewall ${enable ? 'enabled' : 'disabled'}`, 'success');
        this.loadStatus();
      } else {
        el.checked = !enable;
        LP.toast(res?.message || 'Failed to toggle firewall', 'error');
      }
    } catch (err) {
      el.checked = !enable;
      LP.toast('Connection error', 'error');
    }
  },

  showAddModal() {
    this.onSourcePresetChange(document.getElementById('ruleSourcePreset')?.value || 'any');
    new bootstrap.Modal(document.getElementById('addRuleModal')).show();
  },

  onSourcePresetChange(val) {
    const wrap = document.getElementById('ruleCustomFromWrap');
    const portInput = document.getElementById('rulePort');
    if (wrap) wrap.style.display = val === 'custom' ? 'block' : 'none';
    if (portInput) portInput.required = val === 'any';
  },

  async addRule(e) {
    e.preventDefault();
    const portRaw = document.getElementById('rulePort').value.trim();
    const protocol = document.getElementById('ruleProtocol').value;
    const action = document.getElementById('ruleAction').value;
    const direction = document.getElementById('ruleDirection')?.value || 'in';
    const preset = document.getElementById('ruleSourcePreset')?.value || 'any';
    let from = 'any';
    if (preset === '127.0.0.1') {
      from = '127.0.0.1';
    } else if (preset === 'lan') {
      from = this.localSubnets[0] || '192.168.0.0/16';
    } else if (preset === 'custom') {
      from = (document.getElementById('ruleCustomFrom')?.value || '').trim();
      if (!from) {
        LP.toast('Please enter a custom IP or CIDR', 'warning');
        return;
      }
    }

    const payload = { protocol, action, direction, from };
    if (portRaw) payload.port = portRaw;

    try {
      const res = await LP.post('/firewall/rules', payload);
      if (res?.success) {
        LP.toast('Rule added', 'success');
        bootstrap.Modal.getInstance(document.getElementById('addRuleModal')).hide();
        document.getElementById('addRuleForm').reset();
        this.onSourcePresetChange('any');
        this.loadStatus();
      } else {
        LP.toast(res?.message || 'Failed to add rule', 'error');
      }
    } catch {
      LP.toast('Error adding rule', 'error');
    }
  },

  async deleteRule(id) {
    if (!(await LP.confirm(`Are you sure you want to delete rule [${id}]?`, 'Delete Rule'))) return;
    
    try {
      const res = await LP.delete(`/firewall/rules/${id}`);
      if (res?.success) {
        LP.toast('Rule deleted', 'success');
        this.loadStatus();
      } else {
        LP.toast(res?.message || 'Failed to delete rule', 'error');
      }
    } catch {
      LP.toast('Error deleting rule', 'error');
    }
  },

  renderRules(rules) {
    LP.paginate(rules, 10, 'firewallTableBody', 'firewallPagination', r => `
      <tr>
        <td><span style="font-family:var(--font-mono);color:var(--text-muted)">[${LP.escHtml(r.id)}]</span></td>
        <td><span class="lp-badge lp-badge-primary" style="font-size:12px">${LP.escHtml(r.to)}</span></td>
        <td>
          <span class="lp-badge ${r.action.toLowerCase() === 'allow' ? 'lp-badge-success' : 'lp-badge-danger'}">
            ${LP.escHtml(r.action)} ${LP.escHtml(r.direction)}
          </span>
        </td>
        <td style="color:var(--text-secondary)">${LP.escHtml(r.from)}</td>
        <td style="text-align:right">
          <button class="btn-lp btn-lp-ghost btn-lp-sm" data-lp-on-click="${LP.registerInlineHandler('click', function (_event) { LP.call('FirewallPage.deleteRule', (LP.encJsArg(r.id)))
    })}" style="color:var(--accent-danger)">
            <i class="bi bi-trash"></i> Delete
          </button>
        </td>
      </tr>
    `, 'No rules match your search', 5);
  },

  filterRules(query) {
    const q = String(query ?? '').trim().toLowerCase();
    if (!q) return this.renderRules(this.allRules);
    const filtered = LP.asArray(this.allRules).filter(r =>
      String(r.to ?? '').toLowerCase().includes(q) ||
      String(r.from ?? '').toLowerCase().includes(q) ||
      String(r.action ?? '').toLowerCase().includes(q) ||
      String(r.direction ?? '').toLowerCase().includes(q) ||
      `${r.action ?? ''} ${r.direction ?? ''}`.toLowerCase().includes(q) ||
      String(r.id ?? '').toLowerCase().includes(q)
    );
    this.renderRules(filtered);
  }
};

// [FIX] Expose to window for LP.call() resolution
window.FirewallPage = FirewallPage;

document.addEventListener('DOMContentLoaded', async () => {
  await LP.init();
  FirewallPage.init();
});
