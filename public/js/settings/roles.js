/**
 * Settings - Roles logic
 */

const RolesPage = (() => {
  let roleModal = null;
  let allResources = [];
  let actions = ['read', 'create', 'update', 'delete', 'execute'];

  async function init() {
    await LP.init();

    roleModal = new bootstrap.Modal(document.getElementById('roleModal'));

    await fetchResources();
    await fetchRoles();
  }

  async function fetchResources() {
    try {
      const res = await LP.get('/roles/resources');
      const raw = res?.data?.resources || [];
      allResources = raw
        .map(item => (typeof item === 'string' ? { resource: item } : item))
        .filter(item => item && typeof item.resource === 'string' && item.resource.trim().length > 0)
        .map(item => ({ resource: item.resource.trim() }));
      if (Array.isArray(res?.data?.actions) && res.data.actions.length > 0) {
        actions = res.data.actions.filter(a => typeof a === 'string' && a.trim().length > 0);
      }
      renderPermissionsMatrix();
    } catch (err) {
      console.error('Failed to load resources', err);
      LP.toast('Failed to load permission resources', 'error');
    }
  }

  function toggleAll(checked) {
    document.querySelectorAll('.perm-checkbox').forEach(cb => {
      cb.checked = !!checked;
    });
  }

  function renderPermissionsMatrix() {
    const container = document.getElementById('permissionsContainer');
    if (!container) return;

    if (allResources.length === 0) {
      container.innerHTML = '<div class="text-muted text-center py-3" style="font-size:12.5px;">No RBAC resources available.</div>';
      return;
    }

    let html = `
      <div class="d-flex justify-content-between align-items-center mb-2 gap-2 flex-wrap">
        <span style="font-size:11.5px;color:var(--text-muted);">${allResources.length} resources available</span>
        <div class="d-flex gap-2">
          <button type="button" class="btn-lp btn-lp-ghost btn-lp-sm" data-lp-on-click="${LP.registerInlineHandler('click', function () { RolesPage.toggleAll(true); })}">
            <i class="bi bi-check2-all me-1"></i>Select All
          </button>
          <button type="button" class="btn-lp btn-lp-ghost btn-lp-sm" data-lp-on-click="${LP.registerInlineHandler('click', function () { RolesPage.toggleAll(false); })}">
            <i class="bi bi-x-lg me-1"></i>Clear All
          </button>
        </div>
      </div>
      <div class="table-responsive" style="max-height:360px;overflow-y:auto;border:1px solid var(--pk-border);border-radius:8px;">
        <table class="table table-borderless table-sm mb-0" style="color: var(--text-primary);">
          <thead style="position:sticky;top:0;background:var(--pk-surface-2);z-index:1;border-bottom:1px solid var(--pk-border);">
            <tr>
              <th style="color:var(--text-secondary);font-weight:600;font-size:12px;padding:10px 12px;">Resource</th>
              ${actions.map(a => `<th style="text-align:center;color:var(--text-secondary);font-weight:600;font-size:12px;text-transform:capitalize;padding:10px 6px;">${LP.escHtml(a)}</th>`).join('')}
            </tr>
          </thead>
          <tbody>
    `;

    allResources.forEach(res => {
      const safeRes = LP.escHtml(res.resource);
      html += `<tr style="border-bottom:1px solid var(--pk-border);">
        <td style="padding:8px 12px;vertical-align:middle;">
          <span class="badge bg-primary bg-opacity-10 text-primary border border-primary border-opacity-25" style="font-size:11px;font-weight:600;letter-spacing:0.4px;">${safeRes.toUpperCase()}</span>
        </td>`;

      actions.forEach(action => {
        const safeAct = LP.escHtml(action);
        const id = `perm_${safeRes}_${safeAct}`;
        html += `
          <td style="text-align:center;padding:8px 6px;vertical-align:middle;">
            <div class="form-check d-flex justify-content-center m-0">
              <input class="form-check-input perm-checkbox" type="checkbox" id="${id}" data-resource="${safeRes}" data-action="${safeAct}">
            </div>
          </td>
        `;
      });
      html += `</tr>`;
    });

    html += `</tbody></table></div>`;
    container.innerHTML = html;
  }

  async function fetchRoles() {
    try {
      const res = await LP.get('/roles');
      const roles = LP.asArray(res?.data, 'roles');
      const tbody = document.getElementById('rolesTableBody');

      if (roles.length === 0) {
        tbody.innerHTML = '<tr><td colspan="3" class="text-center text-muted py-4">No roles found</td></tr>';
        return;
      }

      tbody.innerHTML = roles.map(r => {
        const roleId = r.id || r._id;
        const perms = Array.isArray(r.permissions) ? r.permissions : [];
        const hasWildcard = perms.includes('*');
        const permBadge = hasWildcard
          ? '<span class="badge bg-warning bg-opacity-10 text-warning border border-warning border-opacity-25 ms-2" style="font-size:10px;">Full Access (*)</span>'
          : `<span class="badge bg-secondary bg-opacity-10 text-secondary border border-secondary border-opacity-25 ms-2" style="font-size:10px;">${perms.length} perm${perms.length === 1 ? '' : 's'}</span>`;

        const editBtn = `<button class="btn-lp btn-lp-ghost text-primary" data-lp-on-click="${LP.registerInlineHandler('click', function (_event) { LP.call('RolesPage.editRole', (LP.encJsArg(roleId)))
    })}" title="Edit"><i class="bi bi-pencil"></i></button>`;
        const delBtn = r.isSystem
          ? `<button class="btn-lp btn-lp-ghost text-muted" disabled title="System Role"><i class="bi bi-trash"></i></button>`
          : `<button class="btn-lp btn-lp-ghost text-danger" data-lp-on-click="${LP.registerInlineHandler('click', function (_event) { LP.call('RolesPage.deleteRole', (LP.encJsArg(roleId)))
    })}" title="Delete"><i class="bi bi-trash"></i></button>`;

        return `
          <tr>
            <td>
              <span style="font-weight:600;color:var(--text-primary)">${LP.escHtml(r.name)}</span>
              ${r.isSystem ? '<span class="badge bg-danger bg-opacity-10 text-danger border border-danger border-opacity-25 ms-2">System</span>' : ''}
              ${permBadge}
            </td>
            <td><span class="text-muted" style="font-size:13px">${LP.escHtml(r.description || '-')}</span></td>
            <td class="text-end" style="white-space:nowrap">
              ${editBtn}
              ${delBtn}
            </td>
          </tr>
        `;
      }).join('');

    } catch (err) {
      LP.toast(err.message || 'Failed to load roles', 'error');
    }
  }

  function showCreateModal() {
    document.getElementById('roleForm').reset();
    document.getElementById('roleId').value = '';
    document.getElementById('roleName').disabled = false;
    document.getElementById('roleModalTitle').innerText = 'Add Role';

    if (allResources.length === 0) {
      fetchResources();
    }
    toggleAll(false);

    roleModal.show();
  }

  function applyRolePermissions(perms) {
    toggleAll(false);
    (perms || []).forEach(perm => {
      if (typeof perm === 'string') {
        const p = perm.trim();
        if (p === '*') {
          toggleAll(true);
          return;
        }
        const parts = p.split(':');
        if (parts.length >= 2) {
          const res = parts[0];
          const act = parts[1];
          if (act === '*') {
            document.querySelectorAll(`.perm-checkbox[data-resource="${CSS.escape(res)}"]`).forEach(cb => {
              cb.checked = true;
            });
          } else if (act === 'manage') {
            ['create', 'update', 'delete', 'execute'].forEach(a => {
              const cb = document.getElementById(`perm_${res}_${a}`);
              if (cb) cb.checked = true;
            });
          } else {
            const cb = document.getElementById(`perm_${res}_${act}`);
            if (cb) cb.checked = true;
          }
        }
      } else if (perm && typeof perm === 'object' && perm.resource && Array.isArray(perm.actions)) {
        perm.actions.forEach(act => {
          const cb = document.getElementById(`perm_${perm.resource}_${act}`);
          if (cb) cb.checked = true;
        });
      }
    });
  }

  async function editRole(id) {
    try {
      const res = await LP.get(`/roles/${id}`);
      const role = res?.data?.role;
      if (!role) throw new Error(res?.message || 'Role not found');

      document.getElementById('roleId').value = role.id || role._id;
      document.getElementById('roleName').value = role.name;
      document.getElementById('roleName').disabled = !!role.isSystem;
      document.getElementById('roleDesc').value = role.description || '';
      document.getElementById('roleModalTitle').innerText = 'Edit Role';

      if (allResources.length === 0) {
        await fetchResources();
      }
      applyRolePermissions(role.permissions);

      roleModal.show();
    } catch (err) {
      LP.toast(err.message || 'Failed to load role', 'error');
    }
  }

  async function saveRole(e) {
    e.preventDefault();
    const id = document.getElementById('roleId').value;
    const name = document.getElementById('roleName').value.trim();
    const description = document.getElementById('roleDesc').value.trim();

    if (!name) {
      LP.toast('Role name is required', 'warning');
      return;
    }

    const permissions = Array.from(document.querySelectorAll('.perm-checkbox:checked'))
      .map(cb => `${cb.dataset.resource}:${cb.dataset.action}`);

    const payload = { name, description, permissions };

    try {
      const res = id
        ? await LP.put(`/roles/${id}`, payload)
        : await LP.post('/roles', payload);
      if (!res?.success) {
        LP.toast(res?.message || 'Failed to save role', 'error');
        return;
      }
      LP.toast(id ? 'Role updated successfully' : 'Role created successfully', 'success');
      roleModal.hide();
      fetchRoles();
    } catch (err) {
      LP.toast(err.message || 'Failed to save role', 'error');
    }
  }

  async function deleteRole(id) {
    if (await LP.confirm('Are you sure you want to delete this role?')) {
      try {
        const res = await LP.delete(`/roles/${id}`);
        if (!res?.success) {
          LP.toast(res?.message || 'Failed to delete role', 'error');
          return;
        }
        LP.toast('Role deleted successfully', 'success');
        fetchRoles();
      } catch (err) {
        LP.toast(err.message || 'Failed to delete role', 'error');
      }
    }
  }

  return { init, showCreateModal, editRole, saveRole, deleteRole, toggleAll };
})();
// [FIX] Expose to window for LP.call() resolution
window.RolesPage = RolesPage;

document.addEventListener('DOMContentLoaded', () => {
  RolesPage.init();
});
