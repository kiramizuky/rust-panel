const { test, expect } = require('@playwright/test');

const ADMIN_USER = process.env.PANELKU_USER || 'admin';
const ADMIN_PASS = process.env.PANELKU_PASS || process.env.ADMIN_INIT_PASSWORD || 'PanelKuE2E!2026';

async function apiLogin(request, username, password) {
  const res = await request.post('/api/auth/login', {
    data: { username, password },
  });
  expect(res.ok(), `login failed for ${username}: HTTP ${res.status()}`).toBeTruthy();
  const body = await res.json();
  expect(body.success).toBeTruthy();
  return body.data.accessToken;
}

async function uiLogin(page, username, password) {
  await page.goto('/login');
  await page.fill('#username', username);
  await page.fill('#password', password);
  await page.click('#submitBtn');
  await page.waitForURL(/\/(dashboard|settings\/profile)/, { timeout: 15000 });
}

test.describe('PanelKu Rust E2E Smoke Suite (Fase v8-2)', () => {
  test('1. health probe & security headers', async ({ request }) => {
    const res = await request.get('/api/health');
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(body.success).toBeTruthy();
    expect(body.data.engine).toBe('rust-axum');

    const headers = res.headers();
    expect(headers['content-security-policy']).toBeTruthy();
    expect(headers['x-frame-options']).toBe('DENY');
    expect(headers['x-content-type-options']).toBe('nosniff');
  });

  test('2. login UI and dashboard load with zero uncaught pageerrors', async ({ page }) => {
    const errors = [];
    page.on('pageerror', (err) => errors.push(err.message));

    await uiLogin(page, ADMIN_USER, ADMIN_PASS);
    expect(errors, `pageerrors: ${errors.join('; ')}`).toEqual([]);
  });

  test('3. RBAC 403 enforcement for restricted role', async ({ request }) => {
    const adminToken = await apiLogin(request, ADMIN_USER, ADMIN_PASS);
    const adminHeaders = { Authorization: `Bearer ${adminToken}` };

    const suffix = Date.now().toString(36);
    let roleId = null;
    let userId = null;

    try {
      const roleRes = await request.post('/api/roles', {
        headers: adminHeaders,
        data: {
          name: `E2E Viewer ${suffix}`,
          permissions: ['monitor:read'],
        },
      });
      expect(roleRes.ok(), `create role HTTP ${roleRes.status()}`).toBeTruthy();
      const roleBody = await roleRes.json();
      roleId = roleBody.data.id;

      const userPass = `RbacTest!${suffix}`;
      const userRes = await request.post('/api/users', {
        headers: adminHeaders,
        data: {
          username: `e2e_viewer_${suffix}`,
          email: `e2e_viewer_${suffix}@example.local`,
          password: userPass,
          role_id: roleId,
        },
      });
      expect(userRes.ok(), `create user HTTP ${userRes.status()}`).toBeTruthy();
      const userBody = await userRes.json();
      userId = userBody.data.id;

      const viewerToken = await apiLogin(request, `e2e_viewer_${suffix}`, userPass);
      const deniedRes = await request.get('/api/users', {
        headers: { Authorization: `Bearer ${viewerToken}` },
      });
      expect(deniedRes.status()).toBe(403);
    } finally {
      if (userId) {
        await request.delete(`/api/users/${userId}`, { headers: adminHeaders });
      }
      if (roleId) {
        await request.delete(`/api/roles/${roleId}`, { headers: adminHeaders });
      }
    }
  });

  test('4. OpenAPI 3.1 contract and native /api-docs explorer', async ({ page, request }) => {
    const adminToken = await apiLogin(request, ADMIN_USER, ADMIN_PASS);
    const specRes = await request.get('/api/api-docs/spec.json', {
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    expect(specRes.status()).toBe(200);
    const spec = await specRes.json();
    expect(spec.openapi).toBe('3.1.0');
    expect(Object.keys(spec.paths).length).toBeGreaterThanOrEqual(500);
    expect(spec.paths['/api/health']).toBeTruthy();
    expect(spec.paths['/api/updater/history']).toBeTruthy();

    const errors = [];
    page.on('pageerror', (err) => errors.push(err.message));

    await uiLogin(page, ADMIN_USER, ADMIN_PASS);
    await page.goto('/api-docs');
    await page.waitForSelector('.api-op-card', { timeout: 15000 });
    await page.fill('#apiSearchInput', 'updater/history');
    await expect(page.locator('#apiEndpointList')).toContainText('/api/updater/history');
    expect(errors, `pageerrors: ${errors.join('; ')}`).toEqual([]);
  });

  test('5. WAF Threat Map renders and switches Dark/Light theme cleanly', async ({ page }) => {
    const errors = [];
    page.on('pageerror', (err) => errors.push(err.message));

    await uiLogin(page, ADMIN_USER, ADMIN_PASS);
    await page.goto('/waf');
    await page.waitForSelector('#wafWorldMapSvg', { state: 'visible', timeout: 15000 });

    const beforeTheme = await page.evaluate(() => document.documentElement.getAttribute('data-theme') || 'dark');
    await page.click('#themeToggleBtn');
    await page.waitForTimeout(300);
    const afterTheme = await page.evaluate(() => document.documentElement.getAttribute('data-theme') || 'dark');
    expect(afterTheme).not.toBe(beforeTheme);

    // Toggle back to restore default preference
    await page.click('#themeToggleBtn');
    expect(errors, `pageerrors: ${errors.join('; ')}`).toEqual([]);
  });

  test('6. critical modules smoke (/websites, /filemanager, /backup, /vulnerabilities, /updater)', async ({ page }) => {
    const errors = [];
    page.on('pageerror', (err) => errors.push(err.message));

    await uiLogin(page, ADMIN_USER, ADMIN_PASS);
    for (const route of ['/websites', '/filemanager', '/backup', '/vulnerabilities', '/updater']) {
      await page.goto(route);
      await page.waitForLoadState('domcontentloaded');
      await page.waitForTimeout(400);
    }

    const historyText = await page.locator('#historyContent').innerText().catch(() => '');
    expect(historyText).not.toContain('Undefined started');
    expect(errors, `pageerrors: ${errors.join('; ')}`).toEqual([]);
  });
});
