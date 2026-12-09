import { expect, test } from '@playwright/test';

type TestUser = { username: string; password: string };

test.describe('InfraTwin Studio RBAC Mode E2E (INFRA-5)', () => {
  test('isolates projects between Alice and Bob in UI and revokes session on logout', async ({
    page,
    request,
  }) => {
    const statusRes = await request.get('/api/v1/access/status');
    const fixtures = process.env.INFRATWIN_RBAC_FIXTURES;
    if (!fixtures && statusRes.ok()) {
      const status = await statusRes.json();
      test.skip(status.auth_mode === 'single_user', 'Run the RBAC suite using the disposable Compose runner');
    }
    expect(statusRes.status()).toBe(401);
    if (!fixtures) {
      throw new Error('RBAC test fixtures are missing. Start this suite with scripts/ci/run_rbac_e2e.py.');
    }
    const { admin, alice, bob } = JSON.parse(fixtures) as Record<'admin' | 'alice' | 'bob', TestUser>;

    const pageErrors: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));

    // Anonymous API access to /projects must be rejected with 401
    const anonRes = await request.get('/api/v1/projects');
    expect(anonRes.status()).toBe(401);

    // Admin login via API to verify seeded projects exist
    const adminLogin = await request.post('/api/v1/auth/login', {
      data: { username: admin.username, password: admin.password },
    });
    expect(adminLogin.status()).toBe(200);
    const adminToken = (await adminLogin.json()).access_token;
    const adminHeaders = { Authorization: `Bearer ${adminToken}` };
    const rbacStatus = await request.get('/api/v1/access/status', { headers: adminHeaders });
    await expect(rbacStatus).toBeOK();
    expect(await rbacStatus.json()).toMatchObject({ auth_mode: 'rbac', external_master_key_configured: true });

    const allProjs = await (
      await request.get('/api/v1/projects', {
        headers: adminHeaders,
      })
    ).json();
    const projA = allProjs.find((p: { name: string }) => p.name === 'RBAC-Project-Alpha');
    const projB = allProjs.find((p: { name: string }) => p.name === 'RBAC-Project-Beta');
    expect(projA).toBeTruthy();
    expect(projB).toBeTruthy();

    // 1) Open UI and log in as Alice (architect on Alpha only)
    await page.goto('/');
    await page.getByRole('button', { name: /Sekrety i audyt/i }).click();
    await page.getByRole('button', { name: /Dostęp i tryb RBAC/i }).click();

    await page.getByPlaceholder('Nazwa użytkownika').fill(alice.username);
    await page.getByPlaceholder('Hasło', { exact: true }).fill(alice.password);
    await page.getByRole('button', { name: /^Zaloguj$/i }).click();
    await expect(page.getByText(/Multi-User RBAC/i)).toBeVisible();
    await page.locator('.modal-header button.icon-btn').first().click();

    // Alice sees Alpha and NEVER sees Beta in the project selector
    const projectSelect = page.locator('.hierarchy-bar select').nth(0);
    await expect(projectSelect.locator(`option[value="${projA.id}"]`)).toBeAttached();
    await expect(projectSelect.locator(`option[value="${projB.id}"]`)).toHaveCount(0);

    // Verify Alice's bearer token gets 403 on Project Beta API
    const aliceToken = await page.evaluate(() => sessionStorage.getItem('infratwin_session_token') || '');
    expect(aliceToken.length).toBeGreaterThan(10);
    const crossRead = await request.get(`/api/v1/projects/${projB.id}/environments`, {
      headers: { Authorization: `Bearer ${aliceToken}` },
    });
    expect(crossRead.status()).toBe(403);

    // 2) Log out as Alice -> old session token is revoked (401)
    await page.getByRole('button', { name: /Sekrety i audyt/i }).click();
    await page.getByRole('button', { name: /Dostęp i tryb RBAC/i }).click();
    const [logout] = await Promise.all([
      page.waitForResponse((response) =>
        response.request().method() === 'POST' && new URL(response.url()).pathname === '/api/v1/auth/logout'
      ),
      page.getByRole('button', { name: /^Wyloguj$/i }).click(),
    ]);
    expect(logout.ok()).toBe(true);
    await expect.poll(() => page.evaluate(() => sessionStorage.getItem('infratwin_session_token'))).toBeNull();

    const revokedRes = await request.get('/api/v1/projects', {
      headers: { Authorization: `Bearer ${aliceToken}` },
    });
    expect(revokedRes.status()).toBe(401);

    // 3) Log in as Bob (viewer on Beta only) -> sees Beta and NEVER sees Alpha
    await page.getByPlaceholder('Nazwa użytkownika').fill(bob.username);
    await page.getByPlaceholder('Hasło', { exact: true }).fill(bob.password);
    await page.getByRole('button', { name: /^Zaloguj$/i }).click();
    await expect(page.getByText(`Zalogowano jako Bob Viewer (${bob.username}).`, { exact: true })).toBeVisible();
    await page.locator('.modal-header button.icon-btn').first().click();

    await expect(projectSelect.locator(`option[value="${projB.id}"]`)).toBeAttached();
    await expect(projectSelect.locator(`option[value="${projA.id}"]`)).toHaveCount(0);

    const bobToken = await page.evaluate(() => sessionStorage.getItem('infratwin_session_token'));
    expect(bobToken).toBeTruthy();
    const bobCrossRead = await request.get(`/api/v1/projects/${projA.id}/environments`, {
      headers: { Authorization: `Bearer ${bobToken}` },
    });
    expect(bobCrossRead.status()).toBe(403);

    expect(pageErrors).toEqual([]);
  });
});
