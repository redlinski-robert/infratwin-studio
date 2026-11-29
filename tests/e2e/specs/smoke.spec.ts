import { expect, test } from '@playwright/test';

test.describe('InfraTwin Studio P0 Smoke E2E (TEST stack)', () => {
  test('IT-GRAPH-001: creates project, adds components in UI, saves, reloads, and verifies API persistence', async ({
    page,
    request,
  }) => {
    const pageErrors: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));

    const runId = Date.now();
    const projectName = `PW-Smoke-${runId}`;
    let projectId = '';
    let twinId = '';

    try {
      // Arrange clean isolated project/env/twin via API so UI state is deterministic
      const pRes = await request.post('/api/v1/projects', {
        data: { name: projectName, description: 'Playwright P0 smoke test' },
      });
      expect(pRes.status()).toBe(201);
      const proj = await pRes.json();
      projectId = proj.id;

      const eRes = await request.post(`/api/v1/projects/${projectId}/environments`, {
        data: { name: 'TEST' },
      });
      expect(eRes.status()).toBe(201);
      const env = await eRes.json();

      const tRes = await request.post(`/api/v1/environments/${env.id}/twins`, {
        data: { name: 'Baseline' },
      });
      expect(tRes.status()).toBe(201);
      const twin = await tRes.json();
      twinId = twin.id;

      // Open Studio UI and select Project -> Environment -> Twin
      await page.goto('/');
      await expect(page.locator('.brand')).toContainText('InfraTwin');

      const selects = page.locator('.hierarchy-bar select');
      await expect(selects).toHaveCount(3);

      await expect(selects.nth(0).locator(`option[value="${projectId}"]`)).toBeAttached();
      await selects.nth(0).selectOption(projectId);
      await expect(selects.nth(1).locator(`option[value="${env.id}"]`)).toBeAttached();
      await expect(selects.nth(1)).toBeEnabled();
      await selects.nth(1).selectOption(env.id);
      await expect(selects.nth(2).locator(`option[value="${twinId}"]`)).toBeAttached();
      await expect(selects.nth(2)).toBeEnabled();
      await selects.nth(2).selectOption(twinId);

      // Add Virtual Machine and PostgreSQL from individual Component Catalog items
      const searchBox = page.locator('.dock-left input[placeholder*="Szukaj"]');
      const singleCatalogItem = page.locator('.catalog-item:not(.module-item-btn)');

      await searchBox.fill('virtual_machine');
      const vmBtn = singleCatalogItem.first();
      await expect(vmBtn).toBeEnabled();
      await vmBtn.click();

      await searchBox.fill('postgresql');
      const pgBtn = singleCatalogItem.first();
      await expect(pgBtn).toBeEnabled();
      await pgBtn.click();
      await searchBox.fill('');

      // Verify both nodes rendered on React Flow canvas
      await expect(page.locator('.studio-node')).toHaveCount(2);

      // Save model via header button
      const saveBtn = page.getByRole('button', { name: /Zapisz/i }).first();
      await expect(saveBtn).toBeEnabled();
      await saveBtn.click();

      // Confirm revision saved in backend API
      await expect
        .poll(async () => {
          const modelRes = await request.get(`/api/v1/twins/${twinId}/model`);
          const body = await modelRes.json();
          return { rev: body.revision, count: body.model.components.length };
        })
        .toEqual({ rev: 1, count: 2 });

      // Reload page and re-open the saved model to verify full persistence
      await page.reload();
      await expect(selects.nth(0).locator(`option[value="${projectId}"]`)).toBeAttached();
      await selects.nth(0).selectOption(projectId);
      await expect(selects.nth(1).locator(`option[value="${env.id}"]`)).toBeAttached();
      await selects.nth(1).selectOption(env.id);
      await expect(selects.nth(2).locator(`option[value="${twinId}"]`)).toBeAttached();
      await selects.nth(2).selectOption(twinId);
      await expect(page.locator('.studio-node')).toHaveCount(2);

      expect(pageErrors).toEqual([]);
    } finally {
      if (projectId) {
        await request.delete(`/api/v1/projects/${projectId}`);
      }
    }
  });

  test('IT-SEC-001: creates and deletes a Vault secret in UI without exposing plaintext and logs audit trail', async ({
    page,
  }) => {
    const pageErrors: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));

    const secretName = `pw-secret-${Date.now()}`;
    const secretPlaintext = `SuperSecretPlaywrightToken_${Date.now()}_9999`;

    await page.goto('/');
    await page.getByRole('button', { name: /Sekrety i audyt/i }).click();
    await expect(page.getByText(/Bezpieczeństwo platformy/i)).toBeVisible();

    await page.locator('input[placeholder*="proxmox-lab-token"]').fill(secretName);
    await page.locator('input[placeholder*="Wartość sekretu"]').fill(secretPlaintext);
    await page.getByRole('button', { name: /Zaszyfruj i zapisz/i }).click();

    // Secret row appears with fingerprint, while plaintext is NEVER rendered in DOM
    const row = page.locator('tbody tr', { hasText: secretName });
    await expect(row).toBeVisible();
    await expect(row).toContainText('sha256:');
    await expect(page.locator('body')).not.toContainText(secretPlaintext);

    // Switch to Audit Log tab and verify secret.create event was recorded
    await page.getByRole('button', { name: /Dziennik audytu/i }).click();
    await expect(page.locator('tbody')).toContainText('secret.create');

    // Return to Secrets tab and delete the test secret
    await page.getByRole('button', { name: /Magazyn sekretów/i }).click();
    await row.locator('button[title="Usuń sekret"]').click();
    await expect(row).toHaveCount(0);

    expect(pageErrors).toEqual([]);
  });
});
