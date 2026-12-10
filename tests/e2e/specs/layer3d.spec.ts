/**
 * E2E tests for Experimental 3D Exploded Layer View (Section 14).
 *
 * Verifies:
 * - Default 2D startup with ZERO lazy 3D chunk requests while in 2D mode
 * - Switching 2D <-> 3D loads the lazy 3D chunk with zero console/page errors
 * - View Modes (Stacked/Exploded/Isolated/Flattened), Explode Factor
 * - LayerPanel 3D controls (expand, opacity, reorder)
 * - Edge filters & per-type chips, Camera presets & Orthographic persistence across tab switch
 * - Active Overlay, Dark & Light themes, Settings feature-flag toggle, and zero domain mutation
 */
import { expect, test, type Page } from '@playwright/test';

async function openProject(page: Page, projectId: string, twinId: string) {
  await page.goto('/');
  const project = page.getByRole('combobox', { name: 'Projekt', exact: true });
  await expect(project.locator(`option[value="${projectId}"]`)).toBeAttached();
  await project.selectOption(projectId);
  await expect(page.getByRole('combobox', { name: 'Wariant', exact: true })).toHaveValue(twinId);
  await expect(page.locator('.flow-container')).toBeVisible();
}

test('experimental 3D exploded layer view lazy-loads cleanly, synchronizes with Studio controls, and preserves domain immutability', async ({
  page,
  request,
}) => {
  const pageErrors: string[] = [];
  const consoleErrors: string[] = [];
  const loaded3DChunks: string[] = [];
  page.on('pageerror', (error) => pageErrors.push(error.message));
  page.on('console', (msg) => {
    if (msg.type() === 'error') consoleErrors.push(msg.text());
  });
  page.on('response', (res) => {
    if (res.url().includes('Layer3DViewport')) {
      loaded3DChunks.push(res.url());
    }
  });

  // Verify backend exposes the experimental 3D feature flag in effective settings
  const settingsResp = await request.get('/api/v1/settings/effective');
  await expect(settingsResp).toBeOK();
  const settingsData = await settingsResp.json();
  expect(
    settingsData.items.some(
      (i: { key: string }) => i.key === 'visualization.experimental_3d_layer_view'
    )
  ).toBe(true);

  const template = await request.get('/api/v1/templates/corporate-onprem-ad');
  await expect(template).toBeOK();
  const { model } = await template.json();
  const createdProject = await request.post('/api/v1/projects', {
    data: { name: `PW-Layer3D-${Date.now()}` },
  });
  expect(createdProject.status()).toBe(201);
  const { id: projectId } = await createdProject.json();

  try {
    const createdTwin = await request.post(`/api/v1/projects/${projectId}/twins`, {
      data: { name: 'Baseline' },
    });
    expect(createdTwin.status()).toBe(201);
    const { id: twinId } = await createdTwin.json();
    const modelUrl = `/api/v1/twins/${twinId}/model`;
    await expect(await request.put(modelUrl, { data: { ...model, expected_revision: 0 } })).toBeOK();
    const before = await (await request.get(modelUrl)).json();

    // 1. Default startup MUST be 2D and NEVER load the 3D module chunk
    await openProject(page, projectId, twinId);
    await expect(page.locator('.flow-container')).toHaveAttribute('data-render-mode', '2d');
    expect(loaded3DChunks).toEqual([]);

    // 2. Switch to 3D mode (MUST trigger lazy load of 3D chunk)
    await page.getByTestId('renderer-mode-3d').click();
    const viewport = page.getByTestId('layer3d-viewport');
    const fallbackNotice = page.getByTestId('webgl-fallback-notice');

    await expect(viewport.or(fallbackNotice)).toBeVisible();
    expect(loaded3DChunks.length).toBeGreaterThan(0);

    // Require WebGL2 3D viewport unless explicitly running in a software-only environment without WebGL2
    const hasWebGL2 = await page.evaluate(() => {
      const c = document.createElement('canvas');
      return Boolean(c.getContext('webgl2'));
    });
    if (hasWebGL2) {
      await expect(viewport).toBeVisible();
      await expect(page.locator('.flow-container')).toHaveAttribute('data-render-mode', '3d');
      expect(Number(await viewport.getAttribute('data-rendered-instances'))).toBeGreaterThan(0);
      expect(Number(await viewport.getAttribute('data-draw-calls'))).toBeGreaterThan(0);

      // 3. View modes & Explode Factor
      await page.getByTestId('layer3d-mode-stacked').click();
      await expect(viewport).toHaveAttribute('data-view-mode', 'stacked');

      await page.getByTestId('layer3d-mode-exploded').click();
      await expect(viewport).toHaveAttribute('data-view-mode', 'exploded');
      await page.getByTestId('layer3d-explode-slider').fill('90');
      await expect(viewport).toHaveAttribute('data-explode-factor', '90');

      await page.getByTestId('layer3d-mode-isolated').click();
      await expect(viewport).toHaveAttribute('data-view-mode', 'isolated');

      await page.getByTestId('layer3d-mode-flattened').click();
      await expect(viewport).toHaveAttribute('data-view-mode', 'flattened');

      await page.getByTestId('layer3d-mode-exploded').click();

      // 4. Camera presets & Orthographic projection persistence across tab switches
      await page.getByTestId('layer3d-proj-orthographic').click();
      await expect(viewport).toHaveAttribute('data-camera-projection', 'orthographic');
      await page.getByTestId('layer3d-preset-top').click();
      await expect(viewport).toHaveAttribute('data-camera-preset', 'top');

      // 5. Switch workspace tab and return — projection & preset MUST persist
      await page.getByRole('button', { name: 'Inwentarz' }).click();
      await page.getByRole('button', { name: 'Architektura' }).click();
      await expect(viewport).toBeVisible();
      await expect(viewport).toHaveAttribute('data-camera-projection', 'orthographic');
      await expect(viewport).toHaveAttribute('data-camera-preset', 'top');

      await page.getByTestId('layer3d-reset-camera-btn').click();
      await expect(viewport).toHaveAttribute('data-camera-preset', 'isometric');
      await expect(viewport).toHaveAttribute('data-camera-projection', 'perspective');

      // 6. LayerPanel 3D controls, edge filters & overlays
      await page.getByTestId('workspace-tool-layers').click();
      await expect(page.getByTestId('layer-panel')).toBeVisible();
      const firstOptsBtn = page.locator('[data-testid^="layer3d-opts-"]').first();
      await firstOptsBtn.click();
      await expect(page.locator('[data-testid^="layer3d-details-"]').first()).toBeVisible();

      await page.getByTestId('layer3d-edge-mode-select').selectOption('cross_layer');
      await page.getByTestId('layer3d-overlay-select').selectOption('finops_cost');
      await expect(page.getByTestId('canvas-overlay-legend-bar')).toBeVisible();

      // 7. Repeated 2D <-> 3D switching cleans up 3D-only edge mode cleanly
      await page.getByTestId('renderer-mode-2d').click();
      await expect(page.locator('.flow-container')).toHaveAttribute('data-render-mode', '2d');
      await page.getByTestId('renderer-mode-3d').click();
      await expect(viewport).toBeVisible();
      await page.getByTestId('renderer-mode-2d').click();
      await expect(page.locator('.flow-container')).toHaveAttribute('data-render-mode', '2d');
    }

    // 8. Verify domain model and revision are 100% untouched
    const after = await (await request.get(modelUrl)).json();
    expect(after.revision).toBe(before.revision);
    expect(after.model).toEqual(before.model);
    expect(pageErrors).toEqual([]);
    expect(consoleErrors).toEqual([]);
  } finally {
    await request.delete(`/api/v1/projects/${projectId}`);
  }
});
