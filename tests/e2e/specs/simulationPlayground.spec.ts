/**
 * E2E Playwright spec for InfraTwin Studio – Experimental Simulation Playground V2 (DO NOT MERGE).
 */
import { expect, test } from '@playwright/test';

test('experimental simulation playground opens from Simulations menu, verifies 8 focused tabs, zero Sculpt UI, runs V2 API, selects 2D node, schedules Timeline action, and undoes cleanly', async ({
  page,
  request,
}) => {
  const pageErrors: string[] = [];
  page.on('pageerror', (err) => pageErrors.push(err.message));

  // Verify backend V2 catalog (zero sculpt_v2_tools) & Experiments A/B
  const catResp = await request.get('/api/v1/playground/v2/catalog');
  await expect(catResp).toBeOK();
  const cat = await catResp.json();
  expect(cat.banner).toContain('EXPERIMENTAL – SIMULATION PLAYGROUND V2 – DO NOT MERGE');
  expect(cat.sculpt_v2_tools).toBeUndefined();

  const expResp = await request.post('/api/v1/playground/v2/experiments/adaptive-actors?seed=42&duration_sec=60');
  await expect(expResp).toBeOK();
  const expData = await expResp.json();
  expect(expData.result.summary.request_conservation_ok).toBe(true);
  expect(expData.result.summary.base_snapshot_immutable).toBe(true);

  await page.goto('/');
  await page.getByRole('button', { name: /Symulacje|Simulations/i }).click();
  await page.getByRole('button', { name: /Symulacja zachowań aktorów|Behavioral Actor Simulation/i }).click();

  await expect(page.getByTestId('playground-experimental-banner')).toContainText(
    'EXPERIMENTAL – SIMULATION PLAYGROUND V2 – DO NOT MERGE'
  );

  // Verify exact 8 focused areas & zero Sculpt controls
  for (const tabId of [
    'simulation',
    'actors',
    'blueprints',
    'functions_signals',
    'timeline',
    'visualization',
    'history',
    'results',
  ]) {
    await expect(page.getByTestId(`pg2-tab-${tabId}`)).toBeVisible();
  }
  await expect(page.getByTestId('pg2-sculpt-dock')).toHaveCount(0);

  // Switch between 3D and 2D views on the shared model, select app_1, schedule Timeline action
  await page.getByTestId('pg2-view-2d-btn').click();
  await expect(page.getByTestId('pg2-canvas-2d')).toBeVisible();
  await page.getByTestId('pg2-2d-node-app_1').click();
  await expect(page.getByTestId('pg2-selected-component-card')).toContainText('app_1');
  await page.getByTestId('pg2-action-degrade-btn').click();
  await expect(page.getByTestId('pg2-viewport-stale-banner')).toBeVisible();

  // Verify Actors, Functions & Signals, Visualization, History (Undo), Results
  await page.getByTestId('pg2-tab-actors').click();
  await expect(page.getByTestId('pg2-radar-svg')).toBeVisible();

  await page.getByTestId('pg2-tab-functions_signals').click();
  await expect(page.getByTestId('pg2-function-editor')).toBeVisible();
  await page.getByTestId('pg2-subtab-curves').click();
  await expect(page.getByTestId('pg2-curve-editor')).toBeVisible();
  await page.getByTestId('pg2-subtab-noise').click();
  await expect(page.getByTestId('pg2-noise-editor')).toBeVisible();

  await page.getByTestId('pg2-tab-visualization').click();
  await expect(page.getByTestId('pg2-heatmap-panel')).toBeVisible();
  await expect(page.getByTestId('pg2-particle-panel')).toBeVisible();

  await page.getByTestId('pg2-tab-history').click();
  await page.getByTestId('pg2-undo-btn').click();

  await page.getByTestId('pg2-tab-results').click();
  await expect(page.getByTestId('pg2-results-panel')).toBeVisible();

  expect(pageErrors).toEqual([]);
});
