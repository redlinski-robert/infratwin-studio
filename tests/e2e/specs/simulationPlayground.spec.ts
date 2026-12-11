/**
 * E2E Playwright spec for InfraTwin Studio – Experimental Simulation Playground (DO NOT MERGE).
 */
import { expect, test } from '@playwright/test';

test('experimental simulation playground opens from Simulations menu, shows banner, runs Retry Storm A/B/C, switches 3D/2D, and scrubs timeline', async ({
  page,
  request,
}) => {
  const pageErrors: string[] = [];
  page.on('pageerror', (err) => pageErrors.push(err.message));

  // Verify backend catalog & retry storm endpoint
  const catResp = await request.get('/api/v1/playground/catalog');
  await expect(catResp).toBeOK();
  const cat = await catResp.json();
  expect(cat.banner).toContain('EXPERIMENTAL – SIMULATION PLAYGROUND – DO NOT MERGE');

  const rsResp = await request.post('/api/v1/playground/experiments/retry-storm', {
    data: { seed: 42, duration_sec: 120 },
  });
  await expect(rsResp).toBeOK();
  const rsData = await rsResp.json();
  expect(rsData.scenario_b_fixed_retry.summary.request_conservation_ok).toBe(true);
  expect(rsData.scenario_c_exp_backoff_jitter.summary.request_conservation_ok).toBe(true);

  await page.goto('/');
  await page.getByRole('button', { name: 'Symulacje' }).click();
  await page.getByRole('button', { name: 'Simulation Playground (Exp)' }).click();

  await expect(page.getByTestId('playground-experimental-banner')).toContainText(
    'EXPERIMENTAL – SIMULATION PLAYGROUND – DO NOT MERGE'
  );
  await expect(page.getByTestId('pg-compare-table')).toBeVisible();

  // Switch between 3D and 2D views on the shared model
  await page.getByTestId('pg-view-2d-btn').click();
  await expect(page.getByTestId('pg-2d-viewport')).toBeVisible();
  await page.getByTestId('pg-2d-node-app_1').click();
  await expect(page.getByTestId('pg-component-inspector')).toContainText('App Instance 1');

  // Scrub timeline deterministically
  await page.getByTestId('pg-timeline-scrubber').fill('45');
  await expect(page.getByTestId('pg-live-kpi-strip')).toContainText('T = 45s');

  // Switch back to 3D view
  await page.getByTestId('pg-view-3d-btn').click();
  expect(pageErrors).toEqual([]);
});
