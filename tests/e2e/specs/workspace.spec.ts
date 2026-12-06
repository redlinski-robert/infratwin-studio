import { expect, test, type Page } from '@playwright/test';

async function openProject(page: Page, projectId: string, twinId: string) {
  await page.goto('/');
  const project = page.getByRole('combobox', { name: 'Projekt', exact: true });
  await expect(project.locator(`option[value="${projectId}"]`)).toBeAttached();
  await project.selectOption(projectId);
  await expect(page.getByRole('combobox', { name: 'Wariant', exact: true })).toHaveValue(twinId);
  await expect(page.locator('.flow-container')).toBeVisible();
}

test('preserves the On-Prem model while tailoring and restoring the graph workspace', async ({ page, request }) => {
  const pageErrors: string[] = [];
  page.on('pageerror', (error) => pageErrors.push(error.message));

  const template = await request.get('/api/v1/templates/corporate-onprem-ad');
  await expect(template).toBeOK();
  const { model } = await template.json();
  const createdProject = await request.post('/api/v1/projects', { data: { name: `PW-Workspace-${Date.now()}` } });
  expect(createdProject.status()).toBe(201);
  const { id: projectId } = await createdProject.json();
  try {
    const createdTwin = await request.post(`/api/v1/projects/${projectId}/twins`, { data: { name: 'Baseline' } });
    expect(createdTwin.status()).toBe(201);
    const { id: twinId } = await createdTwin.json();
    const modelUrl = `/api/v1/twins/${twinId}/model`;
    await expect(await request.put(modelUrl, { data: { ...model, expected_revision: 0 } })).toBeOK();
    const before = await (await request.get(modelUrl)).json();
    const analysisBefore = await request.post('/api/v1/analysis', { data: before.model });
    await expect(analysisBefore).toBeOK();

    await openProject(page, projectId, twinId);
    const drawer = page.getByTestId('analysis-drawer-toggle');
    const layers = page.getByTestId('layer-panel');
    const overlays = page.getByTestId('overlay-panel');
    const catalog = page.getByTestId('workspace-tool-catalog');
    const focus = page.getByTestId('workspace-focus-toggle');
    const detail = page.getByTestId('graph-detail-select');
    const detailCanvas = page.locator('[data-graph-detail]');
    const inspectorPanel = page.locator('#workspace-right-dock');
    const miniMap = page.locator('.react-flow__minimap');

    await expect(layers).toBeHidden();
    await expect(overlays).toBeHidden();
    await expect(inspectorPanel).toBeHidden();
    await expect(miniMap).toBeHidden();
    await expect(drawer).toHaveAttribute('aria-expanded', 'false');
    const canvasShare = await page.locator('.flow-container').evaluate((canvas) => {
      const { width, height } = canvas.getBoundingClientRect();
      const workspace = canvas.closest('.studio-editor-shell')!.getBoundingClientRect();
      return (width * height) / (workspace.width * workspace.height);
    });
    expect(canvasShare).toBeGreaterThanOrEqual(0.75);

    await detail.selectOption('overview');
    await expect(detailCanvas).toHaveAttribute('data-graph-detail', 'overview');
    await detail.selectOption('detailed');
    await expect(detailCanvas).toHaveAttribute('data-graph-detail', 'detailed');

    const firewall = page.locator('.react-flow__node[data-id="fg-edge"]');
    await firewall.click();
    await expect(inspectorPanel).toBeVisible();
    const right = page.getByTestId('workspace-resize-right');
    const originalRight = Number(await right.getAttribute('aria-valuenow'));
    await right.press('ArrowLeft');
    await expect(right).toHaveAttribute('aria-valuenow', String(originalRight + 16));
    await page.getByTestId('workspace-tool-inspector').click();
    await expect(inspectorPanel).toBeHidden();

    await catalog.click();
    const left = page.getByTestId('workspace-resize-left');
    const originalLeft = Number(await left.getAttribute('aria-valuenow'));
    const leftHandle = (await left.boundingBox())!;
    const handleX = leftHandle.x + leftHandle.width / 2;
    const handleY = leftHandle.y + leftHandle.height / 2;
    await page.mouse.move(handleX, handleY);
    await page.mouse.down();
    await page.mouse.move(handleX + 30, handleY);
    await page.mouse.up();
    await expect(left).toHaveAttribute('aria-valuenow', String(originalLeft + 30));
    await drawer.click();
    const bottom = page.getByTestId('workspace-resize-bottom');
    const originalBottom = Number(await bottom.getAttribute('aria-valuenow'));
    await bottom.press('ArrowUp');
    await expect(bottom).toHaveAttribute('aria-valuenow', String(originalBottom + 16));

    await page.keyboard.press('Alt+Shift+F');
    await expect(left).toBeHidden();
    await expect(bottom).toBeHidden();
    await focus.click();
    await expect(left).toHaveAttribute('aria-valuenow', String(originalLeft + 30));
    await expect(bottom).toHaveAttribute('aria-valuenow', String(originalBottom + 16));
    await drawer.click();

    await page.getByTestId('workspace-tool-layers').click();
    await expect(layers).toBeVisible();
    await page.getByTestId('layer-row-security').locator('.compact-layer-select').click();
    const opacity = layers.locator('.compact-layer-footer input[type="range"]');
    await opacity.fill('0.4');
    await expect(opacity).toHaveValue('0.4');
    await layers.getByRole('button', { name: 'Widoczność network' }).click();
    await expect(firewall).toBeVisible(); // the component also belongs to the security layer
    await layers.getByRole('button', { name: 'Widoczność security' }).click();
    await expect(firewall).toBeHidden();
    await layers.getByRole('button', { name: 'Widoczność security' }).click();
    await expect(firewall).toBeVisible();

    const layerName = layers.getByRole('textbox', { name: 'Nazwa warstwy' });
    await layers.getByRole('button', { name: 'Dodaj własną warstwę' }).click();
    await layerName.fill('Warstwa QA');
    await layers.getByRole('button', { name: 'Zapisz', exact: true }).click();
    await layers.getByRole('button', { name: 'Opcje warstwy Warstwa QA', exact: true }).click();
    await layers.getByRole('button', { name: 'Edytuj warstwę', exact: true }).click();
    await layerName.fill('Warstwa QA po zmianie');
    await layers.getByRole('button', { name: 'Zapisz', exact: true }).click();
    await expect(layers.getByRole('button', { name: 'Warstwa QA po zmianie', exact: true })).toBeVisible();

    await page.getByTestId('workspace-tool-overlays').click();
    await expect(layers).toBeHidden();
    await expect(overlays).toBeVisible();
    await page.getByTestId('overlay-item-sec_vulnerabilities').click();
    await expect(page.getByTestId('overlay-active-legend')).toBeVisible();
    await page.getByTestId('overlay-clear-btn').click();
    await expect(page.getByTestId('overlay-active-legend')).toBeHidden();

    await page.locator('.minimap-corner-toggle').click();
    await expect(miniMap).toBeVisible();
    await openProject(page, projectId, twinId);
    await expect(detail).toHaveValue('detailed');
    await expect(miniMap).toBeVisible();
    await expect(left).toHaveAttribute('aria-valuenow', String(originalLeft + 30));
    await page.getByTestId('workspace-tool-layers').click();
    await expect(layers.getByRole('button', { name: 'Warstwa QA po zmianie', exact: true })).toBeVisible();

    await page.getByTestId('workspace-layout-reset').click();
    await expect(left).toBeHidden();
    await catalog.click();
    await expect(left).toHaveAttribute('aria-valuenow', String(originalLeft));
    await expect(page.getByRole('button', { name: 'Zapisz', exact: true })).toBeDisabled();

    const after = await (await request.get(modelUrl)).json();
    expect(after.revision).toBe(before.revision);
    expect(after.model).toEqual(before.model);
    const analysisAfter = await request.post('/api/v1/analysis', { data: after.model });
    await expect(analysisAfter).toBeOK();
    expect(await analysisAfter.json()).toEqual(await analysisBefore.json());
    expect(pageErrors).toEqual([]);
  } finally {
    await request.delete(`/api/v1/projects/${projectId}`);
  }
});
