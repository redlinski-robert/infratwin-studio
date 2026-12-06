import { expect, test, type APIRequestContext, type Page } from '@playwright/test';
import { readFile } from 'node:fs/promises';

const discoveryImports = [
  {
    label: 'Ansible',
    scopeType: 'server_basic',
    connector: 'ansible_facts',
    resource: { name: 'discovered-ansible-host', type_key: 'server_basic' },
    properties: { memory_gb: 8 },
    document: {
      _meta: { hostvars: { 'discovered-ansible-host': { ansible_memtotal_mb: 8192 } } },
      qa: { hosts: ['discovered-ansible-host'] },
    },
  },
  {
    label: 'Proxmox VE',
    scopeType: 'proxmox',
    connector: 'proxmox_api',
    resource: { name: 'discovered-proxmox-vm', type_key: 'virtual_machine' },
    properties: { cpu_cores: 2 },
    document: { data: [
      { type: 'node', node: 'qa-node', maxcpu: 8 },
      { type: 'qemu', node: 'qa-node', vmid: 101, name: 'discovered-proxmox-vm', maxcpu: 2 },
    ] },
  },
  {
    label: 'RabbitMQ',
    scopeType: 'rabbitmq',
    connector: 'rabbitmq_api',
    resource: { name: 'discovered-rabbitmq-queue', type_key: 'rabbitmq_queue' },
    properties: { queue_type: 'quorum', vhost: '/qa' },
    document: {
      vhosts: [{ name: '/qa' }],
      queues: [{ name: 'discovered-rabbitmq-queue', vhost: '/qa', arguments: { 'x-queue-type': 'quorum' } }],
    },
  },
];

async function createHierarchy(
  request: APIRequestContext,
  prefix: string,
  twinNames: string[] = ['Baseline']
) {
  const suffix = `${Date.now()}-${Math.floor(Math.random() * 1000)}`;
  const pRes = await request.post('/api/v1/projects', {
    data: { name: `${prefix}-${suffix}`, description: 'Playwright Stage 2 regression test' },
  });
  expect(pRes.status()).toBe(201);
  const project = await pRes.json();

  const eRes = await request.post(`/api/v1/projects/${project.id}/environments`, {
    data: { name: 'TEST' },
  });
  expect(eRes.status()).toBe(201);
  const env = await eRes.json();

  const twins: { id: string; name: string }[] = [];
  for (const name of twinNames) {
    const tRes = await request.post(`/api/v1/environments/${env.id}/twins`, {
      data: { name },
    });
    expect(tRes.status()).toBe(201);
    twins.push(await tRes.json());
  }
  return { project, twins };
}

async function selectContext(page: Page, projectId: string, twinId: string) {
  await page.goto('/');
  await expect(page.locator('.brand')).toContainText('InfraTwin');
  const projectSelect = page.getByRole('combobox', { name: 'Projekt', exact: true });
  const twinSelect = page.getByRole('combobox', { name: 'Wariant', exact: true });
  await expect(projectSelect.locator(`option[value="${projectId}"]`)).toBeAttached();
  await projectSelect.selectOption(projectId);
  await expect(twinSelect.locator(`option[value="${twinId}"]`)).toBeAttached();
  await expect(twinSelect).toBeEnabled();
  if ((await twinSelect.inputValue()) !== twinId) await twinSelect.selectOption(twinId);
}

test.describe('InfraTwin Studio Stage 2 Regression E2E (TEST stack)', () => {
  test('applies Auto-layout and restores component positions via view undo without mutating domain', async ({ page, request }) => {
    const { project, twins } = await createHierarchy(request, 'PW-UndoLayout');
    const modelUrl = `/api/v1/twins/${twins[0].id}/model`;
    const layout = { x: 149, y: 352 };
    try {
      const seed = await request.put(modelUrl, {
        data: {
          schema_version: '0.1',
          expected_revision: 0,
          components: [{ id: 'layout-db', name: 'Layout DB', type_key: 'postgresql', type_version: 1, layout, properties: { cpu_cores: 4 } }],
          relationships: [],
        },
      });
      await expect(seed).toBeOK();
      await selectContext(page, project.id, twins[0].id);
      const node = page.locator('.react-flow__node[data-id="layout-db"]');
      await expect(node).toHaveCSS('transform', 'matrix(1, 0, 0, 1, 149, 352)');
      await page.locator('.canvas-tool-menu > summary').click();
      const autoLayout = page.getByTestId('auto-layout-menu-btn');
      await expect(autoLayout).toBeVisible();
      await autoLayout.click();
      await page.getByTestId('auto-layout-opt-hierarchical').click();
      await expect(node).not.toHaveCSS('transform', 'matrix(1, 0, 0, 1, 149, 352)');
      await expect(autoLayout).toHaveClass(/btn-active/);
      await page.getByTestId('view-undo-btn').click();
      await expect(node).toHaveCSS('transform', 'matrix(1, 0, 0, 1, 149, 352)');
      await expect(page.getByRole('button', { name: 'Zapisz', exact: true })).toBeDisabled();
      const saved = await (await request.get(modelUrl)).json();
      expect(saved.revision).toBe(1);
      expect(saved.model.components[0]).toMatchObject({ properties: { cpu_cores: 4 } });
    } finally {
      await request.delete(`/api/v1/projects/${project.id}`);
    }
  });

  test('requires approval and reserves supplementary link selection for single manual changes', async ({ page }) => {
    const official = 'https://www.postgresql.org/docs/current/';
    const supplementary = 'https://duckduckgo.com/?q=postgresql+documentation';
    const sourceOrder = ['product_docs', 'duckduckgo', 'google'];
    const proposal = {
      id: 'component::postgresql',
      label: 'PostgreSQL',
      expected_updated_at: '2026-11-30T11:00:00Z',
      after_url: official,
      note: 'Dokumentacja produktu',
      error: null,
      supplementary_sources: [{ label: 'DuckDuckGo', url: supplementary }],
    };
    const approvals: object[] = [];
    await page.route('**/api/v1/manuals/bulk-ai-resolve', async (route) => {
      const body = route.request().postDataJSON();
      const bulk = body.higher_priority_only;
      expect(body.dry_run).toBe(true);
      expect(body.manual_ids).toEqual(bulk ? null : [proposal.id]);
      await route.fulfill({ json: {
        provider: 'local',
        dry_run: true,
        higher_priority_only: bulk,
        source_order: sourceOrder,
        processed: 1,
        updated: bulk ? 1 : 0,
        unchanged: bulk ? 0 : 1,
        failed: 0,
        results: [{ ...proposal, before_url: bulk ? supplementary : official, changed: bulk }],
      } });
    });
    await page.route('**/api/v1/manuals/apply-ai-updates', async (route) => {
      approvals.push(route.request().postDataJSON());
      await route.fulfill({ json: {
        provider: 'local', dry_run: false, processed: 1, updated: 1, unchanged: 0, failed: 0,
        results: [{ ...proposal, before_url: official, after_url: supplementary, changed: true }],
      } });
    });

    await page.goto('/');
    await page.getByRole('button', { name: 'Bazy wiedzy' }).click();
    await page.getByRole('button', { name: 'Baza manuali' }).click();
    await page.getByRole('button', { name: 'Zmień masowo przez AI' }).click();
    const approve = page.getByRole('button', { name: /Zatwierdź wybrane/ });
    const choice = page.getByLabel('Źródło do zapisania');
    await expect(approve).toBeDisabled();
    await expect(choice).toHaveCount(0);
    await page.getByRole('button', { name: 'Anuluj', exact: true }).click();

    const row = page.getByRole('row').filter({ has: page.getByText('postgresql', { exact: true }) });
    await row.getByRole('button', { name: 'AI', exact: true }).click();
    await choice.selectOption(supplementary);
    await expect(approve).toBeDisabled();
    expect(approvals).toHaveLength(0);
    await page.getByRole('checkbox', { name: 'Wybierz zmianę dla PostgreSQL' }).check();
    await approve.click();
    await expect(page.getByText('Zapisano adresy dokumentacji · 1.')).toBeVisible();
    expect(approvals).toEqual([expect.objectContaining({
      higher_priority_only: false,
      changes: [expect.objectContaining({ id: proposal.id, before_url: official, after_url: supplementary })],
    })]);
  });

  test('draws HOSTED_ON relationship between PostgreSQL and VM in UI and persists to API', async ({
    page,
    request,
  }) => {
    const pageErrors: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));

    const { project, twins } = await createHierarchy(request, 'PW-Edge');
    const twinId = twins[0].id;

    try {
      // Seed 2 positioned nodes without edges so drag handles are cleanly separated on canvas
      const seedRes = await request.put(`/api/v1/twins/${twinId}/model`, {
        data: {
          schema_version: '0.1',
          expected_revision: 0,
          components: [
            {
              id: 'db-01',
              name: 'orders-db',
              type_key: 'postgresql',
              type_version: 1,
              properties: { cpu_cores: 2, memory_gb: 8, storage_gb: 100 },
              layout: { x: 90, y: 45 },
            },
            {
              id: 'vm-01',
              name: 'app-host',
              type_key: 'virtual_machine',
              type_version: 1,
              properties: { cpu_cores: 8, memory_gb: 32, storage_gb: 400 },
              layout: { x: 370, y: 410 },
            },
          ],
          relationships: [],
        },
      });
      expect(seedRes.status()).toBe(200);

      await selectContext(page, project.id, twinId);
      await expect(page.locator('.studio-node')).toHaveCount(2);

      // Select HOSTED_ON relationship type on the canvas toolbar
      await page.locator('.canvas-tool-menu > summary').click();
      const relSelect = page.locator('label', { hasText: 'Nowa relacja:' }).locator('select');
      await expect(relSelect).toBeVisible();
      await relSelect.selectOption('HOSTED_ON');
      await page.locator('.canvas-tool-menu > summary').click();

      // Drag from PostgreSQL out-infra handle to Virtual Machine in-host handle
      const srcHandle = page
        .locator('.react-flow__node[data-id="db-01"] .react-flow__handle[data-handleid="out-infra"]')
        .first();
      const tgtHandle = page
        .locator('.react-flow__node[data-id="vm-01"] .react-flow__handle[data-handleid="in-host"]')
        .first();
      await expect(srcHandle).toBeVisible();
      await expect(tgtHandle).toBeVisible();
      await tgtHandle.hover();
      await srcHandle.hover();

      const srcBox = await srcHandle.boundingBox();
      const tgtBox = await tgtHandle.boundingBox();
      expect(srcBox).not.toBeNull();
      expect(tgtBox).not.toBeNull();

      await page.mouse.move(srcBox!.x + srcBox!.width / 2, srcBox!.y + srcBox!.height / 2);
      await page.mouse.down();
      await page.mouse.move(tgtBox!.x + tgtBox!.width / 2, tgtBox!.y + tgtBox!.height / 2, {
        steps: 12,
      });
      await page.mouse.up();
      await expect(page.locator('.react-flow__edge')).toHaveCount(1);

      // Save model and confirm HOSTED_ON relationship persisted in backend
      const saveBtn = page.getByRole('button', { name: /Zapisz/i }).first();
      await expect(saveBtn).toBeEnabled();
      await saveBtn.click();

      await expect
        .poll(async () => {
          const modelRes = await request.get(`/api/v1/twins/${twinId}/model`);
          const body = await modelRes.json();
          return body.model.relationships.map((r: { source: string; target: string; type_key: string }) => ({
            source: r.source,
            target: r.target,
            type_key: r.type_key,
          }));
        })
        .toContainEqual({ source: 'db-01', target: 'vm-01', type_key: 'HOSTED_ON' });

      expect(pageErrors).toEqual([]);
    } finally {
      await request.delete(`/api/v1/projects/${project.id}`);
    }
  });

  test('imports IaC Docker Compose into canvas and exports model as IaC', async ({ page, request }) => {
    const pageErrors: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));

    const { project, twins } = await createHierarchy(request, 'PW-IaC');
    const twinId = twins[0].id;

    try {
      await selectContext(page, project.id, twinId);

      // Open Plik -> Import / Eksport IaC
      await page.getByRole('button', { name: /^Plik/i }).click();
      await page.getByRole('menuitem', { name: /Import \/ Eksport IaC/i }).click();
      await expect(page.getByText(/Import i Eksport IaC/i)).toBeVisible();

      // Click sample Docker Compose preset and wait for parse preview
      await page.getByRole('button', { name: /Docker Compose \(sieci/i }).click();
      await expect(page.getByText(/Rozpoznano:/i)).toBeVisible();

      // Load imported model onto canvas
      await page.getByRole('button', { name: /Wczytaj jako model/i }).click();
      await expect(page.locator('.studio-node').first()).toBeVisible();

      // Re-open IaC modal and verify Export tab renders code
      await page.getByRole('button', { name: /^Plik/i }).click();
      await page.getByRole('menuitem', { name: /Import \/ Eksport IaC/i }).click();
      await page.getByRole('button', { name: /Eksportuj model jako IaC/i }).click();
      await expect(page.locator('.iac-modal pre, .iac-modal textarea').first()).toContainText(
        /services:/i
      );

      expect(pageErrors).toEqual([]);
    } finally {
      await request.delete(`/api/v1/projects/${project.id}`);
    }
  });

  test('compares two model variants in Diff modal and shows added component delta', async ({
    page,
    request,
  }) => {
    const pageErrors: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));

    const { project, twins } = await createHierarchy(request, 'PW-Diff', [
      'Baseline',
      'Candidate',
    ]);
    const [baseTwin, candTwin] = twins;

    try {
      await request.put(`/api/v1/twins/${baseTwin.id}/model`, {
        data: {
          schema_version: '0.1',
          expected_revision: 0,
          components: [
            {
              id: 'api-01',
              name: 'api-01',
              type_key: 'fastapi',
              type_version: 1,
              properties: { cpu_cores: 2, memory_gb: 4, monthly_cost_pln: 200 },
              layout: { x: 80, y: 80 },
            },
          ],
          relationships: [],
        },
      });
      await request.put(`/api/v1/twins/${candTwin.id}/model`, {
        data: {
          schema_version: '0.1',
          expected_revision: 0,
          components: [
            {
              id: 'api-01',
              name: 'api-01',
              type_key: 'fastapi',
              type_version: 1,
              properties: { cpu_cores: 4, memory_gb: 8, monthly_cost_pln: 350 },
              layout: { x: 80, y: 80 },
            },
            {
              id: 'cache-01',
              name: 'redis-cache',
              type_key: 'redis',
              type_version: 1,
              properties: { cpu_cores: 1, memory_gb: 2, monthly_cost_pln: 120 },
              layout: { x: 340, y: 80 },
            },
          ],
          relationships: [],
        },
      });

      await selectContext(page, project.id, candTwin.id);
      await page.getByRole('button', { name: /Porównaj/i }).click();
      await expect(page.getByText(/Porównywarka wariantów/i)).toBeVisible();

      const diffSelects = page.locator('.diff-picker select');
      await expect(diffSelects).toHaveCount(2);
      await diffSelects.nth(0).selectOption(`twin:${baseTwin.id}`);
      await diffSelects.nth(1).selectOption(`twin:${candTwin.id}`);

      await page.locator('.diff-picker button.btn-primary').click();
      await expect(page.getByText(/Dodane komponenty \(1\)/i)).toBeVisible();
      await expect(page.locator('.diff-results')).toContainText('redis-cache');

      expect(pageErrors).toEqual([]);
    } finally {
      await request.delete(`/api/v1/projects/${project.id}`);
    }
  });

  test('displays STRIDE findings, dense routes, component minimap and SVG in Security Center', async ({
    page,
    request,
  }, testInfo) => {
    const pageErrors: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));

    const { project, twins } = await createHierarchy(request, 'PW-Security');
    const twinId = twins[0].id;

    try {
      const seeded = await request.put(`/api/v1/twins/${twinId}/model`, {
        data: {
          schema_version: '0.1',
          expected_revision: 0,
          components: [
            {
              id: 'gw-01',
              name: 'public-nginx',
              type_key: 'nginx',
              type_version: 1,
              properties: { exposed_public: true, tls_enabled: false, cpu_cores: 2, memory_gb: 4 },
              layout: { x: 80, y: 80 },
            },
            {
              id: 'db-01',
              name: 'core-postgres',
              type_key: 'postgresql',
              type_version: 1,
              properties: {
                exposed_public: true,
                tls_enabled: false,
                backup_enabled: false,
                cpu_cores: 4,
                memory_gb: 8,
              },
              layout: { x: 340, y: 80 },
            },
          ],
          relationships: ['REQUIRES', 'CONNECTS_TO', 'CALLS_API', 'READS_FROM', 'WRITES_TO', 'READS_WRITES']
            .map((typeKey, index) => ({
              id: `r${index + 1}`,
              source: 'gw-01',
              target: 'db-01',
              type_key: typeKey,
              properties: index === 0 ? { protocol: 'TCP', port: 5432 } : {},
            })),
        },
      });
      await expect(seeded).toBeOK();

      await selectContext(page, project.id, twinId);

      await page.getByRole('button', { name: /Security Center/i }).click();
      const runBtn = page.getByRole('button', { name: /Uruchom pierwszą analizę|Uruchom analizę STRIDE/i }).first();
      await expect(runBtn).toBeVisible();
      await runBtn.click();
      await expect(page.locator('.sec-workspace')).toContainText(/T001/);

      await page.getByRole('button', { name: /Diagramy Threat Modeling/ }).click();
      const canvas = page.locator('.sec-diagram-canvas');
      const viewport = canvas.locator('.react-flow__viewport');
      const map = canvas.getByRole('img', { name: 'Minimapa diagramu zagrożeń' });
      await expect(map).toBeVisible();
      const minimapComponents = map.locator('rect.sec-minimap-component');
      await expect(minimapComponents).toHaveCount(2);
      await expect(minimapComponents.first()).toBeVisible();
      const edges = canvas.locator('path.react-flow__edge-path');
      await expect(edges).toHaveCount(6);
      const paths = await edges.evaluateAll((elements) => elements.map((element) => element.getAttribute('d')));
      expect(new Set(paths).size).toBe(6);
      const waypoints = canvas.locator('circle.sec-route-waypoint');
      await expect(waypoints).toHaveCount(12);
      await testInfo.attach('Gesty diagram i minimapa', { body: await canvas.screenshot(), contentType: 'image/png' });
      await map.scrollIntoViewIfNeeded();
      const bounds = await map.boundingBox();
      expect(bounds).not.toBeNull();
      const originalViewport = await viewport.getAttribute('style');
      await page.mouse.move(bounds!.x + bounds!.width / 2, bounds!.y + bounds!.height / 2);
      await page.mouse.down();
      await page.mouse.move(bounds!.x + bounds!.width * 0.72, bounds!.y + bounds!.height * 0.6, { steps: 7 });
      await page.mouse.up();
      await expect(viewport).not.toHaveAttribute('style', originalViewport!);

      const [download] = await Promise.all([
        page.waitForEvent('download'),
        page.getByRole('button', { name: 'SVG', exact: true }).click(),
      ]);
      const svg = await readFile((await download.path())!, 'utf8');
      expect(svg).toContain('marker-end="url(#arrow-');
      expect(svg).toContain('public-nginx');
      expect(svg.match(/class="sec-route-waypoint"/g)).toHaveLength(12);
      await testInfo.attach('Eksport gestego diagramu', { body: svg, contentType: 'image/svg+xml' });
      await page.getByRole('checkbox', { name: 'Przepływy' }).uncheck();
      await expect(waypoints).toHaveCount(0);
      await expect(minimapComponents).toHaveCount(2);
      const [withoutEdges] = await Promise.all([
        page.waitForEvent('download'),
        page.getByRole('button', { name: 'SVG', exact: true }).click(),
      ]);
      const hiddenSvg = await readFile((await withoutEdges.path())!, 'utf8');
      expect(hiddenSvg).not.toContain('marker-end=');
      expect(hiddenSvg).not.toContain('sec-route-waypoint');

      expect(pageErrors).toEqual([]);
    } finally {
      await request.delete(`/api/v1/projects/${project.id}`);
    }
  });

  test('shows a focused failure graph and switches the attack graph to saved positions', async ({ page, request }) => {
    const { project, twins } = await createHierarchy(request, 'PW-SimGraphs');
    const twinId = twins[0].id;
    try {
      const seed = await request.put(`/api/v1/twins/${twinId}/model`, {
        data: {
          schema_version: '0.1',
          expected_revision: 0,
          components: [
            { id: 'gateway', name: 'Public gateway', type_key: 'nginx', type_version: 1,
              properties: { exposed_public: true }, layout: { x: 80, y: 80 } },
            { id: 'database', name: 'Core database', type_key: 'postgresql', type_version: 1,
              properties: {}, layout: { x: 370, y: 110 } },
            { id: 'unrelated', name: 'Unrelated cache', type_key: 'redis', type_version: 1,
              properties: {}, layout: { x: 900, y: 700 } },
          ],
          relationships: [{ id: 'flow', source: 'gateway', target: 'database', type_key: 'REQUIRES', properties: {} }],
        },
      });
      await expect(seed).toBeOK();
      await selectContext(page, project.id, twinId);
      await page.getByRole('button', { name: 'Symulacje' }).click();
      await page.getByRole('button', { name: 'Symulacja uszkodzeń' }).click();
      await page.getByRole('checkbox', { name: /Core database/ }).check();
      await page.getByRole('button', { name: 'Symuluj uszkodzenie' }).click();
      const graph = page.locator('.sim-graph-box');
      await expect(graph.getByText('Unrelated cache')).toBeVisible();
      await graph.getByRole('checkbox', { name: 'Tylko przebieg' }).check();
      await expect(graph.getByText('Core database')).toBeVisible();
      await expect(graph.getByText('Unrelated cache')).toHaveCount(0);

      await page.getByRole('button', { name: 'Symulacje' }).click();
      await page.getByRole('button', { name: 'Symulacja ataków' }).click();
      await page.getByRole('button', { name: 'Uruchom symulację ataku' }).click();
      const gateway = graph.locator('.react-flow__node[data-id="gateway"]');
      await expect(gateway).toBeVisible();
      await graph.getByRole('checkbox', { name: 'Układ z architektury' }).check();
      await expect(gateway).toHaveCSS('transform', 'matrix(1, 0, 0, 1, 80, 80)');
    } finally {
      await request.delete(`/api/v1/projects/${project.id}`);
    }
  });

  for (const { label, scopeType, connector, resource, properties, document } of discoveryImports) {
    test(`previews, applies and saves a ${label} inventory import`, async ({ page, request }) => {
      const { project, twins } = await createHierarchy(request, 'PW-Discovery');
      const modelUrl = `/api/v1/twins/${twins[0].id}/model`;
      const scopeId = 'import-scope';

      try {
        const seed = await request.put(modelUrl, {
          data: {
            schema_version: '0.1',
            expected_revision: 0,
            components: [{
              id: scopeId,
              name: 'Discovery scope',
              type_key: scopeType,
              type_version: 1,
              properties: {},
              layout: { x: 100, y: 80 },
            }],
            relationships: [],
          },
        });
        await expect(seed).toBeOK();
        await selectContext(page, project.id, twins[0].id);
        await page.getByRole('button', { name: /^Inwentarz$/ }).click();
        await page.locator('#inventory-scope').selectOption(scopeId);
        await page.getByRole('button', { name: 'Importuj zasoby', exact: true }).click();

        const modal = page.locator('.inventory-import-modal');
        await expect(modal.getByText(label, { exact: true })).toBeVisible();
        await modal.getByRole('button', { name: 'Z pliku' }).click();
        await modal.getByLabel(/^Plik /).setInputFiles({
          name: 'inventory.json',
          mimeType: 'application/json',
          buffer: Buffer.from(JSON.stringify(document)),
        });
        await modal.getByRole('button', { name: 'Pokaż podgląd importu' }).click();

        const checklist = modal.locator('.disc-checklist-modal');
        await expect(checklist).toContainText(resource.name);
        await checklist.getByRole('button', { name: /Tylko nowe/ }).click();
        await checklist.getByRole('button', { name: /Zastosuj wybrane zmiany/ }).click();
        await expect(modal).toBeHidden();
        await expect(page.locator('.inventory-workspace')).toContainText(resource.name);

        const beforeSave = await (await request.get(modelUrl)).json();
        expect(beforeSave.revision).toBe(1);
        expect(beforeSave.model.components.map((node: { id: string }) => node.id)).toEqual([scopeId]);

        await page.getByRole('button', { name: 'Zapisz', exact: true }).click();
        await expect.poll(async () => (await (await request.get(modelUrl)).json()).revision).toBe(2);
        const saved = await (await request.get(modelUrl)).json();
        expect(saved.model.components).toContainEqual(expect.objectContaining({
          ...resource,
          properties: expect.objectContaining({
            ...properties,
            discovery_source: expect.objectContaining({ connector, scope_id: scopeId }),
          }),
        }));
      } finally {
        await request.delete(`/api/v1/projects/${project.id}`);
      }
    });
  }

  test('detects 409 Conflict when model revision changes concurrently on server', async ({
    page,
    request,
  }) => {
    const pageErrors: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));

    const { project, twins } = await createHierarchy(request, 'PW-Conflict');
    const twinId = twins[0].id;

    try {
      await request.put(`/api/v1/twins/${twinId}/model`, {
        data: {
          schema_version: '0.1',
          expected_revision: 0,
          components: [
            {
              id: 'vm-01',
              name: 'host-01',
              type_key: 'virtual_machine',
              type_version: 1,
              properties: { cpu_cores: 4, memory_gb: 16 },
              layout: { x: 80, y: 80 },
            },
          ],
          relationships: [],
        },
      });

      await selectContext(page, project.id, twinId);
      await expect(page.locator('.studio-node')).toHaveCount(1);

      // Concurrent external update bumps server revision to 2 behind the UI's back
      const bump = await request.put(`/api/v1/twins/${twinId}/model`, {
        data: {
          schema_version: '0.1',
          expected_revision: 1,
          components: [
            {
              id: 'vm-01',
              name: 'host-01-updated-externally',
              type_key: 'virtual_machine',
              type_version: 1,
              properties: { cpu_cores: 8, memory_gb: 32 },
              layout: { x: 80, y: 80 },
            },
          ],
          relationships: [],
        },
      });
      expect(bump.status()).toBe(200);

      // Make a local edit in UI and attempt to save against stale revision 1
      await page.getByTestId('workspace-tool-catalog').click();
      const searchBox = page.locator('.dock-left input[placeholder*="Szukaj"]');
      await searchBox.fill('redis');
      await page.locator('.catalog-item:not(.module-item-btn)').first().click();
      await searchBox.fill('');
      await expect(page.locator('.studio-node')).toHaveCount(2);

      await page.getByRole('button', { name: /Zapisz/i }).first().click();

      // UI surfaces conflict error and server revision stays 2 (not silently overwritten)
      await expect(page.locator('body')).toContainText(/409|konflikt|rewizj/i);
      const after = await (await request.get(`/api/v1/twins/${twinId}/model`)).json();
      expect(after.revision).toBe(2);
      expect(after.model.components).toHaveLength(1);
      expect(after.model.components[0].name).toBe('host-01-updated-externally');

      expect(pageErrors).toEqual([]);
    } finally {
      await request.delete(`/api/v1/projects/${project.id}`);
    }
  });
});
