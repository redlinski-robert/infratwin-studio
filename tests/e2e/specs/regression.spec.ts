import { expect, test, type APIRequestContext, type Page } from '@playwright/test';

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
  return { project, env, twins };
}

async function selectContext(page: Page, projectId: string, envId: string, twinId: string) {
  await page.goto('/');
  await expect(page.locator('.brand')).toContainText('InfraTwin');
  const selects = page.locator('.hierarchy-bar select');
  await expect(selects).toHaveCount(3);
  await expect(selects.nth(0).locator(`option[value="${projectId}"]`)).toBeAttached();
  await selects.nth(0).selectOption(projectId);
  await expect(selects.nth(1).locator(`option[value="${envId}"]`)).toBeAttached();
  await expect(selects.nth(1)).toBeEnabled();
  await selects.nth(1).selectOption(envId);
  await expect(selects.nth(2).locator(`option[value="${twinId}"]`)).toBeAttached();
  await expect(selects.nth(2)).toBeEnabled();
  await selects.nth(2).selectOption(twinId);
}

test.describe('InfraTwin Studio Stage 2 Regression E2E (TEST stack)', () => {
  test('draws HOSTED_ON relationship between PostgreSQL and VM in UI and persists to API', async ({
    page,
    request,
  }) => {
    const pageErrors: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));

    const { project, env, twins } = await createHierarchy(request, 'PW-Edge');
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
              layout: { x: 180, y: 60 },
            },
            {
              id: 'vm-01',
              name: 'app-host',
              type_key: 'virtual_machine',
              type_version: 1,
              properties: { cpu_cores: 8, memory_gb: 32, storage_gb: 400 },
              layout: { x: 180, y: 320 },
            },
          ],
          relationships: [],
        },
      });
      expect(seedRes.status()).toBe(200);

      await selectContext(page, project.id, env.id, twinId);
      await expect(page.locator('.studio-node')).toHaveCount(2);

      // Select HOSTED_ON relationship type on the canvas toolbar
      const relSelect = page.locator('label', { hasText: 'Nowa relacja:' }).locator('select');
      await expect(relSelect).toBeVisible();
      await relSelect.selectOption('HOSTED_ON');

      // Drag from PostgreSQL out-infra handle to Virtual Machine in-host handle
      const srcHandle = page
        .locator('.react-flow__node[data-id="db-01"] .react-flow__handle[data-handleid="out-infra"]')
        .first();
      const tgtHandle = page
        .locator('.react-flow__node[data-id="vm-01"] .react-flow__handle[data-handleid="in-host"]')
        .first();
      await expect(srcHandle).toBeVisible();
      await expect(tgtHandle).toBeVisible();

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

    const { project, env, twins } = await createHierarchy(request, 'PW-IaC');
    const twinId = twins[0].id;

    try {
      await selectContext(page, project.id, env.id, twinId);

      // Open Plik -> Import / Eksport IaC
      await page.getByRole('button', { name: /^Plik/i }).click();
      await page.getByRole('button', { name: /Import \/ Eksport IaC/i }).click();
      await expect(page.getByText(/Import i Eksport IaC/i)).toBeVisible();

      // Click sample Docker Compose preset and wait for parse preview
      await page.getByRole('button', { name: /Docker Compose \(sieci/i }).click();
      await expect(page.getByText(/Rozpoznano:/i)).toBeVisible();

      // Load imported model onto canvas
      await page.getByRole('button', { name: /Wczytaj jako model/i }).click();
      await expect(page.locator('.studio-node').first()).toBeVisible();

      // Re-open IaC modal and verify Export tab renders code
      await page.getByRole('button', { name: /^Plik/i }).click();
      await page.getByRole('button', { name: /Import \/ Eksport IaC/i }).click();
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

    const { project, env, twins } = await createHierarchy(request, 'PW-Diff', [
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

      await selectContext(page, project.id, env.id, candTwin.id);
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

  test('runs a STRIDE assessment and displays findings in Security Center', async ({
    page,
    request,
  }) => {
    const pageErrors: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));

    const { project, env, twins } = await createHierarchy(request, 'PW-Security');
    const twinId = twins[0].id;

    try {
      await request.put(`/api/v1/twins/${twinId}/model`, {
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
          relationships: [
            {
              id: 'r1',
              source: 'gw-01',
              target: 'db-01',
              type_key: 'REQUIRES',
              properties: { protocol: 'TCP', port: 5432 },
            },
          ],
        },
      });

      await selectContext(page, project.id, env.id, twinId);

      await page.getByRole('button', { name: /Security Center/i }).click();
      const runBtn = page.getByRole('button', { name: /Uruchom pierwszą analizę|Uruchom analizę STRIDE/i }).first();
      await expect(runBtn).toBeVisible();
      await runBtn.click();
      await expect(page.locator('.sec-workspace')).toContainText(/T001/);

      expect(pageErrors).toEqual([]);
    } finally {
      await request.delete(`/api/v1/projects/${project.id}`);
    }
  });

  for (const { label, scopeType, connector, resource, properties, document } of discoveryImports) {
    test(`previews, applies and saves a ${label} inventory import`, async ({ page, request }) => {
      const { project, env, twins } = await createHierarchy(request, 'PW-Discovery');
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
        await selectContext(page, project.id, env.id, twins[0].id);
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

    const { project, env, twins } = await createHierarchy(request, 'PW-Conflict');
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

      await selectContext(page, project.id, env.id, twinId);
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
