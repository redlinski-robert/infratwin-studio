/**
 * Real Headless Chrome WebGL2 Benchmark & Visual Screenshot Harness (Section 15 & 19).
 *
 * Serves `frontend/dist` on a temporary loopback port inside the same process,
 * mocks `/api/v1/*` with deterministic models (never touching any real DB),
 * verifies zero lazy 3D chunk requests in 2D mode, captures real UI screenshots,
 * and measures real browser 2D vs 3D FPS / frame-time / init / interaction latencies.
 */
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { createRequire } from 'node:module';
import { performance } from 'node:perf_hooks';

const require = createRequire(import.meta.url);
const frontendDir = path.resolve(process.cwd());
const repoDir = path.resolve(frontendDir, '..');
const distDir = path.join(frontendDir, 'dist');

// Load Playwright from existing e2e node_modules or standard module resolution (zero new installs)
const localPlaywrightPath = path.join(repoDir, 'tests/e2e/node_modules/playwright');
const playwrightPath = fs.existsSync(localPlaywrightPath) ? localPlaywrightPath : 'playwright';
const { chromium } = require(playwrightPath);

const CHROME_CANDIDATES = [
  'C:/Program Files/Google/Chrome/Application/chrome.exe',
  'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
  'C:/Program Files/Microsoft/Edge/Application/msedge.exe',
  '/usr/bin/chromium',
  '/usr/bin/chromium-browser',
  '/usr/bin/google-chrome',
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
];
const executablePath = CHROME_CANDIDATES.find((p) => fs.existsSync(p));
if (!executablePath) {
  throw new Error('No local Chromium/Chrome/Edge executable found.');
}

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.woff2': 'font/woff2',
};

function indexDistFiles(rootDir) {
  const index = new Map();
  const walk = (dir, prefix) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const fullPath = path.join(dir, entry.name);
      const urlPath = `${prefix}/${entry.name}`;
      if (entry.isDirectory()) {
        walk(fullPath, urlPath);
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name);
        index.set(urlPath, {
          content: fs.readFileSync(fullPath),
          contentType: MIME_TYPES[ext] || 'application/octet-stream',
        });
      }
    }
  };
  walk(rootDir, '');
  return index;
}

function startStaticServer() {
  const staticAssets = indexDistFiles(distDir);
  const indexAsset = staticAssets.get('/index.html');
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const reqPath = (req.url || '/').split('?')[0];
      const asset = staticAssets.get(reqPath === '/' ? '/index.html' : reqPath) ?? indexAsset;
      if (!asset) {
        res.writeHead(404);
        res.end('Not Found');
        return;
      }
      res.writeHead(200, { 'Content-Type': asset.contentType });
      res.end(asset.content);
    });
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({ server, port: addr.port });
    });
  });
}

// Deterministic seeded generator mirroring benchmarkGenerator.ts for browser tests
function createRng(seed) {
  let state = seed >>> 0;
  return () => {
    state |= 0;
    state = (state + 0x6d2b79f5) | 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const DEMO_TYPES = [
  { key: 'physical_server', version: 1, label: 'Physical Server', category: 'Compute', resource_role: 'provider', schema: { properties: {} } },
  { key: 'proxmox', version: 1, label: 'Proxmox VE', category: 'Compute', resource_role: 'provider', schema: { properties: {} } },
  { key: 'virtual_machine', version: 1, label: 'Virtual Machine', category: 'Compute', resource_role: 'provider', schema: { properties: {} } },
  { key: 'ubuntu', version: 1, label: 'Ubuntu Server', category: 'Operating system', resource_role: 'provider', schema: { properties: {} } },
  { key: 'kubernetes', version: 1, label: 'Kubernetes', category: 'Platform', resource_role: 'provider', schema: { properties: {} } },
  { key: 'core_switch', version: 1, label: 'Core Switch', category: 'Network', resource_role: 'logical', schema: { properties: {} } },
  { key: 'fortigate', version: 1, label: 'FortiGate NGFW', category: 'Security', resource_role: 'consumer', schema: { properties: {} } },
  { key: 'nginx', version: 1, label: 'Nginx Proxy', category: 'Network', resource_role: 'consumer', schema: { properties: {} } },
  { key: 'fastapi', version: 1, label: 'FastAPI Service', category: 'Application', resource_role: 'consumer', schema: { properties: {} } },
  { key: 'react', version: 1, label: 'React Portal', category: 'Application', resource_role: 'consumer', schema: { properties: {} } },
  { key: 'rabbitmq', version: 1, label: 'RabbitMQ Broker', category: 'Messaging', resource_role: 'consumer', schema: { properties: {} } },
  { key: 'postgresql', version: 1, label: 'PostgreSQL', category: 'Database', resource_role: 'consumer', schema: { properties: {} } },
  { key: 'ceph_storage', version: 1, label: 'Ceph Storage', category: 'Storage', resource_role: 'provider', schema: { properties: {} } },
  { key: 'prometheus', version: 1, label: 'Prometheus', category: 'Observability', resource_role: 'consumer', schema: { properties: {} } },
  { key: 'veeam_backup', version: 1, label: 'Veeam Backup', category: 'Storage', resource_role: 'consumer', schema: { properties: {} } },
  { key: 'keycloak', version: 1, label: 'Keycloak IAM', category: 'Identity & IAM', resource_role: 'consumer', schema: { properties: {} } },
  { key: 'cloudflare_waf', version: 1, label: 'Cloudflare WAF', category: 'Security', resource_role: 'logical', schema: { properties: {} } },
  { key: 'bp_ecommerce_sales', version: 1, label: 'E-Commerce Sales', category: 'Business', resource_role: 'logical', schema: { properties: {} } },
  { key: 'bp_payments_billing', version: 1, label: 'Payments & Billing', category: 'Business', resource_role: 'logical', schema: { properties: {} } },
];

const DEMO_RTYPES = [
  'HOSTED_ON', 'CONTAINS', 'ROUTES_TO', 'CONNECTS_TO', 'CALLS_API',
  'REQUIRES', 'READS_WRITES', 'BACKED_UP_BY', 'PROTECTED_BY', 'AUTHENTICATES_VIA', 'MONITORED_BY',
].map((key) => ({ key, label: key, schema: { properties: {} } }));

const ENTERPRISE_MODEL = {
  schema_version: '0.1',
  components: [
    { id: 'srv-01', component_uid: 'uid-srv-01', name: 'BareMetal-DC1-01', type_key: 'physical_server', type_version: 1, properties: { cpu_cores: 64, memory_gb: 256, monthly_cost_pln: 2400, network_zone: 'internal' }, layout: { x: 80, y: 120 } },
    { id: 'srv-02', component_uid: 'uid-srv-02', name: 'BareMetal-DC1-02', type_key: 'physical_server', type_version: 1, properties: { cpu_cores: 64, memory_gb: 256, monthly_cost_pln: 2400, network_zone: 'internal' }, layout: { x: 480, y: 120 } },
    { id: 'sw-core', component_uid: 'uid-sw-core', name: 'Core-Switch-L3', type_key: 'core_switch', type_version: 1, properties: { network_zone: 'internal', monthly_cost_pln: 650, ha_enabled: true }, layout: { x: 280, y: 60 } },
    { id: 'fw-edge', component_uid: 'uid-fw-edge', name: 'FortiGate-Edge', type_key: 'fortigate', type_version: 1, properties: { network_zone: 'public_dmz', exposed_public: true, monthly_cost_pln: 1850, ha_enabled: true }, layout: { x: 120, y: 360 } },
    { id: 'waf-cf', component_uid: 'uid-waf-cf', name: 'Cloudflare-WAF', type_key: 'cloudflare_waf', type_version: 1, properties: { network_zone: 'public_dmz', exposed_public: true, is_external: true, monthly_cost_pln: 920 }, layout: { x: 460, y: 360 } },
    { id: 'proxy-edge', component_uid: 'uid-proxy-edge', name: 'Nginx-Ingress', type_key: 'nginx', type_version: 1, properties: { network_zone: 'public_dmz', tls_enabled: true, replicas: 2, monthly_cost_pln: 0 }, layout: { x: 280, y: 240 } },
    { id: 'hv-01', component_uid: 'uid-hv-01', name: 'Proxmox-Cluster-01', type_key: 'proxmox', type_version: 1, properties: { cpu_cores: 48, memory_gb: 192, ha_enabled: true, monthly_cost_pln: 0 }, layout: { x: 100, y: 180 } },
    { id: 'vm-app', component_uid: 'uid-vm-app', name: 'VM-K8s-Worker-01', type_key: 'virtual_machine', type_version: 1, properties: { cpu_cores: 16, memory_gb: 64, monthly_cost_pln: 480 }, layout: { x: 300, y: 180 } },
    { id: 'os-db', component_uid: 'uid-os-db', name: 'Ubuntu-24.04-DB', type_key: 'ubuntu', type_version: 1, properties: { cpu_cores: 16, memory_gb: 64, monthly_cost_pln: 0 }, layout: { x: 500, y: 180 } },
    { id: 'k8s-prod', component_uid: 'uid-k8s-prod', name: 'K8s-Prod-Cluster', type_key: 'kubernetes', type_version: 1, properties: { cpu_cores: 32, memory_gb: 128, ha_enabled: true, replicas: 3, monthly_cost_pln: 1200 }, layout: { x: 280, y: 200 } },
    { id: 'app-web', component_uid: 'uid-app-web', name: 'Storefront-Web', type_key: 'react', type_version: 1, properties: { replicas: 2, sla_target_pct: 99.9, monthly_cost_pln: 300 }, layout: { x: 120, y: 220 } },
    { id: 'api-pay', component_uid: 'uid-api-pay', name: 'Payments-API', type_key: 'fastapi', type_version: 1, properties: { replicas: 2, sla_target_pct: 99.95, data_classification: 'pci_dss', monthly_cost_pln: 1400 }, layout: { x: 300, y: 260 } },
    { id: 'mq-core', component_uid: 'uid-mq-core', name: 'RabbitMQ-Events', type_key: 'rabbitmq', type_version: 1, properties: { replicas: 1, monthly_cost_pln: 420 }, layout: { x: 480, y: 240 } },
    { id: 'db-core', component_uid: 'uid-db-core', name: 'PostgreSQL-Orders', type_key: 'postgresql', type_version: 1, properties: { backup_enabled: true, rpo_target_minutes: 15, rto_target_minutes: 30, data_classification: 'pii_rodo', encryption_at_rest: true, monthly_cost_pln: 5800, storage_gb: 2000 }, layout: { x: 300, y: 380 } },
    { id: 'ceph-san', component_uid: 'uid-ceph-san', name: 'Ceph-Storage-Pool', type_key: 'ceph_storage', type_version: 1, properties: { storage_gb: 20000, multi_az: true, monthly_cost_pln: 2600 }, layout: { x: 540, y: 320 } },
    { id: 'iam-kc', component_uid: 'uid-iam-kc', name: 'Keycloak-SSO', type_key: 'keycloak', type_version: 1, properties: { ha_enabled: true, network_zone: 'restricted', monthly_cost_pln: 550 }, layout: { x: 60, y: 280 } },
    { id: 'obs-prom', component_uid: 'uid-obs-prom', name: 'Prometheus-Stack', type_key: 'prometheus', type_version: 1, properties: { monthly_cost_pln: 380 }, layout: { x: 560, y: 120 } },
    { id: 'bkp-veeam', component_uid: 'uid-bkp-veeam', name: 'Veeam-DR-Vault', type_key: 'veeam_backup', type_version: 1, properties: { backup_enabled: true, rpo_target_minutes: 60, rto_target_minutes: 120, monthly_cost_pln: 1150 }, layout: { x: 540, y: 400 } },
    { id: 'biz-ecom', component_uid: 'uid-biz-ecom', name: 'E-Commerce Sales', type_key: 'bp_ecommerce_sales', type_version: 1, properties: { sla_target_pct: 99.9, monthly_cost_pln: 0, business_owner: 'Digital Commerce' }, layout: { x: 180, y: 160 } },
    { id: 'biz-pay', component_uid: 'uid-biz-pay', name: 'Payments & Billing', type_key: 'bp_payments_billing', type_version: 1, properties: { sla_target_pct: 99.95, monthly_cost_pln: 0, business_owner: 'FinOps & Billing' }, layout: { x: 400, y: 160 } },
  ],
  relationships: [
    { id: 'rel-01', source: 'hv-01', target: 'srv-01', type_key: 'HOSTED_ON', properties: {} },
    { id: 'rel-02', source: 'vm-app', target: 'hv-01', type_key: 'HOSTED_ON', properties: {} },
    { id: 'rel-03', source: 'os-db', target: 'srv-02', type_key: 'HOSTED_ON', properties: {} },
    { id: 'rel-04', source: 'k8s-prod', target: 'vm-app', type_key: 'HOSTED_ON', properties: {} },
    { id: 'rel-05', source: 'app-web', target: 'k8s-prod', type_key: 'HOSTED_ON', properties: {} },
    { id: 'rel-06', source: 'api-pay', target: 'k8s-prod', type_key: 'HOSTED_ON', properties: {} },
    { id: 'rel-07', source: 'mq-core', target: 'k8s-prod', type_key: 'HOSTED_ON', properties: {} },
    { id: 'rel-08', source: 'db-core', target: 'os-db', type_key: 'HOSTED_ON', properties: {} },
    { id: 'rel-09', source: 'db-core', target: 'ceph-san', type_key: 'REQUIRES', properties: {} },
    { id: 'rel-10', source: 'waf-cf', target: 'fw-edge', type_key: 'ROUTES_TO', properties: { protocol: 'HTTPS', encrypted: true } },
    { id: 'rel-11', source: 'fw-edge', target: 'proxy-edge', type_key: 'ROUTES_TO', properties: { protocol: 'HTTPS', encrypted: true } },
    { id: 'rel-12', source: 'proxy-edge', target: 'sw-core', type_key: 'CONNECTS_TO', properties: { protocol: 'TCP' } },
    { id: 'rel-13', source: 'proxy-edge', target: 'app-web', type_key: 'ROUTES_TO', properties: { protocol: 'HTTPS', encrypted: true } },
    { id: 'rel-14', source: 'proxy-edge', target: 'api-pay', type_key: 'ROUTES_TO', properties: { protocol: 'HTTPS', encrypted: true } },
    { id: 'rel-15', source: 'app-web', target: 'api-pay', type_key: 'CALLS_API', properties: { protocol: 'HTTPS', encrypted: true } },
    { id: 'rel-16', source: 'api-pay', target: 'db-core', type_key: 'READS_WRITES', properties: { protocol: 'TLS', encrypted: true } },
    { id: 'rel-17', source: 'api-pay', target: 'mq-core', type_key: 'CONNECTS_TO', properties: { protocol: 'AMQPS', encrypted: true } },
    { id: 'rel-18', source: 'api-pay', target: 'iam-kc', type_key: 'AUTHENTICATES_VIA', properties: { protocol: 'OIDC', encrypted: true } },
    { id: 'rel-19', source: 'app-web', target: 'iam-kc', type_key: 'AUTHENTICATES_VIA', properties: { protocol: 'OIDC', encrypted: true } },
    { id: 'rel-20', source: 'db-core', target: 'bkp-veeam', type_key: 'BACKED_UP_BY', properties: { protocol: 'HTTPS', encrypted: true } },
    { id: 'rel-21', source: 'api-pay', target: 'obs-prom', type_key: 'MONITORED_BY', properties: {} },
    { id: 'rel-22', source: 'db-core', target: 'obs-prom', type_key: 'MONITORED_BY', properties: {} },
    { id: 'rel-23', source: 'proxy-edge', target: 'fw-edge', type_key: 'PROTECTED_BY', properties: {} },
    { id: 'rel-24', source: 'biz-ecom', target: 'app-web', type_key: 'REQUIRES', properties: {} },
    { id: 'rel-25', source: 'biz-pay', target: 'api-pay', type_key: 'REQUIRES', properties: {} },
    { id: 'rel-26', source: 'biz-ecom', target: 'biz-pay', type_key: 'REQUIRES', properties: {} },
  ],
};

function makeSyntheticModel(n, edgesPerNode = 2) {
  const rng = createRng(7700 + n);
  const typeKeys = [
    'physical_server', 'nginx', 'virtual_machine', 'kubernetes', 'fastapi',
    'postgresql', 'fortigate', 'prometheus', 'veeam_backup', 'bp_ecommerce_sales',
  ];
  const cols = Math.max(5, Math.ceil(Math.sqrt(n / 8)));
  const components = [];
  for (let i = 0; i < n; i += 1) {
    const tk = typeKeys[i % typeKeys.length];
    const bucketIdx = Math.floor(i / typeKeys.length);
    const props = { monthly_cost_pln: Math.round(rng() * 5500), replicas: rng() > 0.4 ? 2 : 1 };
    if (rng() < 0.2) props.backup_enabled = true;
    components.push({
      id: `bc-${i}`,
      component_uid: `buid-${i}`,
      name: `${tk}-${i}`,
      type_key: tk,
      type_version: 1,
      properties: props,
      layout: { x: (bucketIdx % cols) * 210, y: Math.floor(bucketIdx / cols) * 155 },
    });
  }
  const relTypes = ['HOSTED_ON', 'REQUIRES', 'ROUTES_TO', 'READS_WRITES', 'CALLS_API', 'PROTECTED_BY'];
  const relationships = [];
  const totalE = Math.round(n * edgesPerNode);
  for (let e = 0; e < totalE; e += 1) {
    const s = Math.floor(rng() * n);
    let t = Math.floor(rng() * n);
    if (t === s) t = (s + 1) % n;
    relationships.push({
      id: `be-${e}`,
      source: components[s].id,
      target: components[t].id,
      type_key: relTypes[e % relTypes.length],
      properties: {},
    });
  }
  return { schema_version: '0.1', components, relationships };
}

function summarize(samples) {
  const sorted = [...samples].sort((a, b) => a - b);
  const n = sorted.length;
  const median = n % 2 === 1 ? sorted[(n - 1) / 2] : (sorted[n / 2 - 1] + sorted[n / 2]) / 2;
  const p95 = sorted[Math.min(n - 1, Math.ceil(n * 0.95) - 1)];
  return {
    medianMs: Math.round(median * 100) / 100,
    p95Ms: Math.round(p95 * 100) / 100,
    fps: median > 0 ? Math.round((1000 / median) * 10) / 10 : 0,
  };
}

async function attachApiMock(page, twinsById) {
  const projects = [{ id: 'proj-exp', name: 'InfraTwin 3D Lab', description: 'Experimental 3D Layer Benchmark' }];
  const twins = Object.entries(twinsById).map(([id, item]) => ({
    id,
    name: item.name,
    project_id: 'proj-exp',
    revision: 1,
    graph_revision: 1,
  }));

  await page.route('**/*', async (route) => {
    const url = new URL(route.request().url());
    const p = url.pathname;
    if (!p.startsWith('/api/v1/')) {
      let filePath = path.join(distDir, p === '/' ? 'index.html' : p);
      if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
        filePath = path.join(distDir, 'index.html');
      }
      const ext = path.extname(filePath);
      return route.fulfill({
        status: 200,
        contentType: MIME_TYPES[ext] || 'application/octet-stream',
        body: fs.readFileSync(filePath),
      });
    }
    const json = (body, status = 200) =>
      route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });

    if (p === '/api/v1/projects') return json(projects);
    if (p === '/api/v1/registry/components') return json(DEMO_TYPES);
    if (p === '/api/v1/registry/relationships') return json(DEMO_RTYPES);
    if (p === '/api/v1/templates') return json([]);
    if (p === '/api/v1/views/builtin-layers') return json({}, 404);
    if (p === '/api/v1/views/builtin-overlays') return json({}, 404);
    if (p === '/api/v1/views/builtin-presets') return json({}, 404);
    if (p.endsWith('/twins')) return json(twins);
    if (p.includes('/twins/') && p.endsWith('/model')) {
      const m = p.match(/\/twins\/([^/]+)\/model/);
      const entry = m ? twinsById[m[1]] : null;
      return json({
        id: m ? m[1] : 'twin-demo',
        name: entry ? entry.name : 'Enterprise-11L-Demo',
        revision: 1,
        graph_revision: 1,
        model: entry ? entry.model : ENTERPRISE_MODEL,
      });
    }
    if (p.endsWith('/snapshots')) return json([]);
    if (p.endsWith('/views')) return json([]);
    if (p.endsWith('/layers')) return json([]);
    if (p.endsWith('/overlays')) return json([]);
    if (p.includes('/access/status')) {
      return json({ auth_mode: 'single_user', actor: { id: 'local', is_admin: true }, project_permissions: [] });
    }
    if (p.includes('/vulnerabilities/match')) {
      return json({
        summary: { total_matched_cves: 0, misconfiguration_count: 0 },
        components: [],
        misconfigurations: [],
        parent_rollups: {},
      });
    }
    if (p.includes('/settings/effective')) return json({ items: [] });
    if (p.includes('/workspaces')) return json({ workspaces: [] });
    return json({});
  });
}

async function main() {
  const baseUrl = 'http://infratwin.local';
  const screenshotsDir = path.resolve(repoDir, 'docs/experiments/benchmarks/screenshots');
  fs.mkdirSync(screenshotsDir, { recursive: true });

  const browser = await chromium.launch({
    executablePath,
    headless: true,
    args: [
      '--enable-webgl',
      '--ignore-gpu-blocklist',
      '--enable-unsafe-swiftshader',
      '--no-sandbox',
    ],
  });

  try {
    const context = await browser.newContext({ viewport: { width: 1440, height: 860 }, deviceScaleFactor: 1 });
    const page = await context.newPage();
    const pageErrors = [];
    const chunk3DRequests = [];
    page.on('pageerror', (err) => {
      console.error('[PAGEERROR]', err.message);
      pageErrors.push(err.message);
    });
    page.on('console', (msg) => {
      if (msg.type() === 'error') console.error('[CONSOLE ERROR]', msg.text());
    });
    page.on('response', (res) => {
      if (res.url().includes('Layer3DViewport')) chunk3DRequests.push(res.url());
    });

    const twinsById = {
      'twin-demo': { name: 'Enterprise-11L-Demo', model: ENTERPRISE_MODEL },
      'twin-100': { name: 'Bench-100', model: makeSyntheticModel(100, 2) },
      'twin-500': { name: 'Bench-500', model: makeSyntheticModel(500, 2) },
      'twin-1000': { name: 'Bench-1000', model: makeSyntheticModel(1000, 2) },
      'twin-5000': { name: 'Bench-5000', model: makeSyntheticModel(5000, 2) },
      'twin-10000': { name: 'Bench-10000', model: makeSyntheticModel(10000, 2) },
    };
    await attachApiMock(page, twinsById);

    // 1. Load app -> stays in 2D mode, verify ZERO 3D chunk network requests!
    await page.goto(baseUrl, { waitUntil: 'domcontentloaded' });
    const projSelect = page.getByRole('combobox', { name: 'Projekt', exact: true });
    await projSelect.locator('option[value="proj-exp"]').waitFor({ state: 'attached', timeout: 15000 });
    await projSelect.selectOption('proj-exp');
    const twinSelect = page.getByRole('combobox', { name: 'Wariant', exact: true });
    await twinSelect.locator('option[value="twin-demo"]').waitFor({ state: 'attached', timeout: 15000 });
    await twinSelect.selectOption('twin-demo');
    await page.waitForSelector('.flow-container[data-render-mode="2d"]', { timeout: 15000 });
    await page.waitForTimeout(350);

    const requestsIn2D = chunk3DRequests.length;
    console.log('3D chunk requests while in 2D mode:', requestsIn2D);

    // Capture Screenshot 1: Standard 2D Dark
    await page.screenshot({ path: path.join(screenshotsDir, 'studio-2d-dark.png') });

    // Query WebGL GPU / renderer details in browser
    const webglInfo = await page.evaluate(() => {
      const c = document.createElement('canvas');
      const gl = c.getContext('webgl2');
      if (!gl) return { supported: false, vendor: null, renderer: null, version: null };
      const dbg = gl.getExtension('WEBGL_debug_renderer_info');
      const info = {
        supported: true,
        vendor: dbg ? gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL) : gl.getParameter(gl.VENDOR),
        renderer: dbg ? gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER),
        version: gl.getParameter(gl.VERSION),
      };
      gl.getExtension('WEBGL_lose_context')?.loseContext();
      return info;
    });
    console.log('Browser WebGL2 Info:', webglInfo, 'Browser:', browser.version());

    // 2. Switch to 3D mode on Enterprise 11-Layer Demo -> capture visual screenshots!
    await page.getByTestId('renderer-mode-3d').click();
    await page.waitForSelector('[data-testid="layer3d-viewport"]');
    await page.waitForTimeout(450);

    const requestsAfter3D = chunk3DRequests.length;
    console.log('3D chunk requests after switching to 3D:', requestsAfter3D);

    // Open LayerPanel and adjust explode to 75% for dramatic architectural exploded view
    await page.getByTestId('workspace-tool-layers').click();
    await page.waitForSelector('[data-testid="layer-panel"]');
    await page.getByTestId('layer3d-explode-slider').fill('75');
    await page.waitForTimeout(350);
    await page.screenshot({ path: path.join(screenshotsDir, 'studio-3d-exploded-dark.png') });

    // Capture Isolated Layer view (applications_services with external dependencies)
    await page.getByTestId('layer3d-mode-isolated').click();
    await page.getByTestId('layer3d-isolated-select').selectOption('applications_services');
    await page.waitForTimeout(300);
    await page.screenshot({ path: path.join(screenshotsDir, 'studio-3d-isolated-dark.png') });

    // Switch back to Exploded + enable FinOps Cost overlay + Light Theme -> capture screenshot!
    await page.getByTestId('layer3d-mode-exploded').click();
    await page.getByTestId('layer3d-overlay-select').selectOption('finops_cost');
    await page.evaluate(() => {
      document.documentElement.setAttribute('data-theme', 'light');
    });
    await page.waitForTimeout(350);
    await page.screenshot({ path: path.join(screenshotsDir, 'studio-3d-overlay-light.png') });

    // Restore dark theme & close overlay/layer panel before running scale benchmarks
    await page.evaluate(() => {
      document.documentElement.setAttribute('data-theme', 'dark');
    });
    await page.getByTestId('layer3d-overlay-select').selectOption('');
    await page.getByTestId('workspace-tool-layers').click();

    // 3. Real Browser 2D vs 3D Scale Benchmarks (100, 500, 1000, 5000, 10000)
    // Note: 2D ReactFlow DOM/SVG degrades quadratically above 1,000 nodes (~43s at 1,000),
    // so we benchmark 2D directly at 100 / 500 / 1,000 and benchmark 3D WebGL2 across all 5 scales up to 10,000.
    const benchScales = [
      { twinId: 'twin-100', components: 100, measure2D: true },
      { twinId: 'twin-500', components: 500, measure2D: true },
      { twinId: 'twin-1000', components: 1000, measure2D: true },
      { twinId: 'twin-5000', components: 5000, measure2D: false },
      { twinId: 'twin-10000', components: 10000, measure2D: false },
    ];
    const browserResults = [];

    for (const sc of benchScales) {
      let render2DMs = null;
      if (sc.measure2D) {
        await page.getByTestId('renderer-mode-2d').click();
        await page.waitForSelector('.flow-container[data-render-mode="2d"]');
        await page.waitForTimeout(120);

        const t2d0 = performance.now();
        await page.getByRole('combobox', { name: 'Wariant', exact: true }).selectOption(sc.twinId);
        await page.waitForFunction(
          (expected) => {
            const sb = document.querySelector('.status-bar');
            return sb && sb.textContent && sb.textContent.includes(`${expected}`);
          },
          sc.components
        );
        await page.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))));
        render2DMs = Math.round((performance.now() - t2d0) * 100) / 100;
      }

      // Measure 3D switch or direct 3D variant load + first useful WebGL2 render
      const t3d0 = performance.now();
      if (sc.measure2D) {
        await page.getByTestId('renderer-mode-3d').click();
        await page.waitForSelector('[data-testid="layer3d-viewport"]');
      } else {
        await page.getByRole('combobox', { name: 'Wariant', exact: true }).selectOption(sc.twinId);
      }
      await page.waitForFunction(
        (minInst) => {
          const vp = document.querySelector('[data-testid="layer3d-viewport"]');
          return vp && Number(vp.getAttribute('data-rendered-instances')) >= minInst;
        },
        sc.components
      );
      await page.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))));
      const render3DMs = Math.round((performance.now() - t3d0) * 100) / 100;

      // Measure 40-frame continuous camera orbit FPS + frame time median/p95
      const canvasBox = await page.getByTestId('layer3d-webgl-canvas').boundingBox();
      const orbitMetrics = await page.evaluate(
        async ({ cx, cy }) => {
          const canvas = document.querySelector('[data-testid="layer3d-webgl-canvas"]');
          const frameDeltas = [];
          canvas.dispatchEvent(new PointerEvent('pointerdown', { button: 0, clientX: cx, clientY: cy, pointerId: 7, bubbles: true }));
          let prev = performance.now();
          for (let step = 1; step <= 40; step += 1) {
            canvas.dispatchEvent(
              new PointerEvent('pointermove', {
                button: 0,
                clientX: cx + step * 6,
                clientY: cy + Math.sin(step * 0.25) * 18,
                pointerId: 7,
                bubbles: true,
              })
            );
            await new Promise((r) => requestAnimationFrame(r));
            const now = performance.now();
            if (step > 5) frameDeltas.push(now - prev); // 5-frame warmup
            prev = now;
          }
          canvas.dispatchEvent(new PointerEvent('pointerup', { button: 0, clientX: cx + 240, clientY: cy, pointerId: 7, bubbles: true }));
          const vp = document.querySelector('[data-testid="layer3d-viewport"]');
          const memMB = performance.memory ? Math.round((performance.memory.usedJSHeapSize / (1024 * 1024)) * 10) / 10 : null;
          return {
            frameDeltas,
            drawCalls: Number(vp?.getAttribute('data-draw-calls') || 0),
            renderedInstances: Number(vp?.getAttribute('data-rendered-instances') || 0),
            renderedEdges: Number(vp?.getAttribute('data-rendered-edges') || 0),
            jsHeapMB: memMB,
          };
        },
        { cx: canvasBox.x + canvasBox.width * 0.45, cy: canvasBox.y + canvasBox.height * 0.5 }
      );

      // Measure Explode Factor slider live drag latency (8 steps)
      const explodeSamples = [];
      for (let v = 20; v <= 90; v += 10) {
        const te0 = performance.now();
        await page.getByTestId('layer3d-explode-slider').fill(String(v));
        await page.evaluate(() => new Promise((r) => requestAnimationFrame(r)));
        explodeSamples.push(performance.now() - te0);
      }

      const orbitStats = summarize(orbitMetrics.frameDeltas);
      const explodeStats = summarize(explodeSamples);

      const entry = {
        components: sc.components,
        render2DMs,
        render3DMs,
        orbitFps: orbitStats.fps,
        orbitFrameMedianMs: orbitStats.medianMs,
        orbitFrameP95Ms: orbitStats.p95Ms,
        explodeSliderMedianMs: explodeStats.medianMs,
        drawCalls: orbitMetrics.drawCalls,
        renderedInstances: orbitMetrics.renderedInstances,
        renderedEdges: orbitMetrics.renderedEdges,
        jsHeapMB: orbitMetrics.jsHeapMB,
      };
      browserResults.push(entry);
      console.log(
        `[BROWSER N=${sc.components}] 2D=${render2DMs ?? 'N/A (DOM >45s)'}ms | 3D=${render3DMs}ms | ` +
          `orbit=${orbitStats.fps} FPS (med=${orbitStats.medianMs}ms p95=${orbitStats.p95Ms}ms) | ` +
          `explode=${explodeStats.medianMs}ms | DC=${orbitMetrics.drawCalls} | inst=${orbitMetrics.renderedInstances} | heap=${orbitMetrics.jsHeapMB}MB`
      );
    }

    const outDir = path.resolve(repoDir, 'docs/experiments/benchmarks');
    fs.mkdirSync(outDir, { recursive: true });
    const report = {
      timestamp: new Date().toISOString(),
      browser: `Chromium ${browser.version()}`,
      executablePath,
      webgl: webglInfo,
      lazyChunkCheck: {
        requestsIn2D,
        requestsAfter3D,
        passed: requestsIn2D === 0 && requestsAfter3D > 0,
      },
      pageErrors,
      results: browserResults,
    };
    fs.writeFileSync(
      path.join(outDir, 'layer3d-browser-benchmarks.json'),
      JSON.stringify(report, null, 2),
      'utf8'
    );

    const csvHead =
      'components,render_2d_ms,render_3d_ms,orbit_fps,orbit_frame_median_ms,orbit_frame_p95_ms,explode_slider_median_ms,draw_calls,rendered_instances,rendered_edges,js_heap_mb';
    const csvLines = browserResults.map((r) =>
      [
        r.components, r.render2DMs, r.render3DMs, r.orbitFps, r.orbitFrameMedianMs,
        r.orbitFrameP95Ms, r.explodeSliderMedianMs, r.drawCalls, r.renderedInstances,
        r.renderedEdges, r.jsHeapMB ?? '',
      ].join(',')
    );
    fs.writeFileSync(
      path.join(outDir, 'layer3d-browser-benchmarks.csv'),
      [csvHead, ...csvLines].join('\n') + '\n',
      'utf8'
    );

    // Generate Browser 2D vs 3D Render Time + 3D Orbit FPS SVG chart
    const svgW = 760;
    const svgH = 340;
    const padL = 70;
    const padR = 30;
    const padT = 48;
    const padB = 62;
    const plotW = svgW - padL - padR;
    const plotH = svgH - padT - padB;
    const maxRender = Math.max(
      100,
      ...browserResults.flatMap((r) => [r.render2DMs ?? 0, r.render3DMs])
    );
    const logMin = Math.log10(10);
    const logMax = Math.log10(maxRender * 1.4);
    const mapY = (v) => padT + plotH * (1 - (Math.log10(Math.max(10, v)) - logMin) / (logMax - logMin));
    const mapX = (i) => padL + (i / Math.max(1, browserResults.length - 1)) * plotW;
    const p2 = browserResults
      .map((r, i) => (r.render2DMs !== null ? `${mapX(i).toFixed(1)},${mapY(r.render2DMs).toFixed(1)}` : null))
      .filter(Boolean)
      .join(' ');
    const p3 = browserResults.map((r, i) => `${mapX(i).toFixed(1)},${mapY(r.render3DMs).toFixed(1)}`).join(' ');
    const browserSvg = `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${svgW} ${svgH}" width="${svgW}" height="${svgH}" style="font-family:Inter,system-ui,sans-serif;background:#0b1017;color:#e2eaf4">
  <rect width="100%" height="100%" fill="#0b1017" rx="8"/>
  <text x="${padL}" y="26" fill="#f8fafc" font-size="14" font-weight="700">Live Chrome Hardware WebGL2 vs 2D ReactFlow First Render (ms, log scale)</text>
  <line x1="${padL}" y1="${padT}" x2="${padL}" y2="${padT + plotH}" stroke="#394d66"/>
  <line x1="${padL}" y1="${padT + plotH}" x2="${svgW - padR}" y2="${padT + plotH}" stroke="#394d66"/>
  <polyline fill="none" stroke="#38bdf8" stroke-width="2.6" points="${p2}"/>
  <polyline fill="none" stroke="#a855f7" stroke-width="2.6" points="${p3}"/>
  ${browserResults
    .map((r, i) => {
      const x = mapX(i);
      const y3 = mapY(r.render3DMs);
      const twoDMarkup =
        r.render2DMs !== null
          ? `<circle cx="${x.toFixed(1)}" cy="${mapY(r.render2DMs).toFixed(1)}" r="4.2" fill="#38bdf8"/>
  <text x="${x.toFixed(1)}" y="${(mapY(r.render2DMs) - 8).toFixed(1)}" text-anchor="middle" fill="#7dd3fc" font-size="10">${Math.round(r.render2DMs)}ms</text>`
          : `<text x="${x.toFixed(1)}" y="${(padT + 14).toFixed(1)}" text-anchor="middle" fill="#64748b" font-size="9.5">2D &gt;45s</text>`;
      return `${twoDMarkup}
  <circle cx="${x.toFixed(1)}" cy="${y3.toFixed(1)}" r="4.2" fill="#a855f7"/>
  <text x="${x.toFixed(1)}" y="${(y3 + 15).toFixed(1)}" text-anchor="middle" fill="#d8b4fe" font-size="10">${Math.round(r.render3DMs)}ms (${r.orbitFps} FPS)</text>
  <text x="${x.toFixed(1)}" y="${padT + plotH + 18}" text-anchor="middle" fill="#cbd5e1" font-size="11">${r.components.toLocaleString('en-US')}</text>`;
    })
    .join('\n  ')}
  <g transform="translate(${padL}, ${svgH - 22})">
    <rect x="0" y="-8" width="12" height="3" fill="#38bdf8"/><text x="18" y="-3" fill="#e2eaf4" font-size="11">2D ReactFlow Render</text>
    <rect x="175" y="-8" width="12" height="3" fill="#a855f7"/><text x="193" y="-3" fill="#e2eaf4" font-size="11">3D WebGL2 Render + Orbit FPS</text>
  </g>
</svg>`;
    fs.writeFileSync(path.join(outDir, 'layer3d-browser-chart.svg'), browserSvg, 'utf8');

    if (pageErrors.length > 0) {
      console.error('Page errors encountered:', pageErrors);
      process.exitCode = 1;
    }
  } finally {
    await browser.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
