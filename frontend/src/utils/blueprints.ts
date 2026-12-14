import type {
  BlueprintNode,
  BlueprintPinType,
  BlueprintPresetKey,
  ComponentNode,
  ComponentTypeDef,
  InfraModel,
  LogicalBlueprint,
  PropValue,
  RuntimeStackItem,
  RuntimeSubRole,
  StackOrigin,
  StackPatchLevel,
  StackRelationKind,
  TechnologyStackSpec,
} from '../types/infratwin';

export const RUNTIME_ROLE_LABELS: Record<RuntimeSubRole, string> = {
  runtime: 'Runtime / VM',
  metadata_db: 'Baza metadanych',
  crypto: 'Kryptografia / TLS',
  plugin: 'Plugin / Moduł',
  extension: 'Rozszerzenie',
  library: 'Biblioteka',
  operating_system: 'System operacyjny',
  kernel: 'Jądro systemu',
  hypervisor: 'Hypervisor',
  container_runtime: 'Runtime kontenerów',
  filesystem: 'System plików',
  system_service: 'Usługa systemowa',
  driver: 'Sterownik',
  cluster_manager: 'Zarządzanie klastrem',
  management_service: 'Usługa zarządzająca',
  shell: 'Powłoka / CLI',
  protocol: 'Protokół / Interfejs',
};

export const RUNTIME_ROLE_COLORS: Record<RuntimeSubRole, string> = {
  runtime: '#38bdf8',
  metadata_db: '#f59e0b',
  crypto: '#f43f5e',
  plugin: '#a855f7',
  extension: '#34d399',
  library: '#94a3b8',
  operating_system: '#6366f1',
  kernel: '#ec4899',
  hypervisor: '#8b5cf6',
  container_runtime: '#06b6d4',
  filesystem: '#eab308',
  system_service: '#14b8a6',
  driver: '#78716c',
  cluster_manager: '#f97316',
  management_service: '#3b82f6',
  shell: '#64748b',
  protocol: '#22c55e',
};

export const STACK_RELATION_LABELS: Record<StackRelationKind, string> = {
  bundled: 'Wbudowany (bundled)',
  installed: 'Zainstalowany (installed)',
  requires: 'Wymagany (requires)',
  runs_on: 'Działa na (runs_on)',
  based_on: 'Bazuje na (based_on)',
  uses: 'Używa (uses)',
};

export const STACK_ORIGIN_LABELS: Record<StackOrigin, string> = {
  template: 'Szablon katalogu',
  manual: 'Ręczny',
  discovered: 'Wykryty (Discovery)',
  imported: 'Zaimportowany',
};

export const STACK_PATCH_LABELS: Record<StackPatchLevel, string> = {
  unknown: 'Nieznany (unknown)',
  up_to_date: 'Aktualny (up_to_date)',
  minor_lag: 'Lekkie opóźnienie (minor_lag)',
  outdated: 'Nieaktualny (outdated)',
  eol: 'Koniec wsparcia (EOL)',
};

function parseVersionTuple(v: string | null | undefined): number[] | null {
  if (!v) return null;
  const nums = v.match(/\d+/g);
  if (!nums || nums.length === 0) return null;
  return nums.slice(0, 4).map((n) => Number.parseInt(n, 10));
}

function compareVersionTuples(a: number[], b: number[]): number {
  const len = Math.max(a.length, b.length);
  for (let i = 0; i < len; i += 1) {
    const av = a[i] ?? 0;
    const bv = b[i] ?? 0;
    if (av !== bv) return av - bv;
  }
  return 0;
}

export function satisfiesVersionConstraint(
  version: string | null | undefined,
  constraint: string | null | undefined
): boolean | null {
  if (!constraint || !constraint.trim()) return true;
  const parsed = parseVersionTuple(version);
  if (!parsed) return null;
  const parts = constraint
    .split(',')
    .map((p) => p.trim())
    .filter(Boolean);
  for (const part of parts) {
    const m = part.match(/^(>=|<=|>|<|==|=)?\s*(\d+(?:\.\d+)*)$/);
    if (!m) continue;
    const op = m[1] || '>=';
    const target = parseVersionTuple(m[2]);
    if (!target) continue;
    const cmp = compareVersionTuples(parsed, target);
    if (op === '>=' && cmp < 0) return false;
    if (op === '<=' && cmp > 0) return false;
    if (op === '>' && cmp <= 0) return false;
    if (op === '<' && cmp >= 0) return false;
    if ((op === '=' || op === '==') && cmp !== 0) return false;
  }
  return true;
}

export function findStackRefTarget(
  ref: string | null | undefined,
  components: ComponentNode[]
): ComponentNode | undefined {
  if (!ref || !ref.trim()) return undefined;
  const clean = ref.trim();
  return components.find((c) => c.id === clean || (Boolean(c.component_uid) && c.component_uid === clean));
}

export function getConditionalStackNotes(
  nodeType: ComponentTypeDef | undefined,
  productVersion?: string
): string[] {
  const profile = nodeType?.technology_profile;
  if (!profile || profile.profile_status !== 'complete') return [];
  const notes: string[] = [];
  for (const spec of [...(profile.default_stack ?? []), ...(profile.optional_stack ?? [])]) {
    if (!spec.when_product_version) continue;
    if (satisfiesVersionConstraint(productVersion, spec.when_product_version) === null) {
      notes.push(
        `${spec.name} zależy od wersji produktu (${spec.when_product_version}) — podaj wersję „${profile.product_key}”, aby rozstrzygnąć wybór automatycznie.`
      );
    }
  }
  return notes;
}

function specMatchesProductVersion(spec: TechnologyStackSpec, productVersion?: string): boolean {
  if (spec.when_product_version) {
    return satisfiesVersionConstraint(productVersion, spec.when_product_version) === true;
  }
  return true;
}

export function stackSpecToItem(
  spec: TechnologyStackSpec,
  catalogVersion = 1,
  origin: StackOrigin = 'template'
): RuntimeStackItem {
  const pkey = spec.product_key;
  return {
    id: `stack-${pkey}`,
    key: pkey,
    product_key: pkey,
    name: spec.name,
    role: spec.role,
    version: null,
    product_version: null,
    catalog_version: catalogVersion,
    representation: spec.representation ?? 'embedded',
    component_ref: null,
    relation_kind: spec.relation_kind ?? 'bundled',
    origin,
    required: spec.required,
    enabled: spec.enabled,
    patch_level: 'unknown',
    version_constraint: spec.version_constraint ?? null,
    capabilities: spec.capabilities ? [...spec.capabilities] : undefined,
    cve_product: spec.cve_product ?? undefined,
    port: spec.port ?? undefined,
    failure_note: spec.failure_note ?? undefined,
    notes: spec.notes ?? undefined,
  };
}

export const PIN_STYLES: Record<BlueprintPinType, { label: string; color: string }> = {
  message: { label: 'Wiadomość / Strumień', color: '#38bdf8' },
  dlx: { label: 'Dead-Letter / Fallback', color: '#f97316' },
  policy: { label: 'Polityka / Reguła', color: '#a855f7' },
  data: { label: 'Dane / Storage', color: '#22d3ee' },
  route: { label: 'Routing / Ruch', color: '#34d399' },
  auth: { label: 'Uprawnienia / IAM', color: '#facc15' },
};

export interface BlueprintNodeKindDef {
  kind: string;
  label: string;
  color: string;
  pinType: BlueprintPinType;
  defaultLabel: string;
  defaultConfig: Record<string, PropValue>;
  configFields: {
    key: string;
    label: string;
    type: 'text' | 'number' | 'boolean' | 'select';
    options?: string[];
  }[];
}

export const BLUEPRINT_PALETTES: Record<BlueprintPresetKey, BlueprintNodeKindDef[]> = {
  rabbitmq: [
    {
      kind: 'exchange',
      label: 'Exchange',
      color: '#38bdf8',
      pinType: 'message',
      defaultLabel: 'app.events',
      defaultConfig: { exchange_type: 'topic', durable: true, auto_delete: false },
      configFields: [
        { key: 'exchange_type', label: 'Typ Exchange', type: 'select', options: ['topic', 'direct', 'fanout', 'headers'] },
        { key: 'durable', label: 'Trwały (durable)', type: 'boolean' },
        { key: 'auto_delete', label: 'Auto-delete', type: 'boolean' },
      ],
    },
    {
      kind: 'queue',
      label: 'Queue (Kolejka)',
      color: '#34d399',
      pinType: 'message',
      defaultLabel: 'orders.work.q',
      defaultConfig: { queue_type: 'quorum', durable: true, max_length: 100000, ttl_ms: 86400000 },
      configFields: [
        { key: 'queue_type', label: 'Typ kolejki', type: 'select', options: ['quorum', 'classic', 'stream'] },
        { key: 'durable', label: 'Trwała (durable)', type: 'boolean' },
        { key: 'max_length', label: 'Limit wiadomości (max-length)', type: 'number' },
        { key: 'ttl_ms', label: 'TTL wiadomości (ms)', type: 'number' },
      ],
    },
    {
      kind: 'dlx',
      label: 'Dead-Letter Exchange (DLX)',
      color: '#f97316',
      pinType: 'dlx',
      defaultLabel: 'dlx.retry',
      defaultConfig: { exchange_type: 'direct', durable: true, retry_delay_ms: 30000 },
      configFields: [
        { key: 'exchange_type', label: 'Typ DLX', type: 'select', options: ['direct', 'topic', 'fanout'] },
        { key: 'durable', label: 'Trwały (durable)', type: 'boolean' },
        { key: 'retry_delay_ms', label: 'Opóźnienie retry (ms)', type: 'number' },
      ],
    },
    {
      kind: 'channel_pool',
      label: 'Channel Pool / Prefetch',
      color: '#a855f7',
      pinType: 'policy',
      defaultLabel: 'channel.pool.prod',
      defaultConfig: { channel_max: 2047, prefetch_count: 32, publisher_confirms: true },
      configFields: [
        { key: 'channel_max', label: 'Maks. kanałów (channel_max)', type: 'number' },
        { key: 'prefetch_count', label: 'QoS Prefetch', type: 'number' },
        { key: 'publisher_confirms', label: 'Publisher Confirms', type: 'boolean' },
      ],
    },
  ],
  kafka: [
    {
      kind: 'topic',
      label: 'Topic',
      color: '#38bdf8',
      pinType: 'message',
      defaultLabel: 'orders.v1',
      defaultConfig: { partitions: 6, replication_factor: 3, retention_hours: 168 },
      configFields: [
        { key: 'partitions', label: 'Partycje', type: 'number' },
        { key: 'replication_factor', label: 'Współczynnik replikacji', type: 'number' },
        { key: 'retention_hours', label: 'Retencja (h)', type: 'number' },
      ],
    },
    {
      kind: 'consumer_group',
      label: 'Consumer Group',
      color: '#34d399',
      pinType: 'message',
      defaultLabel: 'billing-cg',
      defaultConfig: { auto_commit: false, max_poll_records: 500 },
      configFields: [
        { key: 'auto_commit', label: 'Auto-commit offsetów', type: 'boolean' },
        { key: 'max_poll_records', label: 'Max poll records', type: 'number' },
      ],
    },
    {
      kind: 'dlx',
      label: 'Dead-Letter Topic (DLT)',
      color: '#f97316',
      pinType: 'dlx',
      defaultLabel: 'orders.dlt',
      defaultConfig: { partitions: 3, retention_hours: 720 },
      configFields: [
        { key: 'partitions', label: 'Partycje', type: 'number' },
        { key: 'retention_hours', label: 'Retencja (h)', type: 'number' },
      ],
    },
  ],
  cache: [
    {
      kind: 'keyspace',
      label: 'Keyspace / DB',
      color: '#fb7185',
      pinType: 'data',
      defaultLabel: 'db0:sessions:*',
      defaultConfig: { eviction_policy: 'allkeys-lru', ttl_sec: 3600, persistence: 'aof' },
      configFields: [
        { key: 'eviction_policy', label: 'Polityka eksmisji', type: 'select', options: ['allkeys-lru', 'volatile-lru', 'noeviction', 'allkeys-lfu'] },
        { key: 'ttl_sec', label: 'Domyślne TTL (s)', type: 'number' },
        { key: 'persistence', label: 'Trwałość', type: 'select', options: ['none', 'rdb', 'aof', 'rdb+aof'] },
      ],
    },
    {
      kind: 'channel_pool',
      label: 'Pub/Sub / Stream',
      color: '#38bdf8',
      pinType: 'message',
      defaultLabel: 'stream:events',
      defaultConfig: { max_len: 50000, consumer_groups: 2 },
      configFields: [
        { key: 'max_len', label: 'Limit wpisów (MAXLEN)', type: 'number' },
        { key: 'consumer_groups', label: 'Grupy konsumentów', type: 'number' },
      ],
    },
    {
      kind: 'role',
      label: 'Użytkownik ACL',
      color: '#facc15',
      pinType: 'auth',
      defaultLabel: 'acl:app_worker',
      defaultConfig: { superuser: false, disable_flushall: true },
      configFields: [
        { key: 'superuser', label: 'Pełne komendy (+@all)', type: 'boolean' },
        { key: 'disable_flushall', label: 'Blokada FLUSHALL/CONFIG', type: 'boolean' },
      ],
    },
  ],
  database: [
    {
      kind: 'role',
      label: 'Rola / Użytkownik',
      color: '#facc15',
      pinType: 'auth',
      defaultLabel: 'app_rw_role',
      defaultConfig: { superuser: false, read_only: false, ssl_only: true },
      configFields: [
        { key: 'superuser', label: 'Superuser (ryzyko!)', type: 'boolean' },
        { key: 'read_only', label: 'Tylko odczyt', type: 'boolean' },
        { key: 'ssl_only', label: 'Wymuszaj TLS/SSL', type: 'boolean' },
      ],
    },
    {
      kind: 'database',
      label: 'Baza / Schema',
      color: '#38bdf8',
      pinType: 'data',
      defaultLabel: 'core_prod',
      defaultConfig: { row_level_security: true, encrypted_tablespace: true },
      configFields: [
        { key: 'row_level_security', label: 'Row-Level Security (RLS)', type: 'boolean' },
        { key: 'encrypted_tablespace', label: 'Szyfrowany tablespace', type: 'boolean' },
      ],
    },
    {
      kind: 'policy',
      label: 'Pooler / Retencja',
      color: '#a855f7',
      pinType: 'policy',
      defaultLabel: 'pgbouncer.pool',
      defaultConfig: { pool_mode: 'transaction', max_client_conn: 500 },
      configFields: [
        { key: 'pool_mode', label: 'Tryb puli', type: 'select', options: ['transaction', 'session', 'statement'] },
        { key: 'max_client_conn', label: 'Maks. połączeń', type: 'number' },
      ],
    },
  ],
  firewall: [
    {
      kind: 'zone',
      label: 'Strefa (WAN / DMZ / LAN)',
      color: '#fbbf24',
      pinType: 'route',
      defaultLabel: 'ZONE_DMZ',
      defaultConfig: { trust_level: 'dmz', anti_spoofing: true },
      configFields: [
        { key: 'trust_level', label: 'Poziom zaufania', type: 'select', options: ['untrusted_wan', 'dmz', 'internal_lan', 'restricted_mgmt'] },
        { key: 'anti_spoofing', label: 'Ochrona Anti-Spoofing', type: 'boolean' },
      ],
    },
    {
      kind: 'fw_rule',
      label: 'Reguła Firewall / ACL',
      color: '#f87171',
      pinType: 'policy',
      defaultLabel: 'ALLOW HTTPS 443',
      defaultConfig: { action: 'allow', ips_inspect: true, log_traffic: true },
      configFields: [
        { key: 'action', label: 'Akcja', type: 'select', options: ['allow', 'deny', 'drop_silent', 'inspect_ips'] },
        { key: 'ips_inspect', label: 'Inspekcja IPS/DPI', type: 'boolean' },
        { key: 'log_traffic', label: 'Loguj do SIEM', type: 'boolean' },
      ],
    },
    {
      kind: 'vpn_tunnel',
      label: 'Tunel VPN / NAT VIP',
      color: '#34d399',
      pinType: 'route',
      defaultLabel: 'IPSec-SiteB',
      defaultConfig: { protocol: 'IKEv2/IPSec', mfa_enforced: true },
      configFields: [
        { key: 'protocol', label: 'Protokół', type: 'select', options: ['IKEv2/IPSec', 'WireGuard', 'SSL-VPN', 'DNAT/VIP'] },
        { key: 'mfa_enforced', label: 'Wymagane MFA', type: 'boolean' },
      ],
    },
  ],
  web_proxy: [
    {
      kind: 'listener',
      label: 'Listener / VHost',
      color: '#34d399',
      pinType: 'route',
      defaultLabel: 'https://api.domena.pl:443',
      defaultConfig: { tls_min: 'TLS1.3', http2: true, rate_limit_rps: 200 },
      configFields: [
        { key: 'tls_min', label: 'Minimalne TLS', type: 'select', options: ['TLS1.3', 'TLS1.2', 'TLS1.1'] },
        { key: 'http2', label: 'HTTP/2 / HTTP/3', type: 'boolean' },
        { key: 'rate_limit_rps', label: 'Rate limit (req/s)', type: 'number' },
      ],
    },
    {
      kind: 'route',
      label: 'Route / Upstream',
      color: '#38bdf8',
      pinType: 'route',
      defaultLabel: '/api/v1/*',
      defaultConfig: { healthcheck: true, timeout_ms: 5000, strip_prefix: false },
      configFields: [
        { key: 'healthcheck', label: 'Aktywny healthcheck', type: 'boolean' },
        { key: 'timeout_ms', label: 'Timeout (ms)', type: 'number' },
        { key: 'strip_prefix', label: 'Strip prefix', type: 'boolean' },
      ],
    },
    {
      kind: 'policy',
      label: 'Reguła WAF / ACL',
      color: '#f97316',
      pinType: 'policy',
      defaultLabel: 'OWASP CRS Strict',
      defaultConfig: { block_mode: true, bot_protection: true },
      configFields: [
        { key: 'block_mode', label: 'Tryb blokowania (Prevention)', type: 'boolean' },
        { key: 'bot_protection', label: 'Ochrona przed botami', type: 'boolean' },
      ],
    },
  ],
  iam: [
    {
      kind: 'idp',
      label: 'Realm / Domena / IdP',
      color: '#fb923c',
      pinType: 'auth',
      defaultLabel: 'realm:corp-prod',
      defaultConfig: { mfa_required: true, password_policy: 'strong', brute_force_lock: true },
      configFields: [
        { key: 'mfa_required', label: 'Wymuszone MFA / WebAuthn', type: 'boolean' },
        { key: 'password_policy', label: 'Polityka haseł', type: 'select', options: ['strong', 'standard', 'weak'] },
        { key: 'brute_force_lock', label: 'Blokada Brute-Force', type: 'boolean' },
      ],
    },
    {
      kind: 'client_app',
      label: 'Klient OIDC / SAML / Secret Engine',
      color: '#38bdf8',
      pinType: 'auth',
      defaultLabel: 'oidc:portal-app',
      defaultConfig: { protocol: 'OIDC', pkce_required: true, token_ttl_min: 15 },
      configFields: [
        { key: 'protocol', label: 'Protokół', type: 'select', options: ['OIDC', 'SAML2', 'Kerberos', 'Vault KVv2', 'PKI'] },
        { key: 'pkce_required', label: 'PKCE / krótkie tokeny', type: 'boolean' },
        { key: 'token_ttl_min', label: 'TTL tokenu (min)', type: 'number' },
      ],
    },
    {
      kind: 'role',
      label: 'Rola / Grupa / GPO',
      color: '#facc15',
      pinType: 'policy',
      defaultLabel: 'role:app_operator',
      defaultConfig: { superuser: false, jit_access: true },
      configFields: [
        { key: 'superuser', label: 'Domain Admin / Superuser', type: 'boolean' },
        { key: 'jit_access', label: 'Dostęp Just-in-Time (PAM)', type: 'boolean' },
      ],
    },
  ],
  observability: [
    {
      kind: 'pipeline',
      label: 'Ingest / Collector Pipeline',
      color: '#c084fc',
      pinType: 'message',
      defaultLabel: 'ingest:security-logs',
      defaultConfig: { tls_ingest: true, pii_redaction: true },
      configFields: [
        { key: 'tls_ingest', label: 'Szyfrowany ingest TLS', type: 'boolean' },
        { key: 'pii_redaction', label: 'Maskowanie PII w logach', type: 'boolean' },
      ],
    },
    {
      kind: 'index',
      label: 'Index / TSDB / Retencja ILM',
      color: '#38bdf8',
      pinType: 'data',
      defaultLabel: 'logs-prod-90d',
      defaultConfig: { retention_days: 90, replicas: 1 },
      configFields: [
        { key: 'retention_days', label: 'Retencja (dni)', type: 'number' },
        { key: 'replicas', label: 'Repliki shardów', type: 'number' },
      ],
    },
    {
      kind: 'policy',
      label: 'Reguła korelacji / Alert',
      color: '#f97316',
      pinType: 'policy',
      defaultLabel: 'alert:brute-force-siem',
      defaultConfig: { severity: 'high', auto_response: false },
      configFields: [
        { key: 'severity', label: 'Priorytet', type: 'select', options: ['critical', 'high', 'medium', 'low'] },
        { key: 'auto_response', label: 'Automatyczna reakcja SOAR', type: 'boolean' },
      ],
    },
  ],
  devops: [
    {
      kind: 'repo',
      label: 'Repozytorium / Registry',
      color: '#22d3ee',
      pinType: 'data',
      defaultLabel: 'repo:core-platform',
      defaultConfig: { branch_protection: true, signed_commits: true, vuln_scan: true },
      configFields: [
        { key: 'branch_protection', label: 'Ochrona gałęzi main', type: 'boolean' },
        { key: 'signed_commits', label: 'Podpisane commity / obrazy', type: 'boolean' },
        { key: 'vuln_scan', label: 'Skan SAST/SCA w CI', type: 'boolean' },
      ],
    },
    {
      kind: 'pipeline',
      label: 'CI/CD Pipeline / Runner',
      color: '#34d399',
      pinType: 'route',
      defaultLabel: 'pipeline:deploy-prod',
      defaultConfig: { isolated_runner: true, manual_approval: true },
      configFields: [
        { key: 'isolated_runner', label: 'Izolowany runner (ephemeral)', type: 'boolean' },
        { key: 'manual_approval', label: 'Ręczna akceptacja PROD', type: 'boolean' },
      ],
    },
    {
      kind: 'role',
      label: 'Deploy Token / RBAC',
      color: '#facc15',
      pinType: 'auth',
      defaultLabel: 'token:ci-readonly',
      defaultConfig: { superuser: false, expiry_days: 90 },
      configFields: [
        { key: 'superuser', label: 'Uprawnienia Admin/Maintainer', type: 'boolean' },
        { key: 'expiry_days', label: 'Rotacja tokenu (dni)', type: 'number' },
      ],
    },
  ],
  storage: [
    {
      kind: 'bucket',
      label: 'Bucket / Wolumen / Share',
      color: '#2dd4bf',
      pinType: 'data',
      defaultLabel: 's3://prod-backups',
      defaultConfig: { versioning: true, worm_immutability: true, public_read: false },
      configFields: [
        { key: 'versioning', label: 'Wersjonowanie obiektów', type: 'boolean' },
        { key: 'worm_immutability', label: 'Object Lock / WORM (anti-ransomware)', type: 'boolean' },
        { key: 'public_read', label: 'Publiczny odczyt (ryzyko!)', type: 'boolean' },
      ],
    },
    {
      kind: 'policy',
      label: 'Harmonogram Backup / Lifecycle',
      color: '#a855f7',
      pinType: 'policy',
      defaultLabel: 'job:nightly-3-2-1',
      defaultConfig: { rpo_hours: 1, retention_days: 30, offsite_copy: true },
      configFields: [
        { key: 'rpo_hours', label: 'Częstotliwość RPO (h)', type: 'number' },
        { key: 'retention_days', label: 'Retencja (dni)', type: 'number' },
        { key: 'offsite_copy', label: 'Kopia offsite / air-gapped', type: 'boolean' },
      ],
    },
  ],
  ai_analytics: [
    {
      kind: 'model_ep',
      label: 'Model Endpoint / Inference',
      color: '#e879f9',
      pinType: 'route',
      defaultLabel: 'llm:llama-3.1-70b',
      defaultConfig: { max_tokens: 8192, prompt_guard: true, pii_filter: true },
      configFields: [
        { key: 'max_tokens', label: 'Limit kontekstu (tokeny)', type: 'number' },
        { key: 'prompt_guard', label: 'Ochrona Prompt Injection', type: 'boolean' },
        { key: 'pii_filter', label: 'Filtr danych wrażliwych (DLP)', type: 'boolean' },
      ],
    },
    {
      kind: 'pipeline',
      label: 'DAG / ETL / RAG Pipeline',
      color: '#38bdf8',
      pinType: 'data',
      defaultLabel: 'dag:daily-embeddings',
      defaultConfig: { schedule: 'hourly', retries: 3 },
      configFields: [
        { key: 'schedule', label: 'Harmonogram', type: 'select', options: ['realtime', 'hourly', 'daily', 'weekly'] },
        { key: 'retries', label: 'Ponowienia (retries)', type: 'number' },
      ],
    },
  ],
  application: [
    {
      kind: 'route',
      label: 'Endpoint / Controller',
      color: '#34d399',
      pinType: 'route',
      defaultLabel: 'POST /api/orders',
      defaultConfig: { auth_guard: true, rate_limited: true },
      configFields: [
        { key: 'auth_guard', label: 'Autoryzacja JWT/Session', type: 'boolean' },
        { key: 'rate_limited', label: 'Rate limiting', type: 'boolean' },
      ],
    },
    {
      kind: 'policy',
      label: 'Worker / Moduł domenowy',
      color: '#38bdf8',
      pinType: 'message',
      defaultLabel: 'OrderProcessor',
      defaultConfig: { concurrency: 8, idempotent: true },
      configFields: [
        { key: 'concurrency', label: 'Współbieżność', type: 'number' },
        { key: 'idempotent', label: 'Idempotentny', type: 'boolean' },
      ],
    },
  ],
  platform: [
    {
      kind: 'policy',
      label: 'Workload / Deployment / VM Pool',
      color: '#38bdf8',
      pinType: 'route',
      defaultLabel: 'workload:prod-app',
      defaultConfig: { replicas: 3, non_root: true, read_only_fs: true },
      configFields: [
        { key: 'replicas', label: 'Repliki / instancje', type: 'number' },
        { key: 'non_root', label: 'Bez uprawnień roota', type: 'boolean' },
        { key: 'read_only_fs', label: 'Read-only root FS', type: 'boolean' },
      ],
    },
    {
      kind: 'role',
      label: 'NetworkPolicy / VLAN / RBAC',
      color: '#facc15',
      pinType: 'auth',
      defaultLabel: 'netpol:deny-all-ingress',
      defaultConfig: { default_deny: true, egress_restricted: true },
      configFields: [
        { key: 'default_deny', label: 'Default Deny', type: 'boolean' },
        { key: 'egress_restricted', label: 'Ograniczony Egress', type: 'boolean' },
      ],
    },
  ],
  generic: [
    {
      kind: 'route',
      label: 'Moduł wewnętrzny',
      color: '#38bdf8',
      pinType: 'data',
      defaultLabel: 'Moduł główny',
      defaultConfig: { enabled: true },
      configFields: [{ key: 'enabled', label: 'Aktywny', type: 'boolean' }],
    },
    {
      kind: 'policy',
      label: 'Polityka / Reguła',
      color: '#a855f7',
      pinType: 'policy',
      defaultLabel: 'Polityka dostępu',
      defaultConfig: { strict: true },
      configFields: [{ key: 'strict', label: 'Tryb ścisły', type: 'boolean' }],
    },
  ],
};

export function inferBlueprintPreset(typeKey: string, category: string): BlueprintPresetKey {
  if (typeKey === 'rabbitmq' || typeKey === 'queue_basic') return 'rabbitmq';
  if (typeKey === 'kafka') return 'kafka';
  if (category === 'Cache' || typeKey === 'redis' || typeKey === 'cache_basic') return 'cache';
  if (category === 'Database' || typeKey === 'database_basic') return 'database';
  if (
    ['firewall', 'fortigate', 'paloalto_panos', 'pfsense', 'cisco_asa', 'firewall_basic', 'vpn', 'vpn_basic'].includes(
      typeKey
    )
  ) {
    return 'firewall';
  }
  if (category === 'Identity & IAM' || ['keycloak', 'active_directory', 'hashicorp_vault', 'iam_basic'].includes(typeKey)) {
    return 'iam';
  }
  if (
    category === 'Observability' ||
    ['siem', 'wazuh', 'splunk', 'prometheus', 'grafana', 'loki_logging', 'zabbix', 'elasticsearch', 'siem_basic'].includes(
      typeKey
    )
  ) {
    return 'observability';
  }
  if (category === 'DevOps & CI/CD' || ['gitlab', 'jenkins', 'argocd', 'harbor', 'sonatype_nexus'].includes(typeKey)) {
    return 'devops';
  }
  if (category === 'Storage' || ['minio', 'ceph_storage', 'veeam_backup', 'nfs_nas', 'storage_basic'].includes(typeKey)) {
    return 'storage';
  }
  if (category === 'AI & Analytics' || ['vllm_inference', 'airflow', 'clickhouse'].includes(typeKey)) {
    return 'ai_analytics';
  }
  if (category === 'Network' || category === 'Security') return 'web_proxy';
  if (category === 'Application' || category === 'Enterprise Apps') return 'application';
  if (category === 'Platform' || category === 'Compute' || category === 'Operating system') return 'platform';
  return 'generic';
}

/**
 * Build default Technology Stack strictly from the authoritative backend `technology_profile`.
 * Never falls back to hardcoded KVM/QEMU or fabricated OpenSSL versions for unknown products.
 */
export function buildDefaultRuntimeStackFromProfile(
  nodeType: ComponentTypeDef | undefined,
  version?: string,
  enabledRoles?: string[]
): RuntimeStackItem[] {
  const profile = nodeType?.technology_profile;
  if (!profile || profile.profile_status === 'incomplete') {
    return [];
  }
  const catVer = profile.catalog_version ?? 1;
  const items: RuntimeStackItem[] = [];
  const seenKeys = new Set<string>();

  for (const spec of profile.default_stack ?? []) {
    if (!specMatchesProductVersion(spec, version)) continue;
    if (seenKeys.has(spec.product_key)) continue;
    seenKeys.add(spec.product_key);
    items.push(stackSpecToItem(spec, catVer, 'template'));
  }

  const activeRoleSet = new Set(enabledRoles ?? []);
  if (activeRoleSet.size > 0) {
    for (const roleDef of profile.optional_roles ?? []) {
      if (!activeRoleSet.has(roleDef.key)) continue;
      for (const spec of roleDef.additional_stack_items ?? []) {
        if (seenKeys.has(spec.product_key)) continue;
        seenKeys.add(spec.product_key);
        items.push({ ...stackSpecToItem(spec, catVer, 'template'), enabled: true });
      }
    }
  }
  return items;
}

export function buildDefaultLogicalBlueprint(
  typeKey: string,
  category: string,
  incomingIds: string[] = [],
  outgoingIds: string[] = []
): LogicalBlueprint {
  const preset = inferBlueprintPreset(typeKey, category);

  const wireIn = (target: string, pinType: BlueprintPinType, label: string) =>
    incomingIds[0] ? [{ id: 'w-in-0', source: `in:${incomingIds[0]}`, target, pinType, label }] : [];
  const wireOut = (source: string, pinType: BlueprintPinType, label: string) =>
    outgoingIds[0] ? [{ id: 'w-out-0', source, target: `out:${outgoingIds[0]}`, pinType, label }] : [];

  if (preset === 'rabbitmq') {
    const nodes: BlueprintNode[] = [
      { id: 'ex-events', kind: 'exchange', label: 'orders.events', group: '/prod', x: 240, y: 70, config: { exchange_type: 'topic', durable: true, auto_delete: false } },
      { id: 'q-orders', kind: 'queue', label: 'billing.orders.q', group: '/prod', x: 520, y: 45, config: { queue_type: 'quorum', durable: true, max_length: 100000, ttl_ms: 86400000 } },
      { id: 'dlx-main', kind: 'dlx', label: 'dlx.dead_letters', group: '/prod', x: 520, y: 205, config: { exchange_type: 'direct', durable: true, retry_delay_ms: 30000 } },
      { id: 'q-dlq', kind: 'queue', label: 'billing.dlq', group: '/prod', x: 780, y: 205, config: { queue_type: 'quorum', durable: true, max_length: 50000, ttl_ms: 604800000 } },
      { id: 'ch-prod', kind: 'channel_pool', label: 'channels.prod', group: '/prod', x: 240, y: 220, config: { channel_max: 2047, prefetch_count: 32, publisher_confirms: true } },
    ];
    return {
      preset,
      groups: ['/prod', '/internal'],
      nodes,
      wires: [
        { id: 'w-ex-q', source: 'ex-events', target: 'q-orders', pinType: 'message', label: 'order.created' },
        { id: 'w-q-dlx', source: 'q-orders', target: 'dlx-main', pinType: 'dlx', label: 'x-dead-letter' },
        { id: 'w-dlx-dlq', source: 'dlx-main', target: 'q-dlq', pinType: 'dlx', label: 'dead' },
        { id: 'w-ch-ex', source: 'ch-prod', target: 'ex-events', pinType: 'policy', label: 'QoS / confirms' },
        ...wireIn('ex-events', 'message', 'AMQPS publish'),
        ...wireOut('q-orders', 'message', 'consume'),
      ],
      variables: [
        { id: 'v-chmax', name: 'channel_max', category: 'channel', value: 2047, hint: 'Limit kanałów AMQP na połączenie TCP' },
        { id: 'v-pref', name: 'prefetch_count', category: 'channel', value: 32, hint: 'Liczba niepotwierdzonych wiadomości na konsumenta' },
        { id: 'v-guest', name: 'guest_user_enabled', category: 'security', value: false, hint: 'Domyślne konto guest/guest (zawsze wyłączaj na produkcji!)' },
        { id: 'v-vhost', name: 'strict_vhost_isolation', category: 'vhost', value: true, hint: 'Osobne uprawnienia i izolacja ruchu między vhostami' },
      ],
    };
  }

  if (preset === 'kafka') {
    return {
      preset,
      groups: ['prod-cluster'],
      nodes: [
        { id: 'tp-main', kind: 'topic', label: 'events.orders.v1', group: 'prod-cluster', x: 260, y: 80, config: { partitions: 6, replication_factor: 3, retention_hours: 168 } },
        { id: 'cg-main', kind: 'consumer_group', label: 'analytics-cg', group: 'prod-cluster', x: 540, y: 70, config: { auto_commit: false, max_poll_records: 500 } },
        { id: 'dlt-main', kind: 'dlx', label: 'events.orders.dlt', group: 'prod-cluster', x: 540, y: 210, config: { partitions: 3, retention_hours: 720 } },
      ],
      wires: [
        { id: 'w-tp-cg', source: 'tp-main', target: 'cg-main', pinType: 'message', label: '6 partitions' },
        { id: 'w-cg-dlt', source: 'cg-main', target: 'dlt-main', pinType: 'dlx', label: 'poison-pill' },
        ...wireIn('tp-main', 'message', 'produce'),
        ...wireOut('cg-main', 'message', 'consume'),
      ],
      variables: [
        { id: 'v-acl', name: 'strict_vhost_isolation', category: 'security', value: true, hint: 'Ścisłe ACL per topic / consumer group' },
        { id: 'v-acks', name: 'min_insync_replicas', category: 'policy', value: 2, hint: 'Minimalna liczba zsynchronizowanych replik (acks=all)' },
      ],
    };
  }

  if (preset === 'cache') {
    return {
      preset,
      groups: ['db0-sessions', 'db1-cache'],
      nodes: [
        { id: 'acl-app', kind: 'role', label: 'acl:api_service', group: 'db0-sessions', x: 240, y: 75, config: { superuser: false, disable_flushall: true } },
        { id: 'ks-sess', kind: 'keyspace', label: 'sessions:*', group: 'db0-sessions', x: 520, y: 75, config: { eviction_policy: 'allkeys-lru', ttl_sec: 3600, persistence: 'aof' } },
      ],
      wires: [
        { id: 'w-acl-ks', source: 'acl-app', target: 'ks-sess', pinType: 'auth', label: 'GET/SET +@read' },
        ...wireIn('acl-app', 'data', 'RESP/TLS'),
      ],
      variables: [
        { id: 'v-iso', name: 'strict_vhost_isolation', category: 'security', value: true, hint: 'Izolacja prefiksów kluczy per użytkownik ACL' },
        { id: 'v-maxmem', name: 'maxmemory_pct', category: 'policy', value: 80, hint: 'Maksymalny udział RAM przed eksmisją kluczy' },
      ],
    };
  }

  if (preset === 'database') {
    return {
      preset,
      groups: ['core_db', 'audit_db'],
      nodes: [
        { id: 'role-app', kind: 'role', label: 'app_rw_role', group: 'core_db', x: 250, y: 80, config: { superuser: false, read_only: false, ssl_only: true } },
        { id: 'db-main', kind: 'database', label: 'schema: public', group: 'core_db', x: 530, y: 80, config: { row_level_security: true, encrypted_tablespace: true } },
        { id: 'pool-main', kind: 'policy', label: 'Connection Pool', group: 'core_db', x: 250, y: 215, config: { pool_mode: 'transaction', max_client_conn: 500 } },
      ],
      wires: [
        { id: 'w-r-db', source: 'role-app', target: 'db-main', pinType: 'auth', label: 'SELECT, INSERT, UPDATE' },
        { id: 'w-p-db', source: 'pool-main', target: 'db-main', pinType: 'policy', label: 'pooled conn' },
        ...wireIn('role-app', 'data', 'TLS query'),
      ],
      variables: [
        { id: 'v-iso', name: 'strict_vhost_isolation', category: 'security', value: true, hint: 'Izolacja schematów i zasada najmniejszych uprawnień' },
        { id: 'v-guest', name: 'guest_user_enabled', category: 'security', value: false, hint: 'Brak domyślnych kont dostępowych' },
      ],
    };
  }

  if (preset === 'firewall') {
    return {
      preset,
      groups: ['wan-to-dmz', 'dmz-to-lan'],
      nodes: [
        { id: 'z-wan', kind: 'zone', label: 'ZONE_WAN', group: 'wan-to-dmz', x: 210, y: 75, config: { trust_level: 'untrusted_wan', anti_spoofing: true } },
        { id: 'r-https', kind: 'fw_rule', label: 'ALLOW HTTPS :443', group: 'wan-to-dmz', x: 470, y: 75, config: { action: 'inspect_ips', ips_inspect: true, log_traffic: true } },
        { id: 'z-dmz', kind: 'zone', label: 'ZONE_DMZ', group: 'wan-to-dmz', x: 730, y: 75, config: { trust_level: 'dmz', anti_spoofing: true } },
      ],
      wires: [
        { id: 'w-z-r', source: 'z-wan', target: 'r-https', pinType: 'route', label: 'TCP/443' },
        { id: 'w-r-d', source: 'r-https', target: 'z-dmz', pinType: 'policy', label: 'IPS clean' },
        ...wireIn('z-wan', 'route', 'ingress'),
        ...wireOut('z-dmz', 'route', 'forward'),
      ],
      variables: [
        { id: 'v-deny', name: 'implicit_deny_all', category: 'security', value: true, hint: 'Domyślna reguła blokująca cały niejawny ruch (Zero Trust)' },
        { id: 'v-iso', name: 'strict_vhost_isolation', category: 'security', value: true, hint: 'Ścisła mikro-segmentacja pomiędzy strefami VLAN' },
      ],
    };
  }

  if (preset === 'web_proxy') {
    return {
      preset,
      groups: ['public', 'admin'],
      nodes: [
        { id: 'ls-443', kind: 'listener', label: 'HTTPS :443', group: 'public', x: 240, y: 80, config: { tls_min: 'TLS1.3', http2: true, rate_limit_rps: 250 } },
        { id: 'waf-pol', kind: 'policy', label: 'OWASP CRS Policy', group: 'public', x: 240, y: 210, config: { block_mode: true, bot_protection: true } },
        { id: 'rt-api', kind: 'route', label: '/api/v1/*', group: 'public', x: 530, y: 80, config: { healthcheck: true, timeout_ms: 5000, strip_prefix: false } },
      ],
      wires: [
        { id: 'w-ls-rt', source: 'ls-443', target: 'rt-api', pinType: 'route', label: 'proxy_pass' },
        { id: 'w-pol-ls', source: 'waf-pol', target: 'ls-443', pinType: 'policy', label: 'inspect' },
        ...wireIn('ls-443', 'route', 'HTTPS'),
        ...wireOut('rt-api', 'route', 'upstream'),
      ],
      variables: [
        { id: 'v-hsts', name: 'hsts_enabled', category: 'security', value: true, hint: 'Wymuszanie HTTPS Strict-Transport-Security' },
      ],
    };
  }

  if (preset === 'iam') {
    return {
      preset,
      groups: ['corp-prod', 'admin-realm'],
      nodes: [
        { id: 'idp-1', kind: 'idp', label: 'realm:corp-prod', group: 'corp-prod', x: 230, y: 75, config: { mfa_required: true, password_policy: 'strong', brute_force_lock: true } },
        { id: 'cli-1', kind: 'client_app', label: 'oidc:web-portal', group: 'corp-prod', x: 510, y: 65, config: { protocol: 'OIDC', pkce_required: true, token_ttl_min: 15 } },
        { id: 'rol-1', kind: 'role', label: 'role:standard_user', group: 'corp-prod', x: 510, y: 205, config: { superuser: false, jit_access: true } },
      ],
      wires: [
        { id: 'w-i-c', source: 'idp-1', target: 'cli-1', pinType: 'auth', label: 'JWT + MFA' },
        { id: 'w-i-r', source: 'idp-1', target: 'rol-1', pinType: 'policy', label: 'RBAC claim' },
        ...wireIn('idp-1', 'auth', 'auth request'),
      ],
      variables: [
        { id: 'v-iso', name: 'strict_vhost_isolation', category: 'security', value: true, hint: 'Separacja realmów / domen administracyjnych i klienckich' },
      ],
    };
  }

  if (preset === 'observability') {
    return {
      preset,
      groups: ['security-ops', 'infra-metrics'],
      nodes: [
        { id: 'ing-1', kind: 'pipeline', label: 'ingest:syslog-tls', group: 'security-ops', x: 230, y: 80, config: { tls_ingest: true, pii_redaction: true } },
        { id: 'idx-1', kind: 'index', label: 'sec-events-90d', group: 'security-ops', x: 500, y: 80, config: { retention_days: 90, replicas: 1 } },
        { id: 'al-1', kind: 'policy', label: 'alert:anomalous-login', group: 'security-ops', x: 500, y: 210, config: { severity: 'high', auto_response: false } },
      ],
      wires: [
        { id: 'w-in-ix', source: 'ing-1', target: 'idx-1', pinType: 'data', label: 'index' },
        { id: 'w-ix-al', source: 'idx-1', target: 'al-1', pinType: 'policy', label: 'correlate' },
        ...wireIn('ing-1', 'message', 'telemetry'),
      ],
      variables: [
        { id: 'v-ret', name: 'retention_days', category: 'policy', value: 90, hint: 'Minimalna retencja logów dla audytu NIS2/KSC' },
      ],
    };
  }

  if (preset === 'devops') {
    return {
      preset,
      groups: ['prod-delivery'],
      nodes: [
        { id: 'rp-1', kind: 'repo', label: 'repo:platform', group: 'prod-delivery', x: 220, y: 80, config: { branch_protection: true, signed_commits: true, vuln_scan: true } },
        { id: 'pl-1', kind: 'pipeline', label: 'ci:build-scan-deploy', group: 'prod-delivery', x: 500, y: 80, config: { isolated_runner: true, manual_approval: true } },
        { id: 'tk-1', kind: 'role', label: 'token:deploy-prod', group: 'prod-delivery', x: 220, y: 215, config: { superuser: false, expiry_days: 90 } },
      ],
      wires: [
        { id: 'w-r-p', source: 'rp-1', target: 'pl-1', pinType: 'route', label: 'signed tag' },
        { id: 'w-t-p', source: 'tk-1', target: 'pl-1', pinType: 'auth', label: 'scoped token' },
        ...wireOut('pl-1', 'route', 'deploy'),
      ],
      variables: [
        { id: 'v-iso', name: 'strict_vhost_isolation', category: 'security', value: true, hint: 'Separacja runnerów CI pomiędzy środowiskami DEV i PROD' },
      ],
    };
  }

  if (preset === 'storage') {
    return {
      preset,
      groups: ['prod-buckets'],
      nodes: [
        { id: 'bk-1', kind: 'bucket', label: 's3://prod-data', group: 'prod-buckets', x: 260, y: 80, config: { versioning: true, worm_immutability: true, public_read: false } },
        { id: 'jb-1', kind: 'policy', label: 'backup:3-2-1-immutable', group: 'prod-buckets', x: 540, y: 80, config: { rpo_hours: 1, retention_days: 30, offsite_copy: true } },
      ],
      wires: [
        { id: 'w-b-j', source: 'bk-1', target: 'jb-1', pinType: 'policy', label: 'WORM snapshot' },
        ...wireIn('bk-1', 'data', 'S3/TLS'),
      ],
      variables: [
        { id: 'v-worm', name: 'immutable_backups', category: 'security', value: true, hint: 'Ochrona kopii przed zaszyfrowaniem przez ransomware' },
      ],
    };
  }

  if (preset === 'ai_analytics') {
    return {
      preset,
      groups: ['inference-prod'],
      nodes: [
        { id: 'ep-1', kind: 'model_ep', label: 'llm:prod-endpoint', group: 'inference-prod', x: 250, y: 80, config: { max_tokens: 8192, prompt_guard: true, pii_filter: true } },
        { id: 'dg-1', kind: 'pipeline', label: 'rag:knowledge-sync', group: 'inference-prod', x: 530, y: 80, config: { schedule: 'hourly', retries: 3 } },
      ],
      wires: [
        { id: 'w-dg-ep', source: 'dg-1', target: 'ep-1', pinType: 'data', label: 'context vectors' },
        ...wireIn('ep-1', 'route', 'OpenAI API'),
      ],
      variables: [
        { id: 'v-dlp', name: 'pii_output_guard', category: 'security', value: true, hint: 'Ochrona przed wyciekiem danych osobowych z kontekstu RAG' },
      ],
    };
  }

  return {
    preset,
    groups: ['default'],
    nodes: [
      {
        id: 'mod-core',
        kind: BLUEPRINT_PALETTES[preset][0].kind,
        label: BLUEPRINT_PALETTES[preset][0].defaultLabel,
        group: 'default',
        x: 320,
        y: 100,
        config: { ...BLUEPRINT_PALETTES[preset][0].defaultConfig },
      },
    ],
    wires: [...wireIn('mod-core', BLUEPRINT_PALETTES[preset][0].pinType, 'in'), ...wireOut('mod-core', BLUEPRINT_PALETTES[preset][0].pinType, 'out')],
    variables: [
      { id: 'v-iso', name: 'strict_vhost_isolation', category: 'security', value: true, hint: 'Izolacja uprawnień pomiędzy modułami' },
    ],
  };
}

export function readRuntimeStack(
  node: ComponentNode,
  nodeType?: ComponentTypeDef
): RuntimeStackItem[] {
  const existing = node.properties.runtime_stack;
  if (Array.isArray(existing)) {
    return (existing as RuntimeStackItem[]).map((item) => ({
      ...item,
      product_key: item.product_key ?? item.key,
      representation: item.representation ?? 'embedded',
      patch_level: item.patch_level ?? 'unknown',
      version: item.version ?? null,
    }));
  }
  const ver = typeof node.properties.version === 'string' ? node.properties.version : undefined;
  const enabledRoles = Array.isArray(node.properties.enabled_roles)
    ? (node.properties.enabled_roles as string[])
    : undefined;
  return buildDefaultRuntimeStackFromProfile(nodeType, ver, enabledRoles);
}

export function readLogicalBlueprint(
  node: ComponentNode,
  category: string,
  incomingIds: string[],
  outgoingIds: string[]
): LogicalBlueprint {
  const existing = node.properties.logical_blueprint;
  if (existing && typeof existing === 'object' && !Array.isArray(existing)) {
    return existing as LogicalBlueprint;
  }
  return buildDefaultLogicalBlueprint(node.type_key, category, incomingIds, outgoingIds);
}

export interface CompileDiagnostic {
  severity: 'error' | 'warning' | 'info';
  code: string;
  message: string;
  targetTab: 'stack' | 'logical';
  targetId?: string;
}

export function compileComponentBlueprint(
  node: ComponentNode,
  stack: RuntimeStackItem[],
  bp: LogicalBlueprint,
  model?: InfraModel,
  nodeType?: ComponentTypeDef
): { status: 'ok' | 'warning' | 'error'; diagnostics: CompileDiagnostic[] } {
  const diagnostics: CompileDiagnostic[] = [];
  const replicas = typeof node.properties.replica_count === 'number' ? node.properties.replica_count : 1;
  const modelComponents = model?.components ?? null;

  for (const item of stack) {
    if (!item.enabled) continue;
    const itemKey = item.product_key || item.key;
    const isRef = item.representation === 'reference';

    if (item.role === 'protocol' && item.relation_kind === 'installed') {
      diagnostics.push({
        severity: 'error',
        code: 'STACK_PROTOCOL_INSTALLED',
        message: `Element „${item.name}” o roli protokołu nie może mieć relacji 'installed' (użyj 'uses' lub 'bundled').`,
        targetTab: 'stack',
        targetId: item.id,
      });
    }

    if (isRef) {
      if (!item.component_ref) {
        diagnostics.push({
          severity: 'error',
          code: 'STACK_REF_MISSING',
          message: `Referencja „${item.name}” nie wskazuje żadnego istniejącego komponentu.`,
          targetTab: 'stack',
          targetId: item.id,
        });
      } else {
        const refTarget = modelComponents ? findStackRefTarget(item.component_ref, modelComponents) : undefined;
        if (
          item.component_ref === node.id ||
          (node.component_uid && item.component_ref === node.component_uid) ||
          refTarget?.id === node.id
        ) {
          diagnostics.push({
            severity: 'error',
            code: 'STACK_REF_SELF',
            message: `Referencja „${item.name}” nie może wskazywać na ten sam komponent.`,
            targetTab: 'stack',
            targetId: item.id,
          });
        } else if (modelComponents && !refTarget) {
          diagnostics.push({
            severity: 'error',
            code: 'STACK_REF_BROKEN',
            message: `Referencja „${item.name}” wskazuje na nieistniejący lub usunięty komponent (${item.component_ref}).`,
            targetTab: 'stack',
            targetId: item.id,
          });
        }
      }
      continue;
    }

    if (item.patch_level === 'eol') {
      diagnostics.push({
        severity: 'error',
        code: 'STACK_EOL',
        message: `${item.name} (${item.version || 'nieznana wersja'}) ma status EOL - krytyczne ryzyko niezałatanych podatności.`,
        targetTab: 'stack',
        targetId: item.id,
      });
    } else if (item.patch_level === 'outdated') {
      diagnostics.push({
        severity: 'warning',
        code: 'STACK_OUTDATED',
        message: `${item.name} (${item.version || 'nieznana wersja'}) ma nieaktualne poprawki - sprawdź dopasowane CVE w zakładce Podatności.`,
        targetTab: 'stack',
        targetId: item.id,
      });
    } else if (!item.version && item.patch_level === 'unknown') {
      diagnostics.push({
        severity: 'info',
        code: 'STACK_UNVERIFIED_VERSION',
        message: `${item.name}: wersja i poziom aktualizacji są nieznane (brak danych potwierdzających).`,
        targetTab: 'stack',
        targetId: item.id,
      });
    }
    if (itemKey === 'mnesia' && replicas >= 2) {
      diagnostics.push({
        severity: 'warning',
        code: 'MNESIA_SPLIT_BRAIN',
        message: `Klaster (${replicas} węzły) używa Mnesii - rozważ przełączenie na Khepri (Raft), aby uniknąć split-brain.`,
        targetTab: 'stack',
        targetId: item.id,
      });
    }
    if (
      itemKey === 'rabbitmq_management' &&
      node.properties.exposed_public === true &&
      node.properties.waf_protected !== true
    ) {
      diagnostics.push({
        severity: 'error',
        code: 'EXPOSED_MGMT_UI',
        message: `Włączony Management UI (:15672) na publicznym komponencie bez ochrony WAF.`,
        targetTab: 'stack',
        targetId: item.id,
      });
    }
  }

  // Evaluate backend declarative version compatibility rules
  const productVer = typeof node.properties.version === 'string' ? node.properties.version : '';
  const compatRules = nodeType?.technology_profile?.version_compatibility_rules ?? [];
  if (compatRules.length > 0 && productVer) {
    for (const rule of compatRules) {
      if (satisfiesVersionConstraint(productVer, rule.product_version) !== true) continue;
      for (const item of stack) {
        if (!item.enabled) continue;
        const pkey = item.product_key || item.key;
        if (pkey !== rule.stack_product_key) continue;
        const itemVer = item.product_version ?? item.version;
        if (itemVer && satisfiesVersionConstraint(itemVer, rule.required_stack_version) === false) {
          diagnostics.push({
            severity: rule.severity,
            code: 'STACK_VERSION_INCOMPATIBLE',
            message: `${rule.message} (aktualnie: ${itemVer}).`,
            targetTab: 'stack',
            targetId: item.id,
          });
        }
      }
    }
  } else if (node.type_key === 'rabbitmq' && productVer.startsWith('4.')) {
    const erl = stack.find((s) => (s.product_key || s.key) === 'erlang_otp' && s.enabled);
    if (erl && erl.version && Number.parseFloat(erl.version) < 26) {
      diagnostics.push({
        severity: 'error',
        code: 'ERLANG_INCOMPATIBLE',
        message: `RabbitMQ ${productVer} wymaga Erlang/OTP ≥ 26.0 (obecnie ustawiono ${erl.version}).`,
        targetTab: 'stack',
        targetId: erl.id,
      });
    }
  }

  const outSources = new Set(bp.wires.map((w) => w.source));
  const dlxSources = new Set(bp.wires.filter((w) => w.pinType === 'dlx').map((w) => w.source));

  for (const bn of bp.nodes) {
    if (bn.kind === 'exchange' && !outSources.has(bn.id)) {
      diagnostics.push({
        severity: 'warning',
        code: 'UNROUTABLE_EXCHANGE',
        message: `Exchange „${bn.label}” (${bn.group}) nie ma żadnego bindingu wyjściowego - wiadomości przepadną.`,
        targetTab: 'logical',
        targetId: bn.id,
      });
    }
    if (bn.kind === 'queue' && bn.config.queue_type === 'classic' && !dlxSources.has(bn.id)) {
      diagnostics.push({
        severity: 'warning',
        code: 'CLASSIC_QUEUE_NO_DLX',
        message: `Kolejka „${bn.label}” jest typu classic bez podpiętego DLX - zalecana kolejka quorum + Dead-Letter.`,
        targetTab: 'logical',
        targetId: bn.id,
      });
    }
    if (bn.kind === 'role' && bn.config.superuser === true) {
      diagnostics.push({
        severity: 'error',
        code: 'SUPERUSER_APP_ROLE',
        message: `Rola „${bn.label}” posiada uprawnienia Superuser/Admin - naruszenie zasady najmniejszych uprawnień.`,
        targetTab: 'logical',
        targetId: bn.id,
      });
    }
    if (bn.kind === 'bucket' && bn.config.public_read === true) {
      diagnostics.push({
        severity: 'error',
        code: 'PUBLIC_BUCKET',
        message: `Bucket „${bn.label}” ma włączony publiczny odczyt - ryzyko wycieku danych.`,
        targetTab: 'logical',
        targetId: bn.id,
      });
    }
  }

  const varsMap = new Map(bp.variables.map((v) => [v.name, v.value]));
  if (varsMap.get('guest_user_enabled') === true) {
    diagnostics.push({
      severity: 'error',
      code: 'GUEST_ENABLED',
      message: 'Domyślne konto guest/guest jest włączone (guest_user_enabled=true) - krytyczna luka bezpieczeństwa!',
      targetTab: 'logical',
    });
  }
  if (varsMap.get('strict_vhost_isolation') === false) {
    diagnostics.push({
      severity: 'warning',
      code: 'WEAK_ISOLATION',
      message: 'Wyłączona ścisła izolacja vhostów/przestrzeni - łatwiejszy ruch boczny w symulacji ataku.',
      targetTab: 'logical',
    });
  }

  const hasError = diagnostics.some((d) => d.severity === 'error');
  const hasWarn = diagnostics.some((d) => d.severity === 'warning');
  return {
    status: hasError ? 'error' : hasWarn ? 'warning' : 'ok',
    diagnostics,
  };
}
