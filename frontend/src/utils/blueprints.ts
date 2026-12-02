import type {
  BlueprintNode,
  BlueprintPinType,
  BlueprintPresetKey,
  ComponentNode,
  LogicalBlueprint,
  PropValue,
  RuntimeStackItem,
  RuntimeSubRole,
} from '../types/infratwin';

export interface RuntimeCatalogTemplate {
  key: string;
  name: string;
  role: RuntimeSubRole;
  cve_product?: string;
  defaultVersion: string;
  knownVersions: { version: string; patch_level: RuntimeStackItem['patch_level']; note?: string }[];
  port?: number;
  failure_note?: string;
  notes?: string;
}

export const RUNTIME_ROLE_LABELS: Record<RuntimeSubRole, string> = {
  runtime: 'Runtime / VM',
  metadata_db: 'Baza metadanych',
  crypto: 'Kryptografia / TLS',
  plugin: 'Plugin / Moduł',
  extension: 'Rozszerzenie',
  library: 'Biblioteka',
};

export const RUNTIME_ROLE_COLORS: Record<RuntimeSubRole, string> = {
  runtime: '#38bdf8',
  metadata_db: '#f59e0b',
  crypto: '#f43f5e',
  plugin: '#a855f7',
  extension: '#34d399',
  library: '#94a3b8',
};

export const RUNTIME_SUBCOMPONENT_CATALOG: RuntimeCatalogTemplate[] = [
  {
    key: 'erlang_otp',
    name: 'Erlang/OTP Runtime',
    role: 'runtime',
    cve_product: 'erlang_otp',
    defaultVersion: '26.2.5',
    knownVersions: [
      { version: '27.3.3', patch_level: 'up_to_date', note: 'Załatane CVE-2025-32433' },
      { version: '26.2.5', patch_level: 'minor_lag', note: 'Popularne dla RabbitMQ 3.13' },
      { version: '25.0.4', patch_level: 'outdated', note: 'Podatne na CVE-2022-37026 i CVE-2025-32433' },
      { version: '24.3', patch_level: 'eol', note: 'Wersja EOL bez wsparcia' },
    ],
    port: 4369,
    failure_note: 'Błąd maszyny BEAM lub dystrybucji EPMD rozłącza klaster RabbitMQ.',
  },
  {
    key: 'mnesia',
    name: 'Mnesia (Metadata DB)',
    role: 'metadata_db',
    defaultVersion: '4.23',
    knownVersions: [
      { version: '4.23', patch_level: 'up_to_date', note: 'Domyślna baza metadanych RabbitMQ 3.x' },
      { version: '4.21', patch_level: 'minor_lag' },
    ],
    failure_note: 'Podatna na split-brain przy partycji sieciowej w klastrze ≥2 węzłów (zalecana migracja na Khepri).',
  },
  {
    key: 'khepri',
    name: 'Khepri (Raft Metadata Store)',
    role: 'metadata_db',
    defaultVersion: '0.16',
    knownVersions: [
      { version: '0.16', patch_level: 'up_to_date', note: 'Następca Mnesii oparty na algorytmie Raft (RabbitMQ 4.x)' },
    ],
    failure_note: 'Wymaga kworum większości węzłów, ale eliminuje klasyczny split-brain Mnesii.',
  },
  {
    key: 'rabbitmq_management',
    name: 'Management UI & HTTP API Plugin',
    role: 'plugin',
    cve_product: 'rabbitmq_management',
    defaultVersion: '3.13.7',
    knownVersions: [
      { version: '3.13.7', patch_level: 'up_to_date' },
      { version: '3.12.4', patch_level: 'outdated', note: 'Podatny na CVE-2021-32719 (Management UI)' },
    ],
    port: 15672,
    failure_note: 'Dodatkowa powierzchnia ataku HTTP/UI - nie wystawiać bezpośrednio do Internetu.',
  },
  {
    key: 'openssl',
    name: 'OpenSSL (TLS / Crypto)',
    role: 'crypto',
    cve_product: 'openssl',
    defaultVersion: '3.0.15',
    knownVersions: [
      { version: '3.3.2', patch_level: 'up_to_date' },
      { version: '3.0.15', patch_level: 'up_to_date', note: 'LTS załatane' },
      { version: '3.0.11', patch_level: 'outdated', note: 'Podatne na CVE-2024-5535' },
      { version: '3.0.7', patch_level: 'outdated', note: 'Podatne na CVE-2023-0286 i CVE-2024-5535' },
      { version: '1.1.1w', patch_level: 'eol', note: 'Wersja EOL' },
    ],
    failure_note: 'Błąd TLS/certyfikatów przerywa szyfrowane połączenia klientów.',
  },
  {
    key: 'openjdk',
    name: 'OpenJDK / JVM',
    role: 'runtime',
    cve_product: 'openjdk',
    defaultVersion: '21.0.5',
    knownVersions: [
      { version: '21.0.5', patch_level: 'up_to_date', note: 'LTS załatane' },
      { version: '21.0.2', patch_level: 'outdated', note: 'Podatne na CVE-2024-21147' },
      { version: '17.0.10', patch_level: 'minor_lag' },
      { version: '11.0.18', patch_level: 'eol' },
    ],
    failure_note: 'Pauzy GC lub OOM Killer zatrzymują proces JVM.',
  },
  {
    key: 'kraft',
    name: 'KRaft (Kafka Raft Quorum)',
    role: 'metadata_db',
    defaultVersion: '3.8',
    knownVersions: [{ version: '3.8', patch_level: 'up_to_date' }],
    failure_note: 'Wbudowany konsensus Raft bez zewnętrznego ZooKeepera.',
  },
  {
    key: 'zookeeper_embedded',
    name: 'ZooKeeper (Metadata Coordination)',
    role: 'metadata_db',
    defaultVersion: '3.8.4',
    knownVersions: [
      { version: '3.8.4', patch_level: 'up_to_date' },
      { version: '3.6.3', patch_level: 'eol', note: 'Legacy / EOL' },
    ],
    port: 2181,
    failure_note: 'Utrata kworum ZooKeepera blokuje wybór lidera partycji.',
  },
  {
    key: 'python_runtime',
    name: 'Python Runtime (CPython)',
    role: 'runtime',
    cve_product: 'python_runtime',
    defaultVersion: '3.12.7',
    knownVersions: [
      { version: '3.12.7', patch_level: 'up_to_date' },
      { version: '3.12.4', patch_level: 'outdated', note: 'Podatny na CVE-2024-6232' },
      { version: '3.9.18', patch_level: 'minor_lag' },
      { version: '3.8.18', patch_level: 'eol' },
    ],
  },
  {
    key: 'nodejs_runtime',
    name: 'Node.js Runtime (V8)',
    role: 'runtime',
    cve_product: 'nodejs_runtime',
    defaultVersion: '20.18.0',
    knownVersions: [
      { version: '22.11.0', patch_level: 'up_to_date' },
      { version: '20.18.0', patch_level: 'up_to_date' },
      { version: '20.11.0', patch_level: 'outdated', note: 'Podatny na CVE-2024-22019' },
      { version: '16.20.2', patch_level: 'eol' },
    ],
  },
  {
    key: 'go_runtime',
    name: 'Go Runtime (glibc / musl)',
    role: 'runtime',
    defaultVersion: '1.23.2',
    knownVersions: [
      { version: '1.23.2', patch_level: 'up_to_date' },
      { version: '1.21.5', patch_level: 'minor_lag' },
    ],
  },
  {
    key: 'lua_engine',
    name: 'Lua 5.1 Embedded Scripting',
    role: 'runtime',
    defaultVersion: '5.1.5',
    knownVersions: [{ version: '5.1.5', patch_level: 'up_to_date' }],
    failure_note: 'Błędy sandboxa Lua w Redis/Nginx pozwalają na eskalację lub blokadę wątku.',
  },
  {
    key: 'redis_sentinel',
    name: 'Redis Sentinel / Cluster Coordinator',
    role: 'metadata_db',
    defaultVersion: '7.4',
    knownVersions: [{ version: '7.4', patch_level: 'up_to_date' }],
    port: 26379,
    failure_note: 'Wymaga nieparzystej liczby węzłów (kworum ≥ 3) do bezpiecznego failoveru.',
  },
  {
    key: 'postgis',
    name: 'PostGIS / pgvector Extension',
    role: 'extension',
    defaultVersion: '3.4',
    knownVersions: [{ version: '3.4', patch_level: 'up_to_date' }],
  },
  {
    key: 'modsecurity',
    name: 'ModSecurity / OWASP CRS WAF',
    role: 'plugin',
    defaultVersion: '3.0.12',
    knownVersions: [{ version: '3.0.12', patch_level: 'up_to_date' }],
  },
  {
    key: 'ips_dpi',
    name: 'Silnik IPS / Deep Packet Inspection',
    role: 'plugin',
    defaultVersion: '7.4',
    knownVersions: [{ version: '7.4', patch_level: 'up_to_date' }],
    failure_note: 'Przeciążenie inspekcji SSL/DPI obniża przepustowość łącza.',
  },
  {
    key: 'ssl_vpn_portal',
    name: 'Portal SSL-VPN (eksponowany)',
    role: 'plugin',
    defaultVersion: '7.4',
    knownVersions: [
      { version: '7.4', patch_level: 'up_to_date' },
      { version: '7.0', patch_level: 'outdated', note: 'Częsty wektor ataków ransomware (CISA KEV)' },
    ],
    port: 443,
    failure_note: 'Główna powierzchnia ataku na firewallach brzegowych - wymagane MFA i szybkie łatanie.',
  },
  {
    key: 'kerberos_ldap',
    name: 'Kerberos KDC / LDAPS Engine',
    role: 'crypto',
    defaultVersion: '2022',
    knownVersions: [{ version: '2022', patch_level: 'up_to_date' }],
    port: 636,
    failure_note: 'Kompromitacja KRBTGT umożliwia atak Golden Ticket w całej domenie.',
  },
  {
    key: 'etcd_store',
    name: 'etcd (Cluster State Store)',
    role: 'metadata_db',
    defaultVersion: '3.5.15',
    knownVersions: [{ version: '3.5.15', patch_level: 'up_to_date' }],
    port: 2379,
    failure_note: 'Utrata kworum etcd paraliżuje control plane klastra.',
  },
  {
    key: 'containerd_runc',
    name: 'containerd / runc Runtime',
    role: 'runtime',
    cve_product: 'docker',
    defaultVersion: '1.7.22',
    knownVersions: [
      { version: '1.7.22', patch_level: 'up_to_date' },
      { version: '1.6.20', patch_level: 'outdated', note: 'Podatność ucieczki z kontenera (runc)' },
    ],
  },
  {
    key: 'kvm_hypervisor',
    name: 'KVM / QEMU / Hypervisor Kernel',
    role: 'runtime',
    defaultVersion: '8.2',
    knownVersions: [{ version: '8.2', patch_level: 'up_to_date' }],
    failure_note: 'Awaria jądra hypervisora zatrzymuje wszystkie maszyny wirtualne na hoście.',
  },
  {
    key: 'cuda_pytorch',
    name: 'CUDA / PyTorch Inference Engine',
    role: 'runtime',
    defaultVersion: '12.4',
    knownVersions: [{ version: '12.4', patch_level: 'up_to_date' }],
    failure_note: 'Wyczerpanie VRAM lub błąd sterownika GPU przerywa inferencję modeli.',
  },
  {
    key: 'lucene_engine',
    name: 'Apache Lucene Indexing Engine',
    role: 'library',
    defaultVersion: '9.11',
    knownVersions: [{ version: '9.11', patch_level: 'up_to_date' }],
  },
];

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

export function buildDefaultRuntimeStack(
  typeKey: string,
  category: string,
  version?: string
): RuntimeStackItem[] {
  const v = (version || '').toLowerCase();
  const preset = inferBlueprintPreset(typeKey, category);

  if (preset === 'rabbitmq') {
    const isOld = v.startsWith('3.11') || v.startsWith('3.12') || v.startsWith('3.9');
    const isV4 = v.startsWith('4.');
    return [
      {
        id: 'rt-erlang',
        key: 'erlang_otp',
        name: 'Erlang/OTP Runtime',
        role: 'runtime',
        version: isV4 ? '27.3.3' : isOld ? '25.0.4' : '26.2.5',
        enabled: true,
        patch_level: isV4 ? 'up_to_date' : isOld ? 'outdated' : 'minor_lag',
        cve_product: 'erlang_otp',
        port: 4369,
        failure_note: 'Błąd maszyny BEAM lub dystrybucji EPMD rozłącza klaster RabbitMQ.',
      },
      {
        id: 'rt-meta',
        key: isV4 ? 'khepri' : 'mnesia',
        name: isV4 ? 'Khepri (Raft Metadata Store)' : 'Mnesia (Metadata DB)',
        role: 'metadata_db',
        version: isV4 ? '0.16' : '4.23',
        enabled: true,
        patch_level: 'up_to_date',
        failure_note: isV4
          ? 'Konsensus Raft - odporny na split-brain przy zachowaniu kworum.'
          : 'Podatna na split-brain przy partycji sieciowej w klastrze ≥2 węzłów.',
      },
      {
        id: 'rt-openssl',
        key: 'openssl',
        name: 'OpenSSL (TLS / Crypto)',
        role: 'crypto',
        version: isOld ? '3.0.11' : '3.0.15',
        enabled: true,
        patch_level: isOld ? 'outdated' : 'up_to_date',
        cve_product: 'openssl',
      },
      {
        id: 'rt-mgmt',
        key: 'rabbitmq_management',
        name: 'Management UI & HTTP API Plugin',
        role: 'plugin',
        version: isOld ? '3.12.4' : '3.13.7',
        enabled: true,
        patch_level: isOld ? 'outdated' : 'up_to_date',
        cve_product: 'rabbitmq_management',
        port: 15672,
        failure_note: 'Panel administracyjny HTTP - dodatkowa powierzchnia ataku jeśli wystawiony bez WAF.',
      },
    ];
  }

  if (preset === 'kafka') {
    return [
      { id: 'rt-jvm', key: 'openjdk', name: 'OpenJDK / JVM', role: 'runtime', version: '21.0.5', enabled: true, patch_level: 'up_to_date', cve_product: 'openjdk', failure_note: 'Pauzy GC lub OOM zatrzymują broker.' },
      { id: 'rt-kraft', key: 'kraft', name: 'KRaft (Kafka Raft Quorum)', role: 'metadata_db', version: '3.8', enabled: true, patch_level: 'up_to_date', failure_note: 'Wbudowany konsensus metadanych partycji.' },
      { id: 'rt-openssl', key: 'openssl', name: 'OpenSSL / SASL-TLS', role: 'crypto', version: '3.0.15', enabled: true, patch_level: 'up_to_date', cve_product: 'openssl' },
    ];
  }

  if (preset === 'cache') {
    return [
      { id: 'rt-lua', key: 'lua_engine', name: 'Lua 5.1 Embedded Scripting', role: 'runtime', version: '5.1.5', enabled: true, patch_level: 'up_to_date' },
      { id: 'rt-sent', key: 'redis_sentinel', name: 'Redis Sentinel / Cluster', role: 'metadata_db', version: '7.4', enabled: true, patch_level: 'up_to_date', port: 26379 },
      { id: 'rt-openssl', key: 'openssl', name: 'OpenSSL (TLS)', role: 'crypto', version: '3.0.15', enabled: true, patch_level: 'up_to_date', cve_product: 'openssl' },
    ];
  }

  if (preset === 'firewall') {
    return [
      { id: 'rt-ips', key: 'ips_dpi', name: 'Silnik IPS / Deep Packet Inspection', role: 'plugin', version: '7.4', enabled: true, patch_level: 'up_to_date' },
      { id: 'rt-vpn', key: 'ssl_vpn_portal', name: 'Portal SSL-VPN', role: 'plugin', version: '7.4', enabled: typeKey.includes('vpn') || typeKey === 'fortigate' || typeKey === 'paloalto_panos', patch_level: 'up_to_date', port: 443 },
      { id: 'rt-openssl', key: 'openssl', name: 'OpenSSL / IPsec Crypto', role: 'crypto', version: '3.0.15', enabled: true, patch_level: 'up_to_date', cve_product: 'openssl' },
    ];
  }

  if (preset === 'web_proxy') {
    return [
      { id: 'rt-openssl', key: 'openssl', name: 'OpenSSL (TLS 1.3 / HTTP3)', role: 'crypto', version: '3.0.15', enabled: true, patch_level: 'up_to_date', cve_product: 'openssl' },
      { id: 'rt-modsec', key: 'modsecurity', name: 'ModSecurity / OWASP CRS WAF', role: 'plugin', version: '3.0.12', enabled: typeKey.includes('waf'), patch_level: 'up_to_date' },
      { id: 'rt-lua', key: 'lua_engine', name: 'Lua / Scripting Module', role: 'extension', version: '5.1.5', enabled: false, patch_level: 'up_to_date' },
    ];
  }

  if (preset === 'iam') {
    const isAd = typeKey === 'active_directory';
    const isVault = typeKey === 'hashicorp_vault';
    return [
      isVault
        ? { id: 'rt-go', key: 'go_runtime', name: 'Go Runtime', role: 'runtime', version: '1.23.2', enabled: true, patch_level: 'up_to_date' }
        : isAd
        ? { id: 'rt-krb', key: 'kerberos_ldap', name: 'Kerberos KDC / LDAPS', role: 'crypto', version: '2022', enabled: true, patch_level: 'up_to_date', port: 636 }
        : { id: 'rt-jvm', key: 'openjdk', name: 'OpenJDK / Quarkus JVM', role: 'runtime', version: '21.0.5', enabled: true, patch_level: 'up_to_date', cve_product: 'openjdk' },
      { id: 'rt-openssl', key: 'openssl', name: 'OpenSSL / PKI TLS', role: 'crypto', version: '3.0.15', enabled: true, patch_level: 'up_to_date', cve_product: 'openssl' },
    ];
  }

  if (preset === 'observability') {
    const isJvm = typeKey === 'elasticsearch' || typeKey === 'splunk';
    return [
      isJvm
        ? { id: 'rt-jvm', key: 'openjdk', name: 'OpenJDK / JVM', role: 'runtime', version: '21.0.5', enabled: true, patch_level: 'up_to_date', cve_product: 'openjdk' }
        : { id: 'rt-go', key: 'go_runtime', name: 'Go Runtime', role: 'runtime', version: '1.23.2', enabled: true, patch_level: 'up_to_date' },
      ...(typeKey === 'elasticsearch'
        ? [{ id: 'rt-luc', key: 'lucene_engine', name: 'Apache Lucene Indexing Engine', role: 'library' as const, version: '9.11', enabled: true, patch_level: 'up_to_date' as const }]
        : []),
      { id: 'rt-openssl', key: 'openssl', name: 'OpenSSL (TLS)', role: 'crypto', version: '3.0.15', enabled: true, patch_level: 'up_to_date', cve_product: 'openssl' },
    ];
  }

  if (preset === 'devops') {
    const isJvm = typeKey === 'jenkins' || typeKey === 'sonatype_nexus';
    return [
      isJvm
        ? { id: 'rt-jvm', key: 'openjdk', name: 'OpenJDK / JVM', role: 'runtime', version: '21.0.5', enabled: true, patch_level: 'up_to_date', cve_product: 'openjdk' }
        : { id: 'rt-go', key: 'go_runtime', name: 'Go / Git Runner Runtime', role: 'runtime', version: '1.23.2', enabled: true, patch_level: 'up_to_date' },
      { id: 'rt-openssl', key: 'openssl', name: 'OpenSSL (TLS / SSH)', role: 'crypto', version: '3.0.15', enabled: true, patch_level: 'up_to_date', cve_product: 'openssl' },
    ];
  }

  if (preset === 'storage') {
    return [
      { id: 'rt-go', key: 'go_runtime', name: 'Silnik Storage / S3 / Erasure Coding', role: 'runtime', version: '1.23.2', enabled: true, patch_level: 'up_to_date' },
      { id: 'rt-openssl', key: 'openssl', name: 'OpenSSL (SSE-KMS / TLS)', role: 'crypto', version: '3.0.15', enabled: true, patch_level: 'up_to_date', cve_product: 'openssl' },
    ];
  }

  if (preset === 'ai_analytics') {
    return [
      { id: 'rt-py', key: 'python_runtime', name: 'Python Runtime (CPython)', role: 'runtime', version: '3.12.7', enabled: true, patch_level: 'up_to_date', cve_product: 'python_runtime' },
      { id: 'rt-cuda', key: 'cuda_pytorch', name: 'CUDA / PyTorch Inference Engine', role: 'runtime', version: '12.4', enabled: typeKey === 'vllm_inference', patch_level: 'up_to_date' },
      { id: 'rt-openssl', key: 'openssl', name: 'OpenSSL (TLS)', role: 'crypto', version: '3.0.15', enabled: true, patch_level: 'up_to_date', cve_product: 'openssl' },
    ];
  }

  if (preset === 'database') {
    return [
      { id: 'rt-openssl', key: 'openssl', name: 'OpenSSL (TLS / Szyfrowanie)', role: 'crypto', version: '3.0.15', enabled: true, patch_level: 'up_to_date', cve_product: 'openssl' },
      { id: 'rt-ext', key: 'postgis', name: 'Rozszerzenia bazy (PostGIS / pgvector)', role: 'extension', version: '3.4', enabled: false, patch_level: 'up_to_date' },
    ];
  }

  if (preset === 'platform') {
    if (typeKey === 'kubernetes' || typeKey === 'docker' || typeKey === 'podman') {
      return [
        { id: 'rt-ctr', key: 'containerd_runc', name: 'containerd / runc Runtime', role: 'runtime', version: '1.7.22', enabled: true, patch_level: 'up_to_date', cve_product: 'docker' },
        ...(typeKey === 'kubernetes'
          ? [{ id: 'rt-etcd', key: 'etcd_store', name: 'etcd (Cluster State Store)', role: 'metadata_db' as const, version: '3.5.15', enabled: true, patch_level: 'up_to_date' as const, port: 2379 }]
          : []),
        { id: 'rt-openssl', key: 'openssl', name: 'OpenSSL / PKI CA', role: 'crypto', version: '3.0.15', enabled: true, patch_level: 'up_to_date', cve_product: 'openssl' },
      ];
    }
    return [
      { id: 'rt-kvm', key: 'kvm_hypervisor', name: 'KVM / QEMU / Hypervisor Kernel', role: 'runtime', version: '8.2', enabled: true, patch_level: 'up_to_date' },
      { id: 'rt-openssl', key: 'openssl', name: 'OpenSSL / OpenSSH', role: 'crypto', version: '3.0.15', enabled: true, patch_level: 'up_to_date', cve_product: 'openssl' },
    ];
  }

  if (typeKey === 'nextjs' || typeKey === 'react' || typeKey === 'frontend') {
    return [
      { id: 'rt-node', key: 'nodejs_runtime', name: 'Node.js Runtime (V8)', role: 'runtime', version: '20.18.0', enabled: true, patch_level: 'up_to_date', cve_product: 'nodejs_runtime' },
      { id: 'rt-openssl', key: 'openssl', name: 'OpenSSL (TLS)', role: 'crypto', version: '3.0.15', enabled: true, patch_level: 'up_to_date', cve_product: 'openssl' },
    ];
  }

  if (typeKey === 'fastapi' || typeKey === 'worker' || typeKey === 'backend' || typeKey === 'microservice') {
    return [
      { id: 'rt-py', key: 'python_runtime', name: 'Python Runtime (CPython)', role: 'runtime', version: '3.12.7', enabled: true, patch_level: 'up_to_date', cve_product: 'python_runtime' },
      { id: 'rt-openssl', key: 'openssl', name: 'OpenSSL (TLS / Crypto)', role: 'crypto', version: '3.0.15', enabled: true, patch_level: 'up_to_date', cve_product: 'openssl' },
    ];
  }

  return [
    { id: 'rt-openssl', key: 'openssl', name: 'OpenSSL (TLS / Crypto)', role: 'crypto', version: '3.0.15', enabled: true, patch_level: 'up_to_date', cve_product: 'openssl' },
  ];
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

export function readRuntimeStack(node: ComponentNode, category: string): RuntimeStackItem[] {
  const existing = node.properties.runtime_stack;
  if (Array.isArray(existing)) {
    return existing as RuntimeStackItem[];
  }
  const ver = typeof node.properties.version === 'string' ? node.properties.version : undefined;
  return buildDefaultRuntimeStack(node.type_key, category, ver);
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
  bp: LogicalBlueprint
): { status: 'ok' | 'warning' | 'error'; diagnostics: CompileDiagnostic[] } {
  const diagnostics: CompileDiagnostic[] = [];
  const replicas = typeof node.properties.replica_count === 'number' ? node.properties.replica_count : 1;

  for (const item of stack) {
    if (!item.enabled) continue;
    if (item.patch_level === 'eol') {
      diagnostics.push({
        severity: 'error',
        code: 'STACK_EOL',
        message: `${item.name} (${item.version}) ma status EOL - krytyczne ryzyko niezałatanych podatności.`,
        targetTab: 'stack',
        targetId: item.id,
      });
    } else if (item.patch_level === 'outdated') {
      diagnostics.push({
        severity: 'warning',
        code: 'STACK_OUTDATED',
        message: `${item.name} (${item.version}) ma nieaktualne poprawki - sprawdź dopasowane CVE w zakładce Podatności.`,
        targetTab: 'stack',
        targetId: item.id,
      });
    }
    if (item.key === 'mnesia' && replicas >= 2) {
      diagnostics.push({
        severity: 'warning',
        code: 'MNESIA_SPLIT_BRAIN',
        message: `Klaster (${replicas} węzły) używa Mnesii - rozważ przełączenie na Khepri (Raft), aby uniknąć split-brain.`,
        targetTab: 'stack',
        targetId: item.id,
      });
    }
    if (
      item.key === 'rabbitmq_management' &&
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

  if (node.type_key === 'rabbitmq') {
    const ver = typeof node.properties.version === 'string' ? node.properties.version : '';
    const erl = stack.find((s) => s.key === 'erlang_otp' && s.enabled);
    if (ver.startsWith('4.') && erl && Number.parseFloat(erl.version) < 26) {
      diagnostics.push({
        severity: 'error',
        code: 'ERLANG_INCOMPATIBLE',
        message: `RabbitMQ ${ver} wymaga Erlang/OTP ≥ 26.0 (obecnie ustawiono ${erl.version}).`,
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
