/**
 * VIEW-LAYER-01..03 (INFRA-154): Deterministic 11 Built-in Infrastructure Layers registry
 * and 100% ComponentType mapper (exact client mirror of backend/registry/views/builtin_layers.yaml).
 */
import type {
  BuiltinLayerDef,
  BuiltinLayersRegistryResponse,
  ComponentNode,
  ComponentTypeDef,
  CustomLayerMembershipInput,
} from '../types/infratwin';

export const DEFAULT_FALLBACK_LAYER = 'applications_services';
export const DEFAULT_LAYER_COLOR = '#60a5fa';
export const NEUTRAL_CATEGORY_COLOR = '#64748b';

export const BUILTIN_LAYERS_FALLBACK: BuiltinLayerDef[] = [
  {
    key: 'physical_infrastructure',
    name: 'Physical Infrastructure',
    name_pl: 'Infrastruktura fizyczna',
    description: 'Fizyczne serwery, stacje robocze, bramy IoT/OT oraz generyczne hosty bazowe.',
    icon: 'server',
    color: '#64748b',
    order: 10,
    default_visibility: 'visible',
    is_builtin: true,
    readonly: true,
    version: 1,
    primary_type_keys: ['physical_server', 'server_basic', 'workstation_fleet', 'iot_gateway'],
    secondary_type_keys: [],
    fallback_categories: ['Endpoints & OT'],
    property_triggers: [],
  },
  {
    key: 'network',
    name: 'Network',
    name_pl: 'Sieć i ruch',
    description: 'Podsieci, switche, routery, DNS, reverse proxy, load balancery, API gatewaye i sieci SDN.',
    icon: 'network',
    color: '#0ea5e9',
    order: 20,
    default_visibility: 'visible',
    is_builtin: true,
    readonly: true,
    version: 1,
    primary_type_keys: [
      'subnet',
      'nginx',
      'caddy',
      'haproxy',
      'load_balancer',
      'firewall',
      'waf',
      'citrix_netscaler',
      'f5_bigip',
      'mikrotik_routeros',
      'core_switch',
      'bind_dns',
      'envoy_proxy',
      'proxmox_network',
      'kong_gateway',
      'traefik',
      'apache_httpd',
      'switch_basic',
      'proxy_basic',
      'os_network_interface',
      'esxi_vswitch',
      'esxi_port_group',
      'hyperv_vswitch',
      'docker_network',
    ],
    secondary_type_keys: [
      'cisco_asa',
      'fortigate',
      'paloalto_panos',
      'pfsense',
      'cloudflare_waf',
      'wireguard',
      'vpn',
      'firewall_basic',
      'waf_basic',
      'vpn_basic',
    ],
    fallback_categories: ['Network'],
    property_triggers: [],
  },
  {
    key: 'virtualization',
    name: 'Virtualization',
    name_pl: 'Wirtualizacja i OS',
    description: 'Hypervisory, maszyny wirtualne, instancje IaaS oraz systemy operacyjne.',
    icon: 'cpu',
    color: '#6366f1',
    order: 30,
    default_visibility: 'visible',
    is_builtin: true,
    readonly: true,
    version: 1,
    primary_type_keys: [
      'virtual_machine',
      'cloud_instance',
      'proxmox',
      'vmware_esxi',
      'vmware_workstation',
      'hyperv',
      'ubuntu',
      'debian',
      'almalinux',
      'windows_server',
      'os_service',
      'os_user_group',
      'os_scheduled_task',
      'windows_server_role',
      'proxmox_snapshot',
      'proxmox_resource_pool',
      'esxi_resource_pool',
      'hyperv_checkpoint',
    ],
    secondary_type_keys: [],
    fallback_categories: ['Operating system', 'Compute'],
    property_triggers: [],
  },
  {
    key: 'containers_orchestration',
    name: 'Containers & Orchestration',
    name_pl: 'Kontenery i orkiestracja',
    description: 'Silniki kontenerowe, klastry Kubernetes, LXC, serverless oraz zasoby k8s.',
    icon: 'boxes',
    color: '#8b5cf6',
    order: 40,
    default_visibility: 'visible',
    is_builtin: true,
    readonly: true,
    version: 1,
    primary_type_keys: [
      'docker',
      'podman',
      'kubernetes',
      'managed_k8s',
      'proxmox_lxc',
      'serverless_faas',
      'k8s_namespace',
      'k8s_deployment',
      'k8s_pod',
      'k8s_service',
      'k8s_node',
      'k8s_persistent_volume',
      'docker_container',
      'docker_volume',
      'docker_image',
      'docker_compose_app',
    ],
    secondary_type_keys: [],
    fallback_categories: ['Platform'],
    property_triggers: [],
  },
  {
    key: 'applications_services',
    name: 'Applications & Services',
    name_pl: 'Aplikacje i usługi',
    description: 'Aplikacje web/API, workery, brokerzy komunikatów, narzędzia CI/CD, aplikacje enterprise i analityka.',
    icon: 'app-window',
    color: '#10b981',
    order: 50,
    default_visibility: 'visible',
    is_builtin: true,
    readonly: true,
    version: 1,
    primary_type_keys: [
      'fastapi',
      'react',
      'backend',
      'worker',
      'frontend',
      'microservice',
      'nextjs',
      'spring_boot',
      'dotnet_api',
      'wordpress',
      'django_app',
      'nodejs_express',
      'golang_service',
      'php_laravel',
      'app_basic',
      'rabbitmq',
      'kafka',
      'nats',
      'queue_basic',
      'rabbitmq_vhost',
      'rabbitmq_exchange',
      'rabbitmq_queue',
      'rabbitmq_stream',
      'rabbitmq_binding',
      'rabbitmq_policy',
      'rabbitmq_permission',
      'gitlab',
      'jenkins',
      'harbor',
      'argocd',
      'sonarqube',
      'nexus_artifactory',
      'artifactory',
      'artifactory_repo_local',
      'artifactory_repo_remote',
      'artifactory_repo_virtual',
      'exchange_server',
      'postfix_mail',
      'nextcloud',
      'jira_confluence',
      'sap_erp',
      'odoo_erp',
      'magento_shop',
      'vllm_inference',
      'airflow',
      'metabase_bi',
    ],
    secondary_type_keys: [],
    fallback_categories: [
      'Application',
      'Messaging',
      'DevOps & CI/CD',
      'Enterprise Apps',
      'AI & Analytics',
      'Blueprint Resource',
    ],
    property_triggers: [],
  },
  {
    key: 'data_storage',
    name: 'Data & Storage',
    name_pl: 'Dane i storage',
    description: 'Relacyjne i nierelacyjne bazy danych, cache, silniki wyszukiwania oraz pamięci masowe.',
    icon: 'database',
    color: '#f59e0b',
    order: 60,
    default_visibility: 'visible',
    is_builtin: true,
    readonly: true,
    version: 1,
    primary_type_keys: [
      'postgresql',
      'mysql',
      'mssql',
      'oracle',
      'neo4j',
      'mongodb',
      'mariadb',
      'cassandra',
      'influxdb',
      'aws_rds',
      'redis',
      'memcached',
      'storage',
      'object_storage',
      'minio',
      'ceph_storage',
      'nfs_nas',
      'proxmox_storage',
      'elasticsearch',
      'clickhouse',
      'qdrant',
      'database_basic',
      'cache_basic',
      'storage_basic',
      'pg_database',
      'pg_schema',
      'pg_table',
      'pg_role',
      'os_volume_mount',
      'esxi_datastore',
      'hyperv_vhd',
    ],
    secondary_type_keys: ['backup_storage', 'veeam_backup', 'proxmox_backup'],
    fallback_categories: ['Database', 'Cache', 'Storage'],
    property_triggers: [],
  },
  {
    key: 'security',
    name: 'Security',
    name_pl: 'Bezpieczeństwo i IAM',
    description: 'Zapory NGFW, WAF, VPN, SIEM, EDR/XDR, bastion PAM, systemy tożsamości IAM/SSO i sejfy sekretów.',
    icon: 'shield',
    color: '#ef4444',
    order: 70,
    default_visibility: 'visible',
    is_builtin: true,
    readonly: true,
    version: 1,
    primary_type_keys: [
      'siem',
      'vpn',
      'cisco_asa',
      'fortigate',
      'paloalto_panos',
      'pfsense',
      'cloudflare_waf',
      'wireguard',
      'splunk',
      'crowdstrike_edr',
      'teleport_bastion',
      'wazuh',
      'keycloak',
      'active_directory',
      'ad_domain',
      'ad_ou',
      'ad_gpo',
      'ad_user_group',
      'hashicorp_vault',
      'okta_entra_id',
      'firewall_basic',
      'waf_basic',
      'vpn_basic',
      'iam_basic',
    ],
    secondary_type_keys: ['firewall', 'waf', 'siem_basic'],
    fallback_categories: ['Security', 'Identity & IAM'],
    property_triggers: [],
  },
  {
    key: 'observability',
    name: 'Observability',
    name_pl: 'Obserwowalność',
    description: 'Zbieranie metryk, logów, alertowanie i dashboardy monitoringu.',
    icon: 'activity',
    color: '#06b6d4',
    order: 80,
    default_visibility: 'visible',
    is_builtin: true,
    readonly: true,
    version: 1,
    primary_type_keys: ['prometheus', 'grafana', 'zabbix', 'loki_logging', 'siem_basic'],
    secondary_type_keys: ['siem', 'splunk', 'wazuh'],
    fallback_categories: ['Observability'],
    property_triggers: [],
  },
  {
    key: 'backup_recovery',
    name: 'Backup & Recovery',
    name_pl: 'Kopie zapasowe i DR',
    description: 'Repozytoria kopii zapasowych oraz platformy backupu i odtwarzania awaryjnego.',
    icon: 'hard-drive-download',
    color: '#14b8a6',
    order: 90,
    default_visibility: 'visible',
    is_builtin: true,
    readonly: true,
    version: 1,
    primary_type_keys: ['backup_storage', 'veeam_backup', 'proxmox_backup'],
    secondary_type_keys: [],
    fallback_categories: [],
    property_triggers: [{ field: 'backup_enabled', equals: true }],
  },
  {
    key: 'external_services',
    name: 'External Services',
    name_pl: 'Usługi zewnętrzne i chmura zarządzana',
    description: 'Zewnętrzni dostawcy SaaS/PaaS, zarządzane usługi chmurowe i zdalne repozytoria.',
    icon: 'globe',
    color: '#ec4899',
    order: 100,
    default_visibility: 'visible',
    is_builtin: true,
    readonly: true,
    version: 1,
    primary_type_keys: [],
    secondary_type_keys: [
      'cloudflare_waf',
      'okta_entra_id',
      'aws_rds',
      'managed_k8s',
      'serverless_faas',
      'cloud_instance',
      'artifactory_repo_remote',
    ],
    fallback_categories: [],
    property_triggers: [{ field: 'is_external', equals: true }],
  },
  {
    key: 'business_services',
    name: 'Business Services',
    name_pl: 'Usługi i procesy biznesowe',
    description: 'Procesy biznesowe, krytyczne usługi dla klientów i domeny przychodowe.',
    icon: 'briefcase',
    color: '#a855f7',
    order: 110,
    default_visibility: 'visible',
    is_builtin: true,
    readonly: true,
    version: 1,
    primary_type_keys: [
      'business_service',
      'bp_ecommerce_sales',
      'bp_payments_billing',
      'bp_invoicing_ksef',
      'bp_customer_support',
      'bp_hr_payroll',
      'bp_logistics_wms',
      'bp_manufacturing_ot',
      'bp_banking_core',
      'bp_healthcare_his',
      'bp_b2b_api_portal',
      'bp_bi_reporting',
      'bp_onboarding_kyc',
    ],
    secondary_type_keys: [],
    fallback_categories: ['Business'],
    property_triggers: [],
  },
];

export interface BuiltinLayerAssignment {
  layer_key: string;
  layer_name: string;
  layer_name_pl: string;
  role: 'primary' | 'secondary';
  match_source: string;
}

function buildLookupIndex(layers: BuiltinLayerDef[]) {
  const byKey = new Map<string, BuiltinLayerDef>();
  const primaryTypeMap = new Map<string, string>();
  const secondaryTypeMap = new Map<string, string[]>();
  const categoryMap = new Map<string, string>();

  const ordered = [...layers].sort((a, b) => a.order - b.order || a.key.localeCompare(b.key));
  for (const layer of ordered) {
    byKey.set(layer.key, layer);
    for (const tk of layer.primary_type_keys) primaryTypeMap.set(tk, layer.key);
    for (const tk of layer.secondary_type_keys) {
      const arr = secondaryTypeMap.get(tk) ?? [];
      arr.push(layer.key);
      secondaryTypeMap.set(tk, arr);
    }
    for (const cat of layer.fallback_categories) {
      if (!categoryMap.has(cat)) categoryMap.set(cat, layer.key);
    }
  }
  return { ordered, byKey, primaryTypeMap, secondaryTypeMap, categoryMap };
}

const DEFAULT_INDEX = buildLookupIndex(BUILTIN_LAYERS_FALLBACK);
const REGISTRY_INDEX_CACHE = new WeakMap<
  BuiltinLayersRegistryResponse,
  ReturnType<typeof buildLookupIndex>
>();

export function getOrBuildLookupIndex(registry?: BuiltinLayersRegistryResponse | null) {
  if (!registry || !Array.isArray(registry.layers) || registry.layers.length === 0) {
    return DEFAULT_INDEX;
  }
  let cached = REGISTRY_INDEX_CACHE.get(registry);
  if (!cached) {
    cached = buildLookupIndex(registry.layers);
    REGISTRY_INDEX_CACHE.set(registry, cached);
  }
  return cached;
}

interface PrimaryLayerMatch {
  def?: BuiltinLayerDef;
  matchSource: 'explicit_type_key' | 'category_fallback' | 'default_fallback';
}

function resolvePrimaryLayerMatch(
  typeKey?: string | null,
  category?: string | null,
  registry?: BuiltinLayersRegistryResponse | null
): PrimaryLayerMatch {
  const index = getOrBuildLookupIndex(registry);
  const hasCustomLayers = Array.isArray(registry?.layers) && registry.layers.length > 0;
  const fallbackKey =
    (hasCustomLayers && registry?.default_fallback_layer) || DEFAULT_FALLBACK_LAYER;
  let primaryKey = typeKey ? index.primaryTypeMap.get(typeKey) : undefined;
  let matchSource: PrimaryLayerMatch['matchSource'] = 'explicit_type_key';
  if (!primaryKey && category) {
    primaryKey = index.categoryMap.get(category);
    matchSource = 'category_fallback';
  }
  if (!primaryKey) {
    primaryKey = fallbackKey;
    matchSource = 'default_fallback';
  }
  const def = index.byKey.get(primaryKey) ?? index.byKey.get(DEFAULT_FALLBACK_LAYER);
  return { def, matchSource };
}

/**
 * Resolves the primary built-in layer definition for a component or component type,
 * sharing the exact deterministic precedence with resolveComponentBuiltinLayers:
 * explicit primary_type_keys -> fallback_categories -> default_fallback_layer.
 */
export function resolvePrimaryBuiltinLayer(
  typeKey?: string | null,
  category?: string | null,
  registry?: BuiltinLayersRegistryResponse | null
): BuiltinLayerDef | undefined {
  return resolvePrimaryLayerMatch(typeKey, category, registry).def;
}

/**
 * Single source of truth for component accent colors across the graph, minimap,
 * explorer, catalog, inspector, and simulation previews: returns the primary
 * built-in layer's color.
 */
export function getComponentLayerColor(
  typeKey?: string | null,
  category?: string | null,
  registry?: BuiltinLayersRegistryResponse | null
): string {
  return resolvePrimaryBuiltinLayer(typeKey, category, registry)?.color || DEFAULT_LAYER_COLOR;
}

/**
 * Resolves the representative built-in layer color for a component category header
 * (e.g. Catalog group dot or Explorer "Types" perspective header).
 * Uses neutral slate for mixed starter categories ("Basic") that span multiple layers.
 */
export function getCategoryLayerColor(
  category?: string | null,
  registry?: BuiltinLayersRegistryResponse | null
): string {
  if (!category) return DEFAULT_LAYER_COLOR;
  if (category === 'Basic') return NEUTRAL_CATEGORY_COLOR;
  return getComponentLayerColor(undefined, category, registry);
}

export function resolveComponentBuiltinLayers(
  typeKey: string,
  category?: string | null,
  properties?: Record<string, unknown> | null,
  registry?: BuiltinLayersRegistryResponse | null
): BuiltinLayerAssignment[] {
  const index = getOrBuildLookupIndex(registry);
  const results: BuiltinLayerAssignment[] = [];
  const seen = new Set<string>();

  const { def: primaryDef, matchSource } = resolvePrimaryLayerMatch(typeKey, category, registry);
  if (primaryDef) {
    seen.add(primaryDef.key);
    results.push({
      layer_key: primaryDef.key,
      layer_name: primaryDef.name,
      layer_name_pl: primaryDef.name_pl,
      role: 'primary',
      match_source: matchSource,
    });
  }

  const secKeys = [...(index.secondaryTypeMap.get(typeKey) ?? [])].sort();
  for (const sk of secKeys) {
    if (seen.has(sk)) continue;
    const def = index.byKey.get(sk);
    if (!def) continue;
    seen.add(sk);
    results.push({
      layer_key: def.key,
      layer_name: def.name,
      layer_name_pl: def.name_pl,
      role: 'secondary',
      match_source: 'secondary_type_key',
    });
  }

  const props = properties ?? {};
  for (const layer of index.ordered) {
    if (seen.has(layer.key)) continue;
    for (const trig of layer.property_triggers) {
      if (trig.field && props[trig.field] === trig.equals) {
        seen.add(layer.key);
        results.push({
          layer_key: layer.key,
          layer_name: layer.name,
          layer_name_pl: layer.name_pl,
          role: 'secondary',
          match_source: `property:${trig.field}=${String(trig.equals)}`,
        });
        break;
      }
    }
  }

  return results;
}

export function computeBuiltinLayerCounts(
  components: ComponentNode[],
  typeMap: Map<string, ComponentTypeDef>,
  registry?: BuiltinLayersRegistryResponse | null,
  primaryOnly = false
): Map<string, number> {
  const counts = new Map<string, number>();
  const layers =
    Array.isArray(registry?.layers) && registry.layers.length > 0
      ? registry.layers
      : BUILTIN_LAYERS_FALLBACK;
  for (const l of layers) counts.set(l.key, 0);
  for (const comp of components) {
    const t = typeMap.get(`${comp.type_key}@${comp.type_version}`);
    const assigned = resolveComponentBuiltinLayers(comp.type_key, t?.category, comp.properties, registry);
    const items = primaryOnly
      ? (() => {
          const primary = assigned.find((a) => a.role === 'primary') ?? assigned[0];
          return primary ? [primary] : [];
        })()
      : assigned;
    for (const item of items) {
      counts.set(item.layer_key, (counts.get(item.layer_key) ?? 0) + 1);
    }
  }
  return counts;
}

export function computeLayerCounts(
  components: ComponentNode[],
  typeMap: Map<string, ComponentTypeDef>,
  registry: BuiltinLayersRegistryResponse | null,
  customMemberships: Record<string, CustomLayerMembershipInput[]>,
  primaryOnly = false
): Map<string, number> {
  const counts = computeBuiltinLayerCounts(components, typeMap, registry, primaryOnly);
  if (primaryOnly) return counts;
  for (const component of components) {
    if (!component.component_uid) continue;
    for (const membership of customMemberships[component.component_uid] ?? []) {
      if (membership.mode === 'include') {
        counts.set(membership.layer_id, (counts.get(membership.layer_id) ?? 0) + 1);
      }
    }
  }
  return counts;
}
