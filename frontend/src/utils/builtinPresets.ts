/**
 * VIEW-MS-C2 (INFRA-175): Built-in 11 View Presets Registry Fallback & WeakMap Cache.
 *
 * Exact mirror of `backend/registry/views/builtin_presets.yaml` (verified by automated YAML <-> TS parity test).
 */
import type { BuiltinPresetDef, BuiltinPresetsRegistryResponse } from '../types/infratwin';

export const CORE_PRESET_KEYS = [
  'infrastructure_overview',
  'network_architecture',
  'devops_engineering',
  'security_engineering',
  'failure_analysis',
  'finops',
] as const;

const CORE_PRESET_ORDER = new Map<string, number>(
  CORE_PRESET_KEYS.map((key, idx) => [key, idx])
);

const CURATED_PRESET_OVERLAY_OVERRIDE: Partial<Record<string, string | null>> = {
  network_architecture: 'sec_trust_boundaries',
};

function normalizePresetForUi(preset: BuiltinPresetDef): BuiltinPresetDef {
  const edgeMode = preset.edge_mode === 'none' ? 'none' : 'all';
  const overrideOverlay = CURATED_PRESET_OVERLAY_OVERRIDE[preset.key];
  return {
    ...preset,
    edge_mode: edgeMode,
    active_overlay_key: overrideOverlay !== undefined ? overrideOverlay : preset.active_overlay_key,
  };
}

export const BUILTIN_PRESETS_FALLBACK: BuiltinPresetDef[] = [
  {
    key: 'infrastructure_overview',
    name: 'Infrastructure Overview',
    name_pl: 'Przeglad infrastruktury',
    description:
      'Pelny widok wszystkich kluczowych warstw infrastruktury i aplikacji bez aktywnej nakladki analitycznej.',
    role: 'Architect / Admin',
    perspective: 'architecture',
    view_mode: 'live',
    icon: 'layout-grid',
    color: '#38bdf8',
    order: 1,
    version: 1,
    is_builtin: true,
    readonly: true,
    edge_mode: 'all',
    layout_preference: 'manual',
    show_legend: false,
    active_overlay_key: null,
    layer_visibility: {
      physical_infrastructure: 'visible',
      network: 'visible',
      virtualization: 'visible',
      containers_orchestration: 'visible',
      applications_services: 'visible',
      data_storage: 'visible',
      security: 'visible',
      observability: 'ghost',
      backup_recovery: 'ghost',
      external_services: 'visible',
      business_services: 'visible',
    },
    master_filter: { only_warnings: false, only_with_cves: false },
  },
  {
    key: 'network_architecture',
    name: 'Network Architecture',
    name_pl: 'Architektura sieci',
    description:
      'Eksponuje urzadzenia sieciowe, zapory, bramy i uslugi zewnetrzne z przygaszonymi hostami i przeplywami danych.',
    role: 'Network Engineer',
    perspective: 'architecture',
    view_mode: 'live',
    icon: 'network',
    color: '#0ea5e9',
    order: 2,
    version: 1,
    is_builtin: true,
    readonly: true,
    edge_mode: 'all',
    layout_preference: 'layered',
    show_legend: true,
    active_overlay_key: 'sec_trust_boundaries',
    layer_visibility: {
      physical_infrastructure: 'ghost',
      network: 'visible',
      virtualization: 'hidden',
      containers_orchestration: 'hidden',
      applications_services: 'ghost',
      data_storage: 'ghost',
      security: 'visible',
      observability: 'hidden',
      backup_recovery: 'hidden',
      external_services: 'visible',
      business_services: 'hidden',
    },
    master_filter: { only_warnings: false, only_with_cves: false },
  },
  {
    key: 'devops_engineering',
    name: 'DevOps Engineering',
    name_pl: 'Inzynieria DevOps',
    description:
      'Widok kontenerow, orkiestracji, aplikacji, wirtualizacji i obserwowalnosci z nakladka utylizacji zasobow.',
    role: 'DevOps / SRE',
    perspective: 'environment',
    view_mode: 'live',
    icon: 'container',
    color: '#8b5cf6',
    order: 3,
    version: 1,
    is_builtin: true,
    readonly: true,
    edge_mode: 'all',
    layout_preference: 'group_by_host',
    show_legend: true,
    active_overlay_key: 'perf_utilization',
    layer_visibility: {
      physical_infrastructure: 'ghost',
      network: 'ghost',
      virtualization: 'visible',
      containers_orchestration: 'visible',
      applications_services: 'visible',
      data_storage: 'ghost',
      security: 'hidden',
      observability: 'visible',
      backup_recovery: 'hidden',
      external_services: 'ghost',
      business_services: 'hidden',
    },
    master_filter: { only_warnings: false, only_with_cves: false },
  },
  {
    key: 'security_engineering',
    name: 'Security Engineering',
    name_pl: 'Inzynieria bezpieczenstwa',
    description: 'Widok bezpieczenstwa, sieci i uslug brzegowych z nakladka podatnosci CVE i ekspozycji.',
    role: 'Security Engineer',
    perspective: 'security',
    view_mode: 'live',
    icon: 'shield-alert',
    color: '#ef4444',
    order: 4,
    version: 1,
    is_builtin: true,
    readonly: true,
    edge_mode: 'all',
    layout_preference: 'layered',
    show_legend: true,
    active_overlay_key: 'sec_vulnerabilities',
    layer_visibility: {
      physical_infrastructure: 'hidden',
      network: 'visible',
      virtualization: 'ghost',
      containers_orchestration: 'ghost',
      applications_services: 'visible',
      data_storage: 'visible',
      security: 'visible',
      observability: 'ghost',
      backup_recovery: 'hidden',
      external_services: 'visible',
      business_services: 'hidden',
    },
    master_filter: { only_warnings: false, only_with_cves: false },
  },
  {
    key: 'threat_modeling',
    name: 'Threat Modeling',
    name_pl: 'Modelowanie zagrozen (STRIDE)',
    description:
      'Widok granic zaufania, przeplywow miedzy strefami i zasobow wrazliwych na bazie Security Center.',
    role: 'Security Architect',
    perspective: 'security',
    view_mode: 'live',
    icon: 'shield-check',
    color: '#dc2626',
    order: 5,
    version: 1,
    is_builtin: true,
    readonly: true,
    edge_mode: 'cross_layer',
    layout_preference: 'layered',
    show_legend: true,
    active_overlay_key: 'sec_trust_boundaries',
    layer_visibility: {
      physical_infrastructure: 'hidden',
      network: 'visible',
      virtualization: 'hidden',
      containers_orchestration: 'ghost',
      applications_services: 'visible',
      data_storage: 'visible',
      security: 'visible',
      observability: 'hidden',
      backup_recovery: 'hidden',
      external_services: 'visible',
      business_services: 'ghost',
    },
    master_filter: { only_warnings: false, only_with_cves: false },
  },
  {
    key: 'attack_simulation',
    name: 'Attack Simulation',
    name_pl: 'Symulacja atakow',
    description: 'Widok sciezek ataku, punktow wejscia, ruchu bocznego i zablokowanych przejsc na glownym grafie.',
    role: 'Red / Blue Team',
    perspective: 'security',
    view_mode: 'simulation',
    icon: 'swords',
    color: '#b91c1c',
    order: 6,
    version: 1,
    is_builtin: true,
    readonly: true,
    edge_mode: 'all',
    layout_preference: 'manual',
    show_legend: true,
    active_overlay_key: 'sim_attack_paths',
    layer_visibility: {
      physical_infrastructure: 'ghost',
      network: 'visible',
      virtualization: 'ghost',
      containers_orchestration: 'visible',
      applications_services: 'visible',
      data_storage: 'visible',
      security: 'visible',
      observability: 'ghost',
      backup_recovery: 'hidden',
      external_services: 'visible',
      business_services: 'ghost',
    },
    master_filter: { only_warnings: false, only_with_cves: false },
  },
  {
    key: 'failure_analysis',
    name: 'Failure Analysis',
    name_pl: 'Analiza awarii i propagacji',
    description:
      'Widok kaskadowej propagacji awarii od infrastruktury fizycznej przez hosty i dane po uslugi biznesowe.',
    role: 'SRE / Operations',
    perspective: 'architecture',
    view_mode: 'simulation',
    icon: 'zap',
    color: '#f97316',
    order: 7,
    version: 1,
    is_builtin: true,
    readonly: true,
    edge_mode: 'all',
    layout_preference: 'group_by_host',
    show_legend: true,
    active_overlay_key: 'sim_failure_propagation',
    layer_visibility: {
      physical_infrastructure: 'visible',
      network: 'ghost',
      virtualization: 'visible',
      containers_orchestration: 'visible',
      applications_services: 'visible',
      data_storage: 'visible',
      security: 'hidden',
      observability: 'ghost',
      backup_recovery: 'visible',
      external_services: 'ghost',
      business_services: 'visible',
    },
    master_filter: { only_warnings: false, only_with_cves: false },
  },
  {
    key: 'disaster_recovery',
    name: 'Disaster Recovery',
    name_pl: 'Disaster Recovery (RPO/RTO)',
    description:
      'Widok gotowosci odtwarzania, kopii zapasowych, replikacji baz danych i kluczowych procesow biznesowych.',
    role: 'DR / Continuity Lead',
    perspective: 'architecture',
    view_mode: 'live',
    icon: 'hard-drive',
    color: '#14b8a6',
    order: 8,
    version: 1,
    is_builtin: true,
    readonly: true,
    edge_mode: 'cross_layer',
    layout_preference: 'layered',
    show_legend: true,
    active_overlay_key: 'avail_recovery_rpo_rto',
    layer_visibility: {
      physical_infrastructure: 'visible',
      network: 'hidden',
      virtualization: 'visible',
      containers_orchestration: 'ghost',
      applications_services: 'ghost',
      data_storage: 'visible',
      security: 'hidden',
      observability: 'hidden',
      backup_recovery: 'visible',
      external_services: 'ghost',
      business_services: 'visible',
    },
    master_filter: { only_warnings: false, only_with_cves: false },
  },
  {
    key: 'performance_analysis',
    name: 'Performance Analysis',
    name_pl: 'Analiza wydajnosci i zasobow',
    description:
      'Widok utylizacji CPU/RAM/Storage providerow, warstw uruchomieniowych i metryk obserwowalnosci.',
    role: 'Performance / SRE',
    perspective: 'architecture',
    view_mode: 'live',
    icon: 'activity',
    color: '#f59e0b',
    order: 9,
    version: 1,
    is_builtin: true,
    readonly: true,
    edge_mode: 'all',
    layout_preference: 'group_by_host',
    show_legend: true,
    active_overlay_key: 'perf_utilization',
    layer_visibility: {
      physical_infrastructure: 'visible',
      network: 'visible',
      virtualization: 'visible',
      containers_orchestration: 'visible',
      applications_services: 'visible',
      data_storage: 'visible',
      security: 'hidden',
      observability: 'visible',
      backup_recovery: 'hidden',
      external_services: 'hidden',
      business_services: 'hidden',
    },
    master_filter: { only_warnings: false, only_with_cves: false },
  },
  {
    key: 'finops',
    name: 'FinOps',
    name_pl: 'FinOps i koszty infrastruktury',
    description:
      'Widok kosztow miesiecznych z pojedynczym zliczaniem po component_uid i jawnym rozroznieniem 0 PLN od Unknown.',
    role: 'FinOps / Architect',
    perspective: 'business',
    view_mode: 'live',
    icon: 'wallet',
    color: '#10b981',
    order: 10,
    version: 1,
    is_builtin: true,
    readonly: true,
    edge_mode: 'none',
    layout_preference: 'layered',
    show_legend: true,
    active_overlay_key: 'finops_cost',
    layer_visibility: {
      physical_infrastructure: 'visible',
      network: 'ghost',
      virtualization: 'visible',
      containers_orchestration: 'visible',
      applications_services: 'visible',
      data_storage: 'visible',
      security: 'ghost',
      observability: 'ghost',
      backup_recovery: 'visible',
      external_services: 'visible',
      business_services: 'visible',
    },
    master_filter: { only_warnings: false, only_with_cves: false },
  },
  {
    key: 'business_architecture',
    name: 'Business Architecture',
    name_pl: 'Architektura biznesowa',
    description:
      'Widok procesow biznesowych, wspierajacych aplikacji i kluczowych danych oraz ich dostepnosci uslugowej.',
    role: 'Business / Executive',
    perspective: 'business',
    view_mode: 'live',
    icon: 'briefcase',
    color: '#ec4899',
    order: 11,
    version: 1,
    is_builtin: true,
    readonly: true,
    edge_mode: 'cross_layer',
    layout_preference: 'layered',
    show_legend: true,
    active_overlay_key: 'avail_service',
    layer_visibility: {
      physical_infrastructure: 'hidden',
      network: 'hidden',
      virtualization: 'hidden',
      containers_orchestration: 'hidden',
      applications_services: 'visible',
      data_storage: 'visible',
      security: 'ghost',
      observability: 'hidden',
      backup_recovery: 'hidden',
      external_services: 'ghost',
      business_services: 'visible',
    },
    master_filter: { only_warnings: false, only_with_cves: false },
  },
];

interface PresetIndex {
  ordered: BuiltinPresetDef[];
  byKey: Map<string, BuiltinPresetDef>;
}

function buildPresetIndex(list: BuiltinPresetDef[]): PresetIndex {
  const normalized = list.map(normalizePresetForUi);
  const byKey = new Map(normalized.map((p) => [p.key, p]));
  const curated = normalized
    .filter((p) => CORE_PRESET_ORDER.has(p.key))
    .sort((a, b) => (CORE_PRESET_ORDER.get(a.key) ?? 99) - (CORE_PRESET_ORDER.get(b.key) ?? 99));
  return {
    ordered: curated.length > 0 ? curated : [...normalized].sort((a, b) => a.order - b.order),
    byKey,
  };
}

const fallbackIndex: PresetIndex = buildPresetIndex(BUILTIN_PRESETS_FALLBACK);

const registryCache = new WeakMap<BuiltinPresetsRegistryResponse, PresetIndex>();

function getIndex(registry?: BuiltinPresetsRegistryResponse | null): PresetIndex {
  if (!registry || !registry.presets || registry.presets.length === 0) {
    return fallbackIndex;
  }
  const cached = registryCache.get(registry);
  if (cached) return cached;
  const idx = buildPresetIndex(registry.presets);
  registryCache.set(registry, idx);
  return idx;
}

export function getEffectiveBuiltinPresets(
  registry?: BuiltinPresetsRegistryResponse | null
): BuiltinPresetDef[] {
  return getIndex(registry).ordered;
}

export function getBuiltinPresetByKey(
  key: string | null | undefined,
  registry?: BuiltinPresetsRegistryResponse | null
): BuiltinPresetDef | null {
  if (!key) return null;
  return getIndex(registry).byKey.get(key) ?? null;
}
