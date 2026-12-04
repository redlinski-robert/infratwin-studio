/**
 * INFRA-329 (WS-01..05): Client-side fallback catalog of all 10 Role-Based Workspaces
 * and deterministic 6-step default workspace resolver (exact semantic mirror of backend/app/domain/workspaces.py).
 */
import type {
  BuiltinWorkspaceDef,
  BuiltinWorkspacesRegistryResponse,
  ResolvedWorkspaceInfo,
} from '../types/infratwin';

export const RBAC_SEPARATION_NOTE =
  'Przestrzen robocza (Workspace) i rola zawodowa (Professional Role) sa wylacznie warstwa ergonomii UI. ' +
  'Rzeczywiste uprawnienia dostepu i zapisu sa zawsze egzekwowane przez backendowy system RBAC (Access Role).';

export const PROFESSIONAL_ROLE_TO_WORKSPACE: Record<string, string> = {
  general_user: 'general',
  system_administrator: 'infrastructure',
  devops_engineer: 'engineering',
  security_engineer: 'security',
  site_reliability_engineer: 'reliability',
  performance_engineer: 'performance',
  infrastructure_architect: 'architecture',
  finops_specialist: 'economics',
  simulation_analyst: 'model_studio',
  it_manager: 'overview',
};

export const BUILTIN_WORKSPACES_FALLBACK: BuiltinWorkspaceDef[] = [
  {
    key: 'general',
    name: 'General',
    name_pl: 'Ogólny',
    professional_role: 'General User',
    professional_role_pl: 'Użytkownik ogólny',
    description: 'Balanced workspace for exploring models, topology, inventory, and quick analysis.',
    description_pl: 'Zrównoważona przestrzeń robocza do projektowania topologii, inwentarza i szybkich analiz.',
    icon: 'layout-grid',
    color: '#38bdf8',
    order: 1,
    version: 1,
    default_preset_key: 'infrastructure_overview',
    default_overlay_key: null,
    default_tab: 'editor',
    primary_tabs: ['editor', 'inventory', 'security_center', 'events'],
    default_panels: { explorer: false, catalog: true, properties: true, layers: false, overlays: false, analysis_drawer: false },
    quick_actions: ['run_analysis', 'open_templates', 'open_diff'],
    kpi_metrics: ['component_count', 'spof_count', 'monthly_tco'],
    reports: ['architecture_summary'],
    population_impact_section: false,
  },
  {
    key: 'infrastructure',
    name: 'Infrastructure',
    name_pl: 'Infrastruktura',
    professional_role: 'System Administrator',
    professional_role_pl: 'Administrator systemów',
    description: 'Host topology, resource utilization, inventory discovery, manuals, and event logs.',
    description_pl: 'Topologia hostów, utylizacja zasobów, inwentarz, discovery, manuale i dzienniki zdarzeń.',
    icon: 'server',
    color: '#0ea5e9',
    order: 2,
    version: 1,
    default_preset_key: 'infrastructure_overview',
    default_overlay_key: 'perf_utilization',
    default_tab: 'editor',
    primary_tabs: ['editor', 'inventory', 'failure', 'events', 'manuals'],
    default_panels: { explorer: true, catalog: true, properties: true, layers: true, overlays: false, analysis_drawer: true },
    quick_actions: ['run_analysis', 'open_graph_explorer', 'open_iac'],
    kpi_metrics: ['cpu_utilization', 'ram_utilization', 'disk_runway', 'spof_count'],
    reports: ['capacity_and_inventory'],
    population_impact_section: false,
  },
  {
    key: 'engineering',
    name: 'Engineering',
    name_pl: 'Inżynieria DevOps',
    professional_role: 'DevOps Engineer',
    professional_role_pl: 'Inżynier DevOps',
    description: 'Containers, services, IaC import/export, diffing variants, and failure resilience.',
    description_pl: 'Kontenery, usługi, import/eksport IaC, porównywanie wariantów i odporność na awarie.',
    icon: 'container',
    color: '#8b5cf6',
    order: 3,
    version: 1,
    default_preset_key: 'devops_engineering',
    default_overlay_key: 'perf_utilization',
    default_tab: 'editor',
    primary_tabs: ['editor', 'inventory', 'failure', 'events', 'misconfigurations'],
    default_panels: { explorer: true, catalog: true, properties: true, layers: true, overlays: false, analysis_drawer: true },
    quick_actions: ['open_iac', 'open_diff', 'run_analysis'],
    kpi_metrics: ['service_count', 'misconfig_count', 'spof_count'],
    reports: ['deployment_diff'],
    population_impact_section: false,
  },
  {
    key: 'security',
    name: 'Security',
    name_pl: 'Bezpieczeństwo',
    professional_role: 'Security Engineer',
    professional_role_pl: 'Inżynier bezpieczeństwa',
    description: 'Threat modeling, CVEs, misconfigurations, attack path simulation, and data/population exposure.',
    description_pl: 'Modelowanie zagrożeń, podatności CVE, błędy konfiguracji, symulacje ataków i wpływ na dane/populację.',
    icon: 'shield-alert',
    color: '#ef4444',
    order: 4,
    version: 1,
    default_preset_key: 'security_engineering',
    default_overlay_key: 'sec_vulnerabilities',
    default_tab: 'editor',
    primary_tabs: ['editor', 'security_center', 'attack', 'vulnerabilities', 'misconfigurations', 'events'],
    default_panels: { explorer: true, catalog: false, properties: true, layers: false, overlays: true, analysis_drawer: true },
    quick_actions: ['open_security_center', 'open_attack_sim', 'open_access_modal'],
    kpi_metrics: ['cve_count', 'misconfig_count', 'exposed_entry_count'],
    reports: ['security_assessment', 'attack_simulation'],
    population_impact_section: true,
  },
  {
    key: 'reliability',
    name: 'Reliability',
    name_pl: 'Niezawodność (SRE)',
    professional_role: 'Site Reliability Engineer',
    professional_role_pl: 'Inżynier SRE',
    description: 'Failure propagation, SPOF detection, redundancy, backup/DR, and service continuity impact.',
    description_pl: 'Propagacja awarii, wykrywanie SPOF, redundancja, backup/DR oraz wpływ na ciągłość usług.',
    icon: 'activity',
    color: '#f59e0b',
    order: 5,
    version: 1,
    default_preset_key: 'disaster_recovery',
    default_overlay_key: 'avail_redundancy_spof',
    default_tab: 'editor',
    primary_tabs: ['editor', 'failure', 'events', 'inventory'],
    default_panels: { explorer: true, catalog: false, properties: true, layers: false, overlays: true, analysis_drawer: true },
    quick_actions: ['open_failure_sim', 'run_analysis', 'open_graph_explorer'],
    kpi_metrics: ['spof_count', 'missing_backup_count', 'recovery_readiness'],
    reports: ['resilience_and_dr'],
    population_impact_section: true,
  },
  {
    key: 'performance',
    name: 'Performance',
    name_pl: 'Wydajność',
    professional_role: 'Performance Engineer',
    professional_role_pl: 'Inżynier wydajności',
    description: 'Utilization overlays, bottleneck capacity forecasting, and runtime profiling diagnostics.',
    description_pl: 'Nakładki utylizacji, prognozy pojemności wąskich gardeł i diagnostyka wydajności.',
    icon: 'gauge',
    color: '#10b981',
    order: 6,
    version: 1,
    default_preset_key: 'devops_engineering',
    default_overlay_key: 'perf_utilization',
    default_tab: 'editor',
    primary_tabs: ['editor', 'inventory', 'failure', 'events'],
    default_panels: { explorer: false, catalog: true, properties: true, layers: false, overlays: true, analysis_drawer: true },
    quick_actions: ['run_analysis', 'open_graph_explorer', 'open_settings'],
    kpi_metrics: ['cpu_utilization', 'ram_utilization', 'disk_runway'],
    reports: ['capacity_forecast'],
    population_impact_section: false,
  },
  {
    key: 'architecture',
    name: 'Architecture',
    name_pl: 'Architektura',
    professional_role: 'Infrastructure Architect',
    professional_role_pl: 'Architekt infrastruktury',
    description: 'Multi-perspective project explorer, dependency structure, layered views, and architectural diff.',
    description_pl: 'Wieloperspektywowy eksplorator projektu, zależności warstwowe, widoki i porównania architektoniczne.',
    icon: 'network',
    color: '#6366f1',
    order: 7,
    version: 1,
    default_preset_key: 'infrastructure_overview',
    default_overlay_key: 'arch_dataflow_ownership',
    default_tab: 'editor',
    primary_tabs: ['editor', 'inventory', 'security_center', 'manuals'],
    default_panels: { explorer: true, catalog: true, properties: true, layers: true, overlays: false, analysis_drawer: false },
    quick_actions: ['open_templates', 'open_diff', 'open_graph_explorer'],
    kpi_metrics: ['component_count', 'layer_coverage', 'monthly_tco'],
    reports: ['architecture_review'],
    population_impact_section: true,
  },
  {
    key: 'economics',
    name: 'Economics',
    name_pl: 'Ekonomia i FinOps',
    professional_role: 'FinOps Specialist',
    professional_role_pl: 'Specjalista FinOps',
    description: 'TCO breakdown, CAPEX/OPEX cost overlays, variant cost comparison, and business impact.',
    description_pl: 'Struktura TCO, nakładki kosztowe CAPEX/OPEX, porównanie wariantów i wpływ ekonomiczny.',
    icon: 'coins',
    color: '#eab308',
    order: 8,
    version: 1,
    default_preset_key: 'finops_cost',
    default_overlay_key: 'finops_cost',
    default_tab: 'editor',
    primary_tabs: ['editor', 'inventory', 'security_center'],
    default_panels: { explorer: false, catalog: false, properties: true, layers: false, overlays: true, analysis_drawer: true },
    quick_actions: ['run_analysis', 'open_diff', 'open_settings'],
    kpi_metrics: ['monthly_tco', 'annual_tco', 'top_cost_driver'],
    reports: ['finops_cost_report'],
    population_impact_section: true,
  },
  {
    key: 'model_studio',
    name: 'Model Studio',
    name_pl: 'Studio Modeli',
    professional_role: 'Simulation Analyst',
    professional_role_pl: 'Analityk symulacji',
    description: 'Advanced simulation workflows, causal trace analysis, validation rules, and component blueprints.',
    description_pl: 'Zaawansowane symulacje, analiza śladu przyczynowego, walidacja reguł i definicje komponentów.',
    icon: 'cpu',
    color: '#ec4899',
    order: 9,
    version: 1,
    default_preset_key: 'infrastructure_overview',
    default_overlay_key: 'sim_attack_paths',
    default_tab: 'editor',
    primary_tabs: ['editor', 'attack', 'failure', 'security_center', 'manuals'],
    default_panels: { explorer: true, catalog: true, properties: true, layers: true, overlays: true, analysis_drawer: true },
    quick_actions: ['open_attack_sim', 'open_failure_sim', 'run_analysis'],
    kpi_metrics: ['validation_warnings', 'simulation_freshness', 'component_count'],
    reports: ['simulation_validation'],
    population_impact_section: true,
  },
  {
    key: 'overview',
    name: 'Overview',
    name_pl: 'Przegląd zarządczy',
    professional_role: 'IT Manager',
    professional_role_pl: 'Menedżer IT',
    description: 'Executive summary of architecture health, security posture, cost, and business/population impact.',
    description_pl: 'Podsumowanie zarządcze kondycji architektury, bezpieczeństwa, kosztów i wpływu na biznes/użytkowników.',
    icon: 'briefcase',
    color: '#14b8a6',
    order: 10,
    version: 1,
    default_preset_key: 'business_overview',
    default_overlay_key: 'finops_cost',
    default_tab: 'editor',
    primary_tabs: ['editor', 'security_center', 'inventory', 'events'],
    default_panels: { explorer: true, catalog: false, properties: true, layers: false, overlays: true, analysis_drawer: true },
    quick_actions: ['run_analysis', 'open_security_center', 'open_diff'],
    kpi_metrics: ['monthly_tco', 'cve_count', 'spof_count'],
    reports: ['executive_overview'],
    population_impact_section: true,
  },
];

export function getEffectiveBuiltinWorkspaces(
  registry: BuiltinWorkspacesRegistryResponse | null | undefined
): BuiltinWorkspaceDef[] {
  if (registry?.workspaces && registry.workspaces.length > 0) {
    return [...registry.workspaces].sort((a, b) => a.order - b.order);
  }
  return BUILTIN_WORKSPACES_FALLBACK;
}

export function findWorkspaceByKey(
  key: string,
  registry?: BuiltinWorkspacesRegistryResponse | null
): BuiltinWorkspaceDef {
  const all = getEffectiveBuiltinWorkspaces(registry);
  return all.find((w) => w.key === key) ?? all[0];
}

export function resolveDefaultWorkspaceClient(input: {
  projectId?: string | null;
  projectOverrides?: Record<string, string>;
  restoreLastWorkspace?: boolean;
  lastUsedWorkspaceKey?: string | null;
  globalWorkspaceKey?: string | null;
  preferredProfessionalRole?: string | null;
  orgDefaultWorkspaceKey?: string | null;
  registry?: BuiltinWorkspacesRegistryResponse | null;
}): ResolvedWorkspaceInfo {
  const all = getEffectiveBuiltinWorkspaces(input.registry);
  const byKey = new Map(all.map((w) => [w.key, w]));

  const make = (
    workspace_key: string,
    resolved_by_step: ResolvedWorkspaceInfo['resolved_by_step'],
    resolved_by_reason: ResolvedWorkspaceInfo['resolved_by_reason']
  ): ResolvedWorkspaceInfo => ({
    workspace_key,
    resolved_by_step,
    resolved_by_reason,
    workspace: byKey.get(workspace_key) ?? null,
    rbac_separation_note: RBAC_SEPARATION_NOTE,
  });

  if (input.projectId && input.projectOverrides?.[input.projectId]) {
    const k = input.projectOverrides[input.projectId];
    if (byKey.has(k)) return make(k, 1, 'project_explicit');
  }
  if (input.restoreLastWorkspace && input.lastUsedWorkspaceKey && byKey.has(input.lastUsedWorkspaceKey)) {
    return make(input.lastUsedWorkspaceKey, 2, 'last_used');
  }
  if (input.globalWorkspaceKey && byKey.has(input.globalWorkspaceKey)) {
    return make(input.globalWorkspaceKey, 3, 'user_global');
  }
  if (input.preferredProfessionalRole) {
    const norm = input.preferredProfessionalRole.trim().toLowerCase().replace(/[\s-]+/g, '_');
    const mapped = PROFESSIONAL_ROLE_TO_WORKSPACE[norm] ?? (byKey.has(norm) ? norm : undefined);
    if (mapped && byKey.has(mapped)) return make(mapped, 4, 'professional_role');
  }
  if (input.orgDefaultWorkspaceKey && byKey.has(input.orgDefaultWorkspaceKey)) {
    return make(input.orgDefaultWorkspaceKey, 5, 'org_default');
  }
  return make('general', 6, 'general_fallback');
}
