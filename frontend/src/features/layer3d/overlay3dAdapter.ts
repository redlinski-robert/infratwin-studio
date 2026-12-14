/**
 * Experimental 3D Exploded Layer View - Analytical Overlay Adapter.
 *
 * Bridges all existing InfraTwin analytical overlays into 3D without duplicating
 * analytical engines, triggering simulations, or fabricating missing data.
 */
import type {
  AnalysisReport,
  AttackSimulationResult,
  BuiltinOverlayDef,
  BuiltinOverlaysRegistryResponse,
  ColorblindPalette,
  ComponentNode,
  ComponentTypeDef,
  FailureSimulationResult,
  ImpactResult,
  ModelVulnerabilityMatchResponse,
  NodeOverlayEvaluation,
  OverlayEvaluationResult,
  OverlaySeverity,
  RelationshipEdge,
  ThreatAssessmentDetail,
} from '../../types/infratwin';
import { evaluateBuiltinOverlay } from '../../utils/overlayEngine';
import { mapOverlayEvaluationForPalette, PALETTE_SEVERITY_TOKENS } from '../../utils/themeTokens';

const DEFAULT_SEV = PALETTE_SEVERITY_TOKENS.default;

export const DATA_GROWTH_OVERLAY_KEY = 'analysis_data_growth';

export interface Overlay3DCatalogItem {
  key: string;
  labelPl: string;
  labelEn: string;
  categoryLabelPl: string;
  categoryLabelEn: string;
  available: boolean;
  unavailableReasonPl?: string;
  unavailableReasonEn?: string;
}

export interface Overlay3DDataContext {
  components: ComponentNode[];
  allComponents?: ComponentNode[];
  relationships: RelationshipEdge[];
  typeMap: Map<string, ComponentTypeDef>;
  registry?: BuiltinOverlaysRegistryResponse | null;
  analysisReport?: AnalysisReport | null;
  vulnMatch?: ModelVulnerabilityMatchResponse | null;
  securityAssessment?: ThreatAssessmentDetail | null;
  attackResult?: AttackSimulationResult | null;
  selectedAttackPathId?: string | null;
  failureResult?: FailureSimulationResult | null;
  activeImpact?: ImpactResult | null;
  providerUtil?: Map<string, { cpu?: number | null; ram?: number | null }>;
  hasLatestSim?: boolean;
  reducedMotion?: boolean;
  palette?: ColorblindPalette;
}

export const DATA_GROWTH_OVERLAY_DEF: BuiltinOverlayDef = {
  key: DATA_GROWTH_OVERLAY_KEY,
  name: 'Data Growth (12M Storage Forecast)',
  name_pl: 'Wzrost danych (prognoza 12M)',
  description: 'Read-only projection of 12-month storage growth and runway from the cached Model Analysis report.',
  category: 'performance',
  source_kind: 'analysis_metric',
  icon: 'hard-drive',
  color: DEFAULT_SEV.low.color,
  order: 215,
  version: 1,
  is_builtin: true,
  readonly: true,
  availability_status: 'requires_analysis',
  required_data_sources: ['analysis_report'],
  planned_requirement: null,
  compatible_models: ['capacity_analyzer'],
  channels: ['border', 'badge', 'background'],
  unit: 'GB/m',
  unknown_handling: {
    label: 'Brak prognozy (Unknown)',
    color: DEFAULT_SEV.unknown.color,
    description: 'Uruchom Analizę modelu, aby uzyskać prognozę wzrostu danych 12M.',
  },
  legend: [
    { key: 'crit', label: 'Deficyt pojemności ≤ 6 mies.', color: DEFAULT_SEV.critical.color, icon_tag: 'FULL' },
    { key: 'warn', label: 'Deficyt ≤ 12 mies. / wysoki wzrost', color: DEFAULT_SEV.medium.color, icon_tag: 'GROW' },
    { key: 'ok', label: 'Bezpieczny zapas pojemności > 12 mies.', color: DEFAULT_SEV.ok.color, icon_tag: 'OK' },
    { key: 'unknown', label: 'Brak danych wzrostu', color: DEFAULT_SEV.unknown.color, icon_tag: 'UNK' },
  ],
};

/**
 * Pure read-only evaluator for Data Growth using ONLY real `analysisReport.storage_growth_12m`.
 * Never generates synthetic projections when analysisReport is missing.
 */
export function evaluateDataGrowthOverlay3D(ctx: Overlay3DDataContext): OverlayEvaluationResult {
  const nodes = new Map<string, NodeOverlayEvaluation>();
  const edges = new Map();
  let unknownCount = 0;
  const growthItems = Array.isArray(ctx.analysisReport?.storage_growth_12m)
    ? ctx.analysisReport!.storage_growth_12m
    : [];

  if (growthItems.length === 0) {
    for (const comp of ctx.components) {
      unknownCount += 1;
      nodes.set(comp.id, {
        severity: 'unknown',
        borderColor: DEFAULT_SEV.unknown.color,
        bgTint: DEFAULT_SEV.unknown.bg,
        badgeIconTag: 'UNK',
        badgeText: 'Brak analizy',
        dataOrigin: 'unknown',
        tooltip: `${comp.name}: brak wynikow analizy wzrostu danych (storage_growth_12m).`,
        isUnknown: true,
      });
    }
    return {
      overlay: DATA_GROWTH_OVERLAY_DEF,
      status: 'missing_data',
      statusMessage: 'Brak wyników prognozy wzrostu danych. Uruchom Analizę modelu.',
      summaryMetrics: [{ label: 'Status', value: 'Niedostępne', tone: 'muted' }],
      nodes,
      edges,
      unknownCount,
    };
  }

  const byId = new Map(growthItems.map((item) => [item.id, item]));
  let criticalCount = 0;
  let warnCount = 0;

  for (const comp of ctx.components) {
    const item = byId.get(comp.id);
    if (!item) {
      unknownCount += 1;
      nodes.set(comp.id, {
        severity: 'unknown',
        borderColor: DEFAULT_SEV.unknown.color,
        bgTint: DEFAULT_SEV.unknown.bg,
        badgeIconTag: 'UNK',
        badgeText: 'Nie dotyczy',
        dataOrigin: 'unknown',
        tooltip: `${comp.name}: komponent bez metryk storage_growth_12m.`,
        isUnknown: true,
      });
      continue;
    }

    const monthsLeft = item.months_until_full;
    const hasMonths = typeof monthsLeft === 'number' && Number.isFinite(monthsLeft);
    const hasLimit = typeof item.storage_gb === 'number' && Number.isFinite(item.storage_gb);
    const currentGb = typeof item.current_gb === 'number' && Number.isFinite(item.current_gb) ? item.current_gb : 0;
    const monthlyGrowth =
      typeof item.monthly_growth_gb === 'number' && Number.isFinite(item.monthly_growth_gb)
        ? item.monthly_growth_gb
        : 0;
    const deficit = typeof item.deficit_12m_gb === 'number' && Number.isFinite(item.deficit_12m_gb)
      ? item.deficit_12m_gb
      : 0;
    const alreadyFull = hasLimit && currentGb >= item.storage_gb!;

    let sev: OverlaySeverity = 'ok';
    let borderColor = DEFAULT_SEV.ok.color;
    let bgTint = DEFAULT_SEV.ok.bg;
    let tag = 'OK';
    if (alreadyFull || (hasMonths && monthsLeft <= 6)) {
      sev = 'crit';
      borderColor = DEFAULT_SEV.critical.color;
      bgTint = DEFAULT_SEV.critical.bg;
      tag = 'FULL';
      criticalCount += 1;
    } else if ((hasMonths && monthsLeft <= 12) || deficit > 0 || monthlyGrowth >= 50) {
      sev = 'warn';
      borderColor = DEFAULT_SEV.medium.color;
      bgTint = DEFAULT_SEV.medium.bg;
      tag = 'GROW';
      warnCount += 1;
    }
    const badgeText = `+${Math.round(monthlyGrowth)} GB/m`;
    const runwayText = alreadyFull
      ? 'limit pojemności przekroczony'
      : hasMonths
        ? `zapełnienie za ${monthsLeft.toFixed(1)} mies.`
        : 'brak limitu';
    nodes.set(comp.id, {
      severity: sev,
      borderColor,
      bgTint,
      badgeIconTag: tag,
      badgeText,
      dataOrigin: 'calculated',
      tooltip: `${comp.name}: ${currentGb} GB -> ${item.projected_12m_gb} GB/12M (+${monthlyGrowth} GB/m, ${runwayText}).`,
      isUnknown: false,
    });
  }

  return {
    overlay: DATA_GROWTH_OVERLAY_DEF,
    status: 'active',
    statusMessage: 'Prognoza 12-miesięcznego wzrostu danych z istniejącego raportu Analizy modelu.',
    summaryMetrics: [
      { label: 'Krytyczne', value: String(criticalCount), tone: criticalCount > 0 ? 'crit' : 'ok' },
      { label: 'Ostrzeżenia', value: String(warnCount), tone: warnCount > 0 ? 'warn' : 'ok' },
      { label: 'Brak danych', value: String(unknownCount), tone: 'muted' },
    ],
    nodes,
    edges,
    unknownCount,
  };
}

/**
 * Evaluates any active overlay (delegating directly to existing `evaluateBuiltinOverlay`
 * or read-only `evaluateDataGrowthOverlay3D`) and remaps to active WCAG palette.
 */
export function resolveOverlay3DEvaluation(
  overlayKey: string | null,
  existingEval: OverlayEvaluationResult | null,
  ctx: Overlay3DDataContext
): OverlayEvaluationResult | null {
  if (!overlayKey) return null;
  if (overlayKey === DATA_GROWTH_OVERLAY_KEY) {
    const raw = evaluateDataGrowthOverlay3D(ctx);
    return mapOverlayEvaluationForPalette(raw, ctx.palette ?? 'default');
  }
  if (existingEval && existingEval.overlay.key === overlayKey) {
    return existingEval;
  }
  const evaluated = evaluateBuiltinOverlay(overlayKey, {
    components: ctx.components,
    allComponents: ctx.allComponents,
    relationships: ctx.relationships,
    typeMap: ctx.typeMap,
    registry: ctx.registry,
    analysisReport: ctx.analysisReport,
    vulnMatch: ctx.vulnMatch,
    securityAssessment: ctx.securityAssessment,
    attackResult: ctx.attackResult,
    selectedAttackPathId: ctx.selectedAttackPathId,
    failureResult: ctx.failureResult,
    activeImpact: ctx.activeImpact,
    providerUtil: ctx.providerUtil,
    reducedMotion: ctx.reducedMotion,
  });
  return evaluated ? mapOverlayEvaluationForPalette(evaluated, ctx.palette ?? 'default') : null;
}

/**
 * Builds the curated list of analytical overlays exposed in the 3D control panel,
 * accurately reporting availability based on real cached analysis/simulation state.
 */
export function buildOverlay3DCatalog(ctx: Overlay3DDataContext): Overlay3DCatalogItem[] {
  const hasDataGrowth = Boolean(
    Array.isArray(ctx.analysisReport?.storage_growth_12m) && ctx.analysisReport!.storage_growth_12m.length > 0
  );
  const hasVuln = Boolean(ctx.vulnMatch);
  const hasSecurityAssessment = Boolean(ctx.securityAssessment);
  const hasBlastSource = Boolean(
    ctx.attackResult || ctx.failureResult || ctx.activeImpact || ctx.hasLatestSim
  );
  const hasAnalysisCapacity = Boolean(
    Array.isArray(ctx.analysisReport?.providers) &&
      ctx.analysisReport!.providers.some((p) =>
        Object.values(p.utilization_pct ?? {}).some(
          (v) => typeof v === 'number' && Number.isFinite(v)
        )
      )
  );
  let hasLiveProviderUtil = false;
  if (!hasAnalysisCapacity && ctx.providerUtil) {
    for (const entry of ctx.providerUtil.values()) {
      if (
        (typeof entry.cpu === 'number' && Number.isFinite(entry.cpu)) ||
        (typeof entry.ram === 'number' && Number.isFinite(entry.ram))
      ) {
        hasLiveProviderUtil = true;
        break;
      }
    }
  }
  const hasCapacityMetrics = hasAnalysisCapacity || hasLiveProviderUtil;

  return [
    {
      key: 'avail_service',
      labelPl: 'Dostępność (Availability)',
      labelEn: 'Availability',
      categoryLabelPl: 'Odporność',
      categoryLabelEn: 'Resilience',
      available: true,
    },
    {
      key: 'sim_attack_paths',
      labelPl: 'Ścieżki ataku (Attack Paths)',
      labelEn: 'Attack Paths',
      categoryLabelPl: 'Symulacje',
      categoryLabelEn: 'Simulation',
      available: Boolean(ctx.attackResult),
      unavailableReasonPl: 'Uruchom symulację ataku, aby wyświetlić ścieżki w 3D',
      unavailableReasonEn: 'Run an attack simulation to view paths in 3D',
    },
    {
      key: 'sim_blast_radius',
      labelPl: 'Zasięg rażenia (Blast Radius)',
      labelEn: 'Blast Radius',
      categoryLabelPl: 'Symulacje',
      categoryLabelEn: 'Simulation',
      available: hasBlastSource,
      unavailableReasonPl: 'Uruchom symulację ataku, awarii lub analizę wpływu',
      unavailableReasonEn: 'Run an attack, failure, or impact analysis first',
    },
    {
      key: 'avail_redundancy_spof',
      labelPl: 'Pojedyncze punkty awarii (SPOF)',
      labelEn: 'SPOF & Redundancy',
      categoryLabelPl: 'Odporność',
      categoryLabelEn: 'Resilience',
      available: true,
    },
    {
      key: 'sec_trust_boundaries',
      labelPl: 'Bezpieczeństwo (Strefy zaufania)',
      labelEn: 'Security (Trust Zones)',
      categoryLabelPl: 'Bezpieczeństwo',
      categoryLabelEn: 'Security',
      available: true,
    },
    {
      key: 'sec_vulnerabilities',
      labelPl: 'Podatności (Vulnerabilities / CVE)',
      labelEn: 'Vulnerabilities (CVE)',
      categoryLabelPl: 'Bezpieczeństwo',
      categoryLabelEn: 'Security',
      available: hasVuln,
      unavailableReasonPl: 'Brak wyników dopasowania CVE',
      unavailableReasonEn: 'No CVE match results available',
    },
    {
      key: 'sec_threats',
      labelPl: 'Zagrożenia (Threats / STRIDE)',
      labelEn: 'Threats (STRIDE)',
      categoryLabelPl: 'Bezpieczeństwo',
      categoryLabelEn: 'Security',
      available: hasSecurityAssessment,
      unavailableReasonPl: 'Uruchom ocenę w Security Center',
      unavailableReasonEn: 'Run assessment in Security Center',
    },
    {
      key: 'sec_sensitive_data',
      labelPl: 'Ryzyko ekspozycji danych (Risk)',
      labelEn: 'Risk (Sensitive Data)',
      categoryLabelPl: 'Bezpieczeństwo',
      categoryLabelEn: 'Security',
      available: true,
    },
    {
      key: 'finops_cost',
      labelPl: 'Koszty (Cost / FinOps)',
      labelEn: 'Cost (FinOps)',
      categoryLabelPl: 'FinOps',
      categoryLabelEn: 'FinOps',
      available: true,
    },
    {
      key: 'perf_utilization',
      labelPl: 'Pojemność i utylizacja (Capacity)',
      labelEn: 'Capacity & Utilization',
      categoryLabelPl: 'Wydajność',
      categoryLabelEn: 'Performance',
      available: hasCapacityMetrics,
      unavailableReasonPl: 'Brak metryk pojemności (uruchom Analizę modelu)',
      unavailableReasonEn: 'No capacity metrics (run Model Analysis)',
    },
    {
      key: 'avail_recovery_rpo_rto',
      labelPl: 'Odzyskiwanie (Recovery RPO/RTO)',
      labelEn: 'Recovery (RPO/RTO)',
      categoryLabelPl: 'Odporność',
      categoryLabelEn: 'Resilience',
      available: true,
    },
    {
      key: DATA_GROWTH_OVERLAY_KEY,
      labelPl: 'Wzrost danych 12M (Data Growth)',
      labelEn: 'Data Growth (12M)',
      categoryLabelPl: 'Wydajność',
      categoryLabelEn: 'Performance',
      available: hasDataGrowth,
      unavailableReasonPl: 'Uruchom Analizę modelu dla prognozy 12M',
      unavailableReasonEn: 'Run Model Analysis for 12M storage forecast',
    },
  ];
}
