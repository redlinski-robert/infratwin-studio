/**
 * Presentation adapters, methodology metadata builders, isolated scenario metrics/costs,
 * individual scenario playback graph projection, 3-scope heatmap engine, and
 * methodologically checked Scenario Comparison for InfraTwin Attack Simulation.
 *
 * Design invariant:
 * - Individual Attack Scenario adapters NEVER accept or read global `AttackSimulationResult`
 *   summary, financial_impact, cost_ledger, legal_penalties, data_breaches, or kill_chain.
 * - Missing or unevaluated metrics are NEVER substituted with `0` or global simulation values.
 * - Heuristic / modelled scores are NEVER presented as calibrated statistical probabilities.
 */
import type {
  AnimatedAttackFlowEdgeSpec,
  SimNodeOverlay,
} from '../components/SimulationGraphPreview';
import type {
  AppLocale,
  AttackPathAnalysisResult,
  AttackPathDataBreachDetail,
  AttackPathItem,
  AttackPathMetricValue,
  AttackPathRegulatoryRegimeDetail,
  AttackPathStepDetail,
  AttackSimulationResult,
  InfraModel,
  PathValidationStatus,
} from '../types/infratwin';
import { formatDurationHours, formatPln } from './format';

export type AttackResultScopeMode = 'global_propagation' | 'individual_scenario';

export type AttackResultScope =
  | {
      type: 'global_propagation';
      result: AttackSimulationResult;
    }
  | {
      type: 'individual_scenario';
      path: AttackPathItem;
      analysis: AttackPathAnalysisResult;
    };

export type MetricDisplayState =
  | 'available'
  | 'estimated'
  | 'conditional'
  | 'not_evaluated'
  | 'unavailable'
  | 'not_applicable'
  | 'error';

export type AttackHeatmapMode =
  | 'off'
  | 'global_propagation'
  | 'individual_scenario_impact'
  | 'ranked_scenarios_coverage';

export interface ScopedMetricDisplay {
  key: string;
  label: string;
  value: number | null;
  formattedValue: string | null;
  unit: string;
  state: MetricDisplayState;
  stateLabel: string;
  reason?: string;
  evaluationMethod?: string;
  isHeuristicOrModelled?: boolean;
  subtitle?: string;
}

export interface PathNodeClassification {
  pathNodeIds: string[];
  isTopologicalOnly: boolean;
  topologicalReachableNodeIds: string[];
  compromisedNodeIds: string[];
  conditionalNodeIds: string[];
  blockedNodeIds: string[];
  unreachedAfterBlockNodeIds: string[];
  firstBlockedStepIndex: number | null;
  consequenceNodeIds: string[];
  disruptedBusinessIds: string[];
  dataBreachNodeIds: string[];
  dosOnlyNodeIds: string[];
  protectedByResilienceIds: string[];
  /** Deduplicated union of compromised + conditional + DoS-only + downstream consequence nodes (never double-counted). */
  uniqueImpactedNodeIds: string[];
  /** Steps strictly annotated with whether they occur after an earlier blocking barrier. */
  annotatedSteps: Array<
    AttackPathStepDetail & {
      isAfterBlock: boolean;
      effectiveStatus: 'allowed' | 'conditional' | 'blocked' | 'unreached_after_block' | 'topological';
    }
  >;
}

export interface IndividualScenarioCostLine {
  key:
    | 'estimated_scenario_loss'
    | 'expected_financial_loss'
    | 'worst_case_scenario_loss'
    | 'downtime_cost'
    | 'recovery_cost'
    | 'data_breach_cost'
    | 'reputational_loss'
    | 'potential_regulatory_penalties';
  label: string;
  valuePln: number | null;
  maxValuePln?: number | null;
  state: MetricDisplayState;
  stateLabel: string;
  note: string;
}

export interface IndividualScenarioCostSummary {
  pathId: string;
  routeLabel: string;
  costModelKey: string | null;
  hasAnyEvaluatedEconomics: boolean;
  needsAdditionalEvaluation: boolean;
  estimatedScenarioLossPln: number | null;
  worstCaseScenarioLossPln: number | null;
  downtimeCostPln: number | null;
  recoveryCostPln: number | null;
  dataBreachCostPln: number | null;
  reputationalLossPln: number | null;
  potentialRegulatoryPenaltyPln: number | null;
  potentialRegulatoryPenaltyMaxPln: number | null;
  lines: IndividualScenarioCostLine[];
  affectedRegimes: string[];
  regulatoryRegimesDetail: AttackPathRegulatoryRegimeDetail[];
  dataBreachesDetail: AttackPathDataBreachDetail[];
  missingNotice: string | null;
}

export interface MethodologyPanelData {
  scopeType: AttackResultScopeMode;
  modeTitle: string;
  algorithmName: string;
  description: string;
  scopeDescription: string;
  simulationModeLabel: string;
  isHeuristicMode: boolean;
  methodologyVersion: string;
  inputParameters: Array<{ label: string; value: string }>;
  limitsAndTelemetry: Array<{ label: string; value: string }>;
  completenessStatus: {
    label: string;
    tone: 'ok' | 'warn' | 'info';
    detail: string;
  };
  assumptions: string[];
  interpretationPoints: string[];
  limitationsAndNonClaims: string[];
}

export interface HeatmapPresentation {
  mode: AttackHeatmapMode;
  title: string;
  description: string;
  disclaimer: string;
  compatibleWithCurrentScope: boolean;
  requiredScope: AttackResultScopeMode | null;
  weights: Map<string, number>;
  badgePrefix: string;
  scenarioDenominator?: number;
}

export interface IndividualGraphProjection {
  overlays: Record<string, SimNodeOverlay>;
  highlightEdgeIds: Set<string>;
  blockedEdgeIds: Set<string>;
  animatedFlows: AnimatedAttackFlowEdgeSpec[];
  attackerOriginActive: boolean;
  legend: Array<{ tone: SimNodeOverlay['tone']; label: string }>;
  activeStep: PathNodeClassification['annotatedSteps'][number] | null;
}

export interface ScenarioComparisonColumn {
  id: string;
  kind: 'global_propagation' | 'individual_scenario';
  label: string;
  sublabel: string;
  validationStatus?: PathValidationStatus;
}

export interface ScenarioComparisonCell {
  formattedValue: string;
  state: MetricDisplayState;
  stateLabel: string;
  note?: string;
}

export interface ScenarioComparisonRow {
  metricId: string;
  label: string;
  unit: string;
  methodologyNote?: string;
  cells: Record<string, ScenarioComparisonCell>;
}

export interface NonComparableMetricNote {
  metricId: string;
  label: string;
  reason: string;
}

export interface ScenarioComparisonMatrix {
  columns: ScenarioComparisonColumn[];
  comparableRows: ScenarioComparisonRow[];
  nonComparableMetrics: NonComparableMetricNote[];
  generalMethodologyCaveat: string;
}

const EXPECTED_EFL_REASON_PL =
  'Wymaga skalibrowanego probabilistycznego modelu częstości/prawdopodobieństwa (brak w trybie deterministycznym i heurystycznym).';
const EXPECTED_EFL_REASON_EN =
  'Requires a calibrated probabilistic frequency/probability model (unavailable in deterministic and heuristic modes).';

const CONSEQUENCE_CRITERIA_IDS = [
  'blast_radius',
  'availability_impact',
  'confidentiality_impact',
  'integrity_impact',
  'data_exposure',
  'business_impact',
  'recovery_time',
  'worst_case_financial_loss',
  'downtime_cost',
  'recovery_cost',
] as const;

export function formatMetricStateLabel(state: MetricDisplayState, locale: AppLocale): string {
  const pl: Record<MetricDisplayState, string> = {
    available: 'Dostępna',
    estimated: 'Oszacowana',
    conditional: 'Warunkowa',
    not_evaluated: 'Nieobliczona',
    unavailable: 'Niedostępna',
    not_applicable: 'Nie dotyczy',
    error: 'Błąd',
  };
  const en: Record<MetricDisplayState, string> = {
    available: 'Available',
    estimated: 'Estimated',
    conditional: 'Conditional',
    not_evaluated: 'Not evaluated',
    unavailable: 'Unavailable',
    not_applicable: 'Not applicable',
    error: 'Error',
  };
  return (locale === 'en' ? en : pl)[state];
}

export function formatMetricStateDescription(state: MetricDisplayState, locale: AppLocale): string {
  const pl: Record<MetricDisplayState, string> = {
    available:
      'Wartość dokładna lub wyznaczona deterministycznie z topologii i formalnych kontraktów modelu (np. liczba przejść, Blast Radius).',
    estimated:
      'Wynik modelowy lub heurystyczny (np. ocena skuteczności 0–1, wynik ważony). Nie jest skalibrowanym prawdopodobieństwem statystycznym.',
    conditional:
      'Szacunek warunkowy zależny od założeń scenariusza (modelu kosztów, zakładanego czasu przestoju lub niepotwierdzonych parametrów ochrony).',
    not_evaluated:
      'Etap pominięty podczas leniwej ewaluacji (nie był wymagany przez wybrane kryteria). Użyj „Oceń dodatkowe konsekwencje”, aby go policzyć.',
    unavailable:
      'Brak wymaganych danych wejściowych w komponentach (np. stawek kosztu, rekordów, oceny Threat Modeling) lub brak skalibrowanej metodologii (np. E[L]). Nie jest zastępowana zerem.',
    not_applicable:
      'Metryka nie ma zastosowania dla tego scenariusza (np. brak wrażliwych danych albo brak komponentów objętych regulacjami).',
    error:
      'Obliczenie metryki zakończyło się błędem ewaluacji — wyniku nie należy wykorzystywać.',
  };
  const en: Record<MetricDisplayState, string> = {
    available:
      'Exact value or deterministically derived from topology and formal relationship contracts (e.g., hop count, Blast Radius).',
    estimated:
      'Modelled or heuristic score (e.g., 0–1 compromise score, composite weighted score). Not a calibrated statistical probability.',
    conditional:
      'Conditional scenario estimate depending on scenario assumptions (cost model, outage horizon, or unverified protection settings).',
    not_evaluated:
      'Stage skipped during lazy evaluation because selected criteria did not require it. Click "Evaluate Additional Consequences" to compute it.',
    unavailable:
      'Missing required component inputs (e.g., cost rates, record counts, Threat Assessment) or no calibrated methodology (e.g., E[L]). Never replaced with 0.',
    not_applicable:
      'Metric does not apply to this scenario (e.g., no sensitive data or no regulated components impacted).',
    error:
      'Metric calculation failed with an evaluation error — value cannot be relied upon.',
  };
  return (locale === 'en' ? en : pl)[state];
}

const METRIC_STATE_ORDER: MetricDisplayState[] = [
  'available',
  'estimated',
  'conditional',
  'not_evaluated',
  'unavailable',
  'not_applicable',
  'error',
];

export function getMetricStateLegend(
  locale: AppLocale
): Array<{ state: MetricDisplayState; label: string; description: string }> {
  return METRIC_STATE_ORDER.map((state) => ({
    state,
    label: formatMetricStateLabel(state, locale),
    description: formatMetricStateDescription(state, locale),
  }));
}

export function formatEvaluationMethodLabel(method: string, locale: AppLocale): string {
  const isEn = locale === 'en';
  const map: Record<string, { pl: string; en: string }> = {
    exact: { pl: 'Dokładna (z modelu / katalogu)', en: 'Exact (from model / catalog)' },
    deterministic_contract: { pl: 'Reguły deterministyczne modelu', en: 'Deterministic model rules' },
    legacy_heuristic: { pl: 'Heurystyka (tryb Legacy)', en: 'Legacy heuristic' },
    modelled_score: { pl: 'Ocena modelowa (nie prawdopod.)', en: 'Modelled score (not probability)' },
    heuristic_score: { pl: 'Ocena heurystyczna (Legacy)', en: 'Heuristic score (Legacy)' },
    conditional_scenario_estimate: { pl: 'Szacunek warunkowy scenariusza', en: 'Conditional scenario estimate' },
    composite_weighted: { pl: 'Wynik złożony (ważony)', en: 'Composite weighted score' },
    threat_modeling_finding: { pl: 'Ustalenia Threat Modeling', en: 'Threat Modeling findings' },
    unavailable: { pl: 'Brak danych / metodologii', en: 'Unavailable data / methodology' },
  };
  const hit = map[method];
  if (hit) return isEn ? hit.en : hit.pl;
  return method.replace(/_/g, ' ');
}

export function formatEvaluationMethodDescription(method: string, locale: AppLocale): string {
  const isEn = locale === 'en';
  const map: Record<string, { pl: string; en: string }> = {
    deterministic_contract: {
      pl: 'Scenariusz oceniany deterministycznie na podstawie formalnych kontraktów relacji, podatności CVE, błędów konfiguracji i zabezpieczeń — bez losowości.',
      en: 'Scenario evaluated deterministically from formal relationship contracts, CVE findings, misconfigurations, and controls — no randomness.',
    },
    legacy_heuristic: {
      pl: 'Uproszczona ocena heurystyczna bez formalnych kontraktów relacji — wynik orientacyjny, nie skalibrowane prawdopodobieństwo.',
      en: 'Simplified heuristic evaluation without formal relationship contracts — indicative score, not calibrated probability.',
    },
    heuristic_score: {
      pl: 'Uproszczona ocena heurystyczna bez formalnych kontraktów relacji — wynik orientacyjny, nie skalibrowane prawdopodobieństwo.',
      en: 'Simplified heuristic evaluation without formal relationship contracts — indicative score, not calibrated probability.',
    },
    modelled_score: {
      pl: 'Ocena modelowa wyliczona z parametrów architektury — służy porównaniu scenariuszy, nie oznacza statystycznej szansy udanego ataku.',
      en: 'Modelled score derived from architecture parameters — useful for comparing scenarios, not statistical probability.',
    },
    exact: {
      pl: 'Wartość wyliczona bezpośrednio z topologii grafu lub parametrów katalogowych modelu.',
      en: 'Value computed directly from graph topology or model catalog parameters.',
    },
  };
  const hit = map[method];
  if (hit) return isEn ? hit.en : hit.pl;
  return isEn
    ? 'Evaluation method reported by the simulation engine.'
    : 'Metoda ewaluacji zgłoszona przez silnik symulacyjny.';
}

export function formatValidationStatusLabel(status: string, locale: AppLocale): string {
  const isEn = locale === 'en';
  if (status === 'model_allowed') {
    return isEn ? 'Allowed by model rules' : 'Zgodna z regułami modelu';
  }
  if (status === 'conditional') {
    return isEn ? 'Conditional (needs assumptions)' : 'Warunkowa (wymaga założeń)';
  }
  if (status === 'blocked') {
    return isEn ? 'Blocked by controls' : 'Zablokowana przez zabezpieczenia';
  }
  return isEn ? 'Topological reachability only' : 'Tylko osiągalność topologiczna';
}

export function formatValidationStatusDescription(status: string, locale: AppLocale): string {
  const isEn = locale === 'en';
  if (status === 'model_allowed') {
    return isEn
      ? 'Every step on this path satisfies the model relationship contracts and thresholds without being stopped by configured controls.'
      : 'Wszystkie kroki na tej ścieżce spełniają kontrakty relacji i progi modelu oraz nie zostały zatrzymane przez skonfigurowane zabezpieczenia.';
  }
  if (status === 'conditional') {
    return isEn
      ? 'At least one step requires additional assumptions or is missing model inputs to confirm exploitability.'
      : 'Co najmniej jeden krok wymaga spełnienia dodatkowych założeń lub uzupełnienia brakujących danych w modelu.';
  }
  if (status === 'blocked') {
    return isEn
      ? 'At least one step is stopped by a configured security control — downstream nodes are NOT treated as compromised.'
      : 'Co najmniej jeden krok jest zatrzymywany przez skonfigurowane zabezpieczenie — dalsze komponenty NIE są traktowane jako skompromitowane.';
  }
  return isEn
    ? 'A connection path exists in the graph topology, but the model does not confirm compromise along it.'
    : 'W grafie istnieje połączenie topologiczne, ale reguły modelu nie potwierdzają możliwości kompromitacji.';
}

export function resolveMetricDisplayState(
  metric: AttackPathMetricValue | undefined,
  validationStatus?: PathValidationStatus
): MetricDisplayState {
  if (!metric || metric.presence === 'not_computed') {
    return 'not_evaluated';
  }
  if (metric.presence === 'error') {
    return 'error';
  }
  if (metric.presence === 'not_applicable') {
    return 'not_applicable';
  }
  if (metric.presence === 'unavailable' || metric.presence === 'unknown' || metric.value === null) {
    return 'unavailable';
  }
  if (validationStatus === 'conditional' && metric.evaluation_method !== 'exact') {
    return 'conditional';
  }
  if (metric.evaluation_method === 'conditional_scenario_estimate') {
    return 'conditional';
  }
  if (
    metric.evaluation_method === 'modelled_score' ||
    metric.evaluation_method === 'heuristic_score' ||
    metric.evaluation_method === 'composite_weighted'
  ) {
    return 'estimated';
  }
  return 'available';
}

export function formatScoreSemanticLabel(
  simulationMode: string | undefined,
  locale: AppLocale
): string {
  const isHeuristic = simulationMode === 'legacy_heuristic';
  if (locale === 'en') {
    return isHeuristic ? 'Heuristic Score (Legacy)' : 'Modelled Compromise Score';
  }
  return isHeuristic ? 'Wynik heurystyczny (Legacy)' : 'Modelowa ocena skuteczności';
}

export function buildIndividualScenarioTitle(path: AttackPathItem): string {
  const names = path.node_names.length > 0 ? path.node_names : path.node_ids;
  if (names.length <= 3) {
    return names.join(' → ');
  }
  return `${names[0]} → … (${names.length - 2}) → ${names[names.length - 1]}`;
}

export function extractPathNodeClassification(path: AttackPathItem): PathNodeClassification {
  const pathNodeIds = [...path.node_ids];
  const pathNodeSet = new Set(pathNodeIds);
  const isTopologicalOnly = path.validation_status === 'topological_only';
  const topologicalReachable: string[] = [];
  const compromised: string[] = [];
  const conditional: string[] = [];
  const blocked: string[] = [];
  const unreachedAfterBlock: string[] = [];
  let firstBlockedStepIndex: number | null = null;
  let encounteredBlock = false;

  const annotatedSteps: PathNodeClassification['annotatedSteps'] = [];

  for (const step of path.steps) {
    const isAfterBlock = encounteredBlock;
    let effectiveStatus: 'allowed' | 'conditional' | 'blocked' | 'unreached_after_block' | 'topological';
    if (isAfterBlock) {
      effectiveStatus = 'unreached_after_block';
      unreachedAfterBlock.push(step.target_id);
      blocked.push(step.target_id);
    } else if (step.step_status === 'blocked') {
      effectiveStatus = 'blocked';
      encounteredBlock = true;
      firstBlockedStepIndex = step.step_index;
      blocked.push(step.target_id);
    } else if (step.step_status === 'conditional') {
      effectiveStatus = 'conditional';
      conditional.push(step.target_id);
    } else if (isTopologicalOnly) {
      // NEVER conflate topological reachability with model-validated compromise!
      effectiveStatus = 'topological';
      topologicalReachable.push(step.target_id);
    } else {
      effectiveStatus = 'allowed';
      compromised.push(step.target_id);
    }
    annotatedSteps.push({
      ...step,
      isAfterBlock,
      effectiveStatus,
    });
  }

  // Fallback ONLY if backend provided explicit consequences.compromised_node_ids and steps were omitted
  const compromisedNodeIds = isTopologicalOnly
    ? []
    : path.steps.length > 0
      ? Array.from(new Set(compromised))
      : Array.from(new Set(path.consequences?.compromised_node_ids ?? []));
  const topologicalReachableNodeIds = isTopologicalOnly
    ? path.steps.length > 0
      ? Array.from(new Set(topologicalReachable))
      : pathNodeIds
    : [];
  const conditionalNodeIds =
    path.steps.length > 0
      ? Array.from(new Set(conditional))
      : Array.from(new Set(path.consequences?.conditional_node_ids ?? []));
  const blockedNodeIds =
    path.steps.length > 0
      ? Array.from(new Set(blocked))
      : Array.from(new Set(path.consequences?.blocked_node_ids ?? []));

  const consequenceNodeIds = Array.from(
    new Set((path.consequences?.consequence_node_ids ?? []).filter((id) => !pathNodeSet.has(id)))
  );
  const disruptedBusinessIds = Array.from(new Set(path.consequences?.disrupted_business_ids ?? []));
  const dataBreachNodeIds = Array.from(new Set(path.consequences?.data_breach_node_ids ?? []));
  const dosOnlyNodeIds = Array.from(new Set(path.consequences?.dos_only_node_ids ?? []));
  const protectedByResilienceIds = Array.from(
    new Set(path.consequences?.protected_by_resilience_ids ?? [])
  );

  // Deduplicated impacted union: never double-count overlapping categories!
  const uniqueImpactedNodeIds = Array.from(
    new Set([
      ...compromisedNodeIds,
      ...conditionalNodeIds,
      ...dosOnlyNodeIds,
      ...consequenceNodeIds,
      ...disruptedBusinessIds,
    ])
  );

  return {
    pathNodeIds,
    isTopologicalOnly,
    topologicalReachableNodeIds,
    compromisedNodeIds,
    conditionalNodeIds,
    blockedNodeIds,
    unreachedAfterBlockNodeIds: Array.from(new Set(unreachedAfterBlock)),
    firstBlockedStepIndex,
    consequenceNodeIds,
    disruptedBusinessIds,
    dataBreachNodeIds,
    dosOnlyNodeIds,
    protectedByResilienceIds,
    uniqueImpactedNodeIds,
    annotatedSteps,
  };
}

export function hasUnevaluatedConsequenceStages(path: AttackPathItem): boolean {
  if (!path.consequences) return true;
  return CONSEQUENCE_CRITERIA_IDS.some((cid) => {
    const m = path.metrics[cid];
    return !m || m.presence === 'not_computed';
  });
}

export function buildIndividualScenarioCostSummary(
  path: AttackPathItem,
  locale: AppLocale
): IndividualScenarioCostSummary {
  const isEn = locale === 'en';
  const cons = path.consequences ?? null;
  const routeLabel = buildIndividualScenarioTitle(path);

  const wcMetric = path.metrics['worst_case_financial_loss'];
  const dtMetric = path.metrics['downtime_cost'];
  const rcMetric = path.metrics['recovery_cost'];
  const eflMetric = path.metrics['expected_financial_loss'];

  const economicEvaluated = Boolean(
    wcMetric || dtMetric || rcMetric || eflMetric || cons?.cost_model_key
  );
  const needsAdditionalEvaluation = !economicEvaluated || !cons;

  const wcState = resolveMetricDisplayState(wcMetric, path.validation_status);
  const dtState = resolveMetricDisplayState(dtMetric, path.validation_status);
  const rcState = resolveMetricDisplayState(rcMetric, path.validation_status);

  const worstCasePln =
    wcMetric?.presence === 'available' && wcMetric.value !== null
      ? wcMetric.value
      : (cons?.scenario_loss_pln ?? null);
  const downtimePln =
    dtMetric?.presence === 'available' && dtMetric.value !== null
      ? dtMetric.value
      : (cons?.downtime_cost_pln ?? null);
  const recoveryPln =
    rcMetric?.presence === 'available' && rcMetric.value !== null
      ? rcMetric.value
      : (cons?.recovery_cost_pln ?? null);
  const dataBreachPln = cons?.data_breach_cost_pln ?? null;
  const reputationalPln = cons?.reputational_loss_pln ?? null;
  const regPotentialPln = cons?.potential_regulatory_penalty_pln ?? null;
  const regMaxPln = cons?.potential_regulatory_penalty_max_pln ?? null;
  const estimatedScenarioPln = cons?.estimated_scenario_loss_pln ?? null;

  const estState: MetricDisplayState = !economicEvaluated
    ? 'not_evaluated'
    : estimatedScenarioPln !== null
      ? 'conditional'
      : 'unavailable';

  const breachState: MetricDisplayState = !economicEvaluated
    ? 'not_evaluated'
    : dataBreachPln !== null
      ? 'conditional'
      : path.metrics['data_exposure']?.presence === 'not_applicable'
        ? 'not_applicable'
        : 'unavailable';

  const repState: MetricDisplayState = !economicEvaluated
    ? 'not_evaluated'
    : reputationalPln !== null
      ? 'conditional'
      : 'unavailable';

  const regState: MetricDisplayState = !economicEvaluated
    ? 'not_evaluated'
    : regPotentialPln !== null || regMaxPln !== null
      ? 'conditional'
      : (cons?.affected_regimes?.length ?? 0) === 0
        ? 'not_applicable'
        : 'unavailable';

  const lines: IndividualScenarioCostLine[] = [
    {
      key: 'estimated_scenario_loss',
      label: isEn ? 'Estimated Scenario Loss' : 'Szacowana strata scenariuszowa',
      valuePln: estimatedScenarioPln,
      state: estState,
      stateLabel: formatMetricStateLabel(estState, locale),
      note: !economicEvaluated
        ? isEn
          ? 'Economic stage was not evaluated for this path yet.'
          : 'Etap ekonomiczny nie został jeszcze obliczony dla tej ścieżki.'
        : estimatedScenarioPln !== null
          ? isEn
            ? `Conditional scenario estimate under active cost model (${cons?.cost_model_key ?? 'default'}) using only declared/available inputs — NOT probabilistic Expected Financial Loss.`
            : `Warunkowe oszacowanie scenariuszowe wg aktywnego modelu kosztów (${cons?.cost_model_key ?? 'domyślny'}) wyłącznie na podstawie zadeklarowanych danych — NIE wartość oczekiwana E[L].`
          : isEn
            ? 'No declared economic, data-volume, or regulatory parameters on nodes impacted by this scenario.'
            : 'Brak zadeklarowanych parametrów ekonomicznych, wolumenów danych ani reżimów regulacyjnych na komponentach tego scenariusza.',
    },
    {
      key: 'expected_financial_loss',
      label: isEn ? 'Expected Financial Loss (E[L])' : 'Oczekiwana strata finansowa (E[L])',
      valuePln: null,
      state: 'unavailable',
      stateLabel: formatMetricStateLabel('unavailable', locale),
      note:
        eflMetric?.unavailable_reason ||
        (isEn ? EXPECTED_EFL_REASON_EN : EXPECTED_EFL_REASON_PL),
    },
    {
      key: 'worst_case_scenario_loss',
      label: isEn ? 'Worst-Case Scenario Loss' : 'Strata w scenariuszu pesymistycznym',
      valuePln: worstCasePln,
      state: wcState,
      stateLabel: formatMetricStateLabel(wcState, locale),
      note: !economicEvaluated
        ? isEn
          ? 'Not evaluated in current criteria selection.'
          : 'Nieobliczone w bieżącym zestawie kryteriów.'
        : wcMetric?.unavailable_reason ||
          (isEn
            ? 'Conditional stress-test upper estimate (worst_case_stress cost model + statutory penalty ceilings).'
            : 'Warunkowa wycena pesymistyczna (model worst_case_stress + ustawowe pułapy kar).'),
    },
    {
      key: 'downtime_cost',
      label: isEn ? 'Downtime Cost' : 'Koszt niedostępności usług',
      valuePln: downtimePln,
      state: dtState,
      stateLabel: formatMetricStateLabel(dtState, locale),
      note: !economicEvaluated
        ? isEn
          ? 'Not evaluated yet.'
          : 'Jeszcze nieobliczone.'
        : dtMetric?.unavailable_reason ||
          (isEn
            ? 'Declared hourly downtime, revenue, SLA, and idle team rates × scenario outage horizon (separated from recovery cost).'
            : 'Zadeklarowane stawki przestoju, przychodu, kar SLA i zespołu × horyzont przestoju (oddzielone od kosztu odtworzenia).'),
    },
    {
      key: 'recovery_cost',
      label: isEn ? 'Recovery Cost' : 'Koszt odtworzenia technicznego',
      valuePln: recoveryPln,
      state: rcState,
      stateLabel: formatMetricStateLabel(rcState, locale),
      note: !economicEvaluated
        ? isEn
          ? 'Not evaluated yet.'
          : 'Jeszcze nieobliczone.'
        : rcMetric?.unavailable_reason ||
          (isEn
            ? 'Declared rebuild/replacement and DFIR costs on compromised path components (separated from downtime loss).'
            : 'Zadeklarowane koszty odbudowy i DFIR na skompromitowanych komponentach ścieżki (oddzielone od strat przestoju).'),
    },
    {
      key: 'data_breach_cost',
      label: isEn ? 'Data Breach Cost' : 'Koszt wycieku danych',
      valuePln: dataBreachPln,
      state: breachState,
      stateLabel: formatMetricStateLabel(breachState, locale),
      note: !economicEvaluated
        ? isEn
          ? 'Not evaluated yet.'
          : 'Jeszcze nieobliczone.'
        : dataBreachPln !== null
          ? isEn
            ? 'Conditional data exposure cost across sensitive assets reached by this isolated scenario.'
            : 'Warunkowy koszt wycieku danych wyłącznie na zasobach osiągniętych w tym indywidualnym scenariuszu.'
          : isEn
            ? 'No declared data volume (records_count / data_size_gb) on compromised scenario components.'
            : 'Brak zadeklarowanego wolumenu danych (records_count / data_size_gb) na skompromitowanych komponentach scenariusza.',
    },
    {
      key: 'reputational_loss',
      label: isEn ? 'Reputational Loss' : 'Straty wizerunkowe',
      valuePln: reputationalPln,
      state: repState,
      stateLabel: formatMetricStateLabel(repState, locale),
      note: !economicEvaluated
        ? isEn
          ? 'Not evaluated yet.'
          : 'Jeszcze nieobliczone.'
        : reputationalPln !== null
          ? isEn
            ? 'Declared reputational loss on components impacted by this scenario.'
            : 'Zadeklarowane straty wizerunkowe na komponentach dotkniętych tym scenariuszem.'
          : isEn
            ? 'No reputational_loss_pln declared on impacted components.'
            : 'Brak zadeklarowanego pola reputational_loss_pln na dotkniętych komponentach.',
    },
    {
      key: 'potential_regulatory_penalties',
      label: isEn ? 'Potential Regulatory Penalties' : 'Potencjalne kary regulacyjne',
      valuePln: regPotentialPln,
      maxValuePln: regMaxPln,
      state: regState,
      stateLabel: formatMetricStateLabel(regState, locale),
      note: !economicEvaluated
        ? isEn
          ? 'Not evaluated yet.'
          : 'Jeszcze nieobliczone.'
        : regPotentialPln !== null || regMaxPln !== null
          ? isEn
            ? 'Indicative regulatory exposure only — NOT an automatic or certain financial obligation.'
            : 'Wyłącznie orientacyjna ekspozycja regulacyjna — NIE stanowi automatycznego ani pewnego zobowiązania finansowego.'
          : isEn
            ? 'No regulated components or regulatory regimes matched on this path.'
            : 'Brak zadeklarowanych reżimów regulacyjnych na komponentach dotkniętych tą ścieżką.',
    },
  ];

  const hasAnyEvaluatedEconomics =
    estimatedScenarioPln !== null ||
    worstCasePln !== null ||
    downtimePln !== null ||
    recoveryPln !== null ||
    dataBreachPln !== null ||
    regPotentialPln !== null;

  let missingNotice: string | null = null;
  if (!economicEvaluated) {
    missingNotice = isEn
      ? 'Economic and consequence stages were skipped during lazy evaluation because no economic criteria were selected. Run "Evaluate Additional Consequences" to evaluate this scenario in isolation without re-running full path search.'
      : 'Etap ekonomiczny i konsekwencji został pominięty podczas leniwej ewaluacji, ponieważ nie wybrano kryteriów ekonomicznych. Użyj „Oceń dodatkowe konsekwencje”, aby wyliczyć ten scenariusz bez ponownego przeszukiwania grafu.';
  } else if (!hasAnyEvaluatedEconomics) {
    missingNotice = isEn
      ? 'This individual scenario has no declared economic parameters, data volumes, or regulatory regimes on its impacted components. Missing values are NOT replaced with 0 or with Global Attack Propagation costs.'
      : 'Ten indywidualny scenariusz nie ma zadeklarowanych parametrów ekonomicznych, wolumenów danych ani reżimów regulacyjnych na dotkniętych komponentach. Brakujące dane NIE są zastępowane zerem ani kosztami Globalnej propagacji ataku.';
  }

  return {
    pathId: path.id,
    routeLabel,
    costModelKey: cons?.cost_model_key ?? null,
    hasAnyEvaluatedEconomics,
    needsAdditionalEvaluation,
    estimatedScenarioLossPln: estimatedScenarioPln,
    worstCaseScenarioLossPln: worstCasePln,
    downtimeCostPln: downtimePln,
    recoveryCostPln: recoveryPln,
    dataBreachCostPln: dataBreachPln,
    reputationalLossPln: reputationalPln,
    potentialRegulatoryPenaltyPln: regPotentialPln,
    potentialRegulatoryPenaltyMaxPln: regMaxPln,
    lines,
    affectedRegimes: cons?.affected_regimes ?? [],
    regulatoryRegimesDetail: cons?.regulatory_regimes_detail ?? [],
    dataBreachesDetail: cons?.data_breaches_detail ?? [],
    missingNotice,
  };
}

export function buildAnalysisMethodologyData(
  scope: AttackResultScope,
  locale: AppLocale
): MethodologyPanelData {
  const isEn = locale === 'en';

  if (scope.type === 'global_propagation') {
    const res = scope.result;
    const meth = res.methodology;
    const sem = res.simulation_semantics;
    const simMode = meth?.simulation_mode ?? sem?.mode ?? 'deterministic';
    const isHeuristic = simMode === 'legacy_heuristic';

    return {
      scopeType: 'global_propagation',
      modeTitle: isEn ? 'Global Attack Propagation' : 'Globalna propagacja ataku',
      algorithmName: isEn
        ? 'Multi-Source Priority-Queue Propagation (Dijkstra-style)'
        : 'Wielopunktowa propagacja z kolejką priorytetową (w stylu Dijkstry)',
      description: isEn
        ? 'Simultaneously propagates compromise scores from all breached entry points using a max-priority queue, retaining the highest modelled reach score per component and aggregating downstream availability, data exposure, and financial impact across the entire model.'
        : 'Propaguje jednocześnie modelową ocenę kompromitacji ze wszystkich przełamanych punktów wejścia z wykorzystaniem kolejki priorytetowej, zachowując najwyższy modelowy wynik dotarcia do każdego komponentu oraz wyliczając zbiorczy zasięg konsekwencji dla całej infrastruktury.',
      scopeDescription: isEn
        ? 'Aggregate infrastructure-wide propagation across all active entry points (not a single linear attack path).'
        : 'Zbiorcza propagacja w obrębie całej infrastruktury ze wszystkich aktywnych punktów wejścia (nie pojedyncza liniowa ścieżka).',
      simulationModeLabel: isHeuristic
        ? isEn
          ? 'Legacy Heuristic (HEURISTIC / UNVALIDATED)'
          : 'Legacy Heuristic (HEURYSTYCZNY / NIEZWALIDOWANY)'
        : isEn
          ? 'Deterministic Formal Contracts'
          : 'Deterministyczny (formalne kontrakty relacji)',
      isHeuristicMode: isHeuristic,
      methodologyVersion: meth?.methodology_version ?? '2.0.0',
      inputParameters: [
        {
          label: isEn ? 'Attack Profile' : 'Profil ataku',
          value: res.attack_profile_label || res.attack_profile,
        },
        {
          label: isEn ? 'Attacker Skill' : 'Poziom atakującego',
          value: res.attacker_skill,
        },
        {
          label: isEn ? 'Entry Points Evaluated' : 'Ocenione punkty wejścia',
          value: `${res.summary.entry_count} (${res.summary.breached_entry_count} ${isEn ? 'breached' : 'przełamanych'}, ${res.summary.blocked_entry_count} ${isEn ? 'blocked' : 'zablokowanych'})`,
        },
        {
          label: isEn ? 'Cost Model' : 'Model kosztów',
          value: res.cost_model?.name ?? meth?.cost_model_key ?? 'ponemon_ibm',
        },
        {
          label: isEn ? 'Detection / Outage Horizon' : 'Detekcja / Przestój',
          value: `${formatDurationHours(res.summary.effective_detection_hours)} / ${formatDurationHours(res.summary.effective_outage_hours)}`,
        },
      ],
      limitsAndTelemetry: [
        {
          label: isEn ? 'Max Propagation Hops' : 'Maks. głębokość propagacji',
          value: meth?.max_hops !== undefined ? String(meth.max_hops) : isEn ? 'Configured limit' : 'Limit z konfiguracji',
        },
        {
          label: isEn ? 'Entry / Lateral Thresholds' : 'Próg wejścia / ruchu bocznego',
          value:
            meth !== undefined
              ? `${meth.entry_threshold.toFixed(2)} / ${meth.lateral_threshold.toFixed(2)}`
              : '—',
        },
        {
          label: isEn ? 'Entry Selection Mode' : 'Dobór punktów wejścia',
          value: meth?.entry_selection_mode ?? 'auto',
        },
        {
          label: isEn ? 'Trace Entries' : 'Kroki w śladzie propagacji',
          value: String(res.kill_chain.length),
        },
      ],
      completenessStatus: {
        label: isEn ? 'Bounded Hop Propagation' : 'Propagacja ograniczona głębokością',
        tone: 'info',
        detail: isEn
          ? 'Retains only the strongest modelled arrival score per node within max_hops; alternative weaker paths to the same component are not enumerated here.'
          : 'Zachowuje wyłącznie najwyższy modelowy wynik dotarcia do każdego węzła w ramach limitu skoków; alternatywne ścieżki do tego samego komponentu nie są tutaj enumerowane.',
      },
      assumptions: [
        ...(sem?.heuristic_warning ? [sem.heuristic_warning] : []),
        isEn
          ? 'Component compromise and lateral transition scores are modelled rule-based indicators (NOT calibrated statistical probabilities).'
          : 'Oceny przełamania komponentów i przejść bocznych są modelowymi wskaźnikami regułowymi (NIE skalibrowanym prawdopodobieństwem statystycznym).',
        isEn
          ? 'Global Propagation Trace (API field kill_chain) is reconstructed from final propagation results ordered by hop depth and modelled score — not a real-time event chronology.'
          : 'Ślad globalnej propagacji (pole API kill_chain) jest rekonstruowany z końcowych wyników propagacji wg głębokości i oceny modelowej — nie odzwierciedla rzeczywistej osi czasu zdarzeń.',
        isEn
          ? 'Regulatory penalties represent indicative statutory exposure, never an automatic or certain financial liability.'
          : 'Kary regulacyjne przedstawiają orientacyjną ekspozycję ustawową, a nie automatyczne ani pewne zobowiązanie finansowe.',
      ],
      interpretationPoints: isEn
        ? [
            'Shows the combined blast and propagation reach resulting from model configuration, active entry points, controls, and relationship contracts.',
            'Useful for estimating macro-level exposure across all concurrently reachable branches.',
            'Switch to Individual Attack Scenario to inspect and rank concrete step-by-step paths.',
          ]
        : [
            'Przedstawia zbiorczy zasięg propagacji wyznaczony na podstawie konfiguracji modelu, punktów wejścia, zabezpieczeń, relacji i parametrów scenariusza.',
            'Służy do oceny łącznej ekspozycji w całej architekturze przy jednoczesnym wykorzystaniu wszystkich przełamanych punktów wejścia.',
            'Przełącz na Indywidualny scenariusz ataku, aby przeanalizować konkretne ścieżki krok po kroku i porównać je w rankingach Top K.',
          ],
      limitationsAndNonClaims: isEn
        ? [
            'Does NOT represent a single linear attack path.',
            'Is NOT an aggregation or union of Top K ranked paths.',
            'Is NOT an exhaustive enumeration of all possible graph scenarios.',
            'Is NOT a Monte Carlo simulation and does NOT use calibrated empirical probabilities.',
            'Is NOT guaranteed to be the mathematical worst-case scenario (greedy best-score relaxation does not carry classic Dijkstra optimality guarantees under non-additive rules).',
            'Is NOT a real-time chronological simulation of attacker actions.',
          ]
        : [
            'NIE reprezentuje jednej liniowej ścieżki ataku.',
            'NIE jest agregacją ani sumą ścieżek z rankingu Top K.',
            'NIE jest pełną enumeracją wszystkich możliwych scenariuszy w grafie.',
            'NIE jest symulacją Monte Carlo ani skalibrowanym modelem probabilistycznym.',
            'NIE jest automatycznie najgorszym możliwym scenariuszem (propagacja w stylu Dijkstry z regułami progowymi nie daje gwarancji optymalności klasycznego algorytmu Dijkstry).',
            'NIE jest symulacją zdarzeń zachodzących w rzeczywistym czasie.',
          ],
    };
  }

  // Individual Attack Scenario methodology (derived strictly from path + analysis.metadata!)
  const { path, analysis } = scope;
  const meta = analysis.metadata;
  const opts = meta.search_options;
  const simMode =
    String(path.scenario_context?.simulation_mode ?? meta.simulation_mode ?? 'deterministic');
  const isHeuristic = simMode === 'legacy_heuristic';

  const terminationLabels: Record<string, { pl: string; en: string }> = {
    exhausted: { pl: 'Wyczerpano przestrzeń przeszukiwania w limitach', en: 'Bounded search frontier exhausted' },
    expansion_budget_exhausted: { pl: 'Wyczerpano budżet rozwinięć (max_expansions)', en: 'Expansion budget exhausted' },
    candidate_limit_reached: { pl: 'Osiągnięto limit kandydatów (max_candidates)', en: 'Candidate limit reached' },
    time_limit_reached: { pl: 'Osiągnięto limit czasu (max_wall_time_ms)', en: 'Wall-time limit reached' },
    memory_limit_reached: { pl: 'Osiągnięto limit pamięci (max_memory_mb)', en: 'Memory limit reached' },
    no_entries: { pl: 'Brak punktów wejścia', en: 'No entry components' },
    no_targets: { pl: 'Brak komponentów docelowych', en: 'No target components' },
  };
  const termInfo = terminationLabels[meta.termination_reason];
  const termLabel = termInfo ? (isEn ? termInfo.en : termInfo.pl) : meta.termination_reason;

  const scopeRankingLabel =
    meta.ranking_scope === 'complete_bounded_search'
      ? isEn
        ? 'Complete within bounded search limits'
        : 'Kompletny w granicach zadanych limitów wyszukiwania'
      : isEn
        ? 'Evaluated candidate subset (no global optimum guarantee)'
        : 'Wyłącznie oceniony podzbiór kandydatów (bez gwarancji globalnego optimum)';

  return {
    scopeType: 'individual_scenario',
    modeTitle: isEn ? 'Individual Attack Scenario' : 'Indywidualny scenariusz ataku',
    algorithmName: isEn
      ? 'Bounded Round-Robin BFS + Independent Path & Conditional Impact Evaluation + Multi-Criteria Top-K Ranking'
      : 'Ograniczony BFS (Round-Robin) + Niezależna ewaluacja ścieżki i konsekwencji + Ranking wielokryterialny Top K',
    description: isEn
      ? 'Generates candidate simple paths fairly across all entry points using bounded Round-Robin BFS obeying RelationshipContracts, evaluates each selected path independently without mutating the model, computes conditional consequences, and ranks evaluated candidates per criterion.'
      : 'Generuje kandydatów prostych ścieżek sprawiedliwie między punktami wejścia (Round-Robin BFS z poszanowaniem kontraktów relacji), ocenia każdy scenariusz niezależnie bez mutacji modelu, wylicza warunkowe konsekwencje i buduje niezależne rankingi Top K dla wybranych kryteriów.',
    scopeDescription: isEn
      ? `Single isolated scenario: ${buildIndividualScenarioTitle(path)} (${path.hop_count} hops, status: ${path.validation_status}).`
      : `Pojedynczy izolowany scenariusz: ${buildIndividualScenarioTitle(path)} (${path.hop_count} przejść, status: ${path.validation_status}).`,
    simulationModeLabel: isHeuristic
      ? isEn
        ? 'Legacy Heuristic (HEURISTIC / UNVALIDATED)'
        : 'Legacy Heuristic (HEURYSTYCZNY / NIEZWALIDOWANY)'
      : isEn
        ? 'Deterministic Formal Contracts'
        : 'Deterministyczny (formalne kontrakty relacji)',
    isHeuristicMode: isHeuristic,
    methodologyVersion: `${meta.methodology_version} (eval ${path.evaluation_version})`,
    inputParameters: [
      {
        label: isEn ? 'Attack Profile / Skill' : 'Profil / Poziom',
        value: `${String(path.scenario_context?.attack_profile ?? '—')} / ${String(path.scenario_context?.attacker_skill ?? '—')}`,
      },
      {
        label: isEn ? 'Entries / Targets in Search' : 'Wejścia / Cele w wyszukiwaniu',
        value: `${meta.entry_count} / ${meta.target_count}`,
      },
      {
        label: isEn ? 'Search Evaluated Stages' : 'Etapy ocenione w wyszukiwaniu',
        value: meta.evaluated_stages.length > 0 ? meta.evaluated_stages.join(', ') : '—',
      },
      {
        label: isEn ? 'Selected Scenario Metrics' : 'Metryki wybranego scenariusza',
        value: `${Object.keys(path.metrics).length} (${
          path.consequences
            ? isEn ? 'consequences evaluated' : 'konsekwencje obliczone'
            : isEn ? 'consequences not evaluated' : 'konsekwencje nieobliczone'
        })`,
      },
      {
        label: isEn ? 'Cost Model' : 'Model kosztów',
        value: String(path.scenario_context?.cost_model ?? path.consequences?.cost_model_key ?? '—'),
      },
      {
        label: isEn ? 'Path Evaluation Digest' : 'Skrót wersji ewaluacji',
        value: path.evaluation_digest || '—',
      },
    ],
    limitsAndTelemetry: [
      {
        label: isEn ? 'Max Depth' : 'Maksymalna głębokość (max_depth)',
        value: opts?.max_depth !== undefined ? String(opts.max_depth) : isEn ? 'Not reported' : 'Brak w metadanych',
      },
      {
        label: isEn ? 'Max Candidates' : 'Maksymalna liczba kandydatów',
        value: opts?.max_candidates !== undefined ? String(opts.max_candidates) : isEn ? 'Not reported' : 'Brak w metadanych',
      },
      {
        label: isEn ? 'Max Expansions / Used' : 'Limit rozwinięć / Wykorzystano',
        value: `${opts?.max_expansions !== undefined ? opts.max_expansions : '—'} / ${meta.expansions}`,
      },
      {
        label: isEn ? 'Time Limit / Wall Time' : 'Limit czasu / Czas rzeczywisty',
        value: `${opts?.max_wall_time_ms != null ? `${opts.max_wall_time_ms} ms` : '—'} / ${meta.wall_time_ms.toFixed(1)} ms`,
      },
      {
        label: isEn ? 'Memory Limit' : 'Limit pamięci (max_memory_mb)',
        value: opts?.max_memory_mb != null ? `${opts.max_memory_mb} MB` : '—',
      },
      {
        label: isEn ? 'Candidates Found / Evaluated' : 'Znalezieni / Ocenieni kandydaci',
        value: `${meta.candidate_count} / ${meta.evaluated_count} (${meta.allowed_count} ok, ${meta.conditional_count} cond, ${meta.blocked_count} blk)`,
      },
      {
        label: isEn ? 'Termination Reason' : 'Przyczyna zakończenia',
        value: termLabel,
      },
      {
        label: isEn ? 'Ranking Scope' : 'Zakres rankingu',
        value: scopeRankingLabel,
      },
    ],
    completenessStatus: {
      label: meta.search_complete
        ? isEn
          ? 'Complete within Bounded Search'
          : 'Kompletne w ramach limitów'
        : isEn
          ? 'Partial / Bounded Candidate Subset'
          : 'Niekompletne / Ograniczony podzbiór kandydatów',
      tone: meta.search_complete ? 'ok' : 'warn',
      detail: `${termLabel}. ${scopeRankingLabel}.`,
    },
    assumptions: Array.from(new Set([...meta.assumptions, ...path.assumptions])),
    interpretationPoints: isEn
      ? [
          'Each path is an individual modelled scenario evaluated independently without mutating the base infrastructure model.',
          'Consequences (blast radius, disrupted business services, downtime) may extend to components outside the path itself.',
          'Ranking order depends strictly on the selected criteria, normalization rules, and the set of evaluated candidates.',
          'Selecting a pre-computed path switches the presentation scope immediately and does NOT re-run simulation.',
        ]
      : [
          'Każda ścieżka stanowi indywidualny scenariusz modelowy oceniany niezależnie bez modyfikacji modelu bazowego.',
          'Konsekwencje scenariusza (Blast Radius, zakłócone usługi biznesowe, przestoje) mogą obejmować komponenty znajdujące się poza samą ścieżką.',
          'Pozycja w rankingu zależy od wybranych kryteriów, strategii normalizacji oraz zbioru ocenionych kandydatów.',
          'Wybranie wcześniej obliczonej ścieżki zmienia zakres prezentowanych wyników bez uruchamiania nowej symulacji.',
        ],
    limitationsAndNonClaims: isEn
      ? [
          'Bounded BFS with depth/expansion/candidate/slack caps does NOT guarantee a globally optimal path across the entire graph.',
          'Results apply strictly to discovered and evaluated candidates.',
          'Modelled Success Score is a rule-based or heuristic score — NEVER a calibrated statistical compromise probability.',
          'Expected Financial Loss remains unavailable without a calibrated probability model; financial numbers reflect conditional scenario estimates only.',
          'After a blocked step, downstream components on the candidate sequence are NOT treated as compromised.',
        ]
      : [
          'Ograniczony BFS (limity głębokości, rozwinięć, kandydatów i odchylenia) NIE gwarantuje znalezienia globalnego optimum w całym grafie.',
          'Wyniki i rankingi dotyczą wyłącznie znalezionych i ocenionych kandydatów.',
          'Modelowa ocena skuteczności (Modelled / Heuristic Score) NIE jest skalibrowanym prawdopodobieństwem statystycznym kompromitacji.',
          'Oczekiwana strata finansowa (Expected Financial Loss) pozostaje niedostępna z powodu braku skalibrowanego modelu probabilistycznego; kwoty przedstawiają warunkowe szacunki scenariuszowe.',
          'Po wystąpieniu zablokowanego kroku dalsze komponenty na sekwencji ścieżki NIE są uznawane za skompromitowane.',
        ],
  };
}

export function buildHeatmapPresentation(
  mode: AttackHeatmapMode,
  activeScopeType: AttackResultScopeMode,
  result: AttackSimulationResult | null,
  selectedPath: AttackPathItem | null,
  analysis: AttackPathAnalysisResult | null,
  locale: AppLocale
): HeatmapPresentation {
  const isEn = locale === 'en';

  if (mode === 'off') {
    return {
      mode: 'off',
      title: isEn ? 'Heatmap Off' : 'Heatmapa wyłączona',
      description: '',
      disclaimer: '',
      compatibleWithCurrentScope: true,
      requiredScope: null,
      weights: new Map(),
      badgePrefix: '',
    };
  }

  if (mode === 'global_propagation') {
    const weights = new Map<string, number>();
    if (result) {
      for (const comp of result.compromised_components) {
        const score = Math.max(0.15, Math.min(1, comp.compromise_probability || 0.5));
        weights.set(comp.component_id, Math.max(weights.get(comp.component_id) ?? 0, score));
      }
      for (const did of result.graph_overlay.disrupted_ids ?? []) {
        if (!weights.has(did)) weights.set(did, 0.45);
      }
      for (const dos of result.availability_impacts ?? []) {
        weights.set(dos.component_id, Math.max(weights.get(dos.component_id) ?? 0, 0.55));
      }
    }
    return {
      mode,
      title: isEn ? 'Global Propagation Heatmap' : 'Heatmapa globalnej propagacji',
      description: isEn
        ? 'Displays modelled compromise and disruption intensity from Global Attack Propagation across the model.'
        : 'Pokazuje intensywność modelowej kompromitacji i zakłóceń z Globalnej propagacji ataku w całym modelu.',
      disclaimer: isEn
        ? 'Values reflect modelled global propagation scores and disruption reach — NOT statistical probability.'
        : 'Wartości odzwierciedlają modelowe wyniki globalnej propagacji i zasięg zakłóceń — NIE prawdopodobieństwo statystyczne.',
      compatibleWithCurrentScope: activeScopeType === 'global_propagation',
      requiredScope: 'global_propagation',
      weights,
      badgePrefix: isEn ? 'GLOB' : 'GLOB',
    };
  }

  if (mode === 'individual_scenario_impact') {
    const weights = new Map<string, number>();
    if (selectedPath) {
      const cls = extractPathNodeClassification(selectedPath);
      for (const cid of cls.compromisedNodeIds) {
        weights.set(cid, 0.92);
      }
      for (const cid of cls.conditionalNodeIds) {
        weights.set(cid, Math.max(weights.get(cid) ?? 0, 0.68));
      }
      for (const cid of cls.dataBreachNodeIds) {
        if (!cls.blockedNodeIds.includes(cid)) {
          weights.set(cid, 1.0);
        }
      }
      for (const cid of cls.dosOnlyNodeIds) {
        weights.set(cid, Math.max(weights.get(cid) ?? 0, 0.58));
      }
      for (const cid of cls.consequenceNodeIds) {
        weights.set(cid, Math.max(weights.get(cid) ?? 0, 0.50));
      }
      for (const cid of cls.disruptedBusinessIds) {
        weights.set(cid, Math.max(weights.get(cid) ?? 0, 0.62));
      }
    }
    return {
      mode,
      title: isEn ? 'Individual Scenario Impact Heatmap' : 'Heatmapa wpływu indywidualnego scenariusza',
      description: isEn
        ? 'Highlights impact intensity strictly for the currently selected Individual Attack Scenario (path nodes, conditional nodes, DoS, and isolated blast radius; blocked/unreached nodes are excluded).'
        : 'Wyróżnia intensywność wpływu wyłącznie dla aktualnie wybranego Indywidualnego scenariusza ataku (węzły skompromitowane, warunkowe, DoS i izolowany Blast Radius; kroki zablokowane są wyłączone).',
      disclaimer: isEn
        ? 'Scoped solely to the selected scenario; values represent relative modelled impact intensity, not probability.'
        : 'Zakres ograniczony wyłącznie do wybranego scenariusza; wartości oznaczają względną modelową intensywność wpływu, nie prawdopodobieństwo.',
      compatibleWithCurrentScope: activeScopeType === 'individual_scenario' && selectedPath !== null,
      requiredScope: 'individual_scenario',
      weights,
      badgePrefix: isEn ? 'SCEN' : 'SCEN',
    };
  }

  // ranked_scenarios_coverage
  const weights = new Map<string, number>();
  let totalPaths = 0;
  if (analysis) {
    const allPaths = Object.values(analysis.paths);
    totalPaths = allPaths.length;
    if (totalPaths > 0) {
      const counts = new Map<string, number>();
      for (const p of allPaths) {
        for (const nid of new Set(p.node_ids)) {
          counts.set(nid, (counts.get(nid) ?? 0) + 1);
        }
      }
      for (const [nid, cnt] of counts.entries()) {
        weights.set(nid, Number((cnt / totalPaths).toFixed(3)));
      }
    }
  }
  return {
    mode,
    title: isEn ? 'Ranked Scenarios Coverage Heatmap' : 'Heatmapa pokrycia w rankingowanych scenariuszach',
    description: isEn
      ? `Shows how frequently each component appears across the ${totalPaths} ranked scenarios returned by Multi-Criteria Attack Path Analysis.`
      : `Pokazuje częstość występowania każdego komponentu w ${totalPaths} rankingowanych scenariuszach z wielokryterialnej analizy ścieżek.`,
    disclaimer: isEn
      ? 'Coverage frequency across found Top-K scenarios is NOT a statistical probability of compromise.'
      : 'Częstość występowania komponentu w znalezionych scenariuszach NIE jest statystycznym prawdopodobieństwem kompromitacji.',
    compatibleWithCurrentScope: totalPaths > 0,
    requiredScope: null,
    weights,
    badgePrefix: isEn ? 'COV' : 'POKR',
    scenarioDenominator: totalPaths,
  };
}

export function buildIndividualScenarioGraphOverlay(
  path: AttackPathItem,
  activeStepIndex: number | null,
  model: InfraModel,
  heatmap: HeatmapPresentation,
  locale: AppLocale
): IndividualGraphProjection {
  const isEn = locale === 'en';
  const cls = extractPathNodeClassification(path);
  const steps = cls.annotatedSteps;
  const totalSteps = steps.length;

  const isPlaybackActive = activeStepIndex !== null && totalSteps > 0;
  const clampedStep = isPlaybackActive ? Math.max(0, Math.min(activeStepIndex, totalSteps - 1)) : null;
  const visibleSteps = clampedStep !== null ? steps.slice(0, clampedStep + 1) : steps;
  const activeStep = clampedStep !== null ? steps[clampedStep] : null;
  const showFinalConsequences = clampedStep === null || clampedStep >= totalSteps - 1;

  const overlays: Record<string, SimNodeOverlay> = {};
  const highlightEdgeIds = new Set<string>();
  const blockedEdgeIds = new Set<string>();
  const animatedFlows: AnimatedAttackFlowEdgeSpec[] = [];
  let attackerOriginActive = false;

  const breachSet = new Set(cls.dataBreachNodeIds);
  const dosSet = new Set(cls.dosOnlyNodeIds);
  const consequenceSet = new Set(cls.consequenceNodeIds);
  const disruptedBizSet = new Set(cls.disruptedBusinessIds);
  const resilienceSet = new Set(cls.protectedByResilienceIds);

  // Initialize all nodes as unaffected (dim)
  for (const node of model.components) {
    overlays[node.id] = {
      tone: 'dim',
      badge: undefined,
      subtitle: isEn ? 'Unaffected in this scenario' : 'Nienaruszony w tym scenariuszu',
    };
  }

  // Apply steps up to current playback step (or all steps for final view)
  for (let idx = 0; idx < visibleSteps.length; idx++) {
    const step = visibleSteps[idx];
    const isCurrent = activeStep !== null && step.step_index === activeStep.step_index;
    const isEntryStep = step.step_index === 0 || step.source_id === null;

    if (step.isAfterBlock) {
      // NEVER present downstream nodes after a blocked barrier as compromised!
      overlays[step.target_id] = {
        tone: 'dim',
        badge: isEn ? 'UNREACHED' : 'NIEOSIĄG.',
        subtitle: isEn ? 'Downstream of blocked barrier (not compromised)' : 'Za zablokowaną barierą (nie skompromitowany)',
      };
      if (step.edge_id) {
        blockedEdgeIds.add(step.edge_id);
      }
      continue;
    }

    if (step.step_status === 'blocked') {
      overlays[step.target_id] = {
        tone: 'ok',
        badge: isEn ? 'BLOCKED' : 'ZABLOKOWANO',
        subtitle:
          step.blocking_reasons[0] ||
          (isEn ? 'Blocked by model controls/contracts' : 'Zablokowane przez zabezpieczenia modelu'),
        activePulse: isCurrent ? 'blocked' : undefined,
        exploitTag: isCurrent
          ? isEn
            ? 'Blocked step'
            : 'Zablokowany krok'
          : undefined,
      };
      if (step.edge_id) {
        blockedEdgeIds.add(step.edge_id);
      }
      if (isEntryStep) {
        if (isCurrent) attackerOriginActive = true;
        animatedFlows.push({
          id: `ind-step-${step.step_index}`,
          source: '__attacker_origin__',
          target: step.target_id,
          outcome: 'blocked',
          active: isCurrent,
          label: isEn ? 'Blocked entry' : 'Wejście zablok.',
        });
      } else if (step.source_id) {
        animatedFlows.push({
          id: `ind-step-${step.step_index}`,
          source: step.source_id,
          target: step.target_id,
          outcome: 'blocked',
          active: isCurrent,
          label: `${step.edge_type} (BLK)`,
        });
      }
      continue;
    }

    if (step.effectiveStatus === 'topological') {
      overlays[step.target_id] = {
        tone: 'info',
        badge: isEntryStep
          ? isEn
            ? 'ENTRY (TOPO)'
            : 'WEJŚCIE (TOPO)'
          : isEn
            ? 'REACHABLE'
            : 'OSIĄGALNY',
        subtitle: isEn
          ? 'Topological reachability only (not validated as compromised)'
          : 'Tylko osiągalność topologiczna (bez oceny kompromitacji)',
        exploitTag: isCurrent
          ? isEn
            ? `Step #${step.step_index + 1} (Topological)`
            : `Krok #${step.step_index + 1} (Topologiczny)`
          : undefined,
      };
    } else if (step.step_status === 'conditional') {
      overlays[step.target_id] = {
        tone: 'conditional',
        badge: isEntryStep
          ? isEn
            ? 'ENTRY (COND)'
            : 'WEJŚCIE (WAR.)'
          : isEn
            ? 'CONDITIONAL'
            : 'WARUNKOWY',
        subtitle:
          step.missing_inputs.length > 0
            ? `${isEn ? 'Missing' : 'Brak'}: ${step.missing_inputs[0]}`
            : isEn
              ? 'Conditional on model assumptions'
              : 'Warunkowy (wymaga weryfikacji założeń)',
        activePulse: isCurrent ? 'breach' : undefined,
        exploitTag: isCurrent
          ? isEn
            ? `Step #${step.step_index + 1} (Conditional)`
            : `Krok #${step.step_index + 1} (Warunkowy)`
          : undefined,
      };
    } else {
      const hasDataBreach = showFinalConsequences && breachSet.has(step.target_id);
      const tone: SimNodeOverlay['tone'] = isEntryStep
        ? 'entry'
        : hasDataBreach
          ? 'breach'
          : 'crit';
      const badge = isEntryStep
        ? isEn
          ? 'ENTRY'
          : 'WEJŚCIE'
        : hasDataBreach
          ? isEn
            ? 'DATA BREACH'
            : 'WYCIEK'
          : isEn
            ? 'COMPROMISED'
            : 'SKOMPR.';
      const scoreText =
        step.step_score != null
          ? `${isEn ? 'Score' : 'Ocena'}: ${step.step_score.toFixed(2)}`
          : step.stage;
      overlays[step.target_id] = {
        tone,
        badge,
        subtitle: scoreText,
        activePulse: isCurrent ? 'breach' : undefined,
        exploitTag: isCurrent
          ? step.via_cves[0] || step.via_misconfigs[0] || `${isEn ? 'Step' : 'Krok'} #${step.step_index + 1}`
          : undefined,
      };
    }

    if (step.edge_id) {
      highlightEdgeIds.add(step.edge_id);
    }
    if (isEntryStep) {
      if (isCurrent) attackerOriginActive = true;
      animatedFlows.push({
        id: `ind-step-${step.step_index}`,
        source: '__attacker_origin__',
        target: step.target_id,
        outcome: 'breached',
        active: isCurrent,
        label: isEn ? 'Entry' : 'Wejście',
      });
    } else if (step.source_id) {
      animatedFlows.push({
        id: `ind-step-${step.step_index}`,
        source: step.source_id,
        target: step.target_id,
        outcome: 'breached',
        active: isCurrent,
        label: step.edge_type,
      });
    }
  }

  // In final result view (or final step), show distinct indirect consequences, DoS-only, and resilience-protected nodes
  if (showFinalConsequences) {
    for (const cid of dosSet) {
      if (!cls.compromisedNodeIds.includes(cid)) {
        overlays[cid] = {
          tone: 'dos',
          badge: 'DoS',
          subtitle: isEn ? 'Unavailable (DoS only, no compromise)' : 'Niedostępny (tylko DoS, bez kompromitacji)',
        };
      }
    }
    for (const cid of consequenceSet) {
      overlays[cid] = {
        tone: 'warn',
        badge: disruptedBizSet.has(cid)
          ? isEn
            ? 'BIZ IMPACT'
            : 'BIZNES'
          : isEn
            ? 'CONSEQUENCE'
            : 'KONSEKWENCJA',
        subtitle: isEn ? 'Indirect consequence (outside path)' : 'Pośrednia konsekwencja (poza ścieżką)',
      };
    }
    for (const cid of resilienceSet) {
      if (!cls.compromisedNodeIds.includes(cid) && !consequenceSet.has(cid)) {
        overlays[cid] = {
          tone: 'resilience',
          badge: 'HA / FAILOVER',
          subtitle: isEn ? 'Protected by resilience mechanism' : 'Chroniony przez mechanizm odporności',
        };
      }
    }
  }

  // Optional heatmap annotation layer (never overrides blocked/unreached semantics into false compromise)
  if (heatmap.mode !== 'off' && heatmap.compatibleWithCurrentScope && heatmap.weights.size > 0) {
    for (const [cid, w] of heatmap.weights.entries()) {
      const existing = overlays[cid];
      const pct = Math.round(w * 100);
      const heatTag = `${heatmap.badgePrefix} ${pct}%`;
      if (!existing || existing.tone === 'dim') {
        overlays[cid] = {
          tone: w >= 0.65 ? 'warn' : 'info',
          badge: heatTag,
          subtitle: heatmap.title,
        };
      } else {
        overlays[cid] = {
          ...existing,
          subtitle: existing.subtitle ? `${existing.subtitle} · ${heatTag}` : heatTag,
        };
      }
    }
  }

  const legend: Array<{ tone: SimNodeOverlay['tone']; label: string }> = [
    { tone: 'entry', label: isEn ? 'Entry point' : 'Punkt wejścia' },
    { tone: 'crit', label: isEn ? 'Modelled compromised' : 'Skompromitowany (wg modelu)' },
    { tone: 'conditional', label: isEn ? 'Conditional step' : 'Scenariusz warunkowy' },
    { tone: 'ok', label: isEn ? 'Blocked step' : 'Krok zablokowany' },
    { tone: 'warn', label: isEn ? 'Indirect consequences' : 'Pośrednie konsekwencje' },
    { tone: 'dos', label: isEn ? 'DoS unavailable' : 'Niedostępny (DoS)' },
    { tone: 'resilience', label: isEn ? 'Protected (HA/Failover)' : 'Chroniony (HA/Failover)' },
    { tone: 'dim', label: isEn ? 'Unaffected / Unreached' : 'Nienaruszony / Nieosiągnięty' },
  ];

  return {
    overlays,
    highlightEdgeIds,
    blockedEdgeIds,
    animatedFlows,
    attackerOriginActive,
    legend,
    activeStep,
  };
}

export function buildScenarioComparisonMatrix(
  scenarios: AttackPathItem[],
  globalResult: AttackSimulationResult | null,
  includeGlobal: boolean,
  locale: AppLocale
): ScenarioComparisonMatrix {
  const isEn = locale === 'en';
  const columns: ScenarioComparisonColumn[] = [];

  if (includeGlobal && globalResult) {
    columns.push({
      id: '__global__',
      kind: 'global_propagation',
      label: isEn ? 'Global Attack Propagation' : 'Globalna propagacja ataku',
      sublabel: isEn
        ? `Multi-source · ${globalResult.summary.entry_count} entries`
        : `Wielopunktowa · ${globalResult.summary.entry_count} wejść`,
    });
  }

  for (const p of scenarios) {
    columns.push({
      id: p.id,
      kind: 'individual_scenario',
      label: buildIndividualScenarioTitle(p),
      sublabel: `${p.hop_count} ${isEn ? 'hops' : 'przejść'} · ${formatValidationStatusLabel(p.validation_status, locale)}`,
      validationStatus: p.validation_status,
    });
  }

  const classifications = new Map<string, PathNodeClassification>(
    scenarios.map((p) => [p.id, extractPathNodeClassification(p)])
  );

  const comparableRows: ScenarioComparisonRow[] = [];

  // 1. Model-compromised components
  {
    const cells: Record<string, ScenarioComparisonCell> = {};
    if (includeGlobal && globalResult) {
      cells['__global__'] = {
        formattedValue: String(globalResult.summary.compromised_count),
        state: 'estimated',
        stateLabel: formatMetricStateLabel('estimated', locale),
        note: isEn ? 'All breached branches combined' : 'Suma przełamanych gałęzi',
      };
    }
    for (const p of scenarios) {
      const cls = classifications.get(p.id)!;
      if (cls.isTopologicalOnly) {
        cells[p.id] = {
          formattedValue: formatMetricStateLabel('not_evaluated', locale),
          state: 'not_evaluated',
          stateLabel: formatMetricStateLabel('not_evaluated', locale),
          note: isEn
            ? `Topological only (${cls.pathNodeIds.length} on path — compromise not evaluated)`
            : `Tylko topologia (${cls.pathNodeIds.length} na ścieżce — kompromitacja nieoceniona)`,
        };
        continue;
      }
      const st: MetricDisplayState = p.validation_status === 'conditional' ? 'conditional' : 'estimated';
      cells[p.id] = {
        formattedValue: String(cls.compromisedNodeIds.length),
        state: st,
        stateLabel: formatMetricStateLabel(st, locale),
        note:
          cls.conditionalNodeIds.length > 0
            ? `+${cls.conditionalNodeIds.length} ${isEn ? 'conditional' : 'warunk.'}`
            : `${isEn ? 'of' : 'z'} ${cls.pathNodeIds.length} ${isEn ? 'on path' : 'na ścieżce'}`,
      };
    }
    comparableRows.push({
      metricId: 'compromised_components',
      label: isEn ? 'Model-Compromised Components' : 'Skompromitowane komponenty (wg modelu)',
      unit: isEn ? 'components' : 'komponenty',
      methodologyNote: includeGlobal
        ? isEn
          ? 'Global counts all components breached from all entry points; individual counts only allowed steps before any block on one path.'
          : 'Globalna zlicza wszystkie komponenty przełamane ze wszystkich wejść; indywidualna wyłącznie dopuszczone kroki przed ewentualną blokadą.'
        : undefined,
      cells,
    });
  }

  // 2. Blast Radius (unique impacted components)
  {
    const cells: Record<string, ScenarioComparisonCell> = {};
    if (includeGlobal && globalResult) {
      const gImpacted = new Set([
        ...(globalResult.graph_overlay.compromised_ids ?? []),
        ...(globalResult.graph_overlay.disrupted_ids ?? []),
        ...(globalResult.availability_impacts ?? []).map((d) => d.component_id),
      ]);
      cells['__global__'] = {
        formattedValue: String(gImpacted.size),
        state: 'estimated',
        stateLabel: formatMetricStateLabel('estimated', locale),
      };
    }
    for (const p of scenarios) {
      const br = p.metrics['blast_radius'];
      const st = resolveMetricDisplayState(br, p.validation_status);
      cells[p.id] = {
        formattedValue:
          br?.presence === 'available' && br.value !== null
            ? String(Math.round(br.value))
            : formatMetricStateLabel(st, locale),
        state: st,
        stateLabel: formatMetricStateLabel(st, locale),
      };
    }
    comparableRows.push({
      metricId: 'blast_radius',
      label: isEn ? 'Blast Radius (Unique Impacted)' : 'Zasięg konsekwencji (Blast Radius)',
      unit: isEn ? 'components' : 'komponenty',
      cells,
    });
  }

  // 3. Disrupted Business Services
  {
    const cells: Record<string, ScenarioComparisonCell> = {};
    if (includeGlobal && globalResult) {
      cells['__global__'] = {
        formattedValue: String(globalResult.summary.disrupted_business_count),
        state: 'estimated',
        stateLabel: formatMetricStateLabel('estimated', locale),
      };
    }
    for (const p of scenarios) {
      const hasCons = Boolean(p.consequences && (p.metrics['blast_radius'] || p.metrics['business_impact']));
      const st: MetricDisplayState = hasCons
        ? p.validation_status === 'conditional'
          ? 'conditional'
          : 'available'
        : 'not_evaluated';
      cells[p.id] = {
        formattedValue: hasCons
          ? String(p.consequences?.disrupted_business_ids.length ?? 0)
          : formatMetricStateLabel(st, locale),
        state: st,
        stateLabel: formatMetricStateLabel(st, locale),
      };
    }
    comparableRows.push({
      metricId: 'disrupted_business',
      label: isEn ? 'Disrupted Business Services' : 'Zakłócone usługi biznesowe',
      unit: isEn ? 'services' : 'usługi',
      cells,
    });
  }

  // 4. Potential Data Exposure (records)
  {
    const cells: Record<string, ScenarioComparisonCell> = {};
    if (includeGlobal && globalResult) {
      cells['__global__'] = {
        formattedValue: globalResult.summary.total_exposed_records.toLocaleString(
          isEn ? 'en-US' : 'pl-PL'
        ),
        state: 'conditional',
        stateLabel: formatMetricStateLabel('conditional', locale),
      };
    }
    for (const p of scenarios) {
      const de = p.metrics['data_exposure'];
      const st = resolveMetricDisplayState(de, p.validation_status);
      cells[p.id] = {
        formattedValue:
          de?.presence === 'available' && de.value !== null
            ? Math.round(de.value).toLocaleString(isEn ? 'en-US' : 'pl-PL')
            : formatMetricStateLabel(st, locale),
        state: st,
        stateLabel: formatMetricStateLabel(st, locale),
        note: de?.unavailable_reason ?? undefined,
      };
    }
    comparableRows.push({
      metricId: 'data_exposure',
      label: isEn ? 'Potential Data Exposure' : 'Potencjalna ekspozycja danych',
      unit: isEn ? 'records' : 'rekordy',
      cells,
    });
  }

  // 5. Estimated Recovery / Outage Horizon
  {
    const cells: Record<string, ScenarioComparisonCell> = {};
    if (includeGlobal && globalResult) {
      cells['__global__'] = {
        formattedValue: formatDurationHours(globalResult.summary.effective_outage_hours),
        state: 'conditional',
        stateLabel: formatMetricStateLabel('conditional', locale),
      };
    }
    for (const p of scenarios) {
      const rt = p.metrics['recovery_time'];
      const st = resolveMetricDisplayState(rt, p.validation_status);
      cells[p.id] = {
        formattedValue:
          rt?.presence === 'available' && rt.value !== null
            ? formatDurationHours(rt.value)
            : formatMetricStateLabel(st, locale),
        state: st,
        stateLabel: formatMetricStateLabel(st, locale),
        note: rt?.unavailable_reason ?? undefined,
      };
    }
    comparableRows.push({
      metricId: 'recovery_time',
      label: isEn ? 'Estimated Recovery / Outage Time' : 'Szacowany czas odtworzenia / przestoju',
      unit: 'h',
      cells,
    });
  }

  // 6. Worst-Case Scenario Loss (PLN)
  {
    const cells: Record<string, ScenarioComparisonCell> = {};
    if (includeGlobal && globalResult) {
      cells['__global__'] = {
        formattedValue: formatPln(globalResult.financial_impact.total_worst_case_loss_pln),
        state: 'conditional',
        stateLabel: formatMetricStateLabel('conditional', locale),
        note: isEn ? 'Aggregate multi-source worst case' : 'Zbiorczy scenariusz pesymistyczny',
      };
    }
    for (const p of scenarios) {
      const wc = p.metrics['worst_case_financial_loss'];
      const st = resolveMetricDisplayState(wc, p.validation_status);
      cells[p.id] = {
        formattedValue:
          wc?.presence === 'available' && wc.value !== null
            ? formatPln(wc.value)
            : formatMetricStateLabel(st, locale),
        state: st,
        stateLabel: formatMetricStateLabel(st, locale),
        note: wc?.unavailable_reason ?? undefined,
      };
    }
    comparableRows.push({
      metricId: 'worst_case_financial_loss',
      label: isEn ? 'Worst-Case Scenario Loss' : 'Strata w scenariuszu pesymistycznym',
      unit: 'PLN',
      cells,
    });
  }

  // Individual-only rows ONLY when NOT mixing with Global Propagation!
  if (!includeGlobal && scenarios.length >= 2) {
    const individualOnlyCriteria: Array<{
      id: string;
      labelPl: string;
      labelEn: string;
      unit: string;
      fmt: (v: number) => string;
    }> = [
      { id: 'shortest_path', labelPl: 'Liczba przejść (Hops)', labelEn: 'Path Hops', unit: 'hops', fmt: (v) => String(Math.round(v)) },
      { id: 'modelled_success_score', labelPl: 'Modelowa ocena skuteczności', labelEn: 'Modelled Success Score', unit: '0–1', fmt: (v) => v.toFixed(3) },
      { id: 'residual_risk', labelPl: 'Ryzyko rezydualne (Threat Modeling)', labelEn: 'Residual Risk (Threat Modeling)', unit: '0–25', fmt: (v) => v.toFixed(2) },
      { id: 'availability_impact', labelPl: 'Wpływ na dostępność', labelEn: 'Availability Impact', unit: '0–100', fmt: (v) => `${v.toFixed(1)}/100` },
      { id: 'confidentiality_impact', labelPl: 'Wpływ na poufność', labelEn: 'Confidentiality Impact', unit: '0–100', fmt: (v) => `${v.toFixed(1)}/100` },
      { id: 'integrity_impact', labelPl: 'Wpływ na integralność', labelEn: 'Integrity Impact', unit: '0–100', fmt: (v) => `${v.toFixed(1)}/100` },
      { id: 'downtime_cost', labelPl: 'Koszt niedostępności usług', labelEn: 'Downtime Cost', unit: 'PLN', fmt: (v) => formatPln(v) },
      { id: 'recovery_cost', labelPl: 'Koszt odtworzenia technicznego', labelEn: 'Recovery Cost', unit: 'PLN', fmt: (v) => formatPln(v) },
    ];
    for (const def of individualOnlyCriteria) {
      const anyPresent = scenarios.some((s) => Boolean(s.metrics[def.id]));
      if (!anyPresent) continue;
      const cells: Record<string, ScenarioComparisonCell> = {};
      for (const p of scenarios) {
        const mv = p.metrics[def.id];
        const st = resolveMetricDisplayState(mv, p.validation_status);
        cells[p.id] = {
          formattedValue:
            mv?.presence === 'available' && mv.value !== null
              ? def.fmt(mv.value)
              : formatMetricStateLabel(st, locale),
          state: st,
          stateLabel: formatMetricStateLabel(st, locale),
          note: mv?.unavailable_reason ?? undefined,
        };
      }
      comparableRows.push({
        metricId: def.id,
        label: isEn ? def.labelEn : def.labelPl,
        unit: def.unit,
        cells,
      });
    }
  }

  const nonComparableMetrics: NonComparableMetricNote[] = includeGlobal
    ? [
        {
          metricId: 'expected_financial_loss',
          label: isEn
            ? 'Global Cost-Model Loss vs Individual Expected Financial Loss'
            : 'Globalna strata modelu kosztowego vs Indywidualna oczekiwana strata finansowa',
          reason: isEn
            ? 'Global simulation reports cost-model-weighted aggregate loss across all breached components, whereas Individual Path Analysis honestly marks Expected Financial Loss unavailable due to the absence of a calibrated probability model.'
            : 'Globalna symulacja wylicza zbiorczą stratę wg wybranego modelu kosztowego, natomiast analiza indywidualnych ścieżek oznacza Oczekiwaną stratę finansową jako niedostępną (brak skalibrowanego modelu probabilistycznego).',
        },
        {
          metricId: 'modelled_success_score',
          label: isEn
            ? 'Global Max Compromise Score vs Individual Path Score'
            : 'Globalny maks. wynik kompromitacji vs Modelowy wynik pojedynczej ścieżki',
          reason: isEn
            ? 'Global reports the highest modelled reach score across all branches, while an individual path computes the cumulative transition score along one specific edge chain.'
            : 'Globalna propagacja zwraca najwyższy wynik dotarcia spośród wszystkich gałęzi, podczas gdy ścieżka indywidualna liczy wynik kumulatywny wzdłuż jednej konkretnej sekwencji relacji.',
        },
        {
          metricId: 'path_only_metrics',
          label: isEn
            ? 'Path Length, Complexity & Threat Modeling Path Risk'
            : 'Długość ścieżki, złożoność i ryzyko ścieżki (Threat Modeling)',
          reason: isEn
            ? 'Defined strictly for an ordered linear sequence of hops; not defined on a multi-source global propagation graph.'
            : 'Zdefiniowane wyłącznie dla uporządkowanej sekwencji przejść pojedynczej ścieżki; nie mają odpowiednika dla wielopunktowego grafu propagacji.',
        },
      ]
    : [
        {
          metricId: 'expected_financial_loss',
          label: isEn ? 'Expected Financial Loss (E[L])' : 'Oczekiwana strata finansowa (E[L])',
          reason: isEn ? EXPECTED_EFL_REASON_EN : EXPECTED_EFL_REASON_PL,
        },
      ];

  const generalMethodologyCaveat = includeGlobal
    ? isEn
      ? 'Global Attack Propagation and Individual Attack Scenarios use different algorithms and assumptions (e.g. conditional path assumptions, worst_case_stress multipliers, and backup/HA rules). Do NOT assume the Global Propagation value must always be greater than or equal to every Individual Attack Scenario.'
      : 'Globalna propagacja ataku i Indywidualne scenariusze ataku stosują odmienne algorytmy oraz założenia (np. scenariusze warunkowe, mnożniki worst_case_stress, reguły HA/failover). NIE należy zakładać, że wynik Globalnej propagacji musi być zawsze większy lub równy każdemu indywidualnemu scenariuszowi.'
    : isEn
      ? 'Only metrics with matching units and definitions are compared side-by-side. Missing or unevaluated metrics are labeled explicitly and never replaced with 0.'
      : 'Porównywane są wyłącznie metryki o zgodnych jednostkach i znaczeniu metodologicznym. Brakujące lub nieobliczone metryki są jawnie oznaczone i nigdy nie są zastępowane zerem.';

  return {
    columns,
    comparableRows,
    nonComparableMetrics,
    generalMethodologyCaveat,
  };
}
