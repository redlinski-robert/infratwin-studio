import { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  BookOpen,
  ChevronDown,
  ChevronRight,
  CloudLightning,
  Flame,
  GitCompare,
  HardDrive,
  Info,
  Play,
  Receipt,
  Scale,
  ShieldCheck,
  Sliders,
  Zap,
} from 'lucide-react';
import { api } from '../api/client';
import { useI18n, type I18nKey } from '../i18n';
import { useWorkspaceStore } from '../state/workspaceStore';
import type {
  AggregationMethod,
  CompatibilityMode,
  ComponentThresholdOverride,
  ComponentTypeDef,
  CostModelKey,
  FailureMode,
  FailureNodeStatus,
  FailurePropagationModelDescriptor,
  FailurePropagationParamsInput,
  FailureSimPreset,
  FailureSimulationCompareResult,
  FailureSimulationResult,
  InfraModel,
  LinearThresholdVariant,
  PropagationModelId,
  SignalDefinitionItem,
  SimulationEventDomain,
  SimulationEventEvaluationResponse,
  SimulationEventItem,
  WeightNormalizationPolicy,
} from '../types/infratwin';
import {
  formatDurationHours,
  formatInt,
  formatPln,
  getDurationUnitSpec,
  type ConfidenceLevel,
  type DurationUnit,
} from '../utils/format';
import { CostLedgerModal, type LedgerFilterKey } from './CostLedgerModal';
import { CostModelSelector } from './CostModelSelector';
import { DurationControl } from './DurationControl';
import {
  FAILURE_STATUS_META,
  FailureComponentExplainabilityPanel,
  FailureModelComparisonPanel,
} from './FailurePropagationExplainPanel';
import { ModelHelpPopover } from './ModelHelpPopover';
import { SimulationGraphPreview, type SimNodeOverlay } from './SimulationGraphPreview';
import { DEFAULT_RELATION_TYPE_WEIGHTS } from '../utils/dependencyGroups';

interface FailureSimulatorTabProps {
  hasTwin: boolean;
  projectId?: string;
  twinId?: string;
  revision?: number;
  model: InfraModel;
  types: ComponentTypeDef[];
  preset?: FailureSimPreset | null;
  onFocusComponent: (componentId: string, fieldKey?: string, profile?: string) => void;
  onResultReady?: (
    result: FailureSimulationResult,
    meta: { model: InfraModel; twinId: string; revision: number }
  ) => void;
}

const FAILURE_MODES: { value: FailureMode; label: string; desc: string }[] = [
  {
    value: 'crash_outage',
    label: 'Awaria / Crash (nagła niedostępność)',
    desc: 'Zatrzymanie hosta, bazy lub usługi bez zniszczenia danych na dysku.',
  },
  {
    value: 'power_outage',
    label: 'Tymczasowy brak prądu (zanik zasilania)',
    desc: 'Odwracalna utrata zasilania bez fizycznego zniszczenia sprzętu (0 PLN CAPEX wymiany); bufory UPS/ATS mogą pochłonąć zdarzenie.',
  },
  {
    value: 'hardware_destruction',
    label: 'Fizyczne zniszczenie sprzętu / pożar DC',
    desc: 'Utrata sprzętu i lokalnych dysków - wymaga wymiany CAPEX i odtworzenia z backupu.',
  },
  {
    value: 'data_corruption',
    label: 'Korupcja danych (błąd migracji / macierzy)',
    desc: 'Uszkodzenie spójności danych wymagające cofnięcia do punktu RPO.',
  },
  {
    value: 'network_partition',
    label: 'Partycja sieciowa / izolacja',
    desc: 'Utrata łączności sieciowej pomiędzy warstwami architektury.',
  },
  {
    value: 'degradation_50pct',
    label: 'Degradacja wydajności (-50%)',
    desc: 'Przeciążenie lub częściowa niesprawność powodująca spadek SLA i opóźnienia.',
  },
  {
    value: 'disk_exhaustion',
    label: 'Wyczerpanie przestrzeni dyskowej (100% disk full)',
    desc: 'Zablokowanie zapisów i logów na komponencie po zapełnieniu wolumenu.',
  },
  {
    value: 'dns_failure',
    label: 'Awaria DNS / rozwiązywania nazw',
    desc: 'Utrata zdolności rozwiązywania nazw usług w sieci.',
  },
  {
    value: 'iam_outage',
    label: 'Awaria IAM / dostawcy tożsamości',
    desc: 'Niedostępność uwierzytelniania i wydawania tokenów (wpływ zależy od fail_closed).',
  },
  {
    value: 'certificate_expiration',
    label: 'Wygaśnięcie certyfikatu TLS',
    desc: 'Odrzucanie połączeń szyfrowanych TLS po wygaśnięciu certyfikatu.',
  },
];

const FALLBACK_MODEL_DESCRIPTORS: Record<PropagationModelId, FailurePropagationModelDescriptor> = {
  deterministic_bfs: {
    id: 'deterministic_bfs',
    name: 'Deterministic Cascade (BFS)',
    version: '1.1.0',
    short_description:
      'Domyślny, deterministyczny model binarnej propagacji wszerz (BFS) z pełną kompatybilnością wsteczną oraz obsługą reguł logicznych i odporności HA/DR.',
    applicability:
      'Szybka analiza najgorszego przypadku (blast radius), pojedynczych punktów awarii (SPOF), kaskad hostingowych i ciągłości biznesowej.',
    classical_basis: 'Breadth-First Search (BFS) na skierowanym grafie zależności.',
    infratwin_adaptation:
      'Uwzględnia semantykę kierunków relacji (HOSTED_ON, REQUIRES, ROUTES_TO), mechanizmy HA/Failover/Replikacji, reguły AND/OR/K-of-N oraz 9-wymiarowy stan komponentu.',
    limitations: [
      'Modeluje głównie stany dyskretne (sprawny / zdegradowany / niedostępny) bez ciągłej propagacji stopnia degradacji.',
      'Nie agreguje skumulowanego wpływu wielu częściowych lub miękkich zależności.',
    ],
    assumptions: [
      'Każda krytyczna zależność twarda nieschroniona przez HA/Failover powoduje pełną awarię kaskadową.',
      'Iteracje BFS oznaczają abstrakcyjną odległość przyczynową, nie czas rzeczywisty.',
    ],
    default_parameters: { compatibility_mode: 'standard', max_iterations: 100 },
    parameter_schema: {},
    supports_partial_degradation: false,
    supports_cycles: true,
    deterministic: true,
  },
  weighted_cascade: {
    id: 'weighted_cascade',
    name: 'Weighted Dependency Cascade',
    version: '1.0.0',
    short_description:
      'Deterministyczny model propagacji częściowej degradacji [0, 1] z wagami zależności i synchronicznym wyznaczaniem punktu stałego (bezpieczny dla cykli).',
    applicability:
      'Architektury, w których awaria jednej zależności (np. cache, raportowanie, analityka) powoduje zróżnicowaną częściową degradację zamiast binarnego upadku.',
    classical_basis: 'Deterministyczna iteracja punktu stałego (Jacobi fixed-point) na grafie ważonym.',
    infratwin_adaptation:
      'Łączy impact(i,j)=degradation(i)×weight(i,j) i trzy metody agregacji z twardymi regułami AND/OR/K-of-N oraz odpornością HA/Failover.',
    limitations: [
      'Wymaga wag zależności (w razie braku stosuje domyślne wagi dla typów relacji — widoczne w ostrzeżeniu).',
      'Multiplicative Complement jest operatorem algebraicznym malejących przyrostów, a NIE rzeczywistym prawdopodobieństwem awarii.',
    ],
    assumptions: [
      'Domyślna agregacja Maximum ogranicza niekontrolowaną kumulację wpływów w grafach gęstych i cyklicznych.',
      'Twarde niespełnione zależności (HOSTED_ON, dependency_mode=hard, wymagane grupy logiczne) nie mogą zostać zamaskowane niską wagą.',
    ],
    default_parameters: {
      aggregation_method: 'maximum',
      default_dependency_weight: 0.8,
      failure_threshold: 0.85,
      min_degradation_threshold: 0.05,
      convergence_epsilon: 0.0001,
      max_iterations: 100,
    },
    parameter_schema: {},
    supports_partial_degradation: true,
    supports_cycles: true,
    deterministic: true,
  },
  linear_threshold: {
    id: 'linear_threshold',
    name: 'Linear Threshold Cascade',
    version: '1.0.0',
    short_description:
      'Model progowy (Linear Threshold Model), w którym komponent ulega degradacji lub awarii po przekroczeniu progu skumulowanego wpływu niesprawnych zależności.',
    applicability:
      'Systemy z wieloma równoległymi zależnościami (np. baza + cache + zewnętrzne API), gdzie utrata jednej powoduje degradację, a dopiero kombinacja kilku — pełną awarię.',
    classical_basis: 'Linear Threshold Model (Granovetter 1978; Kempe–Kleinberg–Tardos 2003).',
    infratwin_adaptation:
      'Udostępnia klasyczny binarny wariant LTM oraz wariant infrastrukturalny z częściową degradacją, dwoma progami (degradacja/awaria) i opcjonalną normalizacją wag nie-twardych.',
    limitations: [
      'Wymaga sensownej kalibracji wag i progów komponentów (w razie braku stosuje domyślne progi 0.20 / 0.60).',
      'Automatyczna normalizacja wag nie modyfikuje zależności twardych (HOSTED_ON / dependency_mode=hard).',
    ],
    assumptions: [
      'Próg degradacji nie może przekraczać progu pełnej awarii.',
      'Przekroczenie progu następuje przy równości lub większej wartości (impact >= threshold).',
    ],
    default_parameters: {
      ltm_variant: 'extended_infrastructure',
      degradation_threshold: 0.2,
      failure_threshold: 0.6,
      weight_normalization: 'none',
      max_iterations: 100,
    },
    parameter_schema: {},
    supports_partial_degradation: true,
    supports_cycles: true,
    deterministic: true,
  },
};

const EDITABLE_REL_WEIGHT_KEYS = [
  'REQUIRES',
  'READS_WRITES',
  'CALLS_API',
  'ROUTES_TO',
  'CONNECTS_TO',
  'AUTHENTICATES_VIA',
  'OPTIONAL',
];

const DEFAULT_REL_WEIGHTS_FALLBACK: Record<string, number> = { ...DEFAULT_RELATION_TYPE_WEIGHTS };

type StatusFilterKey = 'all' | FailureNodeStatus;

export function FailureSimulatorTab({
  hasTwin,
  projectId = '',
  twinId = '',
  revision = 0,
  model,
  types,
  preset = null,
  onFocusComponent,
  onResultReady,
}: FailureSimulatorTabProps) {
  const { locale, t } = useI18n();
  const isEn = locale === 'en';
  const behavioralLibrariesVersion = useWorkspaceStore((s) => s.view.behavioralLibrariesVersion);
  // Core scenario controls
  const [failedIds, setFailedIds] = useState<string[]>([]);
  const [failedDomainIds, setFailedDomainIds] = useState<string[]>([]);
  const [mode, setMode] = useState<FailureMode>('crash_outage');
  const [costModel, setCostModel] = useState<CostModelKey>('ponemon_ibm');
  const [durationValue, setDurationValue] = useState<number>(8);
  const [durationUnit, setDurationUnit] = useState<DurationUnit>('hours');
  const [autoMttr, setAutoMttr] = useState(false);
  const [degradedImpactPct, setDegradedImpactPct] = useState<number>(35);
  const [haWorks, setHaWorks] = useState(true);
  const [failoverWorks, setFailoverWorks] = useState(true);
  const [replicationWorks, setReplicationWorks] = useState(true);

  // Propagation model selection & mode (Single vs Compare)
  const [viewMode, setViewMode] = useState<'single' | 'compare'>('single');
  const [propagationModel, setPropagationModel] = useState<PropagationModelId>('deterministic_bfs');
  const [compareModels, setCompareModels] = useState<PropagationModelId[]>([
    'deterministic_bfs',
    'weighted_cascade',
    'linear_threshold',
  ]);
  const [modelDescriptors, setModelDescriptors] = useState<
    Record<PropagationModelId, FailurePropagationModelDescriptor>
  >(FALLBACK_MODEL_DESCRIPTORS);
  const [defaultRelWeights, setDefaultRelWeights] = useState<Record<string, number>>(
    DEFAULT_REL_WEIGHTS_FALLBACK
  );

  // Dynamic model parameters
  const [compatibilityMode, setCompatibilityMode] = useState<CompatibilityMode>('standard');
  const [aggregationMethod, setAggregationMethod] = useState<AggregationMethod>('maximum');
  const [defaultDepWeight, setDefaultDepWeight] = useState<number>(0.8);
  const [weightedFailThreshold, setWeightedFailThreshold] = useState<number>(0.85);
  const [minDegThreshold, setMinDegThreshold] = useState<number>(0.05);
  const [convergenceEpsilon, setConvergenceEpsilon] = useState<number>(0.0001);

  const [ltmVariant, setLtmVariant] = useState<LinearThresholdVariant>('extended_infrastructure');
  const [ltmDegThreshold, setLtmDegThreshold] = useState<number>(0.2);
  const [ltmFailThreshold, setLtmFailThreshold] = useState<number>(0.6);
  const [weightNormalization, setWeightNormalization] = useState<WeightNormalizationPolicy>('none');

  // Advanced settings
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [maxIterations, setMaxIterations] = useState<number>(100);
  const [sourceDegradationOverride, setSourceDegradationOverride] = useState<string>('');
  const [relWeightOverrides, setRelWeightOverrides] = useState<Record<string, string>>({});
  const [compThresholdOverrides, setCompThresholdOverrides] = useState<
    Record<string, ComponentThresholdOverride>
  >({});
  const [overrideTargetCompId, setOverrideTargetCompId] = useState<string>('');
  const [overrideDegVal, setOverrideDegVal] = useState<string>('0.20');
  const [overrideFailVal, setOverrideFailVal] = useState<string>('0.60');

  // Execution & results state
  const [running, setRunning] = useState(false);
  const [err, setErr] = useState('');
  const [result, setResult] = useState<FailureSimulationResult | null>(null);
  const [compareResult, setCompareResult] = useState<FailureSimulationCompareResult | null>(null);

  // ADR-016 Phase 4: Optional global Signal disturbance bridge
  const [availableSignals, setAvailableSignals] = useState<SignalDefinitionItem[]>([]);
  const [disturbanceSignalId, setDisturbanceSignalId] = useState<string>('');

  // Modular Simulation Events Library bridge (6-domain catalog + Event Flow + SignalRef Monte Carlo)
  const [availableEvents, setAvailableEvents] = useState<SimulationEventItem[]>([]);
  const [selectedEventId, setSelectedEventId] = useState<string>('');
  const [eventSeed, setEventSeed] = useState<number>(42);
  const [eventMonteCarloRuns, setEventMonteCarloRuns] = useState<number>(1);
  const [eventUseStochasticDuration, setEventUseStochasticDuration] = useState<boolean>(false);

  // Interactive visualization filters & explainability inspector
  const [statusFilter, setStatusFilter] = useState<StatusFilterKey>('all');
  const [selectedIteration, setSelectedIteration] = useState<number | null>(null);
  const [showEdgeWeights, setShowEdgeWeights] = useState(false);
  const [showThresholdLabels, setShowThresholdLabels] = useState(false);
  const [inspectedComponentId, setInspectedComponentId] = useState<string | null>(null);

  const [ledgerModal, setLedgerModal] = useState<{ open: boolean; filter: LedgerFilterKey; title: string }>({
    open: false,
    filter: 'all',
    title: 'Wyciąg strat uszkodzenia infrastruktury',
  });

  // Load backend model catalog metadata (non-blocking; keeps instant fallback)
  useEffect(() => {
    let active = true;
    if (typeof api.listFailurePropagationModels !== 'function') return;
    api
      .listFailurePropagationModels()
      .then((resp) => {
        if (!active || !resp?.models) return;
        const next: Record<PropagationModelId, FailurePropagationModelDescriptor> = {
          ...FALLBACK_MODEL_DESCRIPTORS,
        };
        for (const m of resp.models) {
          next[m.id] = m;
        }
        setModelDescriptors(next);
        if (resp.default_relation_type_weights) {
          setDefaultRelWeights({ ...DEFAULT_REL_WEIGHTS_FALLBACK, ...resp.default_relation_type_weights });
        }
      })
      .catch(() => {
        // Fallback descriptors remain active if offline or mocked in tests
      });
    return () => {
      active = false;
    };
  }, []);

  // Load BAS Signal library entries for optional disturbance bridge
  useEffect(() => {
    let active = true;
    if (!projectId || typeof api.listSignals !== 'function') {
      setAvailableSignals([]);
      return;
    }
    api
      .listSignals(projectId)
      .then((items) => {
        if (active && Array.isArray(items)) setAvailableSignals(items);
      })
      .catch(() => {
        if (active) setAvailableSignals([]);
      });
    return () => {
      active = false;
    };
  }, [projectId, behavioralLibrariesVersion]);

  // Load Simulation Events library entries for optional modular event bridge
  useEffect(() => {
    let active = true;
    if (!projectId || typeof api.listSimulationEvents !== 'function') {
      setAvailableEvents([]);
      return;
    }
    api
      .listSimulationEvents(projectId)
      .then((items) => {
        if (active && Array.isArray(items)) setAvailableEvents(items);
      })
      .catch(() => {
        if (active) setAvailableEvents([]);
      });
    return () => {
      active = false;
    };
  }, [projectId, behavioralLibrariesVersion]);

  const eventsByDomain = useMemo(() => {
    const order: SimulationEventDomain[] = [
      'physical',
      'os_process',
      'network',
      'data_storage',
      'application',
      'operational',
    ];
    return order
      .map((dom) => ({
        domain: dom,
        items: availableEvents.filter((e) => e.domain === dom),
      }))
      .filter((g) => g.items.length > 0);
  }, [availableEvents]);

  const selectedEventObj = useMemo(
    () => availableEvents.find((e) => e.id === selectedEventId || e.key === selectedEventId) ?? null,
    [availableEvents, selectedEventId]
  );

  const matchedPresetIds = useMemo(() => {
    if (!preset) return [];
    const modelIds = new Set(model.components.map((c) => c.id));
    return preset.failed_component_ids.filter((id) => modelIds.has(id));
  }, [model.components, preset]);

  const activeHistoricalPreset = preset && matchedPresetIds.length > 0 ? preset : null;

  const availableFailureDomains = useMemo(() => {
    const counts = new Map<string, number>();
    for (const c of model.components) {
      const raw = c.properties?.failure_domain;
      if (typeof raw === 'string' && raw.trim()) {
        const key = raw.trim().replace(/^fd:/, '');
        counts.set(key, (counts.get(key) ?? 0) + 1);
      }
    }
    return Array.from(counts.entries())
      .sort((a, b) => a[0].localeCompare(b[0]))
      .map(([id, count]) => ({ id, count }));
  }, [model.components]);

  const toggleDomainId = (domId: string) => {
    setFailedDomainIds((prev) =>
      prev.includes(domId) ? prev.filter((x) => x !== domId) : [...prev, domId]
    );
  };

  useEffect(() => {
    setResult(null);
    setCompareResult(null);
    setInspectedComponentId(null);
    setSelectedIteration(null);
    setStatusFilter('all');
    setErr('');
    if (preset) {
      const modelIds = new Set(model.components.map((c) => c.id));
      const matched = preset.failed_component_ids.filter((id) => modelIds.has(id));
      const presetDomains = (preset.failed_domain_ids ?? []).map((d) => d.trim().replace(/^fd:/, '')).filter(Boolean);
      if (matched.length > 0 || presetDomains.length > 0 || preset.event_definition_id) {
        setFailedIds(matched);
        setFailedDomainIds(presetDomains);
        setMode(preset.failure_mode);
        setPropagationModel(preset.propagation_model);
        setHaWorks(preset.ha_works);
        setFailoverWorks(preset.failover_works);
        setReplicationWorks(preset.replication_works);
        setSelectedEventId(preset.event_definition_id ?? '');
        setViewMode('single');
        return;
      }
    }
    setFailedIds([]);
    setFailedDomainIds([]);
    setSelectedEventId('');
  }, [model, preset]);

  const typeMap = useMemo(
    () => new Map(types.map((t) => [`${t.key}@${t.version}`, t])),
    [types]
  );

  // Inspect model for explicit weights / thresholds to show honest missing-data guidance (Section 12)
  const modelConfigStats = useMemo(() => {
    let explicitWeightEdges = 0;
    for (const r of model.relationships) {
      if (typeof r.properties?.dependency_weight === 'number') explicitWeightEdges += 1;
    }
    let explicitThresholdNodes = 0;
    for (const c of model.components) {
      if (
        typeof c.properties?.failure_threshold === 'number' ||
        typeof c.properties?.degradation_threshold === 'number'
      ) {
        explicitThresholdNodes += 1;
      }
    }
    return {
      totalEdges: model.relationships.length,
      explicitWeightEdges,
      totalNodes: model.components.length,
      explicitThresholdNodes,
    };
  }, [model.components, model.relationships]);

  // Client-side parameter validation (Section 6 & 15)
  const paramValidationError = useMemo(() => {
    if (propagationModel === 'weighted_cascade' || (viewMode === 'compare' && compareModels.includes('weighted_cascade'))) {
      if (!Number.isFinite(minDegThreshold) || !Number.isFinite(weightedFailThreshold)) {
        return 'Progi degradacji i awarii muszą być skończonymi liczbami.';
      }
      if (minDegThreshold > weightedFailThreshold) {
        return `Minimalny próg degradacji (${minDegThreshold}) nie może być wyższy niż próg pełnej awarii (${weightedFailThreshold}).`;
      }
    }
    if (propagationModel === 'linear_threshold' || (viewMode === 'compare' && compareModels.includes('linear_threshold'))) {
      if (!Number.isFinite(ltmDegThreshold) || !Number.isFinite(ltmFailThreshold)) {
        return 'Progi LTM muszą być skończonymi liczbami.';
      }
      if (ltmDegThreshold > ltmFailThreshold) {
        return `Próg degradacji LTM (${ltmDegThreshold}) nie może być wyższy niż próg pełnej awarii (${ltmFailThreshold}).`;
      }
    }
    if (sourceDegradationOverride.trim() !== '') {
      const sd = Number(sourceDegradationOverride);
      if (!Number.isFinite(sd) || sd <= 0 || sd > 1) {
        return 'Początkowy stopień degradacji źródła musi mieścić się w przedziale (0, 1].';
      }
    }
    return '';
  }, [
    propagationModel,
    viewMode,
    compareModels,
    minDegThreshold,
    weightedFailThreshold,
    ltmDegThreshold,
    ltmFailThreshold,
    sourceDegradationOverride,
  ]);

  // Quick disaster presets based on current model
  const presets = useMemo(() => {
    const list: { label: string; ids: string[]; mode: FailureMode }[] = [];
    const hosts = model.components.filter(
      (c) => typeMap.get(`${c.type_key}@${c.type_version}`)?.resource_role === 'provider'
    );
    if (hosts.length > 0) {
      list.push({ label: `Awaria hosta ${hosts[0].name}`, ids: [hosts[0].id], mode: 'crash_outage' });
      list.push({
        label: `Pożar / zniszczenie ${hosts[0].name}`,
        ids: [hosts[0].id],
        mode: 'hardware_destruction',
      });
    }
    const byLoc = new Map<string, string[]>();
    for (const c of model.components) {
      if (typeof c.properties.location === 'string' && c.properties.location.trim()) {
        const loc = c.properties.location.trim();
        byLoc.set(loc, [...(byLoc.get(loc) ?? []), c.id]);
      }
    }
    for (const [loc, ids] of byLoc.entries()) {
      list.push({ label: `Awaria DC: ${loc} (${ids.length})`, ids, mode: 'hardware_destruction' });
    }
    const dbs = model.components.filter(
      (c) => typeMap.get(`${c.type_key}@${c.type_version}`)?.category === 'Database'
    );
    if (dbs.length > 0) {
      list.push({ label: `Korupcja bazy ${dbs[0].name}`, ids: [dbs[0].id], mode: 'data_corruption' });
    }
    const net = model.components.filter(
      (c) => typeMap.get(`${c.type_key}@${c.type_version}`)?.category === 'Network'
    );
    if (net.length > 0) {
      list.push({ label: `Awaria sieci (${net[0].name})`, ids: [net[0].id], mode: 'network_partition' });
    }
    return list.slice(0, 6);
  }, [model.components, typeMap]);

  const toggleId = (id: string) => {
    setFailedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const quickDefaultScenario = useMemo<{ label: string; ids: string[]; mode: FailureMode } | null>(() => {
    if (activeHistoricalPreset && matchedPresetIds.length > 0) {
      return {
        label: activeHistoricalPreset.label,
        ids: matchedPresetIds,
        mode: activeHistoricalPreset.failure_mode,
      };
    }
    if (presets.length > 0) return presets[0];
    if (model.components.length > 0) {
      return {
        label: `Awaria ${model.components[0].name}`,
        ids: [model.components[0].id],
        mode: 'crash_outage',
      };
    }
    return null;
  }, [activeHistoricalPreset, matchedPresetIds, presets, model.components]);

  const runQuickDefaultSim = () => {
    if (!quickDefaultScenario) return;
    setFailedIds(quickDefaultScenario.ids);
    setMode(quickDefaultScenario.mode);
    void runSim(quickDefaultScenario.ids, quickDefaultScenario.mode);
  };

  const toggleCompareModel = (mid: PropagationModelId) => {
    setCompareModels((prev) =>
      prev.includes(mid) ? prev.filter((x) => x !== mid) : [...prev, mid]
    );
  };

  const buildParamsForModel = (mid: PropagationModelId): FailurePropagationParamsInput => {
    const parsedRelWeights: Record<string, number> = {};
    for (const [rk, raw] of Object.entries(relWeightOverrides)) {
      const trimmed = raw.trim();
      if (trimmed !== '') {
        const num = Number(trimmed);
        if (Number.isFinite(num) && num >= 0 && num <= 1) {
          parsedRelWeights[rk] = num;
        }
      }
    }
    const parsedSourceDeg =
      sourceDegradationOverride.trim() !== '' ? Number(sourceDegradationOverride) : null;

    if (mid === 'deterministic_bfs') {
      return {
        compatibility_mode: compatibilityMode,
        max_iterations: maxIterations,
        source_degradation: parsedSourceDeg,
      };
    }
    if (mid === 'weighted_cascade') {
      return {
        aggregation_method: aggregationMethod,
        default_dependency_weight: defaultDepWeight,
        failure_threshold: weightedFailThreshold,
        min_degradation_threshold: minDegThreshold,
        convergence_epsilon: convergenceEpsilon,
        max_iterations: maxIterations,
        relation_type_weights: parsedRelWeights,
        component_thresholds: compThresholdOverrides,
        source_degradation: parsedSourceDeg,
      };
    }
    return {
      ltm_variant: ltmVariant,
      degradation_threshold: ltmDegThreshold,
      failure_threshold: ltmFailThreshold,
      weight_normalization: weightNormalization,
      max_iterations: maxIterations,
      relation_type_weights: parsedRelWeights,
      component_thresholds: compThresholdOverrides,
      source_degradation: parsedSourceDeg,
    };
  };

  const computeHours = () => {
    const unitSpec = getDurationUnitSpec(durationUnit);
    return Math.max(0.01, Math.min(8760, Number((durationValue * unitSpec.hoursPerUnit).toFixed(4))));
  };

  const runSim = async (overrideIds?: string[], overrideMode?: FailureMode) => {
    const targetIds = overrideIds ?? failedIds;
    const targetDomainIds = overrideIds ? [] : failedDomainIds;
    const targetMode = overrideMode ?? mode;
    if (targetIds.length === 0 && targetDomainIds.length === 0 && !selectedEventId) {
      setErr('Zaznacz co najmniej jeden komponent, domenę awarii lub zdarzenie symulacyjne.');
      return;
    }
    if (paramValidationError) {
      setErr(paramValidationError);
      return;
    }
    setRunning(true);
    setErr('');
    setSelectedIteration(null);
    setStatusFilter('all');
    try {
      const computedHours = computeHours();
      const effectiveDurationHours =
        autoMttr || (Boolean(selectedEventId) && eventUseStochasticDuration) ? null : computedHours;
      const startModel = model;
      const startTwinId = twinId;
      const startRevision = revision;
      const parsedSourceDeg =
        sourceDegradationOverride.trim() !== '' ? Number(sourceDegradationOverride) : null;

      if (viewMode === 'compare') {
        if (compareModels.length < 2) {
          setErr('Wybierz co najmniej 2 modele propagacji do porównania.');
          setRunning(false);
          return;
        }
        const cmp = await api.compareFailureSimulations({
          model: startModel,
          failed_component_ids: targetIds,
          ...(targetDomainIds.length > 0 ? { failed_domain_ids: targetDomainIds } : {}),
          failure_mode: targetMode,
          duration_hours: effectiveDurationHours,
          ha_works: haWorks,
          failover_works: failoverWorks,
          replication_works: replicationWorks,
          degraded_impact_pct: degradedImpactPct,
          cost_model: costModel,
          source_degradation: parsedSourceDeg,
          models: compareModels.map((mid) => ({
            model_id: mid,
            params: buildParamsForModel(mid),
            compatibility_mode: mid === 'deterministic_bfs' ? compatibilityMode : 'standard',
          })),
          ...(disturbanceSignalId
            ? {
                project_id: projectId || undefined,
                disturbance_signal_id: disturbanceSignalId,
              }
            : {}),
          ...(selectedEventId
            ? {
                project_id: projectId || undefined,
                event_definition_id: selectedEventId,
                event_seed: Math.max(0, Math.round(eventSeed)),
                event_monte_carlo_runs: Math.max(1, Math.min(50, Math.round(eventMonteCarloRuns))),
                event_use_stochastic_duration: eventUseStochasticDuration,
              }
            : {}),
        });
        setCompareResult(cmp);
        const firstRes = Object.values(cmp.results_by_model)[0];
        if (firstRes) {
          onResultReady?.(firstRes, { model: startModel, twinId: startTwinId, revision: startRevision });
        }
      } else {
        const res = await api.runFailureSimulation({
          model: startModel,
          failed_component_ids: targetIds,
          ...(targetDomainIds.length > 0 ? { failed_domain_ids: targetDomainIds } : {}),
          failure_mode: targetMode,
          duration_hours: effectiveDurationHours,
          ha_works: haWorks,
          failover_works: failoverWorks,
          replication_works: replicationWorks,
          degraded_impact_pct: degradedImpactPct,
          cost_model: costModel,
          propagation_model: propagationModel,
          propagation_params: buildParamsForModel(propagationModel),
          source_degradation: parsedSourceDeg,
          compatibility_mode: propagationModel === 'deterministic_bfs' ? compatibilityMode : 'standard',
          ...(disturbanceSignalId
            ? {
                project_id: projectId || undefined,
                disturbance_signal_id: disturbanceSignalId,
              }
            : {}),
          ...(selectedEventId
            ? {
                project_id: projectId || undefined,
                event_definition_id: selectedEventId,
                event_seed: Math.max(0, Math.round(eventSeed)),
                event_monte_carlo_runs: Math.max(1, Math.min(50, Math.round(eventMonteCarloRuns))),
                event_use_stochastic_duration: eventUseStochasticDuration,
              }
            : {}),
        });
        setResult(res);
        setCompareResult(null);
        setInspectedComponentId(null);
        onResultReady?.(res, { model: startModel, twinId: startTwinId, revision: startRevision });
      }
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setRunning(false);
    }
  };

  // Max iteration index available in result for step scrubber
  const maxIterIndex = useMemo(() => {
    const snaps = result?.iterations ?? [];
    if (snaps.length === 0) return 0;
    return Math.max(...snaps.map((s) => s.iteration));
  }, [result]);

  // Compute graph overlays respecting status filter, iteration scrubber, HA/Failover distinction, degradation %, and indeterminate
  const graphOverlays = useMemo(() => {
    const map: Record<string, SimNodeOverlay> = {};
    if (!result) return map;
    const ov = result.graph_overlay;
    const directSet = new Set(ov.failed_direct_ids);
    const cascadeSet = new Set(ov.failed_cascade_ids);
    const degSet = new Set(ov.degraded_ids);
    const protSet = new Set(ov.protected_ids);
    const indetSet = new Set(ov.indeterminate_ids ?? []);
    const degById = ov.degradation_by_id ?? {};
    const iterById = ov.iteration_by_id ?? {};
    const protKindById = ov.protection_kind_by_id ?? {};
    const compStates = result.component_states ?? {};

    for (const c of model.components) {
      let status: FailureNodeStatus = 'healthy';
      if (directSet.has(c.id)) status = 'failed_direct';
      else if (cascadeSet.has(c.id)) status = 'failed_cascade';
      else if (indetSet.has(c.id)) status = 'indeterminate';
      else if (degSet.has(c.id)) status = 'degraded';
      else if (protSet.has(c.id)) status = 'protected_failover';

      const changedAt = iterById[c.id];
      const hiddenByIter =
        selectedIteration !== null && status !== 'healthy' && typeof changedAt === 'number' && changedAt > selectedIteration;
      const hiddenByFilter = statusFilter !== 'all' && status !== statusFilter;

      if (hiddenByIter || hiddenByFilter) {
        map[c.id] = { tone: 'dim' };
        continue;
      }

      const degVal = degById[c.id];
      const degPct = typeof degVal === 'number' && degVal > 0 ? Math.round(degVal * 100) : null;
      const thrEval = compStates[c.id]?.threshold_evaluation;
      const thrNote =
        showThresholdLabels && thrEval
          ? ` · imp=${thrEval.total_dependency_impact.toFixed(2)}/${thrEval.failure_threshold.toFixed(2)}`
          : '';

      if (status === 'failed_direct') {
        map[c.id] = {
          tone: 'crit',
          badge: degPct !== null && degPct < 100 ? `ŹRÓDŁO ${degPct}%` : 'USZKODZONY',
          subtitle: `Źródłowa awaria${thrNote}`,
        };
      } else if (status === 'failed_cascade') {
        map[c.id] = {
          tone: 'breach',
          badge: degPct !== null ? `KASKADA ${degPct}%` : 'KASKADA',
          subtitle: `Niedostępny${thrNote}`,
        };
      } else if (status === 'indeterminate') {
        map[c.id] = {
          tone: 'unk',
          badge: 'NIEUSTALONY',
          subtitle: 'Brak zbieżności modelu',
        };
      } else if (status === 'degraded') {
        map[c.id] = {
          tone: 'warn',
          badge: degPct !== null ? `DEG ${degPct}%` : 'DEGRADACJA',
          subtitle: `Częściowa degradacja${thrNote}`,
        };
      } else if (status === 'protected_failover') {
        const pk = protKindById[c.id];
        const badge = pk === 'failover' ? 'FAILOVER' : pk === 'replication' ? 'REPLIKA' : 'HA';
        const sub =
          pk === 'failover'
            ? 'Skuteczny failover'
            : pk === 'replication'
            ? 'Promocja repliki'
            : 'Ochroniony przez HA';
        map[c.id] = { tone: 'ok', badge, subtitle: sub };
      } else {
        map[c.id] = { tone: 'dim', subtitle: thrNote ? `Sprawny${thrNote}` : undefined };
      }
    }
    return map;
  }, [result, model.components, statusFilter, selectedIteration, showThresholdLabels]);

  const highlightEdges = useMemo(() => {
    if (!result) return new Set<string>();
    if (selectedIteration === null) {
      return new Set(result.graph_overlay.cascade_edge_ids ?? []);
    }
    const edgeSet = new Set<string>();
    for (const snap of result.iterations ?? []) {
      if (snap.iteration <= selectedIteration) {
        for (const eid of snap.active_edge_ids) edgeSet.add(eid);
      }
    }
    return edgeSet;
  }, [result, selectedIteration]);

  const edgeLabelsById = useMemo(() => {
    if (!result || !showEdgeWeights) return undefined;
    const weights = result.graph_overlay.edge_weights_by_id ?? {};
    const labels: Record<string, string> = {};
    for (const rel of model.relationships) {
      const w = weights[rel.id];
      if (typeof w === 'number') {
        labels[rel.id] = `${rel.type_key} · w=${w.toFixed(2)}`;
      }
    }
    return labels;
  }, [result, showEdgeWeights, model.relationships]);

  const filteredAffectedComponents = useMemo(() => {
    if (!result) return [];
    const iterById = result.graph_overlay.iteration_by_id ?? {};
    return result.affected_components.filter((c) => {
      if (statusFilter !== 'all' && c.status !== statusFilter) return false;
      if (selectedIteration !== null) {
        const ch = c.state_changed_iteration ?? iterById[c.component_id];
        if (typeof ch === 'number' && ch > selectedIteration) return false;
      }
      return true;
    });
  }, [result, statusFilter, selectedIteration]);

  const activeDescriptor = modelDescriptors[propagationModel] ?? FALLBACK_MODEL_DESCRIPTORS.deterministic_bfs;
  const inspectedDetail =
    inspectedComponentId && result?.component_states
      ? result.component_states[inspectedComponentId] ?? null
      : null;

  if (!hasTwin) {
    return (
      <div className="tab-page">
        <div className="empty-card">
          Wybierz lub utwórz model w Edytorze, aby przeprowadzić symulację uszkodzeń infrastruktury.
        </div>
      </div>
    );
  }

  const maxTimelineLoss = Math.max(...(result?.timeline.map((t) => t.total_loss_pln) ?? [1]), 1);

  const renderEventEvaluationCard = (ev: SimulationEventEvaluationResponse) => (
    <div
      className={`sim-event-eval-card ${ev.event_absorbed ? 'is-absorbed' : 'is-triggered'}`}
      data-testid="failure-event-evaluation-card"
    >
      <div className="behavioral-bridge-result-head">
        <strong>
          {ev.event_absorbed ? (
            <ShieldCheck size={14} style={{ verticalAlign: 'middle', marginRight: 5 }} />
          ) : (
            <CloudLightning size={14} style={{ verticalAlign: 'middle', marginRight: 5 }} />
          )}
          {t('failure.eventBridge.cardTitle')}:{' '}
          {isEn ? ev.event_name : ev.event_name_pl || ev.event_name}
        </strong>
        <div style={{ display: 'flex', gap: 5, flexWrap: 'wrap' }}>
          <span className={`sim-event-pill ${ev.event_absorbed ? 'is-ok' : 'sev-critical'}`}>
            {ev.event_absorbed
              ? t('behavioral.eventEditor.absorbedBadge')
              : t('behavioral.eventEditor.triggeredBadge')}
          </span>
          {ev.reversible && ev.replace_mult === 0 && (
            <span className="sim-event-pill is-ok">
              {t('behavioral.eventEditor.reversibleBadge')}
            </span>
          )}
        </div>
      </div>
      <small>
        {ev.absorbed_reason ||
          (ev.event_absorbed
            ? t('failure.eventBridge.absorbedBanner')
            : t('failure.eventBridge.triggeredBanner'))}
      </small>
      <div className="sim-event-eval-grid">
        <div className="sim-event-eval-stat">
          <span>{t('behavioral.eventEditor.effectiveDuration')}</span>
          <strong>{ev.duration_minutes} min</strong>
        </div>
        <div className="sim-event-eval-stat">
          <span>{t('behavioral.eventEditor.graceDelay')}</span>
          <strong>{ev.grace_delay_minutes} min</strong>
        </div>
        {!ev.event_absorbed &&
          ev.grace_delay_minutes > 0 &&
          typeof ev.effective_outage_minutes === 'number' && (
            <div className="sim-event-eval-stat" data-testid="failure-event-effective-outage">
              <span>{t('behavioral.eventEditor.effectiveOutage')}</span>
              <strong>{ev.effective_outage_minutes} min</strong>
            </div>
          )}
        <div className="sim-event-eval-stat">
          <span>{t('behavioral.eventEditor.failureMode')}</span>
          <strong>{ev.effective_failure_mode}</strong>
        </div>
        {ev.stochastic_summary && (
          <>
            <div className="sim-event-eval-stat">
              <span>{t('behavioral.eventEditor.outageProb')}</span>
              <strong>
                {ev.stochastic_summary.outage_probability_pct}% (
                {ev.stochastic_summary.outage_triggered_count}/
                {ev.stochastic_summary.runs})
              </strong>
            </div>
            <div className="sim-event-eval-stat">
              <span>Duration P50 / P95</span>
              <strong>
                {ev.stochastic_summary.duration_p50_min} /{' '}
                {ev.stochastic_summary.duration_p95_min} min
              </strong>
            </div>
          </>
        )}
      </div>
      {ev.indeterminate_inputs.length > 0 && (
        <div className="sim-event-3vl-warn" data-testid="failure-event-3vl-warn">
          <AlertTriangle size={13} />
          <span>
            {t('behavioral.eventEditor.missing3vl')}:{' '}
            <code>{ev.indeterminate_inputs.join(', ')}</code>
          </span>
        </div>
      )}
      {ev.secondary_events.length > 0 && (
        <div className="sim-event-badges">
          <small className="muted-text">{t('behavioral.eventEditor.secondaryEvents')}:</small>
          {ev.secondary_events.map((se, idx) => (
            <span key={`${se.event_type}-${idx}`} className="sim-event-pill">
              {se.event_type} (+{se.delay_min} min)
            </span>
          ))}
        </div>
      )}
    </div>
  );

  const compareEventEval =
    compareResult
      ? Object.values(compareResult.results_by_model)[0]?.simulation_event_evaluation ?? null
      : null;

  return (
    <div className="sim-layout">
      {/* Left Config Sidebar (Section 12 layout) */}
      <aside className="sim-sidebar">
        <div className="dock-title-row">
          <h2>
            <Zap size={15} /> Symulacja uszkodzeń
          </h2>
        </div>

        {quickDefaultScenario && (
          <button
            type="button"
            className="btn-primary"
            style={{ width: '100%' }}
            data-testid="failure-quick-sim-sidebar-btn"
            disabled={running}
            title={`Uruchamia od razu pierwszy gotowy scenariusz katastrofy: ${quickDefaultScenario.label}`}
            onClick={runQuickDefaultSim}
          >
            <Play size={14} /> {running ? 'Symulowanie...' : `Szybka symulacja: ${quickDefaultScenario.label}`}
          </button>
        )}

        {/* Single vs Compare Mode Switch */}
        <div className="fp-mode-switch" role="tablist" aria-label="Tryb symulacji awarii">
          <button
            type="button"
            className={`fp-mode-btn${viewMode === 'single' ? ' is-active' : ''}`}
            onClick={() => setViewMode('single')}
          >
            <Play size={12} /> Pojedynczy model
          </button>
          <button
            type="button"
            className={`fp-mode-btn${viewMode === 'compare' ? ' is-active' : ''}`}
            onClick={() => setViewMode('compare')}
          >
            <GitCompare size={12} /> Porównaj modele
          </button>
        </div>

        {/* 1. Failure Source (Presets + Component Checklist) */}
        {presets.length > 0 && (
          <div className="sim-group">
            <div className="sim-group-head">
              <span>Szybkie scenariusze katastrof</span>
            </div>
            <div className="preset-chips">
              {presets.map((p) => (
                <button
                  key={p.label}
                  type="button"
                  className="btn-xs"
                  onClick={() => {
                    setFailedIds(p.ids);
                    setMode(p.mode);
                    void runSim(p.ids, p.mode);
                  }}
                >
                  <Flame size={11} /> {p.label}
                </button>
              ))}
            </div>
          </div>
        )}

        <div className="sim-group">
          <div className="sim-group-head">
            <span className="label-with-help">
              <span>Źródła awarii ({failedIds.length})</span>
              <ModelHelpPopover
                title="Wybór źródłowych komponentów awarii"
                confidence={{
                  level: failedIds.length <= 2 ? 'high' : failedIds.length <= 5 ? 'medium' : 'low',
                  badgeText:
                    failedIds.length <= 2
                      ? 'Pojedyncza awaria · trafność ~80-90%'
                      : failedIds.length <= 5
                      ? 'Awaria skorelowana · trafność ~65-78%'
                      : 'Masowa katastrofa · trafność ~45-65%',
                }}
                summary="Wskazane komponenty są źródłem awarii, z którego wybrany model propagacji oblicza wpływ po relacjach HOSTED_ON oraz zależnościach funkcjonalnych."
                modelMechanics={[
                  'Awaria hosta automatycznie unieruchamia hostowane komponenty (HOSTED_ON).',
                  'Wszyscy kandydaci startują z tego samego, niemodyfikowalnego grafu infrastruktury.',
                ]}
                accuracyFactors={[
                  'Dla wielu źródeł awarii każdy model przelicza stan deterministycznie niezależnie od kolejności węzłów.',
                ]}
              />
            </span>
            {failedIds.length > 0 && (
              <button type="button" className="link-btn" onClick={() => setFailedIds([])}>
                Wyczyść
              </button>
            )}
          </div>
          <div className="sim-checklist">
            {model.components.map((c) => {
              const t = typeMap.get(`${c.type_key}@${c.type_version}`);
              return (
                <label key={c.id} className="sim-check-item">
                  <input
                    type="checkbox"
                    checked={failedIds.includes(c.id)}
                    onChange={() => toggleId(c.id)}
                  />
                  <span>
                    {c.parent_id ? (
                      <small className="muted-text">
                        ↳ [{model.components.find((p) => p.id === c.parent_id)?.name ?? c.parent_id}]{' '}
                      </small>
                    ) : null}
                    {c.name}
                  </span>
                  <span className="role-tag">{t?.category ?? c.type_key}</span>
                </label>
              );
            })}
          </div>
          {availableFailureDomains.length > 0 && (
            <div className="sim-domain-selector" data-testid="failure-domain-selector">
              <div className="sim-group-head">
                <small className="muted-text">
                  {t('failure.domains.label')} ({failedDomainIds.length})
                </small>
                {failedDomainIds.length > 0 && (
                  <button type="button" className="link-btn" onClick={() => setFailedDomainIds([])}>
                    {t('failure.domains.clear')}
                  </button>
                )}
              </div>
              <div className="preset-chips">
                {availableFailureDomains.map((dom) => {
                  const active = failedDomainIds.includes(dom.id);
                  return (
                    <button
                      key={dom.id}
                      type="button"
                      className={`btn-xs${active ? ' primary' : ''}`}
                      data-testid={`failure-domain-chip-${dom.id}`}
                      onClick={() => toggleDomainId(dom.id)}
                    >
                      {dom.id} ({dom.count})
                    </button>
                  );
                })}
              </div>
            </div>
          )}
        </div>

        {/* 2. Failure Mode */}
        <label className="prop-field">
          <div className="prop-field-label">
            <span className="label-with-help">
              <span>Rodzaj uszkodzenia (Failure Mode)</span>
              <ModelHelpPopover
                title="Rodzaj uszkodzenia - wpływ na wymiary i koszty"
                confidence={{ level: 'high', badgeText: 'Kalibracja deterministyczna · ~75-85%' }}
                summary="Tryb uszkodzenia decyduje o zmianach wymiarów ComponentState (availability, integrity, reachability, performance), kosztach CAPEX i utracie danych (RPO)."
                modelMechanics={[
                  'Crash / Partycja sieciowa: niedostępność bez fizycznej utraty sprzętu.',
                  'Fizyczne zniszczenie: 100% CAPEX wymiany + ocena utraty danych wg backupu i replikacji.',
                  'Korupcja danych: propaguje uszkodzenie integralności na synchroniczne repliki; backup chroni RPO, ale nie zatrzymuje niedostępności.',
                  'Degradacja (-50%): częściowa degradacja źródła (0.50).',
                ]}
                accuracyFactors={[
                  'Każdy tryb ma różne wymagania względem mechanizmów HA, Failover i Backup.',
                ]}
              />
            </span>
          </div>
          <select value={mode} onChange={(e) => setMode(e.target.value as FailureMode)}>
            {FAILURE_MODES.map((m) => (
              <option key={m.value} value={m.value}>
                {m.label}
              </option>
            ))}
          </select>
          <small className="field-hint">
            {FAILURE_MODES.find((m) => m.value === mode)?.desc}
          </small>
        </label>

        {/* 3. Propagation Model Selector (Section 12) */}
        {viewMode === 'single' ? (
          <div className="sim-group">
            <label className="prop-field">
              <div className="prop-field-label">
                <span>Model propagacji (Propagation Model)</span>
              </div>
              <select
                aria-label="Model propagacji"
                value={propagationModel}
                onChange={(e) => setPropagationModel(e.target.value as PropagationModelId)}
              >
                <option value="deterministic_bfs">Deterministic Cascade (BFS)</option>
                <option value="weighted_cascade">Weighted Dependency Cascade</option>
                <option value="linear_threshold">Linear Threshold Cascade</option>
              </select>
            </label>

            <div className="fp-model-meta-box" data-testid="propagation-model-meta">
              <div>
                <strong>{activeDescriptor.name}</strong>{' '}
                <small className="muted-text">v{activeDescriptor.version}</small>
              </div>
              <div>{activeDescriptor.short_description}</div>
              <div className="muted-text">
                <strong>Zastosowanie:</strong> {activeDescriptor.applicability}
              </div>
              {activeDescriptor.limitations.length > 0 && (
                <div>
                  <strong className="muted-text">Ograniczenia i założenia:</strong>
                  <ul>
                    {activeDescriptor.limitations.map((lim, i) => (
                      <li key={i}>{lim}</li>
                    ))}
                  </ul>
                </div>
              )}
            </div>

            {/* Missing infrastructure data warning with exact defaults (Section 12) */}
            {propagationModel === 'weighted_cascade' && modelConfigStats.explicitWeightEdges === 0 && (
              <div className="fp-warning-banner" data-testid="missing-weights-warning">
                <AlertTriangle size={14} style={{ flexShrink: 0, marginTop: 1 }} />
                <div>
                  Model infrastruktury nie ma jawnych wag <code>dependency_weight</code> na relacjach (0/
                  {modelConfigStats.totalEdges}). Zostaną użyte domyślne wagi typów relacji (np.{' '}
                  <code>REQUIRES=1.0</code>, <code>CALLS_API=0.8</code>, <code>OPTIONAL=0.3</code>) oraz domyślna waga{' '}
                  <code>{defaultDepWeight.toFixed(2)}</code>.
                </div>
              </div>
            )}
            {propagationModel === 'linear_threshold' &&
              (modelConfigStats.explicitWeightEdges === 0 || modelConfigStats.explicitThresholdNodes === 0) && (
                <div className="fp-warning-banner" data-testid="missing-thresholds-warning">
                  <AlertTriangle size={14} style={{ flexShrink: 0, marginTop: 1 }} />
                  <div>
                    Brak pełnej konfiguracji wag ({modelConfigStats.explicitWeightEdges}/{modelConfigStats.totalEdges} relacji) lub progów (
                    {modelConfigStats.explicitThresholdNodes}/{modelConfigStats.totalNodes} komponentów). Użyte zostaną progi domyślne:{' '}
                    <code>degradacja={ltmDegThreshold.toFixed(2)}</code>, <code>awaria={ltmFailThreshold.toFixed(2)}</code> oraz domyślne wagi relacji.
                  </div>
                </div>
              )}
          </div>
        ) : (
          <div className="sim-group">
            <div className="sim-group-head">
              <span>Modele do porównania ({compareModels.length})</span>
            </div>
            <div className="resilience-box">
              {(['deterministic_bfs', 'weighted_cascade', 'linear_threshold'] as PropagationModelId[]).map(
                (mid) => (
                  <label key={mid} className="check-box-row">
                    <input
                      type="checkbox"
                      checked={compareModels.includes(mid)}
                      onChange={() => toggleCompareModel(mid)}
                    />
                    <span>{modelDescriptors[mid]?.name ?? mid}</span>
                  </label>
                )
              )}
              <small className="field-hint">
                Każdy model otrzyma identyczną niemodyfikowalną topologię i wspólny stan początkowy.
              </small>
            </div>
          </div>
        )}

        {/* 4. Dynamic Basic Model Parameters (Section 12) */}
        <div className="sim-group" data-testid="dynamic-model-params">
          <div className="sim-group-head">
            <span>Parametry modelu</span>
          </div>

          {viewMode === 'single' && propagationModel === 'deterministic_bfs' && (
            <label className="prop-field">
              <div className="prop-field-label">
                <span>Tryb kompatybilności BFS</span>
              </div>
              <select
                aria-label="Tryb kompatybilności BFS"
                value={compatibilityMode}
                onChange={(e) => setCompatibilityMode(e.target.value as CompatibilityMode)}
              >
                <option value="standard">Standard (z regułami AND/OR/K-of-N i domenami awarii)</option>
                <option value="legacy_v1">Legacy v1 (ścisła kompatybilność wcześniejszych scenariuszy)</option>
              </select>
            </label>
          )}

          {(propagationModel === 'weighted_cascade' ||
            (viewMode === 'compare' && compareModels.includes('weighted_cascade'))) && (
            <div className="resilience-box" data-testid="weighted-params-section">
              <div className="prop-field-label">
                <span>Weighted Dependency Cascade</span>
              </div>
              <label className="prop-field">
                <div className="prop-field-label">
                  <span>Metoda agregacji wpływów</span>
                </div>
                <select
                  aria-label="Metoda agregacji wpływów"
                  value={aggregationMethod}
                  onChange={(e) => setAggregationMethod(e.target.value as AggregationMethod)}
                >
                  <option value="maximum">Maximum — max(d1..dn) (domyślna, konserwatywna)</option>
                  <option value="capped_sum">Capped Sum — min(1, d1 + ... + dn)</option>
                  <option value="multiplicative_complement">
                    Multiplicative Complement — 1 - Π(1 - di)
                  </option>
                </select>
                {aggregationMethod === 'multiplicative_complement' && (
                  <small className="field-hint">
                    Uwaga: operator algebraiczny malejących przyrostów — NIE reprezentuje rzeczywistego prawdopodobieństwa awarii.
                  </small>
                )}
              </label>
              <div className="fp-param-grid">
                <label className="prop-field">
                  <div className="prop-field-label">
                    <span>Próg awarii (0–1)</span>
                  </div>
                  <input
                    aria-label="Próg pełnej awarii Weighted"
                    type="number"
                    min={0.05}
                    max={1}
                    step={0.05}
                    value={weightedFailThreshold}
                    onChange={(e) => setWeightedFailThreshold(Number(e.target.value))}
                  />
                </label>
                <label className="prop-field">
                  <div className="prop-field-label">
                    <span>Min. degradacja (0–1)</span>
                  </div>
                  <input
                    aria-label="Minimalny poziom degradacji"
                    type="number"
                    min={0}
                    max={1}
                    step={0.01}
                    value={minDegThreshold}
                    onChange={(e) => setMinDegThreshold(Number(e.target.value))}
                  />
                </label>
              </div>
              <label className="prop-field">
                <div className="prop-field-label">
                  <span>Domyślna waga zależności (fallback)</span>
                </div>
                <input
                  aria-label="Domyślna waga zależności"
                  type="number"
                  min={0}
                  max={1}
                  step={0.05}
                  value={defaultDepWeight}
                  onChange={(e) => setDefaultDepWeight(Number(e.target.value))}
                />
              </label>
            </div>
          )}

          {(propagationModel === 'linear_threshold' ||
            (viewMode === 'compare' && compareModels.includes('linear_threshold'))) && (
            <div className="resilience-box" data-testid="ltm-params-section">
              <div className="prop-field-label">
                <span>Linear Threshold Cascade</span>
              </div>
              <label className="prop-field">
                <div className="prop-field-label">
                  <span>Wariant modelu LTM</span>
                </div>
                <select
                  aria-label="Wariant modelu LTM"
                  value={ltmVariant}
                  onChange={(e) => setLtmVariant(e.target.value as LinearThresholdVariant)}
                >
                  <option value="extended_infrastructure">
                    Rozszerzony infrastrukturalny — Σ(w × degradacja)
                  </option>
                  <option value="classic_ltm">
                    Klasyczny binarny LTM — Σ(w dla niesprawnych)
                  </option>
                </select>
              </label>
              <div className="fp-param-grid">
                <label className="prop-field">
                  <div className="prop-field-label">
                    <span>Próg degradacji</span>
                  </div>
                  <input
                    aria-label="Próg degradacji LTM"
                    type="number"
                    min={0}
                    max={1}
                    step={0.05}
                    value={ltmDegThreshold}
                    onChange={(e) => setLtmDegThreshold(Number(e.target.value))}
                  />
                </label>
                <label className="prop-field">
                  <div className="prop-field-label">
                    <span>Próg awarii</span>
                  </div>
                  <input
                    aria-label="Próg pełnej awarii LTM"
                    type="number"
                    min={0.05}
                    max={1}
                    step={0.05}
                    value={ltmFailThreshold}
                    onChange={(e) => setLtmFailThreshold(Number(e.target.value))}
                  />
                </label>
              </div>
              <label className="prop-field">
                <div className="prop-field-label">
                  <span>Normalizacja wag nie-twardych</span>
                </div>
                <select
                  aria-label="Normalizacja wag"
                  value={weightNormalization}
                  onChange={(e) => setWeightNormalization(e.target.value as WeightNormalizationPolicy)}
                >
                  <option value="none">Brak normalizacji (wagi bezwzględne)</option>
                  <option value="per_component">Normalizacja na komponent (suma = 1.0)</option>
                  <option value="per_group">Normalizacja w grupach zależności</option>
                </select>
              </label>
            </div>
          )}

          {paramValidationError && (
            <div className="inline-error" role="alert">
              {paramValidationError}
            </div>
          )}
        </div>

        {/* 5. Resilience Mechanisms */}
        <div className="resilience-box">
          <div className="prop-field-label">
            <span className="label-with-help">
              <span>Mechanizmy odporności (HA / Failover / Repliki)</span>
              <ModelHelpPopover
                title="Mechanizmy odporności i domen awarii"
                confidence={{
                  level: haWorks && failoverWorks && replicationWorks ? 'medium' : 'high',
                  badgeText:
                    haWorks && failoverWorks && replicationWorks
                      ? 'Pełna sprawność DR'
                      : 'Scenariusz stresu DR',
                }}
                summary="Mechanizmy odporności weryfikują realną dostępność replik, quorum, współdzielone hosty/storage/domeny awarii oraz stan zależności węzła zapasowego. Backup (BACKED_UP_BY) nigdy nie zatrzymuje propagacji niedostępności usługi."
                modelMechanics={[
                  'HA: wieloreplikowe instancje bez wspólnej uszkodzonej domeny awarii/hosta (2% narzutu).',
                  'Failover (FAILOVER_TO): wymaga sprawnego węzła zapasowego, sprawnych jego zależności i trybu automatycznego/fencing (5% narzutu).',
                  'Replikacja (REPLICATES_TO): promocja spójnej repliki z lagiem w limicie RPO (nie chroni przed korupcją danych; 8% narzutu).',
                ]}
                accuracyFactors={[
                  'Wyłącz wybrane mechanizmy, aby przetestować awarię planu DR.',
                ]}
              />
            </span>
          </div>

          <label className="check-box-row">
            <input type="checkbox" checked={haWorks} onChange={(e) => setHaWorks(e.target.checked)} />
            <span>Wysoka dostępność — HA (klastry, quorum, repliki)</span>
          </label>
          <label className="check-box-row">
            <input
              type="checkbox"
              checked={failoverWorks}
              onChange={(e) => setFailoverWorks(e.target.checked)}
            />
            <span>Przełączanie awaryjne — Failover (FAILOVER_TO)</span>
          </label>
          <label className="check-box-row">
            <input
              type="checkbox"
              checked={replicationWorks}
              onChange={(e) => setReplicationWorks(e.target.checked)}
            />
            <span>Replikacja danych — promocja replik (REPLICATES_TO)</span>
          </label>
        </div>

        {/* 6. Collapsible Advanced Settings (Section 12) */}
        <div className="fp-advanced-box">
          <button
            type="button"
            className="fp-advanced-toggle"
            aria-expanded={advancedOpen}
            onClick={() => setAdvancedOpen((v) => !v)}
          >
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
              <Sliders size={13} /> Ustawienia zaawansowane (Advanced Settings)
            </span>
            {advancedOpen ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
          </button>

          {advancedOpen && (
            <div className="fp-advanced-body" data-testid="advanced-settings-body">
              <div className="fp-param-grid">
                <label className="prop-field">
                  <div className="prop-field-label">
                    <span>Maks. iteracji</span>
                  </div>
                  <input
                    aria-label="Maksymalna liczba iteracji"
                    type="number"
                    min={1}
                    max={5000}
                    value={maxIterations}
                    onChange={(e) => setMaxIterations(Math.max(1, Number(e.target.value) || 1))}
                  />
                </label>
                <label className="prop-field">
                  <div className="prop-field-label">
                    <span>Tolerancja ε</span>
                  </div>
                  <input
                    aria-label="Tolerancja zbieżności epsilon"
                    type="number"
                    min={0.000001}
                    max={0.5}
                    step={0.0001}
                    value={convergenceEpsilon}
                    onChange={(e) => setConvergenceEpsilon(Number(e.target.value))}
                  />
                </label>
              </div>

              <label className="prop-field">
                <div className="prop-field-label">
                  <span>Początkowa degradacja źródła (opcjonalnie, 0–1)</span>
                </div>
                <input
                  aria-label="Początkowa degradacja źródła"
                  type="number"
                  min={0.05}
                  max={1}
                  step={0.05}
                  placeholder="Auto z rodzaju awarii (np. 1.0 lub 0.5)"
                  value={sourceDegradationOverride}
                  onChange={(e) => setSourceDegradationOverride(e.target.value)}
                />
              </label>

              {/* Per-relation-type weight overrides */}
              <div>
                <div className="prop-field-label" style={{ marginBottom: 4 }}>
                  <span>Nadpisanie wag typów relacji (opcjonalne)</span>
                </div>
                <div className="fp-param-grid">
                  {EDITABLE_REL_WEIGHT_KEYS.map((rk) => (
                    <label key={rk} className="prop-field">
                      <small className="muted-text">{rk}</small>
                      <input
                        type="number"
                        min={0}
                        max={1}
                        step={0.05}
                        placeholder={String(defaultRelWeights[rk] ?? 0.8)}
                        value={relWeightOverrides[rk] ?? ''}
                        onChange={(e) =>
                          setRelWeightOverrides((prev) => ({ ...prev, [rk]: e.target.value }))
                        }
                      />
                    </label>
                  ))}
                </div>
              </div>

              {/* Per-component threshold override */}
              {model.components.length > 0 && (
                <div>
                  <div className="prop-field-label" style={{ marginBottom: 4 }}>
                    <span>Indywidualne progi komponentów</span>
                  </div>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 5 }}>
                    <select
                      aria-label="Wybierz komponent do nadpisania progu"
                      value={overrideTargetCompId}
                      onChange={(e) => setOverrideTargetCompId(e.target.value)}
                    >
                      <option value="">-- wybierz komponent --</option>
                      {model.components.map((c) => (
                        <option key={c.id} value={c.id}>
                          {c.name}
                        </option>
                      ))}
                    </select>
                    <div className="fp-param-grid">
                      <input
                        type="number"
                        min={0}
                        max={1}
                        step={0.05}
                        placeholder="Próg deg."
                        value={overrideDegVal}
                        onChange={(e) => setOverrideDegVal(e.target.value)}
                      />
                      <input
                        type="number"
                        min={0.05}
                        max={1}
                        step={0.05}
                        placeholder="Próg awarii"
                        value={overrideFailVal}
                        onChange={(e) => setOverrideFailVal(e.target.value)}
                      />
                    </div>
                    <button
                      type="button"
                      className="btn-xs"
                      disabled={!overrideTargetCompId}
                      onClick={() => {
                        const d = Number(overrideDegVal);
                        const f = Number(overrideFailVal);
                        if (!overrideTargetCompId || !Number.isFinite(d) || !Number.isFinite(f) || d > f) {
                          setErr('Nieprawidłowe progi komponentu (próg degradacji musi być <= progu awarii).');
                          return;
                        }
                        setCompThresholdOverrides((prev) => ({
                          ...prev,
                          [overrideTargetCompId]: { degradation_threshold: d, failure_threshold: f },
                        }));
                        setErr('');
                      }}
                    >
                      Zapisz próg komponentu
                    </button>
                    {Object.entries(compThresholdOverrides).length > 0 && (
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>
                        {Object.entries(compThresholdOverrides).map(([cid, ov]) => {
                          const cname = model.components.find((c) => c.id === cid)?.name ?? cid;
                          return (
                            <span key={cid} className="sev-pill sev-low">
                              {cname}: {ov.degradation_threshold}/{ov.failure_threshold}{' '}
                              <button
                                type="button"
                                className="link-btn"
                                onClick={() =>
                                  setCompThresholdOverrides((prev) => {
                                    const next = { ...prev };
                                    delete next[cid];
                                    return next;
                                  })
                                }
                              >
                                ×
                              </button>
                            </span>
                          );
                        })}
                      </div>
                    )}
                  </div>
                </div>
              )}

              <DurationControl
                label="Czas trwania awarii"
                context="failure_outage"
                value={durationValue}
                unit={durationUnit}
                onChangeValue={setDurationValue}
                onChangeUnit={(nextUnit, nextVal) => {
                  setDurationUnit(nextUnit);
                  setDurationValue(nextVal);
                }}
                autoEnabled={autoMttr}
                autoLabel="Automatyczny czas naprawy (MTTR / RTO)"
                onToggleAuto={setAutoMttr}
              />

              {(() => {
                const degConf: { level: ConfidenceLevel; range: string } =
                  degradedImpactPct >= 20 && degradedImpactPct <= 55
                    ? { level: 'high', range: '~75-85%' }
                    : { level: 'medium', range: '~55-70%' };
                return (
                  <div className="slider-control-box">
                    <div className="prop-field-label">
                      <span>Wpływ kosztowy degradacji (BFS)</span>
                      <span className="unit-tag">{degradedImpactPct}%</span>
                    </div>
                    <input
                      type="range"
                      min={5}
                      max={95}
                      step={5}
                      value={degradedImpactPct}
                      onChange={(e) => setDegradedImpactPct(Number(e.target.value))}
                    />
                    <div className={`confidence-inline confidence-${degConf.level}`}>
                      <span className="confidence-dot" />
                      <span>Trafność estymacji degradacji: {degConf.range}</span>
                    </div>
                  </div>
                );
              })()}

              <CostModelSelector value={costModel} onChange={setCostModel} />
            </div>
          )}
        </div>

        {/* 6a. Modular Simulation Events Library Bridge */}
        {availableEvents.length > 0 && (
          <div className="behavioral-bridge-box">
            <label className="prop-field">
              <div className="prop-field-label">
                <span>
                  <CloudLightning size={12} style={{ verticalAlign: 'middle', marginRight: 4 }} />
                  {t('failure.eventBridge.label')}
                </span>
              </div>
              <select
                data-testid="failure-simulation-event-select"
                value={selectedEventId}
                onChange={(e) => {
                  const nextId = e.target.value;
                  setSelectedEventId(nextId);
                  const found = availableEvents.find((ev) => ev.id === nextId || ev.key === nextId);
                  if (found) {
                    setMode(found.spec.failure_mode);
                    setEventUseStochasticDuration(Boolean(found.spec.duration_signal_key));
                  }
                }}
              >
                <option value="">{t('failure.eventBridge.none')}</option>
                {eventsByDomain.map((grp) => (
                  <optgroup
                    key={grp.domain}
                    label={t(`behavioral.eventDomain.${grp.domain}` as I18nKey)}
                  >
                    {grp.items.map((evt) => (
                      <option key={evt.id} value={evt.id}>
                        {isEn ? evt.name : evt.name_pl || evt.name} ({evt.spec.default_duration_min}m)
                      </option>
                    ))}
                  </optgroup>
                ))}
              </select>
              <small className="field-hint">{t('failure.eventBridge.hint')}</small>
            </label>
            {selectedEventId && (
              <div style={{ display: 'grid', gap: 6, marginTop: 6 }}>
                <div className="fp-param-grid">
                  <label className="prop-field">
                    <small className="muted-text">{t('failure.eventBridge.seed')}</small>
                    <input
                      type="number"
                      min={0}
                      value={eventSeed}
                      onChange={(e) => setEventSeed(Number(e.target.value))}
                      data-testid="failure-event-seed-input"
                    />
                  </label>
                  <label className="prop-field">
                    <small className="muted-text">{t('failure.eventBridge.mcRuns')}</small>
                    <select
                      value={eventMonteCarloRuns}
                      onChange={(e) => setEventMonteCarloRuns(Number(e.target.value))}
                      data-testid="failure-event-mc-select"
                    >
                      <option value={1}>1</option>
                      <option value={10}>10</option>
                      <option value={25}>25</option>
                      <option value={50}>50</option>
                    </select>
                  </label>
                </div>
                {selectedEventObj?.spec.duration_signal_key && (
                  <label className="check-box-row">
                    <input
                      type="checkbox"
                      checked={eventUseStochasticDuration}
                      onChange={(e) => setEventUseStochasticDuration(e.target.checked)}
                    />
                    <span style={{ fontSize: 11 }}>{t('failure.eventBridge.stochasticDuration')}</span>
                  </label>
                )}
              </div>
            )}
          </div>
        )}

        {/* 6b. ADR-016 Phase 4: Optional global Signal disturbance overlay */}
        {availableSignals.length > 0 && (
          <div className="behavioral-bridge-box">
            <label className="prop-field">
              <div className="prop-field-label">
                <span>{t('failure.signalBridge.label')}</span>
              </div>
              <select
                data-testid="failure-disturbance-signal-select"
                value={disturbanceSignalId}
                onChange={(e) => setDisturbanceSignalId(e.target.value)}
              >
                <option value="">{t('failure.signalBridge.none')}</option>
                {availableSignals.map((sig) => (
                  <option key={sig.id} value={sig.id}>
                    [{sig.kind}] {isEn ? sig.name : sig.name_pl || sig.name} ({sig.unit})
                  </option>
                ))}
              </select>
              <small className="field-hint">{t('failure.signalBridge.hint')}</small>
            </label>
          </div>
        )}

        {/* 7. Run Simulation / Compare Button */}
        <button
          type="button"
          className="btn-primary"
          style={{ width: '100%' }}
          disabled={
            running ||
            (failedIds.length === 0 && failedDomainIds.length === 0 && !selectedEventId) ||
            Boolean(paramValidationError) ||
            (viewMode === 'compare' && compareModels.length < 2)
          }
          onClick={() => void runSim()}
        >
          {viewMode === 'compare' ? (
            <>
              <GitCompare size={14} /> {running ? 'Porównywanie modeli...' : 'Porównaj modele propagacji'}
            </>
          ) : (
            <>
              <Play size={14} /> {running ? 'Symulowanie...' : 'Symuluj uszkodzenie'}
            </>
          )}
        </button>
      </aside>

      {/* Right Results Area */}
      <section className="sim-results">
        {err && <div className="inline-error">{err}</div>}

        {activeHistoricalPreset && (
          <div className="fp-warning-banner is-info" data-testid="historical-failure-preset-banner">
            <Info size={14} style={{ flexShrink: 0, marginTop: 1 }} />
            <div>
              <strong>
                {t('caseStudies.presetBanner')}: {activeHistoricalPreset.label}
              </strong>{' '}
              — {t('caseStudies.presetHint')}
            </div>
          </div>
        )}

        {viewMode === 'compare' && compareResult ? (
          <>
            {compareEventEval && renderEventEvaluationCard(compareEventEval)}
            <FailureModelComparisonPanel
              model={model}
              types={types}
              compareResult={compareResult}
              onFocusComponent={onFocusComponent}
            />
          </>
        ) : !result ? (
          <div className="sim-placeholder">
            <HardDrive size={36} className="text-warn" />
            <h3>Symulator uszkodzeń infrastruktury i propagacji awarii</h3>
            <p className="muted-text">
              Wybierz źródła awarii oraz model propagacji po lewej stronie (Deterministic BFS, Weighted Dependency Cascade lub Linear Threshold Cascade),
              albo przełącz się na tryb <strong>Porównaj modele</strong>, aby zestawić wyniki różnych algorytmów na tym samym scenariuszu.
            </p>
            {quickDefaultScenario && (
              <button
                type="button"
                className="btn-primary"
                data-testid="failure-quick-sim-btn"
                disabled={running}
                onClick={runQuickDefaultSim}
              >
                <Play size={14} />{' '}
                {running
                  ? 'Symulowanie...'
                  : `Uruchom szybką symulację (${quickDefaultScenario.label})`}
              </button>
            )}
          </div>
        ) : (
          <>
            {/* Active Model & Convergence Banner */}
            <div className="active-model-banner">
              <span>
                Model propagacji:{' '}
                <strong>{result.propagation_model?.name ?? 'Deterministic Cascade (BFS)'}</strong>
                {result.propagation_model?.variant ? ` (${result.propagation_model.variant})` : ''}
                {result.cost_model && (
                  <>
                    {' · '}Wycena: <strong>{result.cost_model.name}</strong>
                  </>
                )}
              </span>
              <span className="muted-text">
                Iteracje: <strong>{result.convergence?.iterations_executed ?? 0}</strong> · Obliczenia:{' '}
                <strong>{(result.metrics?.computation_time_ms ?? 0).toFixed(2)} ms</strong> · Zbieżność:{' '}
                <strong className={result.convergence?.converged === false ? 'text-warn' : 'text-ok'}>
                  {result.convergence?.converged === false
                    ? result.convergence.termination_status
                    : 'Zbieżny'}
                </strong>
              </span>
            </div>

            {/* Modular Simulation Event Evaluation Summary Card */}
            {result.simulation_event_evaluation &&
              renderEventEvaluationCard(result.simulation_event_evaluation)}

            {/* ADR-016 Phase 4: BAS Disturbance Signal Overlay Summary */}
            {result.behavioral_signal_overlay && (
              <div
                className="behavioral-bridge-result-card"
                data-testid="failure-signal-overlay-card"
              >
                <div className="behavioral-bridge-result-head">
                  <strong>
                    {t('failure.signalBridge.cardTitle')}:{' '}
                    {isEn
                      ? result.behavioral_signal_overlay.signal_name
                      : result.behavioral_signal_overlay.signal_name_pl ||
                        result.behavioral_signal_overlay.signal_name}
                  </strong>
                  <span className="sev-pill sev-medium">
                    +{result.behavioral_signal_overlay.effective_impact_boost_pct} pp (
                    {result.behavioral_signal_overlay.effective_degraded_impact_pct}%)
                  </span>
                </div>
                <div className="behavioral-bridge-result-metrics">
                  <span>
                    kind: <strong>{result.behavioral_signal_overlay.kind}</strong>
                  </span>
                  <span>
                    p90:{' '}
                    <strong>
                      {result.behavioral_signal_overlay.stats.p90}{' '}
                      {result.behavioral_signal_overlay.unit}
                    </strong>
                  </span>
                  <span>
                    max:{' '}
                    <strong>
                      {result.behavioral_signal_overlay.stats.max}{' '}
                      {result.behavioral_signal_overlay.unit}
                    </strong>
                  </span>
                  <span>
                    severity:{' '}
                    <strong>
                      {Math.round(result.behavioral_signal_overlay.disturbance_severity * 100)}%
                    </strong>
                  </span>
                </div>
                <small className="muted-text">{result.behavioral_signal_overlay.advisory_note}</small>
              </div>
            )}

            {/* Non-convergence or diagnostic warnings */}
            {result.convergence && !result.convergence.converged && (
              <div className="fp-warning-banner" role="alert">
                <AlertTriangle size={15} style={{ flexShrink: 0 }} />
                <div>
                  <strong>Ostrzeżenie o braku zbieżności ({result.convergence.termination_status}):</strong>{' '}
                  {result.convergence.warning ??
                    'Propagacja osiągnęła limit iteracji przed osiągnięciem punktu stałego. Nieustalone węzły oznaczono jako INDETERMINATE.'}
                </div>
              </div>
            )}

            {/* Collapsible Failure Graph Propagation Methodology Panel (collapsed by default) */}
            <details className="panel-card methodology-panel" data-testid="failure-methodology-panel">
              <summary className="methodology-summary">
                <span className="methodology-summary-title">
                  <BookOpen size={14} />
                  <strong>Metodologia i algorytm propagacji awarii na grafie</strong>
                  <span className="sec-chip sec-chip-muted">
                    {result.propagation_model?.name ?? 'Deterministic Cascade (BFS)'} · {result.failure_mode_label} · {formatDurationHours(result.duration_hours)}
                  </span>
                </span>
              </summary>
              <div className="methodology-body">
                <p className="methodology-desc">
                  Symulacja wykonuje deterministyczną propagację awarii ({result.propagation_model?.name ?? 'Deterministic Cascade (BFS)'}) na skierowanym grafie zależności Digital Twin. Zaczyna od wybranych komponentów źródłowych i propaguje skutki w górę łańcucha dostaw usług, uwzględniając współdzielone reguły logiczne (AND/OR/K-of-N/Quorum/Active-Standby) oraz mechanizmy odporności (HA, Failover, Replikacja, Backup).
                </p>
                <div className="methodology-grid">
                  <div>
                    <h5>Reguły przejść grafu</h5>
                    <ul className="methodology-list">
                      <li><code>HOSTED_ON</code> — awaria hosta/VM automatycznie zatrzymuje wszystkie komponenty na nim hostowane (HA na tym samym hoście nie chroni).</li>
                      <li><code>REQUIRES</code>, <code>READS_WRITES</code>, <code>ROUTES_TO</code>, <code>CALLS_API</code>, <code>CONNECTS_TO</code>, <code>AUTHENTICATES_VIA</code> — utrata zależności krytycznej propaguje <strong>Awarię kaskadową</strong> lub częściową <strong>Degradację</strong> (w modelach Weighted / Linear Threshold).</li>
                      <li><code>OPTIONAL</code> — utrata zależności opcjonalnej obniża stan do <strong>Degradacji</strong> ({degradedImpactPct}% stawki przestoju, bez kar SLA).</li>
                      <li><code>HA</code>, <code>FAILOVER_TO</code>, <code>REPLICATES_TO</code> — przerywają kaskadę (status <strong>HA / Failover</strong>), o ile spełnione są warunki quorum, niezależnych domen awarii, RPO i dostępności węzła zapasowego.</li>
                    </ul>
                  </div>
                  <div>
                    <h5>Co oznaczają sekcje i ograniczenia</h5>
                    <ul className="methodology-list">
                      <li><strong>Karty KPI (klikalne):</strong> otwierają pełny wyciąg pozycji kosztowych (przestój, SLA, CAPEX/odtworzenie, utrata danych RPO, orientacyjne kary regulacyjne).</li>
                      <li><strong>Wykres eskalacji (1h → 72h):</strong> pokazuje jak kumulują się straty wraz z wydłużaniem czasu niedostępności przy tych samych komponentach dotkniętych awarią.</li>
                      <li><strong>Ograniczenia:</strong> to deterministyczny model scenariuszowy (nie symulacja Monte Carlo ani pomiar SLA w czasie rzeczywistym); numer iteracji jest abstrakcyjnym krokiem przyczynowym.</li>
                    </ul>
                  </div>
                </div>
              </div>
            </details>

            {result.warnings && result.warnings.length > 0 && (
              <div className="fp-warning-banner is-info">
                <Info size={14} style={{ flexShrink: 0, marginTop: 1 }} />
                <div>
                  <strong>Założenia i ostrzeżenia uruchomienia ({result.warnings.length}):</strong>{' '}
                  {result.warnings.slice(0, 3).map((w) => w.message).join(' · ')}
                </div>
              </div>
            )}

            {/* KPIs (clickable -> bank-statement modal) */}
            <div className="kpi-grid">
              <button
                type="button"
                className="kpi-card kpi-crit kpi-clickable"
                onClick={() =>
                  setLedgerModal({
                    open: true,
                    filter: 'all',
                    title: 'Wyciąg strat finansowych - symulacja uszkodzenia',
                  })
                }
                title="Kliknij, aby zobaczyć pełny wyciąg pozycji kosztowych"
              >
                <span className="kpi-head-row">
                  Łączna strata finansowa ({formatDurationHours(result.duration_hours)}) <Receipt size={12} />
                </span>
                <strong className="text-crit">{formatPln(result.financial_impact.total_expected_loss_pln)}</strong>
                <small>
                  Wyciąg ({result.cost_ledger.length} poz.) · Max:{' '}
                  {formatPln(result.financial_impact.total_worst_case_loss_pln)}
                </small>
              </button>
              <button
                type="button"
                className="kpi-card kpi-clickable"
                onClick={() =>
                  setLedgerModal({
                    open: true,
                    filter: 'downtime_sla',
                    title: 'Wyciąg kosztów przestoju i kar umownych SLA',
                  })
                }
              >
                <span className="kpi-head-row">
                  Przestój i kary umowne SLA <Receipt size={12} />
                </span>
                <strong className="text-warn">
                  {formatPln(result.financial_impact.downtime_loss_pln + result.financial_impact.sla_penalty_pln)}
                </strong>
                <small>
                  Odtworzenie/CAPEX: {formatPln(result.financial_impact.replacement_cost_pln)}
                </small>
              </button>
              <div className="kpi-card">
                <span className="label-with-help">
                  <span>Zasięg awarii (Blast Radius)</span>
                  <ModelHelpPopover
                    title="Zasięg awarii (Blast Radius)"
                    summary="Łączna liczba komponentów dotkniętych awarią w grafie zależności: suma bezpośrednich źródeł awarii oraz usług zatrzymanych kaskadowo."
                    modelMechanics={[
                      'Niedostępni = Uszkodzone źródłowo + Awaria kaskadowa (100% przestoju).',
                      'Degradacja = komponenty działające z ograniczoną wydajnością (np. zależność OPTIONAL lub częściowa degradacja w Weighted / LTM).',
                      'HA uratowało = komponenty, dla których zadziałał klaster HA, Failover (FAILOVER_TO) lub promocja repliki (REPLICATES_TO).',
                    ]}
                  />
                </span>
                <strong>
                  {result.summary.direct_failed_count + result.summary.cascade_failed_count} niedostępnych
                  {result.summary.degraded_count > 0 ? ` · ${result.summary.degraded_count} zdegr.` : ''}
                </strong>
                <small>
                  Kaskada: {result.summary.cascade_failed_count} · Śr./Maks. degradacja:{' '}
                  {Math.round((result.metrics?.avg_degradation ?? 0) * 100)}%/
                  {Math.round((result.metrics?.max_degradation ?? 0) * 100)}% ·{' '}
                  <span className="text-ok">Ochronione: {result.summary.protected_failover_count}</span>
                  {typeof result.metrics?.weighted_blast_radius_pct === 'number' && (
                    <>
                      {' · '}
                      <strong>
                        {t('caseStudies.weightedBlastRadius')}:{' '}
                        {result.metrics.weighted_blast_radius_pct.toFixed(1)}%
                      </strong>
                    </>
                  )}
                  {(result.summary.indeterminate_count ?? 0) > 0 && (
                    <> · <span className="text-warn">Nieustalone: {result.summary.indeterminate_count}</span></>
                  )}
                </small>
              </div>
              <button
                type="button"
                className="kpi-card kpi-clickable"
                onClick={() =>
                  setLedgerModal({
                    open: true,
                    filter: result.financial_impact.legal_penalty_expected_pln > 0 ? 'legal' : 'data_loss',
                    title: 'Wyciąg utraty danych (RPO) i potencjalnych kar prawnych',
                  })
                }
              >
                <span className="kpi-head-row">
                  Utrata danych i kary prawne <Receipt size={12} />
                </span>
                <strong className={result.summary.permanent_data_loss ? 'text-crit' : 'text-warn'}>
                  {formatPln(result.financial_impact.data_loss_cost_pln + result.financial_impact.legal_penalty_expected_pln)}
                </strong>
                <small>
                  {result.summary.permanent_data_loss
                    ? `TRWAŁA UTRATA (${formatInt(result.summary.lost_records_total)} rek.)`
                    : `RPO: ${formatInt(result.summary.lost_records_total)} rek. · Kary: ${formatPln(
                        result.financial_impact.legal_penalty_expected_pln
                      )}`}
                </small>
              </button>
            </div>

            {/* Graph Visualization with Interactive Filters & Iteration Scrubber (Section 13) */}
            <SimulationGraphPreview
              model={model}
              types={types}
              overlays={graphOverlays}
              highlightEdgeIds={highlightEdges}
              edgeLabelsById={edgeLabelsById}
              selectedNodeId={inspectedComponentId}
              highlightEdgeColor="var(--orange)"
              onNodeClick={(cid) => {
                if (result.component_states && result.component_states[cid]) {
                  setInspectedComponentId(cid);
                } else {
                  onFocusComponent(cid);
                }
              }}
              nodeClickHint="Kliknij węzeł, aby zobaczyć szczegółowe wyjaśnienie stanu i przyczyny propagacji"
              toolbarSlot={
                <div className="fp-graph-toolbar" data-testid="failure-graph-toolbar">
                  <div className="fp-filter-pills" role="group" aria-label="Filtruj wyniki według stanu">
                    {(
                      [
                        { key: 'all', label: 'Wszystkie' },
                        { key: 'failed_direct', label: 'Źródłowe' },
                        { key: 'failed_cascade', label: 'Kaskadowe' },
                        { key: 'degraded', label: 'Degradacja' },
                        { key: 'protected_failover', label: 'HA / Failover' },
                        { key: 'healthy', label: 'Sprawne' },
                        ...((result.summary.indeterminate_count ?? 0) > 0
                          ? [{ key: 'indeterminate' as StatusFilterKey, label: 'Nieustalone' }]
                          : []),
                      ] as { key: StatusFilterKey; label: string }[]
                    ).map((f) => (
                      <button
                        key={f.key}
                        type="button"
                        className={`fp-filter-pill${statusFilter === f.key ? ' is-active' : ''}`}
                        onClick={() => setStatusFilter(f.key)}
                      >
                        {f.label}
                      </button>
                    ))}
                  </div>

                  {maxIterIndex > 0 && (
                    <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                      <span>Iteracja:</span>
                      <select
                        aria-label="Filtruj według iteracji"
                        value={selectedIteration === null ? 'all' : String(selectedIteration)}
                        onChange={(e) =>
                          setSelectedIteration(e.target.value === 'all' ? null : Number(e.target.value))
                        }
                      >
                        <option value="all">Wszystkie (0..{maxIterIndex})</option>
                        {Array.from({ length: maxIterIndex + 1 }, (_, i) => (
                          <option key={i} value={String(i)}>
                            Do iteracji {i}
                          </option>
                        ))}
                      </select>
                    </label>
                  )}

                  <label className="sec-toggle">
                    <input
                      type="checkbox"
                      checked={showEdgeWeights}
                      onChange={(e) => setShowEdgeWeights(e.target.checked)}
                    />
                    Wagi relacji
                  </label>
                  <label className="sec-toggle">
                    <input
                      type="checkbox"
                      checked={showThresholdLabels}
                      onChange={(e) => setShowThresholdLabels(e.target.checked)}
                    />
                    Progi
                  </label>
                </div>
              }
              legend={[
                { tone: 'crit', label: 'Awaria bezpośrednia' },
                { tone: 'breach', label: 'Awaria kaskadowa' },
                { tone: 'warn', label: 'Częściowa degradacja' },
                { tone: 'ok', label: 'HA / Failover / Replika' },
                { tone: 'unk', label: 'Nieustalony wynik' },
                { tone: 'dim', label: 'Sprawny / odfiltrowany' },
              ]}
            />

            {/* Inline Component Explainability Panel (Section 11) */}
            {inspectedDetail && (
              <FailureComponentExplainabilityPanel
                detail={inspectedDetail}
                modelName={result.propagation_model?.name ?? 'Deterministic Cascade (BFS)'}
                modelId={result.propagation_model?.id ?? 'deterministic_bfs'}
                onClose={() => setInspectedComponentId(null)}
                onFocusComponent={onFocusComponent}
              />
            )}

            {/* Timeline Escalation & Legal Penalties */}
            <div className="two-col-grid">
              <div className="panel-card">
                <h3 className="label-with-help">
                  <span>
                    Eskalacja strat w czasie przestoju (
                    {result.timeline.length > 0
                      ? `${formatDurationHours(result.timeline[0].hours)} → ${formatDurationHours(
                          result.timeline[result.timeline.length - 1].hours
                        )}`
                      : '1 h → 72 h'}
                    )
                  </span>
                  <ModelHelpPopover
                    title="Eskalacja strat w czasie przestoju"
                    summary="Pokazuje, jak rośnie łączna szacowana strata finansowa w zależności od czasu trwania awarii — wyróżniony pasek odpowiada wybranemu czasowi trwania po lewej."
                    modelMechanics={[
                      'Koszty przestoju i kar SLA rosną proporcjonalnie do liczby godzin niedostępności.',
                      'Koszty jednorazowe (CAPEX wymiany sprzętu, utrata danych RPO) pojawiają się już od pierwszej godziny.',
                    ]}
                  />
                </h3>
                <div className="timeline-bars">
                  {result.timeline.map((pt) => {
                    const pct = Math.max(4, Math.round((pt.total_loss_pln / maxTimelineLoss) * 100));
                    const isSelected = Math.abs(pt.hours - result.duration_hours) < 0.05;
                    return (
                      <div key={pt.hours} className={`timeline-row${isSelected ? ' timeline-row-active' : ''}`}>
                        <span className="timeline-hr">{formatDurationHours(pt.hours)}</span>
                        <div className="timeline-track">
                          <div className="timeline-fill" style={{ width: `${pct}%` }} />
                        </div>
                        <strong className="timeline-val">{formatPln(pt.total_loss_pln)}</strong>
                      </div>
                    );
                  })}
                </div>
              </div>

              <div className="panel-card">
                <h3 className="label-with-help">
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                    <Scale size={14} /> Ryzyko kar regulacyjnych (ciągłość działania / Art. 32 RODO)
                  </span>
                  <ModelHelpPopover
                    title="Orientacyjne ryzyko kar regulacyjnych"
                    summary="Szacuje potencjalną ekspozycję regulacyjną (NIS2, DORA, RODO, KSC) wyłącznie na podstawie reżimów przypisanych do dotkniętych komponentów."
                    modelMechanics={[
                      'Wartości mają charakter orientacyjny i NIE stanowią automatycznego ani pewnego zobowiązania finansowego.',
                      'Pułap maks. odzwierciedla ustawowe limity kar dla danego reżimu prawnego.',
                    ]}
                  />
                </h3>
                {result.legal_penalties.regimes.length === 0 ? (
                  <p className="muted-text">
                    Brak dotkniętych komponentów z aktywnym reżimem regulacyjnym (NIS2, DORA, RODO, KSC).
                  </p>
                ) : (
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Reżim</th>
                        <th>Szac. kara</th>
                        <th>Pułap maks.</th>
                      </tr>
                    </thead>
                    <tbody>
                      {result.legal_penalties.regimes.map((r) => (
                        <tr key={r.regime}>
                          <td>
                            <strong>{r.name}</strong>
                            <div>
                              <small className="muted-text">{r.rationale}</small>
                            </div>
                          </td>
                          <td className="text-warn">
                            <strong>{formatPln(r.expected_penalty_pln)}</strong>
                          </td>
                          <td className="text-crit">{formatPln(r.max_penalty_pln)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            </div>

            {/* Affected Components Table */}
            <div className="panel-card">
              <h3 className="label-with-help">
                <span>
                  Dotknięte komponenty i procesy biznesowe ({filteredAffectedComponents.length}
                  {filteredAffectedComponents.length !== result.affected_components.length
                    ? ` z ${result.affected_components.length}`
                    : ''}
                  )
                </span>
                <ModelHelpPopover
                  title="Tabela dotkniętych komponentów"
                  summary="Szczegółowa lista wszystkich węzłów objętych propagacją awarii wraz z jej przyczyną w grafie, stanem backupu/RPO oraz rozbiciem kosztów."
                  modelMechanics={[
                    'Kliknięcie nazwy komponentu przenosi bezpośrednio do niego w Edytorze architektury.',
                    'Kolumna „Przyczyna / Kaskada” wyjaśnia, która relacja grafu (np. HOSTED_ON, REQUIRES) przeniosła awarię lub który mechanizm HA/Failover ją zatrzymał.',
                  ]}
                />
              </h3>
              <div className="table-scroll">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Komponent</th>
                      <th>Status</th>
                      <th>Degradacja / Iter.</th>
                      <th>Przyczyna / Kaskada</th>
                      <th>Stan backupu / RPO</th>
                      <th>Strata łącznie</th>
                      <th>Szczegóły</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredAffectedComponents.map((c) => {
                      const st = FAILURE_STATUS_META[c.status] ?? FAILURE_STATUS_META.healthy;
                      const degVal =
                        typeof c.degradation === 'number'
                          ? c.degradation
                          : result.graph_overlay.degradation_by_id?.[c.component_id];
                      const iterVal =
                        c.state_changed_iteration ??
                        result.graph_overlay.iteration_by_id?.[c.component_id];
                      return (
                        <tr key={c.component_id}>
                          <td>
                            <button
                              type="button"
                              className="link-btn"
                              onClick={() => onFocusComponent(c.component_id)}
                            >
                              {c.component_name}
                            </button>
                            <div>
                              <small className="muted-text">{c.category}</small>
                            </div>
                          </td>
                          <td>
                            <span className={st.cls}>{st.label}</span>
                          </td>
                          <td>
                            {typeof degVal === 'number' ? <strong>{Math.round(degVal * 100)}%</strong> : '—'}
                            {typeof iterVal === 'number' && (
                              <div>
                                <small className="muted-text">iter. {iterVal}</small>
                              </div>
                            )}
                          </td>
                          <td>
                            <small>{c.reason}</small>
                          </td>
                          <td>
                            <small className={c.backup_status.includes('BRAK') ? 'text-crit' : 'muted-text'}>
                              {c.backup_status}
                            </small>
                          </td>
                          <td>
                            <strong className={c.total_loss_pln > 0 ? 'text-crit' : ''}>
                              {formatPln(c.total_loss_pln)}
                            </strong>
                          </td>
                          <td>
                            {result.component_states?.[c.component_id] ? (
                              <button
                                type="button"
                                className="btn-xs"
                                onClick={() => setInspectedComponentId(c.component_id)}
                              >
                                Wyjaśnij
                              </button>
                            ) : (
                              <button
                                type="button"
                                className="btn-xs"
                                onClick={() => onFocusComponent(c.component_id)}
                              >
                                Edytor
                              </button>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>

            {/* Recommendations */}
            {result.recommendations.length > 0 && (
              <div className="panel-card">
                <h3>Rekomendacje poprawy odporności (HA / DR / Backup)</h3>
                <div className="issues-list">
                  {result.recommendations.map((rec, i) => (
                    <div
                      key={i}
                      className={`issue-item sev-${rec.priority === 'CRITICAL' ? 'error' : 'warning'}`}
                    >
                      {rec.priority === 'CRITICAL' ? <AlertTriangle size={15} /> : <ShieldCheck size={15} />}
                      <div>
                        <div className="issue-code">
                          {rec.priority} · {rec.component_name}
                        </div>
                        <strong>{rec.title}</strong>
                        <p>{rec.detail}</p>
                      </div>
                      <button type="button" className="btn-xs" onClick={() => onFocusComponent(rec.component_id)}>
                        Edytuj w modelu
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </>
        )}
      </section>

      {result && (
        <CostLedgerModal
          open={ledgerModal.open}
          title={ledgerModal.title}
          scopeKind="failure"
          subtitle={`${result.failure_mode_label} · model ${result.propagation_model?.name ?? 'Deterministic BFS'} · czas trwania ${formatDurationHours(result.duration_hours)} · HA: ${(result.ha_works ?? result.failover_works) ? 'tak' : 'nie'} · Failover: ${result.failover_works ? 'tak' : 'nie'} · Repliki: ${(result.replication_works ?? result.failover_works) ? 'tak' : 'nie'}`}
          initialFilter={ledgerModal.filter}
          entries={result.cost_ledger ?? []}
          totalExpectedPln={result.financial_impact.total_expected_loss_pln}
          totalWorstCasePln={result.financial_impact.total_worst_case_loss_pln}
          legalPenalties={result.legal_penalties}
          onClose={() => setLedgerModal((prev) => ({ ...prev, open: false }))}
          onFocusComponent={onFocusComponent}
        />
      )}
    </div>
  );
}
