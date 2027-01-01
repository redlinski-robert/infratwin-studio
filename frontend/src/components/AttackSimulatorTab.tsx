import { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Calculator,
  Check,
  Copy,
  Crosshair,
  Database,
  FastForward,
  Flame,
  Info,
  Pause,
  Play,
  Receipt,
  RotateCcw,
  Scale,
  ShieldAlert,
  ShieldCheck,
  SkipBack,
  SkipForward,
  Swords,
} from 'lucide-react';
import { api } from '../api/client';
import { useI18n } from '../i18n';
import type {
  ActorDefinitionItem,
  AttackPathAnalysisResult,
  AttackPathItem,
  AttackProfile,
  AttackSimulationResult,
  AttackerSkill,
  ComponentTypeDef,
  CostModelKey,
  InfraModel,
  ModelVulnerabilityMatchResponse,
} from '../types/infratwin';
import {
  buildAnalysisMethodologyData,
  buildHeatmapPresentation,
  buildIndividualScenarioCostSummary,
  buildIndividualScenarioGraphOverlay,
  buildIndividualScenarioTitle,
  extractPathNodeClassification,
  formatMetricStateDescription,
  formatMetricStateLabel,
  formatScoreSemanticLabel,
  hasUnevaluatedConsequenceStages,
  resolveMetricDisplayState,
  type AttackHeatmapMode,
  type AttackResultScope,
  type AttackResultScopeMode,
} from '../utils/attackResultScope';
import {
  ENUM_LABELS,
  formatCvss,
  formatDurationHours,
  formatInt,
  formatPln,
  getDurationUnitSpec,
  type ConfidenceLevel,
  type DurationUnit,
} from '../utils/format';
import { AttackMethodologyPanel } from './AttackMethodologyPanel';
import {
  AttackPathExplorer,
  type AttackPathQueryParams,
} from './AttackPathExplorer';
import { CostLedgerModal, type LedgerFilterKey } from './CostLedgerModal';
import { CostModelSelector } from './CostModelSelector';
import { DurationControl } from './DurationControl';
import { ModelHelpPopover } from './ModelHelpPopover';
import {
  ATTACKER_NODE_ID,
  SimulationGraphPreview,
  type AnimatedAttackFlowEdgeSpec,
  type SimNodeOverlay,
} from './SimulationGraphPreview';

interface AttackSimulatorTabProps {
  hasTwin: boolean;
  projectId?: string;
  twinId?: string;
  revision?: number;
  model: InfraModel;
  types: ComponentTypeDef[];
  modelMatch: ModelVulnerabilityMatchResponse | null;
  preselectedCve?: string | null;
  preselectedEntry?: string | null;
  onFocusComponent: (componentId: string) => void;
  onSelectAttackPath?: (pathId: string | null) => void;
  onResultReady?: (
    result: AttackSimulationResult,
    meta: { model: InfraModel; twinId: string; revision: number }
  ) => void;
}

const PROFILES: { value: AttackProfile; label: string; desc: string }[] = [
  {
    value: 'apt_data_exfiltration',
    label: 'APT - Celowana eksfiltracja danych',
    desc: 'Ruch boczny do baz danych i ciche wykradzenie rekordów RODO/PCI.',
  },
  {
    value: 'ransomware',
    label: 'Ransomware + Double Extortion',
    desc: 'Szyfrowanie hostów/baz, wymuszenie okupu, długi przestój i wyciek danych.',
  },
  {
    value: 'opportunistic',
    label: 'Opportunistic - Skanowanie z Internetu',
    desc: 'Wykorzystanie publicznych podatności i brakujących zabezpieczeń brzegowych.',
  },
  {
    value: 'supply_chain_insider',
    label: 'Supply Chain / Insider Threat',
    desc: 'Kompromitacja od wewnątrz (biblioteka, pracownik) z pominięciem zewnętrznego WAF.',
  },
];

export function AttackSimulatorTab({
  hasTwin,
  projectId = '',
  twinId = '',
  revision = 0,
  model,
  types,
  modelMatch,
  preselectedCve,
  preselectedEntry,
  onFocusComponent,
  onSelectAttackPath,
  onResultReady,
}: AttackSimulatorTabProps) {
  const { locale, t } = useI18n();
  const isEn = locale === 'en';
  const [profile, setProfile] = useState<AttackProfile>('apt_data_exfiltration');
  const [skill, setSkill] = useState<AttackerSkill>('high');
  const [costModel, setCostModel] = useState<CostModelKey>('ponemon_ibm');
  const [entryIds, setEntryIds] = useState<string[]>([]);
  const [selectedCves, setSelectedCves] = useState<string[]>([]);
  const [includeMisconfigs, setIncludeMisconfigs] = useState(true);
  const [maxHops, setMaxHops] = useState<number>(6);
  const [detectionAuto, setDetectionAuto] = useState<boolean>(true);
  const [detectionValue, setDetectionValue] = useState<number>(24);
  const [detectionUnit, setDetectionUnit] = useState<DurationUnit>('hours');
  const [outageAuto, setOutageAuto] = useState<boolean>(true);
  const [outageValue, setOutageValue] = useState<number>(8);
  const [outageUnit, setOutageUnit] = useState<DurationUnit>('hours');
  const [running, setRunning] = useState(false);
  const [err, setErr] = useState('');
  const [result, setResult] = useState<AttackSimulationResult | null>(null);
  // ADR-016 Phase 4: Optional global Actor & AI Shared Memory Poisoning vector bridge
  const [availableActors, setAvailableActors] = useState<ActorDefinitionItem[]>([]);
  const [adversarialActorId, setAdversarialActorId] = useState<string>('');
  const [includeMemoryPoisoning, setIncludeMemoryPoisoning] = useState<boolean>(false);
  const [memoryPoisoningRatio, setMemoryPoisoningRatio] = useState<number>(0.25);
  const [memoryTargetIds, setMemoryTargetIds] = useState<string[]>([]);
  const [ledgerModal, setLedgerModal] = useState<{ open: boolean; filter: LedgerFilterKey; title: string }>({
    open: false,
    filter: 'all',
    title: 'Wyciąg kalkulacji strat ataku',
  });
  // Unified playback state for BOTH Global Attack Propagation (1..kill_chain.length) and Individual Attack Scenario (1..path.steps.length); null = final result
  const [playStep, setPlayStep] = useState<number | null>(null);
  const [isPlaying, setIsPlaying] = useState(false);
  const [playSpeed, setPlaySpeed] = useState<number>(1);
  // Single source of truth for Result Scope + Multi-Criteria Attack Path Explorer
  const [pathAnalysis, setPathAnalysis] = useState<AttackPathAnalysisResult | null>(null);
  const [pathAnalysisLoading, setPathAnalysisLoading] = useState(false);
  const [evaluatingPathId, setEvaluatingPathId] = useState<string | null>(null);
  const [selectedPathId, setSelectedPathId] = useState<string>('');
  const [resultScopeMode, setResultScopeMode] = useState<AttackResultScopeMode>('global_propagation');
  const [heatmapMode, setHeatmapMode] = useState<AttackHeatmapMode>('off');
  const [copiedBannerId, setCopiedBannerId] = useState(false);
  const pathQuerySeqRef = useRef(0);
  const evalPathSeqRef = useRef(0);
  const copiedBannerTimerRef = useRef<number | null>(null);
  const latestModelRef = useRef(model);
  const latestTwinIdRef = useRef(twinId);
  const latestResultRef = useRef(result);
  const latestPathAnalysisRef = useRef(pathAnalysis);
  const latestSelectedPathIdRef = useRef(selectedPathId);
  latestModelRef.current = model;
  latestTwinIdRef.current = twinId;
  latestResultRef.current = result;
  latestPathAnalysisRef.current = pathAnalysis;
  latestSelectedPathIdRef.current = selectedPathId;

  useEffect(() => {
    return () => {
      if (copiedBannerTimerRef.current !== null) {
        window.clearTimeout(copiedBannerTimerRef.current);
      }
    };
  }, []);

  useEffect(() => {
    let active = true;
    if (!projectId || typeof api.listActors !== 'function') {
      setAvailableActors([]);
      return;
    }
    api
      .listActors(projectId)
      .then((items) => {
        if (active && Array.isArray(items)) setAvailableActors(items);
      })
      .catch(() => {
        if (active) setAvailableActors([]);
      });
    return () => {
      active = false;
    };
  }, [projectId]);

  useEffect(() => {
    if (preselectedCve) {
      setSelectedCves([preselectedCve]);
    }
    if (preselectedEntry) {
      setEntryIds([preselectedEntry]);
    }
  }, [preselectedCve, preselectedEntry]);

  // Clear stale results, selections, modals, and playback whenever model, twin, or revision changes
  useEffect(() => {
    pathQuerySeqRef.current += 1;
    evalPathSeqRef.current += 1;
    setResult(null);
    setPathAnalysis(null);
    setSelectedPathId('');
    setResultScopeMode('global_propagation');
    setHeatmapMode('off');
    setPlayStep(null);
    setIsPlaying(false);
    setEvaluatingPathId(null);
    setLedgerModal((prev) => ({ ...prev, open: false }));
  }, [model, twinId, revision]);

  const selectedPathObj = useMemo(
    () => (pathAnalysis && selectedPathId ? pathAnalysis.paths[selectedPathId] ?? null : null),
    [pathAnalysis, selectedPathId]
  );

  // Single Source of Truth: activeResultScope (never allows dangling individual_scenario without valid path!)
  const activeScope: AttackResultScope | null = useMemo(() => {
    if (!result) return null;
    if (resultScopeMode === 'individual_scenario' && selectedPathObj && pathAnalysis) {
      return {
        type: 'individual_scenario',
        path: selectedPathObj,
        analysis: pathAnalysis,
      };
    }
    return {
      type: 'global_propagation',
      result,
    };
  }, [result, resultScopeMode, selectedPathObj, pathAnalysis]);

  const effectiveScopeType: AttackResultScopeMode =
    activeScope?.type ?? 'global_propagation';

  const individualClassification = useMemo(
    () => (activeScope?.type === 'individual_scenario' ? extractPathNodeClassification(activeScope.path) : null),
    [activeScope]
  );

  const individualCostSummary = useMemo(
    () =>
      activeScope?.type === 'individual_scenario'
        ? buildIndividualScenarioCostSummary(activeScope.path, locale)
        : null,
    [activeScope, locale]
  );

  const methodologyData = useMemo(
    () => (activeScope ? buildAnalysisMethodologyData(activeScope, locale) : null),
    [activeScope, locale]
  );

  const switchResultScope = (nextMode: AttackResultScopeMode, nextPathId?: string) => {
    // Switching scope ALWAYS stops playback and clears stale active step selections
    setIsPlaying(false);
    setPlayStep(null);
    const resolvedPathId = nextPathId !== undefined ? nextPathId : selectedPathId;
    if (nextPathId !== undefined) {
      setSelectedPathId(nextPathId);
    }
    if (nextMode === 'individual_scenario' && resolvedPathId && pathAnalysis?.paths[resolvedPathId]) {
      setResultScopeMode('individual_scenario');
      onSelectAttackPath?.(resolvedPathId);
    } else {
      setResultScopeMode('global_propagation');
      onSelectAttackPath?.(null);
    }
  };

  // Unified step-by-step animation playback timer for BOTH Global Propagation and Individual Attack Scenario
  const totalSteps =
    activeScope?.type === 'individual_scenario'
      ? activeScope.path.steps.length
      : result?.kill_chain.length ?? 0;

  useEffect(() => {
    if (!isPlaying || !activeScope || totalSteps === 0) return;
    const delayMs = Math.round(1450 / playSpeed);
    const timer = window.setTimeout(() => {
      setPlayStep((prev) => {
        const cur = prev ?? 0;
        if (cur >= totalSteps) {
          setIsPlaying(false);
          return totalSteps;
        }
        const next = cur + 1;
        if (next >= totalSteps) {
          setIsPlaying(false);
        }
        return next;
      });
    }, delayMs);
    return () => window.clearTimeout(timer);
  }, [isPlaying, playStep, playSpeed, activeScope, totalSteps]);

  const availableCves = useMemo(() => {
    const map = new Map<string, { cve_id: string; cvss: number | null; title: string; cisa_kev: boolean }>();
    for (const c of modelMatch?.components ?? []) {
      for (const v of c.vulnerabilities) {
        if (!map.has(v.cve_id)) {
          map.set(v.cve_id, {
            cve_id: v.cve_id,
            cvss: v.cvss_score,
            title: v.title,
            cisa_kev: v.cisa_kev,
          });
        }
      }
    }
    return Array.from(map.values()).sort(
      (a, b) => (b.cvss ?? -1) - (a.cvss ?? -1) || a.cve_id.localeCompare(b.cve_id)
    );
  }, [modelMatch]);

  const toggleItem = (list: string[], id: string, setter: (v: string[]) => void) => {
    setter(list.includes(id) ? list.filter((x) => x !== id) : [...list, id]);
  };

  const resolveOptionalHours = () => {
    const detHours = detectionAuto
      ? null
      : Math.max(
          0.01,
          Math.min(8760, Number((detectionValue * getDurationUnitSpec(detectionUnit).hoursPerUnit).toFixed(4)))
        );
    const outHours = outageAuto
      ? null
      : Math.max(
          0,
          Math.min(8760, Number((outageValue * getDurationUnitSpec(outageUnit).hoursPerUnit).toFixed(4)))
        );
    return { detHours, outHours };
  };

  const runSim = async () => {
    setRunning(true);
    setErr('');
    setIsPlaying(false);
    setPlayStep(null);
    try {
      const { detHours, outHours } = resolveOptionalHours();
      const startModel = model;
      const startTwinId = twinId;
      const startRevision = revision;
      const res = await api.runAttackSimulation({
        model: startModel,
        entry_component_ids: entryIds,
        selected_cve_ids: selectedCves,
        include_misconfigurations: includeMisconfigs,
        attack_profile: profile,
        attacker_skill: skill,
        detection_hours: detHours,
        outage_hours: outHours,
        max_hops: maxHops,
        cost_model: costModel,
        include_path_analysis: true,
        twin_id: startTwinId || undefined,
        ...(adversarialActorId
          ? {
              project_id: projectId || undefined,
              adversarial_actor_id: adversarialActorId,
            }
          : {}),
        ...(includeMemoryPoisoning
          ? {
              include_memory_poisoning: true,
              memory_poisoning_ratio: memoryPoisoningRatio,
              ...(memoryTargetIds.length > 0 ? { memory_target_component_ids: memoryTargetIds } : {}),
            }
          : {}),
      });
      if (latestModelRef.current !== startModel || latestTwinIdRef.current !== startTwinId) {
        return;
      }
      setResult(res);
      setPathAnalysis(res.attack_path_analysis ?? null);
      setSelectedPathId('');
      setResultScopeMode('global_propagation');
      setHeatmapMode('off');
      setLedgerModal((prev) => ({ ...prev, open: false }));
      onSelectAttackPath?.(null);
      onResultReady?.(res, { model: startModel, twinId: startTwinId, revision: startRevision });
      setPlayStep(null);
      setIsPlaying(false);
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setRunning(false);
    }
  };

  const runPathAnalysisQuery = async (params: AttackPathQueryParams) => {
    const seq = ++pathQuerySeqRef.current;
    const startModel = model;
    const startTwinId = twinId;
    const startRevision = revision;
    setPathAnalysisLoading(true);
    setErr('');
    try {
      const { detHours, outHours } = resolveOptionalHours();
      const updated = await api.runAttackPathAnalysis({
        model: startModel,
        twin_id: startTwinId || undefined,
        entry_component_ids: entryIds,
        selected_cve_ids: selectedCves,
        include_misconfigurations: includeMisconfigs,
        attack_profile: profile,
        attacker_skill: skill,
        detection_hours: detHours,
        outage_hours: outHours,
        cost_model: costModel,
        criteria: params.criteria,
        top_k: params.top_k,
        custom_weights: params.custom_weights,
        search_options: params.search_options,
      });
      if (seq !== pathQuerySeqRef.current || latestModelRef.current !== startModel || latestTwinIdRef.current !== startTwinId) {
        return;
      }
      setPathAnalysis(updated);
      // Gracefully handle previously selected path that no longer exists in the new analysis
      const curSelected = latestSelectedPathIdRef.current;
      if (curSelected && !updated.paths[curSelected]) {
        setSelectedPathId('');
        setResultScopeMode('global_propagation');
        setIsPlaying(false);
        setPlayStep(null);
        onSelectAttackPath?.(null);
      }
      const curResult = latestResultRef.current;
      if (curResult) {
        const merged = { ...curResult, attack_path_analysis: updated };
        setResult(merged);
        onResultReady?.(merged, { model: startModel, twinId: startTwinId, revision: startRevision });
      }
    } catch (e) {
      if (seq !== pathQuerySeqRef.current) return;
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      if (seq === pathQuerySeqRef.current) {
        setPathAnalysisLoading(false);
      }
    }
  };

  // Stage 4: Isolated single-path additional evaluation (NEVER re-runs candidate BFS, pinned to path.scenario_context!)
  const handleEvaluateSinglePath = async (targetPath: AttackPathItem) => {
    const seq = ++evalPathSeqRef.current;
    const startModel = model;
    const startTwinId = twinId;
    const startRevision = revision;
    setEvaluatingPathId(targetPath.id);
    setErr('');
    try {
      const { detHours, outHours } = resolveOptionalHours();
      const sc = targetPath.scenario_context ?? {};
      const validProfiles: AttackProfile[] = [
        'opportunistic',
        'ransomware',
        'apt_data_exfiltration',
        'supply_chain_insider',
      ];
      const validSkills: AttackerSkill[] = ['low', 'medium', 'high', 'nation_state'];
      const validCostModels: CostModelKey[] = [
        'ponemon_ibm',
        'fair_ale',
        'conservative_direct',
        'worst_case_stress',
      ];
      const scProfile =
        typeof sc.attack_profile === 'string' && validProfiles.includes(sc.attack_profile as AttackProfile)
          ? (sc.attack_profile as AttackProfile)
          : profile;
      const scSkill =
        typeof sc.attacker_skill === 'string' && validSkills.includes(sc.attacker_skill as AttackerSkill)
          ? (sc.attacker_skill as AttackerSkill)
          : skill;
      const scCostModel =
        typeof sc.cost_model === 'string' && validCostModels.includes(sc.cost_model as CostModelKey)
          ? (sc.cost_model as CostModelKey)
          : costModel;
      const simMode: 'deterministic' | 'legacy_heuristic' =
        sc.simulation_mode === 'legacy_heuristic' ? 'legacy_heuristic' : 'deterministic';
      const scIncludeMisconfigs =
        typeof sc.include_misconfigurations === 'boolean'
          ? sc.include_misconfigurations
          : includeMisconfigs;
      const scSelectedCves = Array.isArray(sc.selected_cve_ids)
        ? sc.selected_cve_ids.map((x) => String(x))
        : selectedCves;
      const scDetHours =
        'detection_hours' in sc
          ? typeof sc.detection_hours === 'number'
            ? sc.detection_hours
            : null
          : detHours;
      const scOutHours =
        'outage_hours' in sc
          ? typeof sc.outage_hours === 'number'
            ? sc.outage_hours
            : null
          : outHours;
      const scAssessmentId =
        typeof sc.assessment_id === 'string' && sc.assessment_id ? sc.assessment_id : undefined;

      const evalRes = await api.evaluateSingleAttackPath({
        model: startModel,
        node_ids: targetPath.node_ids,
        edge_ids: targetPath.edge_ids,
        edge_types: targetPath.edge_types,
        expected_path_id: targetPath.id,
        twin_id: startTwinId || undefined,
        assessment_id: scAssessmentId,
        snapshot_id: targetPath.snapshot_id ?? undefined,
        selected_cve_ids: scSelectedCves,
        include_misconfigurations: scIncludeMisconfigs,
        attack_profile: scProfile,
        attacker_skill: scSkill,
        detection_hours: scDetHours,
        outage_hours: scOutHours,
        cost_model: scCostModel,
        simulation_mode: simMode,
      });
      if (seq !== evalPathSeqRef.current || latestModelRef.current !== startModel || latestTwinIdRef.current !== startTwinId) {
        return;
      }
      const prevAnalysis = latestPathAnalysisRef.current;
      if (!prevAnalysis) return;
      // Update ONLY the enriched path without polluting shared search metadata.evaluated_stages!
      const nextAnalysis: AttackPathAnalysisResult = {
        ...prevAnalysis,
        paths: {
          ...prevAnalysis.paths,
          [evalRes.path.id]: evalRes.path,
        },
      };
      setPathAnalysis(nextAnalysis);
      const curResult = latestResultRef.current;
      if (curResult) {
        const merged = { ...curResult, attack_path_analysis: nextAnalysis };
        setResult(merged);
        onResultReady?.(merged, { model: startModel, twinId: startTwinId, revision: startRevision });
      }
    } catch (e) {
      if (seq !== evalPathSeqRef.current) return;
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      if (seq === evalPathSeqRef.current) {
        setEvaluatingPathId(null);
      }
    }
  };

  const handleCopyBannerPathId = (pathId: string) => {
    try {
      if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
        void navigator.clipboard.writeText(pathId);
      }
    } catch {
      // ignore clipboard restrictions in headless/test environments
    }
    setCopiedBannerId(true);
    if (copiedBannerTimerRef.current !== null) {
      window.clearTimeout(copiedBannerTimerRef.current);
    }
    copiedBannerTimerRef.current = window.setTimeout(() => {
      copiedBannerTimerRef.current = null;
      setCopiedBannerId(false);
    }, 1800);
  };

  const effectiveStepCount =
    activeScope && playStep !== null ? Math.min(playStep, totalSteps) : totalSteps;

  const visibleGlobalSteps = useMemo(
    () =>
      activeScope?.type === 'global_propagation'
        ? activeScope.result.kill_chain.slice(0, effectiveStepCount)
        : [],
    [activeScope, effectiveStepCount]
  );

  const activeGlobalStep =
    activeScope?.type === 'global_propagation' &&
    playStep !== null &&
    playStep >= 1 &&
    playStep <= activeScope.result.kill_chain.length
      ? activeScope.result.kill_chain[playStep - 1]
      : null;

  const activeIndividualStepIndex =
    activeScope?.type === 'individual_scenario' &&
    playStep !== null &&
    playStep >= 1 &&
    playStep <= activeScope.path.steps.length
      ? playStep - 1
      : null;

  const heatmapPresentation = useMemo(
    () =>
      buildHeatmapPresentation(
        heatmapMode,
        effectiveScopeType,
        result,
        selectedPathObj,
        pathAnalysis,
        locale
      ),
    [heatmapMode, effectiveScopeType, result, selectedPathObj, pathAnalysis, locale]
  );

  const individualGraphProjection = useMemo(() => {
    if (activeScope?.type !== 'individual_scenario') return null;
    return buildIndividualScenarioGraphOverlay(
      activeScope.path,
      activeIndividualStepIndex,
      model,
      heatmapPresentation,
      locale
    );
  }, [activeScope, activeIndividualStepIndex, model, heatmapPresentation, locale]);

  const graphOverlays = useMemo(() => {
    if (!activeScope) return {} as Record<string, SimNodeOverlay>;

    if (activeScope.type === 'individual_scenario') {
      return individualGraphProjection?.overlays ?? {};
    }

    const res = activeScope.result;
    const map: Record<string, SimNodeOverlay> = {};
    const breachedEntrySet = new Set(res.graph_overlay.breached_entry_ids);
    const blockedEntrySet = new Set(res.graph_overlay.blocked_entry_ids);
    const breachSet = new Set(res.graph_overlay.data_breach_ids);
    const disruptedSet = new Set(res.graph_overlay.disrupted_ids ?? []);
    const dosSet = new Set((res.availability_impacts ?? []).map((d) => d.component_id));
    const compMap = new Map(res.compromised_components.map((c) => [c.component_id, c]));
    const entryMap = new Map(res.entry_points.map((ep) => [ep.component_id, ep]));

    const reachedBreached = new Set<string>();
    const reachedBlocked = new Set<string>();
    const stepByTarget = new Map<string, (typeof visibleGlobalSteps)[number]>();
    for (const s of visibleGlobalSteps) {
      stepByTarget.set(s.target_id, s);
      if (s.outcome === 'breached') reachedBreached.add(s.target_id);
      else reachedBlocked.add(s.target_id);
    }

    const showDisruptedNow = effectiveStepCount >= res.kill_chain.length;
    const scoreWord = isEn ? 'Score' : 'Ocena';

    for (const c of model.components) {
      const hit = compMap.get(c.id);
      const ep = entryMap.get(c.id);
      const isCurrentTarget = activeGlobalStep?.target_id === c.id;
      const stepInfo = stepByTarget.get(c.id);

      let exploitTag: string | undefined;
      if (isCurrentTarget && activeGlobalStep) {
        if (activeGlobalStep.outcome === 'blocked') {
          exploitTag = isEn ? '🛡 BLOCKED' : '🛡 ZABLOKOWANO';
        } else if (activeGlobalStep.via_cves[0]) {
          exploitTag = `⚡ ${activeGlobalStep.via_cves[0]}`;
        } else if (activeGlobalStep.via_misconfigs[0]) {
          exploitTag = `⚠ ${activeGlobalStep.via_misconfigs[0]}`;
        } else {
          exploitTag = `⚡ ${activeGlobalStep.stage}`;
        }
      }

      if (reachedBlocked.has(c.id) && blockedEntrySet.has(c.id)) {
        map[c.id] = {
          tone: 'ok',
          badge: isEn ? 'ENTRY · BLOCKED' : 'START · ZABLOKOWANO',
          subtitle: `${isEn ? 'Blocked' : 'Obrona'} (${scoreWord}: ${(ep?.probability ?? 0).toFixed(2)})`,
          activePulse: isCurrentTarget ? 'blocked' : undefined,
          exploitTag,
        };
      } else if (reachedBreached.has(c.id) && breachedEntrySet.has(c.id)) {
        map[c.id] = {
          tone: 'entry',
          badge: breachSet.has(c.id)
            ? isEn ? 'ENTRY · BREACH' : 'START · WYCIEK'
            : isEn ? 'ENTRY POINT' : 'PUNKT WEJŚCIA',
          subtitle: `${scoreWord}: ${(hit?.compromise_probability ?? 0).toFixed(2)}`,
          activePulse: isCurrentTarget ? 'breach' : undefined,
          exploitTag,
        };
      } else if (reachedBreached.has(c.id) && breachSet.has(c.id)) {
        map[c.id] = {
          tone: 'breach',
          badge: `${isEn ? 'BREACH' : 'WYCIEK'} ${formatInt(hit?.exposed_records ?? 0)}`,
          subtitle: `${scoreWord}: ${(hit?.compromise_probability ?? 0).toFixed(2)}`,
          activePulse: isCurrentTarget ? 'breach' : undefined,
          exploitTag,
        };
      } else if (reachedBreached.has(c.id) && hit) {
        map[c.id] = {
          tone: 'crit',
          badge: `${isEn ? 'STEP' : 'KROK'} ${stepInfo?.step ?? hit.hop}`,
          subtitle: `${scoreWord}: ${hit.compromise_probability.toFixed(2)}`,
          activePulse: isCurrentTarget ? 'breach' : undefined,
          exploitTag,
        };
      } else if (reachedBlocked.has(c.id)) {
        map[c.id] = {
          tone: 'ok',
          badge: isEn ? 'BLOCKED' : 'ZABLOKOWANO',
          subtitle: isEn ? 'Lateral movement blocked' : 'Odparto ruch boczny',
          activePulse: isCurrentTarget ? 'blocked' : undefined,
          exploitTag,
        };
      } else if (showDisruptedNow && dosSet.has(c.id)) {
        map[c.id] = {
          tone: 'dos',
          badge: 'DoS',
          subtitle: isEn ? 'Unavailable (DoS only)' : 'Niedostępny (tylko DoS)',
        };
      } else if (showDisruptedNow && disruptedSet.has(c.id)) {
        map[c.id] = {
          tone: 'warn',
          badge: isEn ? 'DISRUPTED' : 'PRZESTÓJ',
          subtitle: isEn ? 'Indirect consequence' : 'Zakłócony proces',
        };
      } else {
        map[c.id] = { tone: 'dim' };
      }

      // Overlay compatible heatmap layer on Global Propagation without changing scope!
      if (
        heatmapPresentation.mode !== 'off' &&
        heatmapPresentation.compatibleWithCurrentScope &&
        heatmapPresentation.weights.has(c.id)
      ) {
        const w = heatmapPresentation.weights.get(c.id) ?? 0;
        const pct = Math.round(w * 100);
        const tag = `${heatmapPresentation.badgePrefix} ${pct}%`;
        if (map[c.id].tone === 'dim') {
          map[c.id] = {
            tone: w >= 0.65 ? 'warn' : 'info',
            badge: tag,
            subtitle: heatmapPresentation.title,
          };
        } else {
          map[c.id] = {
            ...map[c.id],
            subtitle: map[c.id].subtitle ? `${map[c.id].subtitle} · ${tag}` : tag,
          };
        }
      }
    }
    return map;
  }, [
    activeScope,
    individualGraphProjection,
    model.components,
    visibleGlobalSteps,
    activeGlobalStep,
    effectiveStepCount,
    heatmapPresentation,
    isEn,
  ]);

  const animatedFlows: AnimatedAttackFlowEdgeSpec[] = useMemo(() => {
    if (!activeScope) return [];
    if (activeScope.type === 'individual_scenario' && individualGraphProjection) {
      return individualGraphProjection.animatedFlows;
    }
    return visibleGlobalSteps.map((s) => {
      const isCurrent = activeGlobalStep?.step === s.step;
      const via = s.via_cves[0] || s.via_misconfigs[0] || s.edge_type;
      const lbl =
        s.outcome === 'blocked'
          ? isEn ? '✗ BLOCKED' : '✗ ZABLOKOWANO'
          : isCurrent
            ? `#${s.step} ${via}`
            : `#${s.step}`;
      return {
        id: `step-${s.step}`,
        source: s.source_id ?? ATTACKER_NODE_ID,
        target: s.target_id,
        outcome: s.outcome,
        active: isCurrent,
        label: lbl,
      };
    });
  }, [activeScope, individualGraphProjection, visibleGlobalSteps, activeGlobalStep, isEn]);

  const highlightEdges = useMemo(
    () =>
      activeScope?.type === 'individual_scenario' && individualGraphProjection
        ? individualGraphProjection.highlightEdgeIds
        : new Set<string>(),
    [activeScope, individualGraphProjection]
  );

  const blockedEdges = useMemo(
    () =>
      activeScope?.type === 'individual_scenario' && individualGraphProjection
        ? individualGraphProjection.blockedEdgeIds
        : new Set<string>(),
    [activeScope, individualGraphProjection]
  );

  // Live running cumulative metrics up to current animation step (Global mode only)
  const liveStepTotals = useMemo(() => {
    if (activeScope?.type !== 'global_propagation') return { records: 0, directLoss: 0 };
    const compMap = new Map(activeScope.result.compromised_components.map((c) => [c.component_id, c]));
    let records = 0;
    let directLoss = 0;
    for (const s of visibleGlobalSteps) {
      if (s.outcome === 'breached') {
        const comp = compMap.get(s.target_id);
        if (comp) {
          records += comp.exposed_records;
          directLoss += comp.direct_loss_pln;
        }
      }
    }
    return { records, directLoss };
  }, [activeScope, visibleGlobalSteps]);

  const compNameById = useMemo(
    () => new Map(model.components.map((c) => [c.id, c.name])),
    [model.components]
  );

  if (!hasTwin) {
    return (
      <div className="tab-page">
        <div className="empty-card">
          Wybierz lub utwórz model w Edytorze, aby przeprowadzić symulację hipotetycznych ataków.
        </div>
      </div>
    );
  }

  // Strictly scoped cost breakdown (Global vs Individual — ZERO cross-scope leakage!)
  const costBreakdown = (() => {
    if (activeScope?.type === 'individual_scenario') {
      if (!individualCostSummary || !individualCostSummary.hasAnyEvaluatedEconomics) return [];
      return [
        {
          label: isEn ? 'Downtime Cost' : 'Koszt niedostępności',
          val: individualCostSummary.downtimeCostPln ?? 0,
          color: 'var(--warn-strong)',
        },
        {
          label: isEn ? 'Recovery Cost' : 'Koszt odtworzenia',
          val: individualCostSummary.recoveryCostPln ?? 0,
          color: 'var(--accent)',
        },
        {
          label: isEn ? 'Data Breach Cost' : 'Koszt wycieku danych',
          val: individualCostSummary.dataBreachCostPln ?? 0,
          color: 'var(--crit-strong)',
        },
        {
          label: isEn ? 'Potential Regulatory Penalties' : 'Potencjalne kary regulacyjne',
          val: individualCostSummary.potentialRegulatoryPenaltyPln ?? 0,
          color: 'var(--purple)',
        },
        {
          label: isEn ? 'Reputational Loss' : 'Straty wizerunkowe',
          val: individualCostSummary.reputationalLossPln ?? 0,
          color: 'var(--text-subtle)',
        },
      ].filter((x) => x.val > 0);
    }
    const fin = activeScope?.type === 'global_propagation' ? activeScope.result.financial_impact : null;
    return fin
      ? [
          { label: isEn ? 'Data Breach' : 'Wyciek danych', val: fin.data_breach_cost_pln, color: 'var(--crit-strong)' },
          { label: isEn ? 'Potential Regulatory (indicative)' : 'Potencjalne kary regulacyjne', val: fin.legal_penalty_expected_pln, color: 'var(--purple)' },
          { label: isEn ? 'Downtime & SLA' : 'Przestój i SLA', val: fin.downtime_loss_pln + fin.sla_penalty_pln, color: 'var(--warn-strong)' },
          { label: isEn ? 'DFIR & Response' : 'DFIR i reakcja', val: fin.incident_response_cost_pln, color: 'var(--accent)' },
          { label: isEn ? 'Rebuild / Ransom' : 'Odtworzenie / Okup', val: fin.replacement_cost_pln + fin.ransom_risk_pln, color: 'var(--crit)' },
          { label: isEn ? 'Reputation' : 'Wizerunek', val: fin.reputational_loss_pln, color: 'var(--text-subtle)' },
        ].filter((x) => x.val > 0)
      : [];
  })();
  const breakdownSum = costBreakdown.reduce((a, b) => a + b.val, 0) || 1;
  const globalScoreLabel = formatScoreSemanticLabel(
    result?.methodology?.simulation_mode ?? result?.simulation_semantics?.mode,
    locale
  );

  return (
    <div className="sim-layout">
      {/* Left Configuration Sidebar */}
      <aside className="sim-sidebar">
        <div className="dock-title-row">
          <h2>
            <Swords size={15} /> Konfiguracja ataku
          </h2>
        </div>

        <label className="prop-field">
          <div className="prop-field-label">
            <span className="label-with-help">
              <span>Scenariusz / Profil ataku</span>
              <ModelHelpPopover
                title="Profil ataku - wpływ na estymację"
                confidence={{ level: 'high', badgeText: 'Założenie scenariuszowe · ~70-85%' }}
                summary="Profil określa cel napastnika: skalę kradzieży rekordów (exfil_ratio), długość przestoju po ataku (outage_mult) oraz to, czy dochodzi do szyfrowania i żądania okupu."
                modelMechanics={[
                  'APT: 100% współczynnik eksfiltracji, 0,65× MTTR przestoju, brak okupu.',
                  'Ransomware: 85% eksfiltracji, 2,2× MTTR przestoju, +odbudowa środowiska (25-85% CAPEX) i ryzyko okupu przy braku izolowanego backupu.',
                  'Opportunistic: 35% eksfiltracji, 0,5× MTTR przestoju; Supply Chain / Insider omija zewnętrzny WAF.',
                ]}
                accuracyFactors={[
                  'Rzeczywiste koszty incydentów różnią się o rząd wielkości między profilami - wybór właściwego profilu ma największy wpływ na trafność wyceny.',
                ]}
              />
            </span>
          </div>
          <select value={profile} onChange={(e) => setProfile(e.target.value as AttackProfile)}>
            {PROFILES.map((p) => (
              <option key={p.value} value={p.value}>
                {p.label}
              </option>
            ))}
          </select>
          <small className="field-hint">
            {PROFILES.find((p) => p.value === profile)?.desc}
          </small>
        </label>

        <label className="prop-field">
          <div className="prop-field-label">
            <span className="label-with-help">
              <span>Zaawansowanie atakującego</span>
              <ModelHelpPopover
                title="Zaawansowanie atakującego — wpływ na ocenę modelową"
                confidence={{
                  level: skill === 'nation_state' ? 'medium' : 'high',
                  badgeText:
                    skill === 'nation_state'
                      ? 'Scenariusz APT / 0-day · wynik modelowy'
                      : 'Reguły deterministyczne · wynik modelowy',
                }}
                summary="Skaluje modelową ocenę przełamania (0,65× – 1,18×) oraz obniża progi wejścia (0,42 → 0,22) i ruchu bocznego (0,36 → 0,18)."
                modelMechanics={[
                  'Niskie: 0,65×, próg wejścia 0,42, próg ruchu bocznego 0,36.',
                  'Średnie: 0,85×, próg 0,35 / 0,30; Wysokie: 1,0×, próg 0,28 / 0,22.',
                  'Nation-State: 1,18×, próg 0,22 / 0,18 oraz zdolność ucieczki z kontenera/VM na host (HOST_ESCAPE) nawet bez jawnego RCE.',
                ]}
                accuracyFactors={[
                  'Ocena ma charakter modelowy (nie jest skalibrowanym prawdopodobieństwem statystycznym). Dla APT/Nation-State istnieje ryzyko nieznanych podatności 0-day.',
                ]}
              />
            </span>
          </div>
          <select value={skill} onChange={(e) => setSkill(e.target.value as AttackerSkill)}>
            <option value="low">Niskie (skrypty / amator)</option>
            <option value="medium">Średnie (cyberprzestępczość)</option>
            <option value="high">Wysokie (zorganizowana grupa / Red Team)</option>
            <option value="nation_state">Bardzo wysokie (APT / Nation-State)</option>
          </select>
        </label>

        <div className="check-row-with-help">
          <label className="check-box-row" style={{ flex: 1 }}>
            <input
              type="checkbox"
              checked={includeMisconfigs}
              onChange={(e) => setIncludeMisconfigs(e.target.checked)}
            />
            <span>
              Wykorzystuj niezabezpieczone fragmenty (brak TLS, WAF, auth, MFA, EOL)
            </span>
          </label>
          <ModelHelpPopover
            title="Niezabezpieczone konfiguracje - wpływ na estymację"
            confidence={{ level: 'high', badgeText: 'Kluczowe dla realizmu · +15% trafności' }}
            summary="Uwzględnia błędy konfiguracyjne i brak zabezpieczeń warstwowych jako wektor ataku obok bazy podatności CVE."
            modelMechanics={[
              'Każda wykryta luka konfiguracyjna (brak WAF, brak uwierzytelniania, brak MFA, EOL) podnosi modelową ocenę ekspozycji zależnie od wagi luki.',
              'Włączenie mechanizmów ochronnych (PROTECTED_BY, MFA, TLS, aktualne łatki) tłumi ocenę modelową i pozwala zablokować krok ataku.',
            ]}
            accuracyFactors={[
              'Jeśli właściwości bezpieczeństwa w komponentach są puste (Nieznane), model może nie wykryć realnych luk ani realnych barier obronnych.',
            ]}
          />
        </div>

        <div className="sim-group">
          <div className="sim-group-head">
            <span className="label-with-help">
              <span>Punkty wejścia (puste = auto-detekcja)</span>
              <ModelHelpPopover
                title="Punkty startowe ataku"
                confidence={{
                  level: entryIds.length > 0 ? 'high' : 'medium',
                  badgeText:
                    entryIds.length > 0
                      ? 'Jawny punkt wejścia · trafność ~75-85%'
                      : 'Auto-detekcja ekspozycji · ~65-78%',
                }}
                summary="Definiuje węzły, od których atakujący rozpoczyna próbę włamania (Initial Access)."
                modelMechanics={[
                  'Przy pustym wyborze silnik automatycznie wybiera węzły z exposed_public=true lub strefy public_dmz, a w ich braku komponenty brzegowe (WAF, Nginx, LB, Frontend).',
                  'Każdy punkt startowy jest najpierw testowany przeciwko jego zabezpieczeniom — jeśli ocena modelowa < próg, wejście jest ZABLOKOWANE.',
                ]}
                accuracyFactors={[
                  'Ręczne wskazanie punktu wejścia zwiększa precyzję scenariusza „co jeśli przełamano komponent X”.',
                ]}
              />
            </span>
            {entryIds.length > 0 && (
              <button className="link-btn" onClick={() => setEntryIds([])}>
                Auto
              </button>
            )}
          </div>
          <div className="sim-checklist">
            {model.components
              .filter((c) => c.type_key !== 'business_service')
              .map((c) => {
                const isPub = c.properties.exposed_public === true;
                return (
                  <label key={c.id} className="sim-check-item">
                    <input
                      type="checkbox"
                      checked={entryIds.includes(c.id)}
                      onChange={() => toggleItem(entryIds, c.id, setEntryIds)}
                    />
                    <span>
                      {c.parent_id ? (
                        <small className="muted-text">
                          ↳ [{model.components.find((p) => p.id === c.parent_id)?.name ?? c.parent_id}]{' '}
                        </small>
                      ) : null}
                      {c.name}
                    </span>
                    {isPub && <span className="chip chip-warn">PUBLIC</span>}
                  </label>
                );
              })}
          </div>
        </div>

        <div className="sim-group">
          <div className="sim-group-head">
            <span>Użyte podatności CVE ({selectedCves.length || 'wszystkie dopasowane'})</span>
            {selectedCves.length > 0 && (
              <button className="link-btn" onClick={() => setSelectedCves([])}>
                Wszystkie
              </button>
            )}
          </div>
          {availableCves.length === 0 ? (
            <p className="muted-text">Brak dopasowanych CVE - atak oprze się o konfigurację/dostęp.</p>
          ) : (
            <div className="sim-checklist">
              {availableCves.map((v) => (
                <label key={v.cve_id} className="sim-check-item" title={v.title}>
                  <input
                    type="checkbox"
                    checked={selectedCves.includes(v.cve_id)}
                    onChange={() => toggleItem(selectedCves, v.cve_id, setSelectedCves)}
                  />
                  <span>{v.cve_id}</span>
                  <span className="chip chip-crit">{formatCvss(v.cvss)}</span>
                </label>
              ))}
            </div>
          )}
        </div>

        {(() => {
          const hopConf: { level: ConfidenceLevel; range: string; badge: string } =
            maxHops <= 4
              ? { level: 'high', range: '~75-85%', badge: 'Krótki łańcuch (1-4 skoki) · trafność ~75-85%' }
              : maxHops <= 8
              ? { level: 'medium', range: '~58-75%', badge: 'Średnia głębokość (5-8 skoków) · ~58-75%' }
              : { level: 'low', range: '~35-55%', badge: 'Głęboki łańcuch (9+ skoków) · ~35-55%' };
          return (
            <div className="slider-control-box">
              <div className="prop-field-label">
                <span className="label-with-help">
                  <span>Maks. głębokość ruchu bocznego</span>
                  <ModelHelpPopover
                    title="Maksymalna liczba skoków ruchu bocznego (hops)"
                    confidence={{ level: hopConf.level, badgeText: hopConf.badge }}
                    summary="Ogranicza maksymalną głębokość propagacji po relacjach między komponentami od punktu wejścia."
                    modelMechanics={[
                      'W każdym kolejnym skoku modelowy wynik przejścia jest mnożony: S(kolejny) = S(obecny) × współczynnik_relacji × ocena_celu.',
                      'Przejście przez host (HOST_TAKEOVER) przenosi czynnik 0,96 na hostowane usługi, natomiast ucieczka na host (HOST_ESCAPE) wymaga RCE lub wysokich umiejętności.',
                    ]}
                    accuracyFactors={[
                      'Dla 1-4 skoków estymacja jest najbardziej wiarygodna - błędy założeń nie zdążą się skumulować.',
                      'Powyżej 8 skoków błąd multiplikatywny narasta, a realna segmentacja sieci/VLAN/AD może zatrzymać atak wcześniej lub otworzyć skróty nieobecne w grafie.',
                    ]}
                  />
                </span>
                <span className="unit-tag">{maxHops} skoków</span>
              </div>
              <input
                type="range"
                min={1}
                max={15}
                step={1}
                value={maxHops}
                onChange={(e) => setMaxHops(Number(e.target.value))}
              />
              <div className={`confidence-inline confidence-${hopConf.level}`}>
                <span className="confidence-dot" />
                <span>Trafność propagacji: {hopConf.range}</span>
              </div>
            </div>
          );
        })()}

        <DurationControl
          label="Czas wykrycia (Dwell Time)"
          context="attack_detection"
          value={detectionValue}
          unit={detectionUnit}
          onChangeValue={setDetectionValue}
          onChangeUnit={(nextUnit, nextVal) => {
            setDetectionUnit(nextUnit);
            setDetectionValue(nextVal);
          }}
          autoEnabled={detectionAuto}
          autoLabel="Auto (wg SIEM, MONITORED_BY i profilu)"
          onToggleAuto={setDetectionAuto}
        />

        <DurationControl
          label="Czas przestoju po ataku"
          context="attack_outage"
          value={outageValue}
          unit={outageUnit}
          onChangeValue={setOutageValue}
          onChangeUnit={(nextUnit, nextVal) => {
            setOutageUnit(nextUnit);
            setOutageValue(nextVal);
          }}
          autoEnabled={outageAuto}
          autoLabel="Auto (wg MTTR/RTO i profilu ataku)"
          onToggleAuto={setOutageAuto}
        />

        {/* ADR-016 Phase 4: Optional BAS Actor & AI Shared Memory Poisoning bridge */}
        <div className="behavioral-bridge-box">
          <div className="prop-field-label">
            <span>{t('attack.behavioralBridge.title')}</span>
          </div>
          {availableActors.length > 0 && (
            <label className="prop-field">
              <div className="prop-field-label">
                <span>{t('attack.behavioralBridge.actorLabel')}</span>
              </div>
              <select
                data-testid="attack-behavioral-actor-select"
                value={adversarialActorId}
                onChange={(e) => setAdversarialActorId(e.target.value)}
              >
                <option value="">{t('attack.behavioralBridge.actorNone')}</option>
                {availableActors.map((a) => (
                  <option key={a.id} value={a.id}>
                    [{a.archetype}] {isEn ? a.name : a.name_pl || a.name}
                  </option>
                ))}
              </select>
            </label>
          )}
          <label className="check-box-row">
            <input
              type="checkbox"
              data-testid="attack-memory-poisoning-toggle"
              checked={includeMemoryPoisoning}
              onChange={(e) => setIncludeMemoryPoisoning(e.target.checked)}
            />
            <span>{t('attack.behavioralBridge.memoryPoisoningLabel')}</span>
          </label>
          {includeMemoryPoisoning && (
            <>
              <label className="prop-field">
                <div className="prop-field-label">
                  <span>{t('attack.behavioralBridge.memoryRatioLabel')}</span>
                  <span className="unit-tag">{Math.round(memoryPoisoningRatio * 100)}%</span>
                </div>
                <input
                  type="range"
                  data-testid="attack-memory-poisoning-ratio"
                  min={0.05}
                  max={1.0}
                  step={0.05}
                  value={memoryPoisoningRatio}
                  onChange={(e) => setMemoryPoisoningRatio(Number(e.target.value))}
                />
              </label>
              {model.components.length > 0 && (
                <div className="prop-field" data-testid="attack-memory-targets-box">
                  <div className="prop-field-label">
                    <span>{t('attack.behavioralBridge.memoryTargetsLabel')}</span>
                    <span className="unit-tag">
                      {memoryTargetIds.length > 0
                        ? `${memoryTargetIds.length}`
                        : t('attack.behavioralBridge.memoryTargetsAuto')}
                    </span>
                  </div>
                  <div className="behavioral-dock-chips">
                    {model.components.map((comp) => {
                      const active = memoryTargetIds.includes(comp.id);
                      return (
                        <button
                          key={comp.id}
                          type="button"
                          className={`behavioral-dock-chip${active ? ' is-active' : ''}`}
                          data-testid={`attack-memory-target-${comp.id}`}
                          onClick={() =>
                            setMemoryTargetIds((prev) =>
                              prev.includes(comp.id)
                                ? prev.filter((id) => id !== comp.id)
                                : [...prev, comp.id]
                            )
                          }
                        >
                          {comp.name}
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}
            </>
          )}
        </div>

        <CostModelSelector value={costModel} onChange={setCostModel} />

        <button
          className="btn-danger-full"
          disabled={running || model.components.length === 0}
          onClick={() => void runSim()}
        >
          <Play size={14} /> {running ? 'Symulowanie ataku...' : 'Uruchom symulację ataku'}
        </button>
      </aside>

      {/* Right Results Workspace */}
      <section className="sim-results">
        {err && <div className="inline-error">{err}</div>}

        {!result || !activeScope ? (
          <div className="sim-placeholder">
            <ShieldAlert size={36} className="text-crit" />
            <h3>{isEn ? 'Hypothetical Cyber-Attack Simulator' : 'Symulator hipotetycznych cyberataków'}</h3>
            <p className="muted-text">
              {isEn
                ? 'Choose an attack profile (Ransomware, APT, Opportunistic, or Insider), optionally pick specific CVEs or rely on automatic matching, and launch the simulation. The engine runs Global Attack Propagation alongside Multi-Criteria Individual Attack Path Analysis, evaluating exposure, conditional scenario losses, and indicative regulatory regimes.'
                : 'Wybierz profil ataku (Ransomware, APT, skanowanie z Internetu lub Insider), opcjonalnie wskaż konkretne podatności CVE lub pozostaw automatyczną detekcję i uruchom symulację. Silnik uruchomi Globalną propagację ataku oraz wielokryterialną analizę indywidualnych scenariuszy ataku, oceniając ekspozycję danych, warunkowe straty scenariuszowe oraz potencjalne reżimy regulacyjne.'}
            </p>
            <button className="btn-primary" onClick={() => void runSim()} disabled={running}>
              <Play size={14} /> Uruchom domyślną symulację dla bieżącego modelu
            </button>
          </div>
        ) : (
          <>
            {/* 1. Unified Result Scope Bar (Single Source of Truth driving the entire results view) */}
            <div
              className="result-scope-bar"
              data-testid="attack-result-scope-bar"
              data-active-scope={activeScope.type}
            >
              <span className="result-scope-label">
                <Crosshair size={13} /> {t('attackPaths.resultScopeLabel')}:
              </span>
              <div className="result-scope-buttons" role="tablist" aria-label={t('attackPaths.resultScopeLabel')}>
                <button
                  type="button"
                  role="tab"
                  aria-selected={activeScope.type === 'global_propagation'}
                  data-testid="scope-btn-global"
                  className={`btn-xs${activeScope.type === 'global_propagation' ? ' btn-active' : ''}`}
                  onClick={() => switchResultScope('global_propagation')}
                >
                  {t('attackPaths.viewAggregate')}
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={activeScope.type === 'individual_scenario'}
                  data-testid="scope-btn-individual"
                  className={`btn-xs${activeScope.type === 'individual_scenario' ? ' btn-active' : ''}`}
                  disabled={!selectedPathObj}
                  title={
                    selectedPathObj
                      ? buildIndividualScenarioTitle(selectedPathObj)
                      : isEn
                        ? 'Select a scenario in Attack Path Explorer below'
                        : 'Wybierz scenariusz w Eksploratorze ścieżek poniżej'
                  }
                  onClick={() => {
                    if (selectedPathObj) {
                      switchResultScope('individual_scenario', selectedPathObj.id);
                    }
                  }}
                >
                  {t('attackPaths.viewSelectedPath')}
                </button>
              </div>
              {activeScope.type === 'individual_scenario' ? (
                <span className="result-scope-context" data-testid="active-scope-route">
                  {buildIndividualScenarioTitle(activeScope.path)}
                </span>
              ) : (
                <span className="muted-text" style={{ fontSize: 11 }}>
                  {isEn
                    ? 'All metrics, costs, trace, and graph reflect Global Attack Propagation.'
                    : 'Wszystkie metryki, koszty, ślad i graf dotyczą Globalnej propagacji ataku.'}
                </span>
              )}
            </div>

            {/* 2. Collapsible Analysis Methodology Panel (collapsed by default) */}
            {methodologyData && <AttackMethodologyPanel data={methodologyData} />}

            {/* 3. Scoped Verdict / Scenario Summary Banner + Key Metrics + Cost Breakdown */}
            {activeScope.type === 'global_propagation' ? (
              <>
                <div
                  className={`verdict-banner verdict-${activeScope.result.outcome}`}
                  data-testid="global-verdict-banner"
                >
                  {activeScope.result.outcome === 'blocked' ? (
                    <ShieldCheck size={20} />
                  ) : (
                    <ShieldAlert size={20} />
                  )}
                  <div style={{ flex: 1 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                      <strong>{activeScope.result.outcome_label}</strong>
                      <span className="chip chip-warn">{t('attackPaths.viewAggregate')}</span>
                    </div>
                    <div className="verdict-sub">
                      Punkty startowe: <strong>{activeScope.result.summary.entry_count}</strong> (przełamane:{' '}
                      <strong>{activeScope.result.summary.breached_entry_count}</strong>, zablokowane:{' '}
                      <strong>{activeScope.result.summary.blocked_entry_count}</strong>) · Łącznie zablokowanych prób:{' '}
                      <strong>{activeScope.result.summary.blocked_attempts_count}</strong>
                      {activeScope.result.cost_model && (
                        <>
                          {' · Model wyceny: '}
                          <strong title={activeScope.result.cost_model.formula_summary}>
                            {activeScope.result.cost_model.short_name}
                          </strong>
                        </>
                      )}
                    </div>
                  </div>
                  <span
                    className={
                      activeScope.result.outcome === 'blocked'
                        ? 'sev-pill sev-ok'
                        : activeScope.result.outcome === 'partial'
                          ? 'sev-pill sev-medium'
                          : 'sev-pill sev-critical'
                    }
                  >
                    {activeScope.result.outcome === 'blocked'
                      ? 'ATAK ZABLOKOWANY'
                      : activeScope.result.outcome === 'partial'
                        ? 'CZĘŚCIOWO POWSTRZYMANY'
                        : 'PRZEŁAMANIE OBRONY'}
                  </span>
                </div>

                {/* ADR-016 Phase 4: Behavioral Actor & AI Memory Poisoning Card */}
                {(activeScope.result.behavioral_actor_context ||
                  activeScope.result.memory_poisoning_impact) && (
                  <div
                    className="behavioral-bridge-result-card"
                    data-testid="attack-behavioral-bridge-card"
                  >
                    <div className="behavioral-bridge-result-head">
                      <strong>{t('attack.behavioralBridge.cardTitle')}</strong>
                      {activeScope.result.memory_poisoning_impact && (
                        <span
                          className={`sev-pill sev-${activeScope.result.memory_poisoning_impact.severity.toLowerCase()}`}
                        >
                          Memory Poisoning · {activeScope.result.memory_poisoning_impact.severity}
                        </span>
                      )}
                    </div>
                    {activeScope.result.behavioral_actor_context && (
                      <div className="behavioral-bridge-result-metrics">
                        <span>
                          {isEn ? 'Actor' : 'Aktor'}:{' '}
                          <strong>
                            {isEn
                              ? activeScope.result.behavioral_actor_context.name
                              : activeScope.result.behavioral_actor_context.name_pl ||
                                activeScope.result.behavioral_actor_context.name}
                          </strong>{' '}
                          ({activeScope.result.behavioral_actor_context.archetype})
                        </span>
                        <span>
                          {isEn ? 'Persistence' : 'Wytrwałość'}:{' '}
                          <strong>
                            {activeScope.result.behavioral_actor_context.persistence_factor}×
                          </strong>
                        </span>
                        <small className="muted-text">
                          {activeScope.result.behavioral_actor_context.behavior_note}
                        </small>
                      </div>
                    )}
                    {activeScope.result.memory_poisoning_impact && (
                      <div className="behavioral-bridge-result-metrics">
                        <span>
                          {isEn ? 'Poisoned ratio' : 'Zatrucie pamięci'}:{' '}
                          <strong>
                            {Math.round(
                              activeScope.result.memory_poisoning_impact.poisoned_ratio * 100
                            )}
                            %
                          </strong>
                        </span>
                        <span>
                          {isEn ? 'Bad decisions' : 'Błędne decyzje'}:{' '}
                          <strong>
                            {
                              activeScope.result.memory_poisoning_impact
                                .estimated_bad_decision_rate_pct
                            }
                            %
                          </strong>
                        </span>
                        <span>
                          {isEn ? 'Replan amp.' : 'Amplifikacja replanningu'}:{' '}
                          <strong>
                            {
                              activeScope.result.memory_poisoning_impact
                                .estimated_replan_amplification
                            }
                            ×
                          </strong>
                        </span>
                        {activeScope.result.memory_poisoning_impact.targeted_component_names
                          .length > 0 && (
                          <span>
                            {isEn ? 'Targets' : 'Komponenty pamięci'}:{' '}
                            <strong>
                              {activeScope.result.memory_poisoning_impact.targeted_component_names.join(
                                ', '
                              )}
                            </strong>
                          </span>
                        )}
                      </div>
                    )}
                  </div>
                )}

                {/* Global Starting Points & Edge Defense Verification */}
                <div className="panel-card" data-testid="global-entry-points-card">
                  <h3>
                    <Crosshair size={14} />{' '}
                    {isEn
                      ? 'Global Propagation Entry Points & Perimeter Verification'
                      : 'Punkty startowe globalnej propagacji i weryfikacja obrony brzegowej'}
                  </h3>
                  <div className="entry-points-grid">
                    {activeScope.result.entry_points.map((ep) => (
                      <div
                        key={ep.component_id}
                        className={`entry-card ${ep.status === 'blocked' ? 'entry-blocked' : 'entry-breached'}`}
                      >
                        <div className="entry-card-head">
                          <div>
                            <button className="link-btn" style={{ fontWeight: 650 }} onClick={() => onFocusComponent(ep.component_id)}>
                              {ep.component_name}
                            </button>
                            <small className="muted-text" style={{ marginLeft: 8 }}>
                              ({ep.type_key} ·{' '}
                              {ep.selection_mode === 'manual' ? 'wybrany ręcznie' : 'wykryty automatycznie'})
                            </small>
                          </div>
                          <span className={ep.status === 'blocked' ? 'sev-pill sev-ok' : 'sev-pill sev-critical'}>
                            {ep.status === 'blocked' ? 'ZABLOKOWANY' : 'PRZEŁAMANY'} ·{' '}
                            {isEn ? 'Score' : 'Ocena'} {ep.probability.toFixed(2)} ({isEn ? 'thr.' : 'próg'} {ep.threshold.toFixed(2)})
                          </span>
                        </div>
                        <p className="entry-card-expl">{ep.explanation}</p>
                        {ep.blocked_by.length > 0 && (
                          <div className="chip-row-mini">
                            {ep.blocked_by.map((b) => (
                              <span key={b} className="chip chip-cost">
                                ✓ {b}
                              </span>
                            ))}
                          </div>
                        )}
                        {(ep.via_cves.length > 0 || ep.via_misconfigs.length > 0) && ep.status === 'breached' && (
                          <div className="chip-row-mini">
                            {ep.via_cves.map((c) => (
                              <span key={c} className="chip chip-crit">{c}</span>
                            ))}
                            {ep.via_misconfigs.map((m) => (
                              <span key={m} className="chip chip-warn">{m}</span>
                            ))}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                </div>

                {/* Global Financial & Impact KPI Cards */}
                <div className="kpi-grid" data-testid="global-kpi-grid">
                  <button
                    type="button"
                    data-testid="kpi-total-loss"
                    className={`kpi-card kpi-clickable ${activeScope.result.outcome === 'blocked' ? '' : 'kpi-crit'}`}
                    onClick={() =>
                      setLedgerModal({
                        open: true,
                        filter: 'all',
                        title: isEn
                          ? 'Global Propagation Cost Statement'
                          : 'Wyciąg strat — Globalna propagacja ataku',
                      })
                    }
                    title={
                      isEn
                        ? 'Click to open the full Global Propagation cost statement'
                        : 'Kliknij, aby zobaczyć pełny wyciąg pozycji kosztowych globalnej propagacji'
                    }
                  >
                    <span className="kpi-head-row">
                      {isEn ? 'Estimated Scenario Loss (Cost Model)' : 'Szacowana strata (model kosztowy)'}{' '}
                      <Receipt size={12} />
                    </span>
                    <strong className={activeScope.result.outcome === 'blocked' ? 'text-ok' : 'text-crit'}>
                      {formatPln(activeScope.result.financial_impact.total_expected_loss_pln)}
                    </strong>
                    <small>
                      {activeScope.result.outcome === 'blocked'
                        ? isEn
                          ? 'No modelled losses — click to inspect summary'
                          : 'Brak strat - kliknij, aby sprawdzić podsumowanie'
                        : isEn
                          ? `Statement (${activeScope.result.cost_ledger.length} items) · Range: ${formatPln(
                              activeScope.result.financial_impact.total_min_loss_pln
                            )} - ${formatPln(activeScope.result.financial_impact.total_worst_case_loss_pln)}`
                          : `Wyciąg (${activeScope.result.cost_ledger.length} poz.) · Zakres: ${formatPln(
                              activeScope.result.financial_impact.total_min_loss_pln
                            )} - ${formatPln(activeScope.result.financial_impact.total_worst_case_loss_pln)}`}
                    </small>
                  </button>
                  <button
                    type="button"
                    data-testid="kpi-data-exposure"
                    className="kpi-card kpi-clickable"
                    onClick={() =>
                      setLedgerModal({
                        open: true,
                        filter: 'data_breach',
                        title: isEn
                          ? 'Global Propagation Data Exposure Costs'
                          : 'Wyciąg kosztów wycieku danych (Globalna propagacja)',
                      })
                    }
                  >
                    <span className="kpi-head-row">
                      {isEn ? 'Potential Data Exposure' : 'Potencjalna ekspozycja danych'} <Receipt size={12} />
                    </span>
                    <strong className={activeScope.result.summary.total_exposed_records > 0 ? 'text-crit' : 'text-ok'}>
                      {formatInt(activeScope.result.summary.total_exposed_records)} {isEn ? 'rec.' : 'rek.'}
                    </strong>
                    <small>
                      {isEn ? 'Cost:' : 'Koszt:'} {formatPln(activeScope.result.financial_impact.data_breach_cost_pln)} ·{' '}
                      {isEn ? 'click for details' : 'kliknij po szczegóły'}
                    </small>
                  </button>
                  <button
                    type="button"
                    data-testid="kpi-legal"
                    className="kpi-card kpi-clickable"
                    onClick={() =>
                      setLedgerModal({
                        open: true,
                        filter: 'legal',
                        title: isEn
                          ? 'Potential Regulatory Exposure (Indicative)'
                          : 'Potencjalne kary regulacyjne (orientacyjne)',
                      })
                    }
                  >
                    <span className="kpi-head-row">
                      {isEn ? 'Potential Regulatory Penalties' : 'Potencjalne kary regulacyjne'} <Receipt size={12} />
                    </span>
                    <strong className={activeScope.result.legal_penalties.total_expected_pln > 0 ? 'text-warn' : 'text-ok'}>
                      {formatPln(activeScope.result.legal_penalties.total_expected_pln)}
                    </strong>
                    <small>
                      {isEn ? 'Statutory ceiling:' : 'Pułap ustawowy:'}{' '}
                      {formatPln(activeScope.result.legal_penalties.total_max_pln)} ·{' '}
                      {isEn ? 'indicative (not automatic)' : 'orientacyjnie (nie automatyczne)'}
                    </small>
                  </button>
                  <div className="kpi-card" data-testid="kpi-compromise-reach">
                    <span>{isEn ? 'Global Propagation Reach' : 'Zasięg globalnej propagacji'}</span>
                    <strong>
                      {activeScope.result.summary.compromised_count} / {model.components.length}{' '}
                      {isEn ? 'nodes' : 'węzłów'}
                    </strong>
                    <small>
                      {globalScoreLabel}: <strong>{activeScope.result.summary.overall_success_probability.toFixed(2)}</strong> / 1.0 ·{' '}
                      {isEn ? 'Outage:' : 'Przestój:'}{' '}
                      {formatDurationHours(activeScope.result.summary.effective_outage_hours)} · Dwell:{' '}
                      {formatDurationHours(activeScope.result.summary.effective_detection_hours)}
                    </small>
                  </div>
                </div>
              </>
            ) : (() => {
              const path = activeScope.path;
              const cls = individualClassification!;
              const costSum = individualCostSummary!;
              const blastMetric = path.metrics['blast_radius'];
              const blastState = resolveMetricDisplayState(blastMetric, path.validation_status);
              const dataMetric = path.metrics['data_exposure'];
              const dataState = resolveMetricDisplayState(dataMetric, path.validation_status);
              const scoreMetric = path.metrics['modelled_success_score'];
              const scoreState = resolveMetricDisplayState(scoreMetric, path.validation_status);
              const recMetric = path.metrics['recovery_time'];
              const recState = resolveMetricDisplayState(recMetric, path.validation_status);
              const availMetric = path.metrics['availability_impact'];
              const confMetric = path.metrics['confidentiality_impact'];
              const integMetric = path.metrics['integrity_impact'];
              const needsEval = hasUnevaluatedConsequenceStages(path);
              const isEvaluatingThis = evaluatingPathId === path.id;
              const pathSimMode = String(path.scenario_context?.simulation_mode ?? 'deterministic');
              const pathScoreLabel = formatScoreSemanticLabel(pathSimMode, locale);

              const verdictClass =
                path.validation_status === 'blocked'
                  ? 'verdict-blocked'
                  : path.validation_status === 'conditional'
                    ? 'verdict-partial'
                    : 'verdict-compromised';

              return (
                <>
                  {/* Individual Attack Scenario Summary Banner (ZERO global leakage!) */}
                  <div
                    className={`verdict-banner ${verdictClass}`}
                    data-testid="individual-scenario-banner"
                  >
                    {path.validation_status === 'blocked' ? (
                      <ShieldCheck size={20} />
                    ) : (
                      <ShieldAlert size={20} />
                    )}
                    <div style={{ flex: 1 }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                        <strong>{buildIndividualScenarioTitle(path)}</strong>
                        <span className="chip chip-accent">{t('attackPaths.viewSelectedPath')}</span>
                        <span
                          className={
                            path.validation_status === 'blocked'
                              ? 'sev-pill sev-ok'
                              : path.validation_status === 'conditional'
                                ? 'sev-pill sev-medium'
                                : 'sev-pill sev-critical'
                          }
                        >
                          {t(`attackPaths.status.${path.validation_status}` as Parameters<typeof t>[0])}
                        </span>
                      </div>
                      <div className="verdict-sub" style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', marginTop: 4 }}>
                        <span>
                          {isEn ? 'Scenario ID' : 'ID scenariusza'}:{' '}
                          <code data-testid="banner-path-id">{path.id}</code>
                        </span>
                        <button
                          type="button"
                          className="btn-xs"
                          data-testid="banner-copy-path-id-btn"
                          onClick={() => handleCopyBannerPathId(path.id)}
                        >
                          {copiedBannerId ? (
                            <>
                              <Check size={11} /> {t('attackPaths.copiedPathId')}
                            </>
                          ) : (
                            <>
                              <Copy size={11} /> {t('attackPaths.copyPathId')}
                            </>
                          )}
                        </button>
                        <span>
                          · {path.hop_count} {isEn ? 'hops' : 'przejść'} ·{' '}
                          {isEn ? 'Evaluation' : 'Ewaluacja'}: <strong>{path.evaluation_status}</strong> ({path.evaluation_method})
                        </span>
                      </div>
                    </div>
                    {needsEval && (
                      <button
                        type="button"
                        className="btn-primary btn-xs"
                        data-testid="banner-evaluate-additional-btn"
                        disabled={isEvaluatingThis}
                        onClick={() => void handleEvaluateSinglePath(path)}
                      >
                        <Calculator size={12} />{' '}
                        {isEvaluatingThis
                          ? t('attackPaths.evaluatingAdditional')
                          : t('attackPaths.evaluateAdditional')}
                      </button>
                    )}
                  </div>

                  {/* Individual Scenario Scoped KPI Grid */}
                  <div className="kpi-grid" data-testid="individual-kpi-grid">
                    {/* KPI 1: Path Nodes vs Model-Compromised Nodes */}
                    <div className="kpi-card" data-testid="ind-kpi-compromised">
                      <span className="kpi-head-row">
                        {isEn ? 'Path vs Model-Compromised' : 'Ścieżka vs Skompromitowane'}
                        {cls.isTopologicalOnly && (
                          <span
                            className="metric-state-badge is-not_evaluated"
                            title={formatMetricStateDescription('not_evaluated', locale)}
                          >
                            {formatMetricStateLabel('not_evaluated', locale)}
                          </span>
                        )}
                      </span>
                      {cls.isTopologicalOnly ? (
                        <strong className="muted-text">
                          {cls.pathNodeIds.length} {isEn ? 'on path (topological only)' : 'na ścieżce (tylko topologia)'}
                        </strong>
                      ) : (
                        <strong className={cls.compromisedNodeIds.length > 0 ? 'text-crit' : 'text-ok'}>
                          {cls.compromisedNodeIds.length} {isEn ? 'compromised' : 'skompr.'} / {cls.pathNodeIds.length} {isEn ? 'on path' : 'na ścieżce'}
                        </strong>
                      )}
                      <small>
                        {cls.isTopologicalOnly
                          ? `${isEn ? 'Compromise not validated (no exploit/CVE stage)' : 'Kompromitacja nieoceniona (tylko osiągalność topologiczna)'} · `
                          : ''}
                        {cls.conditionalNodeIds.length > 0
                          ? `${isEn ? 'Conditional' : 'Warunkowe'}: ${cls.conditionalNodeIds.length} · `
                          : ''}
                        {cls.blockedNodeIds.length > 0
                          ? `${isEn ? 'Blocked/unreached' : 'Zablok./nieosiąg.'}: ${cls.blockedNodeIds.length} · `
                          : ''}
                        {isEn ? 'Hops' : 'Skoki'}: {path.hop_count}
                      </small>
                    </div>

                    {/* KPI 2: Blast Radius & Non-Overlapping Consequence Breakdown */}
                    <div className="kpi-card" data-testid="ind-kpi-blast">
                      <span className="kpi-head-row">
                        {isEn ? 'Scenario Blast Radius' : 'Zasięg konsekwencji (Blast Radius)'}
                        <span
                          className={`metric-state-badge is-${blastState}`}
                          title={formatMetricStateDescription(blastState, locale)}
                        >
                          {formatMetricStateLabel(blastState, locale)}
                        </span>
                      </span>
                      <strong className={blastMetric?.presence === 'available' ? 'text-warn' : 'muted-text'}>
                        {blastMetric?.presence === 'available' && blastMetric.value !== null
                          ? `${Math.round(blastMetric.value)} ${isEn ? 'components' : 'komp.'}`
                          : formatMetricStateLabel(blastState, locale)}
                      </strong>
                      <small>
                        {path.consequences
                          ? `${isEn ? 'Indirect' : 'Pośrednie'}: ${cls.consequenceNodeIds.length} · ${isEn ? 'Business' : 'Biznes'}: ${cls.disruptedBusinessIds.length} · DoS: ${cls.dosOnlyNodeIds.length} · HA: ${cls.protectedByResilienceIds.length}`
                          : isEn
                            ? 'Consequence stage not evaluated yet'
                            : 'Etap konsekwencji nieobliczony'}
                      </small>
                    </div>

                    {/* KPI 3: Potential Data Exposure & CIA */}
                    <div className="kpi-card" data-testid="ind-kpi-data">
                      <span className="kpi-head-row">
                        {isEn ? 'Scenario Data Exposure & CIA' : 'Ekspozycja danych i CIA scenariusza'}
                        <span
                          className={`metric-state-badge is-${dataState}`}
                          title={formatMetricStateDescription(dataState, locale)}
                        >
                          {formatMetricStateLabel(dataState, locale)}
                        </span>
                      </span>
                      <strong
                        className={
                          dataMetric?.presence === 'available' && (dataMetric.value ?? 0) > 0
                            ? 'text-crit'
                            : 'muted-text'
                        }
                      >
                        {dataMetric?.presence === 'available' && dataMetric.value !== null
                          ? `${formatInt(dataMetric.value)} ${isEn ? 'rec.' : 'rek.'}`
                          : formatMetricStateLabel(dataState, locale)}
                      </strong>
                      <small>
                        A:{' '}
                        {availMetric?.presence === 'available' && availMetric.value !== null
                          ? `${availMetric.value.toFixed(0)}`
                          : '—'}{' '}
                        · C:{' '}
                        {confMetric?.presence === 'available' && confMetric.value !== null
                          ? `${confMetric.value.toFixed(0)}`
                          : '—'}{' '}
                        · I:{' '}
                        {integMetric?.presence === 'available' && integMetric.value !== null
                          ? `${integMetric.value.toFixed(0)}`
                          : '—'}
                      </small>
                    </div>

                    {/* KPI 4: Individual Scenario Economics (opens SCOPED CostLedgerModal) */}
                    <button
                      type="button"
                      data-testid="ind-kpi-cost"
                      className="kpi-card kpi-clickable"
                      onClick={() =>
                        setLedgerModal({
                          open: true,
                          filter: 'all',
                          title: isEn
                            ? 'Individual Attack Scenario — Economic Summary'
                            : 'Podsumowanie ekonomiczne — Indywidualny scenariusz ataku',
                        })
                      }
                    >
                      <span className="kpi-head-row">
                        {costSum.estimatedScenarioLossPln === null && costSum.worstCaseScenarioLossPln !== null
                          ? isEn
                            ? 'Worst-Case Scenario Loss'
                            : 'Strata pesymistyczna scenariusza'
                          : isEn
                            ? 'Scenario Financial Estimate'
                            : 'Szacowana strata scenariuszowa'}{' '}
                        <Receipt size={12} />
                      </span>
                      <strong
                        className={
                          costSum.estimatedScenarioLossPln !== null || costSum.worstCaseScenarioLossPln !== null
                            ? 'text-crit'
                            : 'muted-text'
                        }
                      >
                        {costSum.estimatedScenarioLossPln !== null
                          ? formatPln(costSum.estimatedScenarioLossPln)
                          : costSum.worstCaseScenarioLossPln !== null
                            ? formatPln(costSum.worstCaseScenarioLossPln)
                            : costSum.needsAdditionalEvaluation
                              ? formatMetricStateLabel('not_evaluated', locale)
                              : formatMetricStateLabel('unavailable', locale)}
                      </strong>
                      <small>
                        {costSum.worstCaseScenarioLossPln !== null
                          ? `${isEn ? 'Worst-case' : 'Pesym.'}: ${formatPln(costSum.worstCaseScenarioLossPln)} · E[L]: ${formatMetricStateLabel('unavailable', locale)}`
                          : `${isEn ? 'Click for details' : 'Kliknij po szczegóły'} · E[L]: ${formatMetricStateLabel('unavailable', locale)}`}
                      </small>
                    </button>

                    {/* KPI 5: Modelled Success Score (never calibrated probability!) & Recovery Time */}
                    <div className="kpi-card" data-testid="ind-kpi-score">
                      <span className="kpi-head-row">
                        {pathScoreLabel}
                        <span
                          className={`metric-state-badge is-${scoreState}`}
                          title={formatMetricStateDescription(scoreState, locale)}
                        >
                          {formatMetricStateLabel(scoreState, locale)}
                        </span>
                      </span>
                      <strong>
                        {scoreMetric?.presence === 'available' && scoreMetric.value !== null
                          ? `${scoreMetric.value.toFixed(3)} / 1.0`
                          : formatMetricStateLabel(scoreState, locale)}
                      </strong>
                      <small>
                        {isEn ? 'Recovery' : 'Odtworzenie'}:{' '}
                        {recMetric?.presence === 'available' && recMetric.value !== null
                          ? formatDurationHours(recMetric.value)
                          : formatMetricStateLabel(recState, locale)}
                      </small>
                    </div>
                  </div>
                </>
              );
            })()}

            {/* Scoped Cost Structure Bar */}
            {costBreakdown.length > 0 ? (
              <div className="panel-card" data-testid="scoped-cost-breakdown">
                <div className="dock-title-row">
                  <h3>
                    {activeScope.type === 'individual_scenario'
                      ? isEn
                        ? 'Individual Scenario Cost Breakdown (PLN — Conditional Estimate)'
                        : 'Struktura szacowanych strat indywidualnego scenariusza (PLN)'
                      : isEn
                        ? 'Global Propagation Cost Breakdown (PLN)'
                        : 'Struktura szacowanych strat Globalnej propagacji (PLN)'}
                  </h3>
                  <strong>
                    {formatPln(
                      activeScope.type === 'individual_scenario'
                        ? individualCostSummary?.estimatedScenarioLossPln ?? breakdownSum
                        : activeScope.result.financial_impact.total_expected_loss_pln
                    )}
                  </strong>
                </div>
                <div className="stacked-bar">
                  {costBreakdown.map((item) => (
                    <div
                      key={item.label}
                      className="stacked-seg"
                      style={{
                        width: `${Math.max(2, (item.val / breakdownSum) * 100)}%`,
                        background: item.color,
                      }}
                      title={`${item.label}: ${formatPln(item.val)}`}
                    />
                  ))}
                </div>
                <div className="cost-legend-grid">
                  {costBreakdown.map((item) => (
                    <div key={item.label} className="cost-legend-item">
                      <span className="rel-dot" style={{ background: item.color }} />
                      <span>{item.label}</span>
                      <strong>{formatPln(item.val)}</strong>
                    </div>
                  ))}
                </div>
              </div>
            ) : activeScope.type === 'individual_scenario' && individualCostSummary?.missingNotice ? (
              <div className="scope-warn-banner" data-testid="individual-missing-cost-banner">
                <AlertTriangle size={14} />
                <span style={{ flex: 1 }}>{individualCostSummary.missingNotice}</span>
                {individualCostSummary.needsAdditionalEvaluation && (
                  <button
                    type="button"
                    className="btn-xs btn-primary"
                    disabled={evaluatingPathId === activeScope.path.id}
                    onClick={() => void handleEvaluateSinglePath(activeScope.path)}
                  >
                    <Calculator size={12} />{' '}
                    {evaluatingPathId === activeScope.path.id
                      ? t('attackPaths.evaluatingAdditional')
                      : t('attackPaths.evaluateAdditional')}
                  </button>
                )}
              </div>
            ) : null}

            {/* 4. Graph Visualization + Unified Step Playback + 3-Mode Heatmap Selector */}
            <SimulationGraphPreview
              model={model}
              types={types}
              overlays={graphOverlays}
              highlightEdgeIds={highlightEdges}
              blockedEdgeIds={blockedEdges}
              animatedFlows={animatedFlows}
              showAttackerOrigin={true}
              attackerOriginActive={
                activeScope.type === 'individual_scenario'
                  ? Boolean(individualGraphProjection?.attackerOriginActive)
                  : activeGlobalStep?.source_id === null || playStep === 0
              }
              attackerOriginLabel={
                result.attack_profile === 'supply_chain_insider'
                  ? 'Insider / Supply Chain'
                  : 'Internet / Atakujący'
              }
              highlightEdgeColor="var(--crit-strong)"
              onNodeClick={onFocusComponent}
              toolbarSlot={
                <div className="playback-bar" data-testid="simulation-playback-bar">
                  {/* 3-Mode Explicit Heatmap Controls (never silently switches analysis scope!) */}
                  <div className="heatmap-toolbar-row" data-testid="heatmap-mode-bar">
                    <span className="muted-text" style={{ fontSize: 11, display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                      <Flame size={12} /> {isEn ? 'Heatmap layer:' : 'Warstwa heatmapy:'}
                      <ModelHelpPopover
                        title={isEn ? 'What do Attack Heatmaps show?' : 'Co pokazują warstwy heatmapy?'}
                        summary={
                          isEn
                            ? 'Heatmaps add an intensity or coverage badge to nodes directly on the graph above without re-running the simulation. Uninvolved components stay dimmed — they are NOT deleted.'
                            : 'Heatmapy nakładają na graf powyżej dodatkowe oznaczenia intensywności lub pokrycia bez ponownego uruchamiania symulacji. Komponenty nieobjęte wybraną warstwą są tylko przygaszone (nie są usuwane).'
                        }
                        modelMechanics={
                          isEn
                            ? [
                                'Global Propagation Heatmap: Highlights compromise/disruption intensity from the multi-source Global Propagation run.',
                                'Individual Scenario Impact Heatmap: Highlights nodes impacted solely by the currently selected Individual Attack Scenario.',
                                'Ranked Scenarios Coverage Heatmap: Shows in what percentage of found Top-N scenarios each component appears (ranking frequency, NOT probability).',
                                'Why might some components look hidden? If "Active flow only" is checked in the graph bar below, unaffected background nodes are filtered out — uncheck it to see the entire infrastructure.',
                              ]
                            : [
                                'Heatmapa globalnej propagacji: Wyróżnia intensywność kompromitacji i zakłóceń z Globalnej propagacji ataku.',
                                'Heatmapa wpływu scenariusza: Wyróżnia węzły dotknięte wyłącznie przez aktualnie wybrany Indywidualny scenariusz ataku.',
                                'Heatmapa pokrycia scenariuszy: Pokazuje, w jakim odsetku znalezionych ścieżek (Top N) pojawia się dany komponent (częstość w rankingu, NIE prawdopodobieństwo).',
                                'Dlaczego niektóre komponenty znikają? Jeśli na pasku grafu poniżej zaznaczono „Tylko aktywny przebieg”, węzły spoza aktywnego przebiegu/heatmapy są ukrywane — odznacz tę opcję, aby widzieć całą infrastrukturę.',
                              ]
                        }
                      />
                    </span>
                    <button
                      type="button"
                      data-testid="heatmap-btn-off"
                      className={`btn-xs${heatmapMode === 'off' ? ' btn-active' : ''}`}
                      onClick={() => setHeatmapMode('off')}
                    >
                      {t('attackPaths.heatmapOff')}
                    </button>
                    <button
                      type="button"
                      data-testid="heatmap-btn-global"
                      className={`btn-xs${heatmapMode === 'global_propagation' ? ' btn-active' : ''}`}
                      disabled={activeScope.type !== 'global_propagation'}
                      title={
                        activeScope.type !== 'global_propagation'
                          ? isEn
                            ? 'Available in Global Attack Propagation scope'
                            : 'Dostępna w trybie Globalnej propagacji ataku'
                          : t('attackPaths.heatmapGlobal')
                      }
                      onClick={() => setHeatmapMode('global_propagation')}
                    >
                      {t('attackPaths.heatmapGlobal')}
                    </button>
                    <button
                      type="button"
                      data-testid="heatmap-btn-individual"
                      className={`btn-xs${heatmapMode === 'individual_scenario_impact' ? ' btn-active' : ''}`}
                      disabled={activeScope.type !== 'individual_scenario' || !selectedPathObj}
                      title={
                        activeScope.type !== 'individual_scenario'
                          ? isEn
                            ? 'Available in Individual Attack Scenario scope'
                            : 'Dostępna w trybie Indywidualnego scenariusza ataku'
                          : t('attackPaths.heatmapIndividual')
                      }
                      onClick={() => setHeatmapMode('individual_scenario_impact')}
                    >
                      {t('attackPaths.heatmapIndividual')}
                    </button>
                    <button
                      type="button"
                      data-testid="heatmap-btn-coverage"
                      className={`btn-xs${heatmapMode === 'ranked_scenarios_coverage' ? ' btn-active' : ''}`}
                      disabled={!pathAnalysis || Object.keys(pathAnalysis.paths).length === 0}
                      onClick={() => setHeatmapMode('ranked_scenarios_coverage')}
                    >
                      {t('attackPaths.heatmapCoverage')}
                    </button>
                  </div>

                  {heatmapMode !== 'off' && (
                    <div
                      className={heatmapPresentation.compatibleWithCurrentScope ? 'scope-info-banner' : 'scope-warn-banner'}
                      data-testid="heatmap-info-banner"
                      style={{ marginBottom: 6 }}
                    >
                      <Info size={13} />
                      <div style={{ flex: 1 }}>
                        <strong>{heatmapPresentation.title}:</strong>{' '}
                        {heatmapPresentation.compatibleWithCurrentScope ? (
                          <>
                            {heatmapPresentation.description} <em>{heatmapPresentation.disclaimer}</em>
                          </>
                        ) : (
                          <>
                            {isEn
                              ? 'This heatmap requires a different Result Scope and is paused without changing your active scope.'
                              : 'Ta heatmapa wymaga innego zakresu wyników i została wstrzymana bez automatycznej zmiany aktywnego trybu.'}
                          </>
                        )}
                      </div>
                      {!heatmapPresentation.compatibleWithCurrentScope && heatmapPresentation.requiredScope && (
                        <button
                          type="button"
                          className="btn-xs"
                          disabled={heatmapPresentation.requiredScope === 'individual_scenario' && !selectedPathObj}
                          onClick={() =>
                            switchResultScope(
                              heatmapPresentation.requiredScope!,
                              heatmapPresentation.requiredScope === 'individual_scenario'
                                ? selectedPathObj?.id
                                : undefined
                            )
                          }
                        >
                          {heatmapPresentation.requiredScope === 'global_propagation'
                            ? t('attackPaths.viewAggregate')
                            : t('attackPaths.viewSelectedPath')}
                        </button>
                      )}
                    </div>
                  )}

                  {/* Unified Step-by-Step Playback Controls (Global Propagation AND Individual Attack Scenario) */}
                  {totalSteps > 0 && (
                    <>
                      <div className="playback-controls" data-testid="playback-controls">
                        <button
                          type="button"
                          data-testid="playback-play-pause"
                          className="btn-primary btn-xs"
                          onClick={() => {
                            if (isPlaying) {
                              setIsPlaying(false);
                            } else {
                              if (playStep === null || playStep >= totalSteps) {
                                setPlayStep(1);
                              }
                              setIsPlaying(true);
                            }
                          }}
                        >
                          {isPlaying ? <Pause size={12} /> : <Play size={12} />}
                          {isPlaying
                            ? isEn ? 'Pause' : 'Pauza'
                            : playStep === null || playStep >= totalSteps
                              ? activeScope.type === 'individual_scenario'
                                ? isEn ? 'Play Scenario' : 'Odtwórz scenariusz'
                                : isEn ? 'Play Propagation' : 'Odtwórz propagację'
                              : isEn ? 'Resume' : 'Wznów'}
                        </button>
                        <button
                          type="button"
                          data-testid="playback-restart"
                          className="btn-xs"
                          title={isEn ? 'Restart from step 1' : 'Odtwórz od kroku 1'}
                          onClick={() => {
                            setPlayStep(1);
                            setIsPlaying(totalSteps > 1);
                          }}
                        >
                          <RotateCcw size={12} />
                        </button>
                        <button
                          type="button"
                          data-testid="playback-prev"
                          className="btn-xs"
                          title={isEn ? 'Previous step' : 'Poprzedni krok'}
                          disabled={playStep === null ? false : effectiveStepCount <= 1}
                          onClick={() => {
                            setIsPlaying(false);
                            setPlayStep(
                              playStep === null ? Math.max(1, totalSteps - 1) : Math.max(1, effectiveStepCount - 1)
                            );
                          }}
                        >
                          <SkipBack size={12} />
                        </button>
                        <button
                          type="button"
                          data-testid="playback-next"
                          className="btn-xs"
                          title={isEn ? 'Next step' : 'Następny krok'}
                          disabled={playStep !== null && effectiveStepCount >= totalSteps}
                          onClick={() => {
                            setIsPlaying(false);
                            setPlayStep(playStep === null ? 1 : Math.min(totalSteps, effectiveStepCount + 1));
                          }}
                        >
                          <SkipForward size={12} />
                        </button>
                        <button
                          type="button"
                          data-testid="playback-final"
                          className={`btn-xs${playStep === null ? ' btn-active' : ''}`}
                          onClick={() => {
                            setIsPlaying(false);
                            setPlayStep(null);
                          }}
                        >
                          {isEn ? 'Show final result' : 'Pokaż wynik końcowy'}
                        </button>

                        <span className="playback-speed" title={t('attackPaths.playbackSpeedHint')}>
                          <FastForward size={11} />
                          {[0.7, 1, 1.5, 2.5].map((sp) => (
                            <button
                              key={sp}
                              type="button"
                              className={`btn-xs${playSpeed === sp ? ' btn-active' : ''}`}
                              onClick={() => setPlaySpeed(sp)}
                            >
                              {sp}×
                            </button>
                          ))}
                        </span>

                        <span className="playback-counter" data-testid="playback-counter">
                          {playStep === null ? (
                            <>
                              {isEn ? 'Final view' : 'Widok końcowy'} (<strong>{totalSteps}</strong> {isEn ? 'steps' : 'kroków'})
                            </>
                          ) : (
                            <>
                              {isEn ? 'Step' : 'Krok'} <strong>{effectiveStepCount}</strong> / {totalSteps}
                              {activeScope.type === 'global_propagation' && liveStepTotals.records > 0 && (
                                <> · {isEn ? 'Exposed' : 'Wyciek'}: <strong className="text-crit">{formatInt(liveStepTotals.records)} rek.</strong></>
                              )}
                            </>
                          )}
                        </span>
                      </div>

                      <div className="muted-text" style={{ fontSize: 10, marginTop: 2 }}>
                        {t('attackPaths.playbackSpeedHint')}
                      </div>

                      {/* Scoped Step Scrubber Pills */}
                      <div className="playback-scrubber">
                        {activeScope.type === 'global_propagation'
                          ? activeScope.result.kill_chain.map((s) => {
                              const isCur = activeGlobalStep?.step === s.step;
                              const isDone = s.step <= effectiveStepCount;
                              return (
                                <button
                                  key={s.step}
                                  type="button"
                                  className={`scrubber-step${isCur ? ' is-current' : isDone ? ' is-done' : ''}${
                                    s.outcome === 'blocked' ? ' is-blocked' : ''
                                  }`}
                                  onClick={() => {
                                    setIsPlaying(false);
                                    setPlayStep(s.step);
                                  }}
                                  title={`Krok ${s.step}: ${s.source_name} → ${s.target_name}`}
                                >
                                  <span>#{s.step}</span>
                                  <small>{s.target_name}</small>
                                </button>
                              );
                            })
                          : individualClassification?.annotatedSteps.map((s, idx) => {
                              const stepNum = idx + 1;
                              const isCur = activeIndividualStepIndex === idx;
                              const isDone = stepNum <= effectiveStepCount;
                              const tgtName = compNameById.get(s.target_id) ?? s.target_id;
                              return (
                                <button
                                  key={`${s.step_index}-${s.target_id}`}
                                  type="button"
                                  className={`scrubber-step${isCur ? ' is-current' : isDone ? ' is-done' : ''}${
                                    s.step_status === 'blocked' || s.isAfterBlock ? ' is-blocked' : ''
                                  }`}
                                  onClick={() => {
                                    setIsPlaying(false);
                                    setPlayStep(stepNum);
                                  }}
                                  title={`#${stepNum} ${s.edge_type} → ${tgtName}`}
                                >
                                  <span>#{stepNum}</span>
                                  <small>{tgtName}</small>
                                </button>
                              );
                            })}
                      </div>

                      {/* Live Active Step Narrative */}
                      {activeScope.type === 'global_propagation' && activeGlobalStep && (
                        <div
                          className={`playback-live-banner${
                            activeGlobalStep.outcome === 'blocked' ? ' is-blocked' : ''
                          }`}
                        >
                          <span
                            className={`sev-pill ${
                              activeGlobalStep.outcome === 'blocked' ? 'sev-ok' : 'sev-critical'
                            }`}
                          >
                            {isEn ? 'STEP' : 'KROK'} {activeGlobalStep.step}/{totalSteps} · {activeGlobalStep.stage}
                          </span>
                          <strong>
                            {activeGlobalStep.source_name} → {activeGlobalStep.target_name}
                          </strong>
                          <span className="playback-live-text">{activeGlobalStep.explanation}</span>
                        </div>
                      )}
                      {activeScope.type === 'individual_scenario' && individualGraphProjection?.activeStep && (() => {
                        const st = individualGraphProjection.activeStep;
                        const srcName = st.source_id
                          ? (compNameById.get(st.source_id) ?? st.source_id)
                          : isEn ? 'Internet / Entry' : 'Internet / Wejście';
                        const tgtName = compNameById.get(st.target_id) ?? st.target_id;
                        return (
                          <div
                            className={`playback-live-banner${
                              st.step_status === 'blocked' || st.isAfterBlock ? ' is-blocked' : ''
                            }`}
                            data-testid="individual-playback-live-banner"
                          >
                            <span
                              className={`sev-pill ${
                                st.isAfterBlock
                                  ? 'sev-ok'
                                  : st.step_status === 'blocked'
                                    ? 'sev-ok'
                                    : st.effectiveStatus === 'topological'
                                      ? 'sev-low'
                                      : st.step_status === 'conditional'
                                        ? 'sev-medium'
                                        : 'sev-critical'
                              }`}
                            >
                              {isEn ? 'STEP' : 'KROK'} {st.step_index + 1}/{totalSteps} · {st.stage}
                            </span>
                            <strong>
                              {srcName} → {tgtName} ({st.edge_type})
                            </strong>
                            <span className="playback-live-text">
                              {st.isAfterBlock
                                ? isEn
                                  ? 'Step lies downstream of a blocked barrier — target is NOT treated as compromised.'
                                  : 'Krok znajduje się za wcześniejszą blokadą — komponent NIE jest uznany za skompromitowany.'
                                : st.rationale}
                            </span>
                          </div>
                        );
                      })()}
                    </>
                  )}
                </div>
              }
              legend={
                activeScope.type === 'individual_scenario' && individualGraphProjection
                  ? individualGraphProjection.legend
                  : [
                      { tone: 'entry', label: isEn ? 'Entry point (breached)' : 'Punkt wejścia (przełamany)' },
                      { tone: 'crit', label: isEn ? 'Modelled compromised' : 'Skompromitowany (wg modelu)' },
                      { tone: 'breach', label: isEn ? 'Data exposure' : 'Ekspozycja danych' },
                      { tone: 'ok', label: isEn ? 'Blocked / Defended' : 'Zablokowany / Obrona' },
                      { tone: 'dos', label: isEn ? 'Unavailable (DoS)' : 'Niedostępny (DoS)' },
                      { tone: 'warn', label: isEn ? 'Indirect consequences' : 'Pośrednie konsekwencje' },
                      { tone: 'dim', label: isEn ? 'Unaffected' : 'Nienaruszony' },
                    ]
              }
            />

            {/* 5. Multi-Criteria Attack Path Explorer (with single-path Evaluate Additional Consequences & Cross-Scope Comparison) */}
            <AttackPathExplorer
              analysis={pathAnalysis}
              loading={pathAnalysisLoading}
              selectedPathId={selectedPathId}
              globalResult={result}
              evaluatingPathId={evaluatingPathId}
              onEvaluatePath={(p) => void handleEvaluateSinglePath(p)}
              onSelectPath={(pid, userInitiated) => {
                if (userInitiated && pid) {
                  switchResultScope('individual_scenario', pid);
                } else if (pid) {
                  setSelectedPathId((cur) => (cur && pathAnalysis?.paths[cur] ? cur : pid));
                }
              }}
              onRunQuery={runPathAnalysisQuery}
              onFocusComponent={onFocusComponent}
            />

            {/* 6. Scoped Scenario Trace + Impact / Exposure / Regulatory / Findings & Controls */}
            {activeScope.type === 'global_propagation' ? (
              <>
                <div className="two-col-grid">
                  <div className="panel-card" data-testid="global-propagation-trace">
                    <h3>{t('attackPaths.globalTraceTitle')}</h3>
                    <p className="muted-text" style={{ fontSize: 11, marginTop: -4, marginBottom: 8 }}>
                      {isEn
                        ? 'Reconstructed from final propagation results (ordered by hop depth and modelled score) — not a real-time chronological event timeline. Click any step to inspect it on the graph.'
                        : 'Uporządkowana rekonstrukcja wyniku globalnej propagacji (wg głębokości i oceny modelowej) — kolejność nie musi odpowiadać rzeczywistej chronologii zdarzeń. Kliknij krok, aby podświetlić na grafie.'}
                    </p>
                    <div className="kill-chain-list">
                      {activeScope.result.kill_chain.map((step) => {
                        const isBlocked = step.outcome === 'blocked';
                        const isCur = activeGlobalStep?.step === step.step;
                        return (
                          <div
                            key={step.step}
                            className={`kill-step kill-step-clickable${isBlocked ? ' kill-step-blocked' : ''}${
                              isCur ? ' kill-step-active' : ''
                            }`}
                            onClick={() => {
                              setIsPlaying(false);
                              setPlayStep(step.step);
                            }}
                          >
                            <div className={`kill-step-num${isBlocked ? ' is-blocked' : ''}`}>
                              {isBlocked ? '✓' : step.step}
                            </div>
                            <div className="kill-step-body">
                              <div className="kill-step-head">
                                <span className={`chip ${isBlocked ? 'chip-cost' : 'chip-crit'}`}>{step.stage}</span>
                                <strong>
                                  {step.source_name} →{' '}
                                  <button
                                    type="button"
                                    className="link-btn"
                                    onClick={(ev) => {
                                      ev.stopPropagation();
                                      onFocusComponent(step.target_id);
                                    }}
                                  >
                                    {step.target_name}
                                  </button>
                                </strong>
                                <span className="muted-text" style={{ marginLeft: 'auto' }} title={globalScoreLabel}>
                                  {isEn ? 'Score' : 'Ocena'}: {step.success_probability.toFixed(2)}
                                </span>
                              </div>
                              <p>{step.explanation}</p>
                              {(step.via_cves.length > 0 || step.via_misconfigs.length > 0 || step.blocked_by.length > 0) && (
                                <div className="chip-row-mini">
                                  {step.via_cves.map((c) => (
                                    <span key={c} className="chip chip-crit">{c}</span>
                                  ))}
                                  {step.via_misconfigs.map((m) => (
                                    <span key={m} className="chip chip-warn">{m}</span>
                                  ))}
                                  {step.blocked_by.map((b) => (
                                    <span key={b} className="chip chip-cost">✓ {b}</span>
                                  ))}
                                </div>
                              )}
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  </div>

                  <div className="panel-card" data-testid="global-legal-card">
                    <h3>
                      <Scale size={14} />{' '}
                      {isEn
                        ? 'Potential Regulatory Penalties & Obligations (Global)'
                        : 'Potencjalne kary regulacyjne i obowiązki (Globalna propagacja)'}
                    </h3>
                    <p className="muted-text" style={{ fontSize: 11, marginTop: -4, marginBottom: 8 }}>
                      {isEn
                        ? 'Indicative regulatory exposure only — NOT an automatic or certain financial obligation.'
                        : 'Wyłącznie orientacyjna ekspozycja regulacyjna — NIE stanowi automatycznego ani pewnego zobowiązania finansowego.'}
                    </p>
                    {activeScope.result.legal_penalties.regimes.length === 0 ? (
                      <p className="muted-text">
                        Brak zadeklarowanych reżimów regulacyjnych (RODO, NIS2, DORA, PCI-DSS, KSC) na skompromitowanych komponentach.
                      </p>
                    ) : (
                      <>
                        <table className="data-table">
                          <thead>
                            <tr>
                              <th>Reżim</th>
                              <th>Orient. ekspozycja</th>
                              <th>Pułap ustawowy</th>
                              <th>Podstawa</th>
                            </tr>
                          </thead>
                          <tbody>
                            {activeScope.result.legal_penalties.regimes.map((r) => (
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
                                <td>
                                  <small>{r.basis}</small>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                        {activeScope.result.legal_penalties.obligations.length > 0 && (
                          <div className="obligations-box">
                            <strong>Potencjalne obowiązki po incydencie:</strong>
                            <ul>
                              {activeScope.result.legal_penalties.obligations.map((o) => (
                                <li key={o}>{o}</li>
                              ))}
                            </ul>
                          </div>
                        )}
                      </>
                    )}
                  </div>
                </div>

                {/* Global Data Breaches Table */}
                {activeScope.result.data_breaches.length > 0 && (
                  <div className="panel-card" data-testid="global-data-breaches-card">
                    <h3>
                      <Database size={14} />{' '}
                      {isEn
                        ? 'Data Exposure Details (Global Propagation)'
                        : 'Szczegóły ekspozycji danych (Globalna propagacja)'}
                    </h3>
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>Komponent</th>
                          <th>Klasyfikacja</th>
                          <th>Potencjalnie ujawnione rekordy</th>
                          <th>Koszt / rekord</th>
                          <th>Szyfrowanie at-rest</th>
                          <th>Szacowana strata</th>
                        </tr>
                      </thead>
                      <tbody>
                        {activeScope.result.data_breaches.map((b) => (
                          <tr key={b.component_id}>
                            <td>
                              <button className="link-btn" onClick={() => onFocusComponent(b.component_id)}>
                                {b.component_name}
                              </button>
                            </td>
                            <td>{ENUM_LABELS[b.data_classification] ?? b.data_classification_label}</td>
                            <td className="text-crit">
                              <strong>{formatInt(b.exposed_records)}</strong> / {formatInt(b.total_records)}
                            </td>
                            <td>
                              {formatPln(b.cost_per_record_pln)}{' '}
                              <small className="muted-text">({b.cost_source === 'declared' ? 'zadeklarowane' : 'szacunek'})</small>
                            </td>
                            <td>
                              <span className={b.encryption_at_rest ? 'text-ok' : 'text-crit'}>
                                {b.encryption_at_rest ? 'Tak' : 'Nie (ryzyko!)'}
                              </span>
                            </td>
                            <td className="text-crit">
                              <strong>{formatPln(b.breach_cost_pln)}</strong>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}

                {/* Global Recommendations */}
                {activeScope.result.recommendations.length > 0 && (
                  <div className="panel-card" data-testid="global-recommendations-card">
                    <h3>
                      {isEn
                        ? 'Prioritized Remediation Actions (Global Propagation)'
                        : 'Priorytetowe działania naprawcze (Globalna propagacja)'}
                    </h3>
                    <p className="muted-text">
                      Otwórz komponent w zakładce Architektura, wprowadź zmianę ręcznie i ponów symulację.
                    </p>
                    <div className="issues-list">
                      {activeScope.result.recommendations.map((rec, i) => (
                        <div
                          key={i}
                          className={`issue-item sev-${rec.priority === 'CRITICAL' ? 'error' : 'warning'}`}
                        >
                          <AlertTriangle size={15} />
                          <div>
                            <div className="issue-code">
                              {rec.priority} · {rec.component_name} · szacowana redukcja ryzyka: ~
                              {formatPln(rec.estimated_risk_reduction_pln)}
                            </div>
                            <strong>{rec.title}</strong>
                            <p>{rec.detail}</p>
                          </div>
                          <button className="btn-xs" onClick={() => onFocusComponent(rec.component_id)}>
                            Otwórz komponent
                          </button>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </>
            ) : (() => {
              const path = activeScope.path;
              const cls = individualClassification!;
              const costSum = individualCostSummary!;
              return (
                <>
                  {/* Individual Scenario Trace + Isolated Consequences / Regulatory / Findings & Controls */}
                  <div className="two-col-grid">
                    <div className="panel-card" data-testid="individual-scenario-trace">
                      <h3>{t('attackPaths.individualTraceTitle')} ({cls.annotatedSteps.length})</h3>
                      <p className="muted-text" style={{ fontSize: 11, marginTop: -4, marginBottom: 8 }}>
                        {isEn
                          ? 'Ordered step list of this Individual Attack Scenario (not a real-time chronological timeline). Steps after a blocked barrier are never marked as compromised. Click any step to inspect it on the graph.'
                          : 'Uporządkowana lista kroków tego indywidualnego scenariusza (nie jest osią czasu rzeczywistego). Kroki po wystąpieniu blokady nigdy nie są oznaczane jako skompromitowane. Kliknij krok, aby podświetlić na grafie.'}
                      </p>
                      <div className="kill-chain-list">
                        {cls.annotatedSteps.map((step, idx) => {
                          const stepNum = idx + 1;
                          const isCur = activeIndividualStepIndex === idx;
                          const srcName = step.source_id
                            ? (compNameById.get(step.source_id) ?? step.source_id)
                            : isEn ? 'Internet / Entry' : 'Internet / Wejście';
                          const tgtName = compNameById.get(step.target_id) ?? step.target_id;
                          const statusBadgeText = step.isAfterBlock
                            ? isEn ? 'Unreached after block' : 'Nieosiągnięty po blokadzie'
                            : step.step_status === 'blocked'
                              ? isEn ? 'Blocked' : 'Zablokowany'
                              : step.effectiveStatus === 'topological'
                                ? isEn ? 'Topological only' : 'Tylko topologia'
                                : step.step_status === 'conditional'
                                  ? isEn ? 'Conditional' : 'Warunkowy'
                                  : isEn ? 'Allowed' : 'Dopuszczony';
                          return (
                            <div
                              key={`${step.step_index}-${step.target_id}`}
                              data-testid={`ind-trace-step-${step.step_index}`}
                              data-effective-status={step.effectiveStatus}
                              className={`kill-step kill-step-clickable${
                                step.step_status === 'blocked' ? ' kill-step-blocked' : ''
                              }${step.isAfterBlock ? ' kill-step-unreached' : ''}${
                                isCur ? ' kill-step-active' : ''
                              }`}
                              onClick={() => {
                                setIsPlaying(false);
                                setPlayStep(stepNum);
                              }}
                            >
                              <div
                                className={`kill-step-num${
                                  step.step_status === 'blocked' ? ' is-blocked' : ''
                                }`}
                              >
                                {step.step_status === 'blocked' ? '✓' : stepNum}
                              </div>
                              <div className="kill-step-body">
                                <div className="kill-step-head">
                                  <span
                                    className={`chip ${
                                      step.isAfterBlock
                                        ? ''
                                        : step.step_status === 'blocked'
                                          ? 'chip-cost'
                                          : step.effectiveStatus === 'topological'
                                            ? 'chip-accent'
                                            : step.step_status === 'conditional'
                                              ? 'chip-warn'
                                              : 'chip-crit'
                                    }`}
                                  >
                                    {statusBadgeText}
                                  </span>
                                  <span className="chip">{step.edge_type}</span>
                                  <strong>
                                    {srcName} →{' '}
                                    <button
                                      type="button"
                                      className="link-btn"
                                      onClick={(ev) => {
                                        ev.stopPropagation();
                                        onFocusComponent(step.target_id);
                                      }}
                                    >
                                      {tgtName}
                                    </button>
                                  </strong>
                                  {!step.isAfterBlock && step.step_score != null && (
                                    <span className="muted-text" style={{ marginLeft: 'auto' }}>
                                      {isEn ? 'Score' : 'Ocena'}: {step.step_score.toFixed(3)}
                                    </span>
                                  )}
                                </div>
                                <p>
                                  {step.isAfterBlock
                                    ? isEn
                                      ? 'Downstream of an earlier blocking control — not compromised under the model.'
                                      : 'Poza zasięgiem z powodu wcześniejszej blokady — komponent nie został skompromitowany.'
                                    : step.rationale}
                                </p>
                                {(step.via_cves.length > 0 ||
                                  step.via_misconfigs.length > 0 ||
                                  step.applied_controls.length > 0 ||
                                  step.blocking_reasons.length > 0 ||
                                  step.missing_inputs.length > 0) && (
                                  <div className="chip-row-mini">
                                    {step.via_cves.map((c) => (
                                      <span key={c} className="chip chip-crit">{c}</span>
                                    ))}
                                    {step.via_misconfigs.map((m) => (
                                      <span key={m} className="chip chip-warn">{m}</span>
                                    ))}
                                    {step.applied_controls.map((ctrl) => (
                                      <span key={`ctrl-${ctrl}`} className="chip chip-accent">
                                        {isEn ? 'Control' : 'Zabezp.'}: {ctrl}
                                      </span>
                                    ))}
                                    {step.blocking_reasons.map((b) => (
                                      <span key={`blk-${b}`} className="chip chip-cost">✓ {b}</span>
                                    ))}
                                    {step.missing_inputs.map((mi) => (
                                      <span key={`miss-${mi}`} className="chip">
                                        {isEn ? 'Missing' : 'Brak danych'}: {mi}
                                      </span>
                                    ))}
                                  </div>
                                )}
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    </div>

                    {/* Right: Isolated Scenario Consequences, Regulatory Regimes & Findings/Controls */}
                    <div className="panel-card" data-testid="individual-impact-panel">
                      <h3>
                        <Scale size={14} />{' '}
                        {isEn
                          ? 'Isolated Consequences, Regimes & Controls'
                          : 'Izolowane konsekwencje, reżimy i zabezpieczenia scenariusza'}
                      </h3>

                      <div className="ind-summary-section">
                        <h4>{isEn ? 'Component Scope Separation (Non-Overlapping)' : 'Rozdzielenie zasięgu komponentów'}</h4>
                        <dl className="methodology-dl">
                          <div className="methodology-dl-row">
                            <dt>{isEn ? 'Components on path' : 'Komponenty na ścieżce'}</dt>
                            <dd>{cls.pathNodeIds.length}</dd>
                          </div>
                          <div className="methodology-dl-row">
                            <dt>{isEn ? 'Model-compromised (allowed before block)' : 'Skompromitowane wg modelu'}</dt>
                            <dd>
                              <strong>
                                {cls.isTopologicalOnly
                                  ? formatMetricStateLabel('not_evaluated', locale)
                                  : cls.compromisedNodeIds.length}
                              </strong>
                            </dd>
                          </div>
                          <div className="methodology-dl-row">
                            <dt>{isEn ? 'Conditional (assumption-dependent)' : 'Warunkowe (zależne od założeń)'}</dt>
                            <dd>{cls.conditionalNodeIds.length}</dd>
                          </div>
                          <div className="methodology-dl-row">
                            <dt>{isEn ? 'Blocked / Unreached after block' : 'Zablokowane / Nieosiągnięte'}</dt>
                            <dd>{cls.blockedNodeIds.length}</dd>
                          </div>
                          <div className="methodology-dl-row">
                            <dt>{isEn ? 'Indirect consequences (outside path)' : 'Pośrednie konsekwencje (poza ścieżką)'}</dt>
                            <dd>{path.consequences ? cls.consequenceNodeIds.length : formatMetricStateLabel('not_evaluated', locale)}</dd>
                          </div>
                          <div className="methodology-dl-row">
                            <dt>{isEn ? 'DoS-only unavailable (no compromise)' : 'Tylko DoS (bez kompromitacji)'}</dt>
                            <dd>{path.consequences ? cls.dosOnlyNodeIds.length : formatMetricStateLabel('not_evaluated', locale)}</dd>
                          </div>
                          <div className="methodology-dl-row">
                            <dt>{isEn ? 'Protected by HA / Failover' : 'Chronione przez HA / Failover'}</dt>
                            <dd>{path.consequences ? cls.protectedByResilienceIds.length : formatMetricStateLabel('not_evaluated', locale)}</dd>
                          </div>
                          <div className="methodology-dl-row">
                            <dt>{isEn ? 'Unique impacted total (deduplicated)' : 'Unikalnie dotknięte łącznie (bez dublowania)'}</dt>
                            <dd>
                              {path.consequences ? (
                                <strong>{cls.uniqueImpactedNodeIds.length}</strong>
                              ) : (
                                <>
                                  <strong>{cls.uniqueImpactedNodeIds.length}</strong>{' '}
                                  <small className="muted-text">
                                    ({isEn ? 'path only — consequences not evaluated' : 'tylko ścieżka — konsekwencje nieobliczone'})
                                  </small>
                                </>
                              )}
                            </dd>
                          </div>
                        </dl>
                      </div>

                      <div className="ind-summary-section">
                        <h4>{isEn ? 'Potential Regulatory Regimes (Scenario Only)' : 'Potencjalne reżimy regulacyjne (tylko ten scenariusz)'}</h4>
                        {costSum.regulatoryRegimesDetail.length > 0 ? (
                          <table className="data-table">
                            <thead>
                              <tr>
                                <th>{isEn ? 'Regime' : 'Reżim'}</th>
                                <th>{isEn ? 'Indicative' : 'Orientacyjnie'}</th>
                                <th>{isEn ? 'Statutory Max' : 'Pułap maks.'}</th>
                              </tr>
                            </thead>
                            <tbody>
                              {costSum.regulatoryRegimesDetail.map((r) => (
                                <tr key={r.regime}>
                                  <td>
                                    <strong>{r.name}</strong>
                                    <div className="muted-text" style={{ fontSize: 10 }}>
                                      {r.affected_components.join(', ')}
                                    </div>
                                  </td>
                                  <td className="text-warn">{formatPln(r.potential_penalty_pln)}</td>
                                  <td className="text-crit">{formatPln(r.max_penalty_pln)}</td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        ) : costSum.affectedRegimes.length > 0 ? (
                          <div className="chip-row-mini">
                            {costSum.affectedRegimes.map((r) => (
                              <span key={r} className="chip chip-warn">{r}</span>
                            ))}
                          </div>
                        ) : (
                          <p className="muted-text" style={{ fontSize: 12 }}>
                            {costSum.needsAdditionalEvaluation
                              ? isEn
                                ? 'Not evaluated yet — run "Evaluate Additional Consequences" to inspect regulatory exposure.'
                                : 'Nieobliczone — użyj „Oceń dodatkowe konsekwencje”, aby sprawdzić ekspozycję regulacyjną.'
                              : isEn
                                ? 'No regulatory regimes matched on components impacted by this scenario.'
                                : 'Brak dopasowanych reżimów regulacyjnych na komponentach dotkniętych tym scenariuszem.'}
                          </p>
                        )}
                      </div>

                      {(path.finding_references.length > 0 || path.control_references.length > 0) && (
                        <div className="ind-summary-section">
                          <h4>{isEn ? 'Security Findings & Controls on Scenario' : 'Ustalenia bezpieczeństwa i kontrole na ścieżce'}</h4>
                          <div className="chip-row-mini">
                            {path.finding_references.map((f) => (
                              <span key={f} className="chip chip-crit">{f}</span>
                            ))}
                            {path.control_references.map((c) => (
                              <span key={c} className="chip chip-accent">{c}</span>
                            ))}
                          </div>
                        </div>
                      )}

                      {(path.assumptions.length > 0 || path.warnings.length > 0) && (
                        <div className="ind-summary-section">
                          <h4>{isEn ? 'Scenario Assumptions & Warnings' : 'Założenia i ostrzeżenia scenariusza'}</h4>
                          <ul className="methodology-list">
                            {path.assumptions.map((a, i) => (
                              <li key={`pa-${i}`}>{a}</li>
                            ))}
                            {path.warnings.map((w, i) => (
                              <li key={`pw-${i}`} className="text-warn">{w}</li>
                            ))}
                          </ul>
                        </div>
                      )}
                    </div>
                  </div>

                  {/* Isolated Scenario Data Breaches Table (strictly from path.consequences.data_breaches_detail) */}
                  {costSum.dataBreachesDetail.length > 0 && (
                    <div className="panel-card" data-testid="individual-data-breaches-card">
                      <h3>
                        <Database size={14} />{' '}
                        {isEn
                          ? 'Data Exposure Details (Individual Attack Scenario)'
                          : 'Szczegóły ekspozycji danych (Indywidualny scenariusz ataku)'}
                      </h3>
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th>{isEn ? 'Component' : 'Komponent'}</th>
                            <th>{isEn ? 'Classification' : 'Klasyfikacja'}</th>
                            <th>{isEn ? 'Potentially Exposed Records' : 'Potencjalnie ujawnione rekordy'}</th>
                            <th>{isEn ? 'Cost / Record' : 'Koszt / rekord'}</th>
                            <th>{isEn ? 'Encryption at Rest' : 'Szyfrowanie at-rest'}</th>
                            <th>{isEn ? 'Estimated Breach Cost' : 'Szacowany koszt wycieku'}</th>
                          </tr>
                        </thead>
                        <tbody>
                          {costSum.dataBreachesDetail.map((b) => (
                            <tr key={b.component_id}>
                              <td>
                                <button className="link-btn" onClick={() => onFocusComponent(b.component_id)}>
                                  {b.component_name}
                                </button>
                              </td>
                              <td>{ENUM_LABELS[b.data_classification] ?? b.data_classification_label}</td>
                              <td className="text-crit">
                                <strong>{formatInt(b.exposed_records)}</strong> / {formatInt(b.total_records)}
                              </td>
                              <td>{formatPln(b.cost_per_record_pln)}</td>
                              <td>
                                <span className={b.encryption_at_rest ? 'text-ok' : 'text-crit'}>
                                  {b.encryption_at_rest
                                    ? isEn ? 'Yes' : 'Tak'
                                    : isEn ? 'No (risk!)' : 'Nie (ryzyko!)'}
                                </span>
                              </td>
                              <td className="text-crit">
                                <strong>{formatPln(b.breach_cost_pln)}</strong>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </>
              );
            })()}
          </>
        )}
      </section>

      {result && activeScope && (
        <CostLedgerModal
          open={ledgerModal.open}
          title={ledgerModal.title}
          scopeKind={activeScope.type}
          scopeLabel={
            activeScope.type === 'individual_scenario'
              ? t('attackPaths.viewSelectedPath')
              : t('attackPaths.viewAggregate')
          }
          methodologyNote={
            activeScope.type === 'individual_scenario'
              ? isEn
                ? 'Displays ONLY isolated economic values evaluated for this Individual Attack Scenario. Missing values are never replaced with 0 or Global Attack Propagation entries.'
                : 'Prezentuje WYŁĄCZNIE izolowane wartości ekonomiczne wyliczone dla tego Indywidualnego scenariusza ataku. Brakujące dane nigdy nie są zastępowane zerem ani pozycjami z Globalnej propagacji ataku.'
              : isEn
                ? 'Values reflect aggregate Global Attack Propagation under the selected cost model — NOT calibrated probabilistic Expected Financial Loss; regulatory figures are indicative only.'
                : 'Wartości odzwierciedlają zbiorczą Globalną propagację ataku wg wybranego modelu kosztów — NIE skalibrowaną wartość oczekiwaną E[L]; kary regulacyjne mają charakter orientacyjny.'
          }
          subtitle={
            activeScope.type === 'individual_scenario'
              ? `${buildIndividualScenarioTitle(activeScope.path)} · ID: ${activeScope.path.id}`
              : `${activeScope.result.attack_profile_label} · przestój ${formatDurationHours(activeScope.result.summary.effective_outage_hours)} · dwell ${formatDurationHours(activeScope.result.summary.effective_detection_hours)} · ${activeScope.result.summary.compromised_count} skompromitowanych węzłów`
          }
          scenarioSummary={activeScope.type === 'individual_scenario' ? individualCostSummary : null}
          evaluatingAdditional={
            activeScope.type === 'individual_scenario' && evaluatingPathId === activeScope.path.id
          }
          onEvaluateAdditional={
            activeScope.type === 'individual_scenario'
              ? () => void handleEvaluateSinglePath(activeScope.path)
              : undefined
          }
          initialFilter={ledgerModal.filter}
          entries={activeScope.type === 'global_propagation' ? activeScope.result.cost_ledger ?? [] : []}
          totalExpectedPln={
            activeScope.type === 'global_propagation'
              ? activeScope.result.financial_impact.total_expected_loss_pln
              : 0
          }
          totalWorstCasePln={
            activeScope.type === 'global_propagation'
              ? activeScope.result.financial_impact.total_worst_case_loss_pln
              : undefined
          }
          legalPenalties={
            activeScope.type === 'global_propagation' ? activeScope.result.legal_penalties : undefined
          }
          onClose={() => setLedgerModal((prev) => ({ ...prev, open: false }))}
          onFocusComponent={onFocusComponent}
        />
      )}
    </div>
  );
}
