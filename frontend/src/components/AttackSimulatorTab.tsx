import { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Crosshair,
  Database,
  FastForward,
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
  AttackPathAnalysisResult,
  AttackProfile,
  AttackSimulationResult,
  AttackerSkill,
  ComponentTypeDef,
  CostModelKey,
  InfraModel,
  ModelVulnerabilityMatchResponse,
} from '../types/infratwin';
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
import {
  AttackPathExplorer,
  computePathHeatmapWeights,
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
  const { t } = useI18n();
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
  const [ledgerModal, setLedgerModal] = useState<{ open: boolean; filter: LedgerFilterKey; title: string }>({
    open: false,
    filter: 'all',
    title: 'Wyciąg kalkulacji strat ataku',
  });
  // Animation playback state: playStep = 0..kill_chain.length (0 = pre-attack, null = final overview)
  const [playStep, setPlayStep] = useState<number | null>(null);
  const [isPlaying, setIsPlaying] = useState(false);
  const [playSpeed, setPlaySpeed] = useState<number>(1);
  // Multi-Criteria Attack Path Explorer state
  const [pathAnalysis, setPathAnalysis] = useState<AttackPathAnalysisResult | null>(null);
  const [pathAnalysisLoading, setPathAnalysisLoading] = useState(false);
  const [selectedPathId, setSelectedPathId] = useState<string>('');
  const [graphViewMode, setGraphViewMode] = useState<'aggregate' | 'selected_path'>('aggregate');
  const [heatmapEnabled, setHeatmapEnabled] = useState(false);
  const pathQuerySeqRef = useRef(0);
  const latestModelRef = useRef(model);
  const latestTwinIdRef = useRef(twinId);
  latestModelRef.current = model;
  latestTwinIdRef.current = twinId;

  useEffect(() => {
    if (preselectedCve) {
      setSelectedCves([preselectedCve]);
    }
    if (preselectedEntry) {
      setEntryIds([preselectedEntry]);
    }
  }, [preselectedCve, preselectedEntry]);

  // Clear stale result when model changes
  useEffect(() => {
    pathQuerySeqRef.current += 1;
    setResult(null);
    setPathAnalysis(null);
    setSelectedPathId('');
    setGraphViewMode('aggregate');
    setHeatmapEnabled(false);
    setPlayStep(null);
    setIsPlaying(false);
  }, [model]);

  // Step-by-step animation playback timer
  const totalSteps = result?.kill_chain.length ?? 0;
  useEffect(() => {
    if (!isPlaying || !result || totalSteps === 0) return;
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
  }, [isPlaying, playStep, playSpeed, result, totalSteps]);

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

  const runSim = async () => {
    setRunning(true);
    setErr('');
    try {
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
      });
      setResult(res);
      setPathAnalysis(res.attack_path_analysis ?? null);
      setSelectedPathId('');
      setGraphViewMode('aggregate');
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
      if (result) {
        const merged = { ...result, attack_path_analysis: updated };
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

  const effectiveStepCount =
    result && playStep !== null ? Math.min(playStep, result.kill_chain.length) : result?.kill_chain.length ?? 0;

  const visibleSteps = useMemo(
    () => (result ? result.kill_chain.slice(0, effectiveStepCount) : []),
    [result, effectiveStepCount]
  );

  const activeStep =
    result && playStep !== null && playStep >= 1 && playStep <= result.kill_chain.length
      ? result.kill_chain[playStep - 1]
      : null;

  const selectedPathObj = useMemo(
    () => (pathAnalysis && selectedPathId ? pathAnalysis.paths[selectedPathId] ?? null : null),
    [pathAnalysis, selectedPathId]
  );

  const heatmapWeights = useMemo(
    () => (heatmapEnabled ? computePathHeatmapWeights(pathAnalysis) : new Map<string, number>()),
    [heatmapEnabled, pathAnalysis]
  );

  const graphOverlays = useMemo(() => {
    const map: Record<string, SimNodeOverlay> = {};
    if (!result) return map;

    if (heatmapEnabled && heatmapWeights.size > 0 && graphViewMode !== 'selected_path') {
      for (const c of model.components) {
        const w = heatmapWeights.get(c.id) ?? 0;
        if (w >= 0.7) {
          map[c.id] = { tone: 'crit', badge: `HEAT ${Math.round(w * 100)}%`, subtitle: 'Węzeł krytyczny na ścieżkach' };
        } else if (w >= 0.35) {
          map[c.id] = { tone: 'warn', badge: `HEAT ${Math.round(w * 100)}%`, subtitle: 'Częsty na ścieżkach ataku' };
        } else if (w > 0) {
          map[c.id] = { tone: 'info', badge: `HEAT ${Math.round(w * 100)}%`, subtitle: 'Udział w ścieżkach' };
        } else {
          map[c.id] = { tone: 'dim' };
        }
      }
      return map;
    }

    if (graphViewMode === 'selected_path' && selectedPathObj) {
      const pathIdx = new Map(selectedPathObj.node_ids.map((nid, idx) => [nid, idx]));
      const consSet = new Set(selectedPathObj.consequences?.consequence_node_ids ?? []);
      const breachSet = new Set(selectedPathObj.consequences?.data_breach_node_ids ?? []);
      const resilSet = new Set(selectedPathObj.consequences?.protected_by_resilience_ids ?? []);
      const isBlockedPath = selectedPathObj.validation_status === 'blocked';

      for (const c of model.components) {
        const idx = pathIdx.get(c.id);
        if (idx === 0) {
          map[c.id] = {
            tone: isBlockedPath ? 'ok' : 'entry',
            badge: isBlockedPath ? 'START · ZABLOKOWANO' : 'ŚCIEŻKA · START',
            subtitle: `Krok 0 (${selectedPathObj.id})`,
          };
        } else if (idx !== undefined) {
          const isTarget = c.id === selectedPathObj.target_component_id;
          map[c.id] = {
            tone: breachSet.has(c.id) ? 'breach' : 'crit',
            badge: isTarget ? `CEL · KROK ${idx}` : `ŚCIEŻKA #${idx}`,
            subtitle: breachSet.has(c.id) ? 'Cel + ekspozycja danych' : 'Węzeł na ścieżce ataku',
          };
        } else if (consSet.has(c.id)) {
          map[c.id] = {
            tone: 'warn',
            badge: 'KONSEKWENCJE',
            subtitle: 'Obszar wpływu (Blast Radius)',
          };
        } else if (resilSet.has(c.id)) {
          map[c.id] = {
            tone: 'ok',
            badge: 'HA / FAILOVER',
            subtitle: 'Ochronione odpornością',
          };
        } else {
          map[c.id] = { tone: 'dim' };
        }
      }
      return map;
    }

    const breachedEntrySet = new Set(result.graph_overlay.breached_entry_ids);
    const blockedEntrySet = new Set(result.graph_overlay.blocked_entry_ids);
    const breachSet = new Set(result.graph_overlay.data_breach_ids);
    const disruptedSet = new Set(result.graph_overlay.disrupted_ids ?? []);
    const compMap = new Map(result.compromised_components.map((c) => [c.component_id, c]));
    const entryMap = new Map(result.entry_points.map((ep) => [ep.component_id, ep]));

    const reachedBreached = new Set<string>();
    const reachedBlocked = new Set<string>();
    const stepByTarget = new Map<string, (typeof visibleSteps)[number]>();
    for (const s of visibleSteps) {
      stepByTarget.set(s.target_id, s);
      if (s.outcome === 'breached') reachedBreached.add(s.target_id);
      else reachedBlocked.add(s.target_id);
    }

    const showDisruptedNow = effectiveStepCount >= result.kill_chain.length;

    for (const c of model.components) {
      const hit = compMap.get(c.id);
      const ep = entryMap.get(c.id);
      const isCurrentTarget = activeStep?.target_id === c.id;
      const stepInfo = stepByTarget.get(c.id);

      let exploitTag: string | undefined;
      if (isCurrentTarget && activeStep) {
        if (activeStep.outcome === 'blocked') {
          exploitTag = '🛡 ZABLOKOWANO';
        } else if (activeStep.via_cves[0]) {
          exploitTag = `⚡ ${activeStep.via_cves[0]}`;
        } else if (activeStep.via_misconfigs[0]) {
          exploitTag = `⚠ ${activeStep.via_misconfigs[0]}`;
        } else {
          exploitTag = `⚡ ${activeStep.stage}`;
        }
      }

      if (reachedBlocked.has(c.id) && blockedEntrySet.has(c.id)) {
        map[c.id] = {
          tone: 'ok',
          badge: 'START · ZABLOKOWANO',
          subtitle: `Obrona skuteczna (${Math.round((ep?.probability ?? 0) * 100)}%)`,
          activePulse: isCurrentTarget ? 'blocked' : undefined,
          exploitTag,
        };
      } else if (reachedBreached.has(c.id) && breachedEntrySet.has(c.id)) {
        map[c.id] = {
          tone: 'entry',
          badge: breachSet.has(c.id) ? 'START · WYCIEK' : 'PUNKT STARTOWY',
          subtitle: `Przełamane wejście (${Math.round((hit?.compromise_probability ?? 0) * 100)}%)`,
          activePulse: isCurrentTarget ? 'breach' : undefined,
          exploitTag,
        };
      } else if (reachedBreached.has(c.id) && breachSet.has(c.id)) {
        map[c.id] = {
          tone: 'breach',
          badge: `WYCIEK ${formatInt(hit?.exposed_records ?? 0)}`,
          subtitle: `Szansa: ${Math.round((hit?.compromise_probability ?? 0) * 100)}%`,
          activePulse: isCurrentTarget ? 'breach' : undefined,
          exploitTag,
        };
      } else if (reachedBreached.has(c.id) && hit) {
        map[c.id] = {
          tone: 'crit',
          badge: `KROK ${stepInfo?.step ?? hit.hop}`,
          subtitle: `Skompromitowany (${Math.round(hit.compromise_probability * 100)}%)`,
          activePulse: isCurrentTarget ? 'breach' : undefined,
          exploitTag,
        };
      } else if (reachedBlocked.has(c.id)) {
        map[c.id] = {
          tone: 'ok',
          badge: 'ZABLOKOWANO',
          subtitle: 'Odparto ruch boczny',
          activePulse: isCurrentTarget ? 'blocked' : undefined,
          exploitTag,
        };
      } else if (showDisruptedNow && disruptedSet.has(c.id)) {
        map[c.id] = {
          tone: 'warn',
          badge: 'PRZESTÓJ',
          subtitle: 'Zakłócony proces',
        };
      } else {
        map[c.id] = { tone: 'dim' };
      }
    }
    return map;
  }, [result, model.components, visibleSteps, activeStep, effectiveStepCount, graphViewMode, selectedPathObj, heatmapEnabled, heatmapWeights]);

  const animatedFlows: AnimatedAttackFlowEdgeSpec[] = useMemo(() => {
    if (!result) return [];
    if (graphViewMode === 'selected_path' && selectedPathObj) {
      const flows: AnimatedAttackFlowEdgeSpec[] = [
        {
          id: `path-entry-${selectedPathObj.entry_component_id}`,
          source: ATTACKER_NODE_ID,
          target: selectedPathObj.entry_component_id,
          outcome: selectedPathObj.validation_status === 'blocked' ? 'blocked' : 'breached',
          active: true,
          label: 'START',
        },
      ];
      const stepByEdge = new Map(
        selectedPathObj.steps
          .filter((s) => s.edge_id)
          .map((s) => [s.edge_id as string, s])
      );
      for (let i = 0; i < selectedPathObj.edge_ids.length; i += 1) {
        const eid = selectedPathObj.edge_ids[i];
        const step = stepByEdge.get(eid) ?? selectedPathObj.steps.find((s) => s.step_index === i + 1);
        flows.push({
          id: `path-hop-${i}-${eid}`,
          source: selectedPathObj.node_ids[i],
          target: selectedPathObj.node_ids[i + 1],
          outcome: step?.step_status === 'blocked' ? 'blocked' : 'breached',
          active: true,
          label: `#${i + 1} ${selectedPathObj.edge_types[i] ?? ''}`,
        });
      }
      return flows;
    }
    return visibleSteps.map((s) => {
      const isCurrent = activeStep?.step === s.step;
      const via = s.via_cves[0] || s.via_misconfigs[0] || s.edge_type;
      const lbl =
        s.outcome === 'blocked'
          ? `✗ ZABLOKOWANO`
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
  }, [result, visibleSteps, activeStep, graphViewMode, selectedPathObj]);

  const highlightEdges = useMemo(
    () =>
      graphViewMode === 'selected_path' && selectedPathObj
        ? new Set<string>(selectedPathObj.edge_ids)
        : new Set<string>(),
    [graphViewMode, selectedPathObj]
  );
  const blockedEdges = useMemo(
    () => new Set<string>(),
    []
  );

  // Live running cumulative metrics up to current animation step
  const liveStepTotals = useMemo(() => {
    if (!result) return { records: 0, directLoss: 0 };
    const compMap = new Map(result.compromised_components.map((c) => [c.component_id, c]));
    let records = 0;
    let directLoss = 0;
    for (const s of visibleSteps) {
      if (s.outcome === 'breached') {
        const comp = compMap.get(s.target_id);
        if (comp) {
          records += comp.exposed_records;
          directLoss += comp.direct_loss_pln;
        }
      }
    }
    return { records, directLoss };
  }, [result, visibleSteps]);

  if (!hasTwin) {
    return (
      <div className="tab-page">
        <div className="empty-card">
          Wybierz lub utwórz model w Edytorze, aby przeprowadzić symulację hipotetycznych ataków.
        </div>
      </div>
    );
  }

  const fin = result?.financial_impact;
  const costBreakdown = fin
    ? [
        { label: 'Wyciek danych', val: fin.data_breach_cost_pln, color: 'var(--crit-strong)' },
        { label: 'Kary prawne (szac.)', val: fin.legal_penalty_expected_pln, color: 'var(--purple)' },
        { label: 'Przestój i SLA', val: fin.downtime_loss_pln + fin.sla_penalty_pln, color: 'var(--warn-strong)' },
        { label: 'DFIR i reakcja', val: fin.incident_response_cost_pln, color: 'var(--accent)' },
        { label: 'Odtworzenie / Okup', val: fin.replacement_cost_pln + fin.ransom_risk_pln, color: 'var(--crit)' },
        { label: 'Wizerunek', val: fin.reputational_loss_pln, color: 'var(--text-subtle)' },
      ].filter((x) => x.val > 0)
    : [];
  const breakdownSum = costBreakdown.reduce((a, b) => a + b.val, 0) || 1;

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
                title="Zaawansowanie atakującego - wpływ na prawdopodobieństwo"
                confidence={{
                  level: skill === 'nation_state' ? 'medium' : 'high',
                  badgeText:
                    skill === 'nation_state'
                      ? 'Scenariusz APT / 0-day · trafność ~55-70%'
                      : 'Kalibracja CVSS/KEV · trafność ~70-82%',
                }}
                summary="Skaluje prawdopodobieństwo przełamania (0,65× - 1,18×) oraz obniża progi wejścia (42% → 22%) i ruchu bocznego (36% → 18%)."
                modelMechanics={[
                  'Niskie: 0,65×, próg wejścia 42%, próg ruchu bocznego 36%.',
                  'Średnie: 0,85×, próg 35% / 30%; Wysokie: 1,0×, próg 28% / 22%.',
                  'Nation-State: 1,18×, próg 22% / 18% oraz zdolność ucieczki z kontenera/VM na host (HOST_ESCAPE) nawet bez jawnego RCE.',
                ]}
                accuracyFactors={[
                  'Model bazuje na znanych CVE i konfiguracjach - dla APT/Nation-State istnieje ryzyko nieznanych podatności 0-day, co obniża przewidywalność estymacji.',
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
              'Każda wykryta luka konfiguracyjna (brak WAF, brak uwierzytelniania, brak MFA, EOL) podnosi prawdopodobieństwo przełamania o bonus zależny od wagi luki.',
              'Włączenie mechanizmów ochronnych (PROTECTED_BY, MFA, TLS, aktualne łatki) tłumi prawdopodobieństwo i pozwala zablokować atak.',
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
                  'Każdy punkt startowy jest najpierw testowany przeciwko jego zabezpieczeniom - jeśli szansa < próg, atak jest ZABLOKOWANY.',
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
                    summary="Ogranicza długość łańcucha propagacji (Kill Chain) po relacjach między komponentami od punktu wejścia."
                    modelMechanics={[
                      'W każdym kolejnym skoku prawdopodobieństwo sukcesu jest mnożone: P(kolejny) = P(obecny) × współczynnik_relacji × podatność_celu.',
                      'Przejście przez host (HOST_TAKEOVER) przenosi 96% prawdopodobieństwa na hostowane usługi, natomiast ucieczka na host (HOST_ESCAPE) wymaga RCE lub wysokich umiejętności.',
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

        {!result ? (
          <div className="sim-placeholder">
            <ShieldAlert size={36} className="text-crit" />
            <h3>Symulator hipotetycznych cyberataków</h3>
            <p className="muted-text">
              Wybierz profil ataku (Ransomware, APT, skanowanie z Internetu lub Insider), opcjonalnie wskaż konkretne podatności CVE lub pozostaw automatyczną detekcję i uruchom symulację.
              Silnik wyznaczy łańcuch ataku (Kill Chain), oceni wycieki danych, straty finansowe w PLN oraz potencjalne kary prawne (RODO, NIS2, DORA, PCI-DSS, KSC) na podstawie parametrów ustawionych w komponentach.
            </p>
            <button className="btn-primary" onClick={() => void runSim()} disabled={running}>
              <Play size={14} /> Uruchom domyślną symulację dla bieżącego modelu
            </button>
          </div>
        ) : (
          <>
            {/* Attack Verdict Banner */}
            <div
              className={`verdict-banner verdict-${result.outcome}`}
            >
              {result.outcome === 'blocked' ? (
                <ShieldCheck size={20} />
              ) : (
                <ShieldAlert size={20} />
              )}
              <div style={{ flex: 1 }}>
                <strong>{result.outcome_label}</strong>
                <div className="verdict-sub">
                  Punkty startowe: <strong>{result.summary.entry_count}</strong> (przełamane:{' '}
                  <strong>{result.summary.breached_entry_count}</strong>, zablokowane:{' '}
                  <strong>{result.summary.blocked_entry_count}</strong>) · Łącznie zablokowanych prób:{' '}
                  <strong>{result.summary.blocked_attempts_count}</strong>
                  {result.cost_model && (
                    <>
                      {' · Model wyceny: '}
                      <strong title={result.cost_model.formula_summary}>
                        {result.cost_model.short_name}
                      </strong>
                    </>
                  )}
                </div>
              </div>
              <span
                className={
                  result.outcome === 'blocked'
                    ? 'sev-pill sev-ok'
                    : result.outcome === 'partial'
                    ? 'sev-pill sev-medium'
                    : 'sev-pill sev-critical'
                }
              >
                {result.outcome === 'blocked'
                  ? 'ATAK ZABLOKOWANY'
                  : result.outcome === 'partial'
                  ? 'CZĘŚCIOWO POWSTRZYMANY'
                  : 'PRZEŁAMANIE OBRONY'}
              </span>
            </div>

            {/* Starting Points & Block Status */}
            <div className="panel-card">
              <h3>
                <Crosshair size={14} /> Punkt startowy ataku i weryfikacja obrony brzegowej
              </h3>
              <div className="entry-points-grid">
                {result.entry_points.map((ep) => (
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
                        {Math.round(ep.probability * 100)}% (próg {Math.round(ep.threshold * 100)}%)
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

            {/* Financial & Impact KPI Cards (clickable -> bank-statement modal) */}
            <div className="kpi-grid">
              <button
                type="button"
                className={`kpi-card kpi-clickable ${result.outcome === 'blocked' ? '' : 'kpi-crit'}`}
                onClick={() =>
                  setLedgerModal({
                    open: true,
                    filter: 'all',
                    title: 'Wyciąg strat całkowitych - historia naliczeń (atak)',
                  })
                }
                title="Kliknij, aby zobaczyć pełny wyciąg pozycji kosztowych"
              >
                <span className="kpi-head-row">
                  Szacowana strata całkowita <Receipt size={12} />
                </span>
                <strong className={result.outcome === 'blocked' ? 'text-ok' : 'text-crit'}>
                  {formatPln(result.financial_impact.total_expected_loss_pln)}
                </strong>
                <small>
                  {result.outcome === 'blocked'
                    ? 'Brak strat - kliknij, aby sprawdzić podsumowanie'
                    : `Kliknij po wyciąg (${result.cost_ledger.length} poz.) · Zakres: ${formatPln(
                        result.financial_impact.total_min_loss_pln
                      )} - ${formatPln(result.financial_impact.total_worst_case_loss_pln)}`}
                </small>
              </button>
              <button
                type="button"
                className="kpi-card kpi-clickable"
                onClick={() =>
                  setLedgerModal({
                    open: true,
                    filter: 'data_breach',
                    title: 'Wyciąg kosztów wycieku danych',
                  })
                }
                title="Kliknij, aby zobaczyć jak wyliczono koszt wycieku danych"
              >
                <span className="kpi-head-row">
                  Wyciek danych <Receipt size={12} />
                </span>
                <strong className={result.summary.total_exposed_records > 0 ? 'text-crit' : 'text-ok'}>
                  {formatInt(result.summary.total_exposed_records)} rek.
                </strong>
                <small>
                  Koszt: {formatPln(result.financial_impact.data_breach_cost_pln)} · kliknij po szczegóły
                </small>
              </button>
              <button
                type="button"
                className="kpi-card kpi-clickable"
                onClick={() =>
                  setLedgerModal({
                    open: true,
                    filter: 'legal',
                    title: 'Wyciąg potencjalnych kar prawnych i regulacyjnych',
                  })
                }
                title="Kliknij, aby zobaczyć jak wyliczono kary RODO / NIS2 / DORA / PCI"
              >
                <span className="kpi-head-row">
                  Potencjalne kary prawne <Receipt size={12} />
                </span>
                <strong className={result.legal_penalties.total_expected_pln > 0 ? 'text-warn' : 'text-ok'}>
                  {formatPln(result.legal_penalties.total_expected_pln)}
                </strong>
                <small>
                  Pułap ustawowy: {formatPln(result.legal_penalties.total_max_pln)} · kliknij po wzory
                </small>
              </button>
              <div className="kpi-card">
                <span>Zasięg kompromitacji</span>
                <strong>
                  {result.summary.compromised_count} / {model.components.length} węzłów
                </strong>
                <small>
                  Prawdopodobieństwo: {Math.round(result.summary.overall_success_probability * 100)}% · Przestój:{' '}
                  {formatDurationHours(result.summary.effective_outage_hours)} · Dwell:{' '}
                  {formatDurationHours(result.summary.effective_detection_hours)}
                </small>
              </div>
            </div>

            {/* Cost Structure Bar */}
            {costBreakdown.length > 0 && (
              <div className="panel-card">
                <div className="dock-title-row">
                  <h3>Struktura szacowanych strat finansowych (PLN)</h3>
                  <strong>{formatPln(result.financial_impact.total_expected_loss_pln)}</strong>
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
            )}

            {/* Graph Visualization + Live Attack Animation Player */}
            <SimulationGraphPreview
              model={model}
              types={types}
              overlays={graphOverlays}
              highlightEdgeIds={highlightEdges}
              blockedEdgeIds={blockedEdges}
              animatedFlows={animatedFlows}
              showAttackerOrigin={true}
              attackerOriginActive={activeStep?.source_id === null || playStep === 0}
              attackerOriginLabel={
                result.attack_profile === 'supply_chain_insider'
                  ? 'Insider / Supply Chain'
                  : 'Internet / Atakujący'
              }
              highlightEdgeColor="var(--crit-strong)"
              onNodeClick={onFocusComponent}
              toolbarSlot={
                <div className="playback-bar">
                  {pathAnalysis && (
                    <div className="ap-graph-mode-row">
                      <button
                        type="button"
                        className={`btn-xs${graphViewMode === 'aggregate' ? ' btn-active' : ''}`}
                        onClick={() => {
                          setGraphViewMode('aggregate');
                          onSelectAttackPath?.(null);
                        }}
                      >
                        {t('attackPaths.viewAggregate')}
                      </button>
                      <button
                        type="button"
                        className={`btn-xs${graphViewMode === 'selected_path' ? ' btn-active' : ''}`}
                        disabled={!selectedPathObj}
                        onClick={() => {
                          setGraphViewMode('selected_path');
                          if (selectedPathObj) onSelectAttackPath?.(selectedPathObj.id);
                        }}
                      >
                        {t('attackPaths.viewSelectedPath')}{selectedPathObj ? ` (${selectedPathObj.id})` : ''}
                      </button>
                    </div>
                  )}
                  {graphViewMode === 'aggregate' && result.kill_chain.length > 0 && (
                    <>
                    <div className="playback-controls">
                      <button
                        type="button"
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
                          ? 'Pauza'
                          : playStep === null || playStep >= totalSteps
                          ? 'Odtwórz przebieg ataku'
                          : 'Wznów'}
                      </button>
                      <button
                        type="button"
                        className="btn-xs"
                        title="Odtwórz od kroku 1"
                        onClick={() => {
                          setPlayStep(1);
                          setIsPlaying(totalSteps > 1);
                        }}
                      >
                        <RotateCcw size={12} />
                      </button>
                      <button
                        type="button"
                        className="btn-xs"
                        title="Poprzedni krok"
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
                        className="btn-xs"
                        title="Następny krok"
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
                        className={`btn-xs${playStep === null ? ' btn-active' : ''}`}
                        onClick={() => {
                          setIsPlaying(false);
                          setPlayStep(null);
                        }}
                      >
                        Cały wynik
                      </button>

                      <span className="playback-speed">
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

                      <span className="playback-counter">
                        {playStep === null ? (
                          <>Widok pełny (<strong>{totalSteps}</strong> kroków)</>
                        ) : (
                          <>
                            Krok <strong>{effectiveStepCount}</strong> / {totalSteps}
                            {liveStepTotals.records > 0 && (
                              <> · Wyciek: <strong className="text-crit">{formatInt(liveStepTotals.records)} rek.</strong></>
                            )}
                          </>
                        )}
                      </span>
                    </div>

                    {/* Step scrubber pills */}
                    <div className="playback-scrubber">
                      {result.kill_chain.map((s) => {
                        const isCur = activeStep?.step === s.step;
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
                      })}
                    </div>

                    {/* Live active step narrative */}
                    {activeStep && (
                      <div
                        className={`playback-live-banner${
                          activeStep.outcome === 'blocked' ? ' is-blocked' : ''
                        }`}
                      >
                        <span
                          className={`sev-pill ${
                            activeStep.outcome === 'blocked' ? 'sev-ok' : 'sev-critical'
                          }`}
                        >
                          KROK {activeStep.step}/{totalSteps} · {activeStep.stage}
                        </span>
                        <strong>
                          {activeStep.source_name} → {activeStep.target_name}
                        </strong>
                        <span className="playback-live-text">{activeStep.explanation}</span>
                      </div>
                    )}
                    </>
                  )}
                </div>
              }
              legend={[
                { tone: 'entry', label: 'Punkt startowy (przełamany)' },
                { tone: 'ok', label: 'Zablokowany / HA / Obrona' },
                { tone: 'crit', label: 'Ścieżka / Skompromitowany' },
                { tone: 'breach', label: 'Wyciek danych' },
                { tone: 'warn', label: 'Obszar konsekwencji (Blast Radius)' },
                { tone: 'dim', label: 'Nienaruszony' },
              ]}
            />

            {/* Multi-Criteria Attack Path Explorer */}
            <AttackPathExplorer
              analysis={pathAnalysis}
              loading={pathAnalysisLoading}
              selectedPathId={selectedPathId}
              onSelectPath={(pid, userInitiated) => {
                setSelectedPathId(pid);
                if (userInitiated) {
                  setGraphViewMode('selected_path');
                  onSelectAttackPath?.(pid || null);
                }
              }}
              onRunQuery={runPathAnalysisQuery}
              onFocusComponent={onFocusComponent}
              heatmapEnabled={heatmapEnabled}
              onToggleHeatmap={(en) => {
                setHeatmapEnabled(en);
                if (en) setGraphViewMode('aggregate');
              }}
            />

            {/* Kill Chain & Compromised Components */}
            <div className="two-col-grid">
              <div className="panel-card">
                <h3>Łańcuch ataku i blokad krok po kroku (kliknij krok, aby podświetlić na grafie)</h3>
                <div className="kill-chain-list">
                  {result.kill_chain.map((step) => {
                    const isBlocked = step.outcome === 'blocked';
                    const isCur = activeStep?.step === step.step;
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
                              <button className="link-btn" onClick={() => onFocusComponent(step.target_id)}>
                                {step.target_name}
                              </button>
                            </strong>
                            <span className="muted-text" style={{ marginLeft: 'auto' }}>
                              {Math.round(step.success_probability * 100)}%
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

              <div className="panel-card">
                <h3>
                  <Scale size={14} /> Potencjalne kary prawne i obowiązki zgłoszeniowe
                </h3>
                {result.legal_penalties.regimes.length === 0 ? (
                  <p className="muted-text">
                    Brak zadeklarowanych reżimów regulacyjnych (RODO, NIS2, DORA, PCI-DSS, KSC) na skompromitowanych komponentach. Ustaw pole „Reżim regulacyjny” lub „Klasyfikacja danych” w inspektorze komponentu.
                  </p>
                ) : (
                  <>
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>Reżim</th>
                          <th>Szac. kara</th>
                          <th>Pułap maks.</th>
                          <th>Podstawa</th>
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
                            <td>
                              <small>{r.basis}</small>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                    {result.legal_penalties.obligations.length > 0 && (
                      <div className="obligations-box">
                        <strong>Obowiązki prawne po incydencie:</strong>
                        <ul>
                          {result.legal_penalties.obligations.map((o) => (
                            <li key={o}>{o}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </>
                )}
              </div>
            </div>

            {/* Data Breaches Table */}
            {result.data_breaches.length > 0 && (
              <div className="panel-card">
                <h3>
                  <Database size={14} /> Szczegóły wycieku danych
                </h3>
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Komponent</th>
                      <th>Klasyfikacja</th>
                      <th>Wyciekłe rekordy</th>
                      <th>Koszt / rekord</th>
                      <th>Szyfrowanie at-rest</th>
                      <th>Szacowana strata</th>
                    </tr>
                  </thead>
                  <tbody>
                    {result.data_breaches.map((b) => (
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

            {/* Recommendations */}
            {result.recommendations.length > 0 && (
              <div className="panel-card">
                <h3>Priorytetowe działania naprawcze (redukcja strat)</h3>
                <p className="muted-text">Otwórz komponent w zakładce Architektura, wprowadź zmianę ręcznie i ponów symulację.</p>
                <div className="issues-list">
                  {result.recommendations.map((rec, i) => (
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
        )}
      </section>

      {result && (
        <CostLedgerModal
          open={ledgerModal.open}
          title={ledgerModal.title}
          subtitle={`${result.attack_profile_label} · przestój ${formatDurationHours(result.summary.effective_outage_hours)} · dwell ${formatDurationHours(result.summary.effective_detection_hours)} · ${result.summary.compromised_count} skompromitowanych węzłów`}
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
