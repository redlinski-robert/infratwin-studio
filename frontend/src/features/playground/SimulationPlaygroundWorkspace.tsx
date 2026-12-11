/**
 * InfraTwin Studio – Experimental Simulation Playground Workspace (DO NOT MERGE).
 *
 * Unifies:
 * - Experimental 3D WebGL2 layered viewport (reusing Layer3DViewport + GPU particles + heatmaps + sculpt brush)
 * - Synchronized 2D Graph View on the exact same InfraModel (zero domain duplication)
 * - Compact left dock: Retry Storm, Layers, Heatmap/Particles, Actors, Operators, Noise, Modifiers, Sculpt
 * - Right Component Inspector synchronized across 2D & 3D
 * - Deterministic Timeline Player (Play, Pause, Stop, Reset, Step Forward, Speed, Seed, Scrubbing)
 * - Prominent experimental banner: EXPERIMENTAL – SIMULATION PLAYGROUND – DO NOT MERGE
 */
import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  Box,
  Download,
  Flame,
  Hammer,
  Layers,
  Pause,
  Play,
  RotateCcw,
  Sliders,
  Sparkles,
  Square,
  StepForward,
  Upload,
  Users,
  Waves,
} from 'lucide-react';
import { api } from '../../api/client';
import { LazyErrorBoundary } from '../../components/LazyErrorBoundary';
import { computeDomainSignature, useWorkspaceStore } from '../../state/workspaceStore';
import type {
  ComponentTypeDef,
  InfraModel,
  Position,
  RelationshipTypeDef,
  ResolvedComponentVisibility,
  Selection,
} from '../../types/infratwin';
import type { ResolvedEdgeDisplay } from '../../utils/crossLayerEdges';
import { resolveComponentBuiltinLayers } from '../../utils/builtinLayers';
import type { ProjectedScene3D, Scene3DTelemetry, SculptBrushPreview3D } from '../layer3d/types3d';
import { buildPlaygroundHeatmap, DEFAULT_HEATMAP_CONFIG } from './heatmapAdapter';
import { buildParticleBuffer3D, DEFAULT_PARTICLE_CONFIG } from './particleSystem3d';
import {
  ActorProfilePanel,
  HeatmapControlPanel,
  ModifierStackPanel,
  NoiseConfigPanel,
  OperatorEditorPanel,
  SculptToolbar,
  SimulationChartsPanel,
} from './panels';
import {
  buildDefaultOperatorGraph,
  buildRetryStormDefaultModifiers,
  buildRetryStormModelLocal,
  createModifierHistory,
  DEFAULT_RETRY_STORM_PARAMS,
  PLAYGROUND_BANNER,
  previewSculptLocal,
  pushModifierHistory,
  redoModifierHistory,
  runPlaygroundSimulationLocal,
  runRetryStormLocal,
  undoModifierHistory,
  type ModifierHistoryState,
} from './playgroundEngine';
import type {
  ActorProfile,
  HeatmapConfig,
  ModifierStackItem,
  NoiseGeneratorSpec,
  OperatorGraph,
  ParticleVisualConfig,
  PlaygroundSimulationResult,
  RetryStormComparisonResult,
  RetryStormParams,
  SculptBrushParams,
  SculptPreviewResult,
  SculptToolKind,
} from './types';
import '../../styles/playground.css';

const LazyLayer3DViewport = lazy(() =>
  import('../layer3d/Layer3DViewport').then((m) => ({ default: m.Layer3DViewport }))
);

type DockTab = 'retry_storm' | 'heatmap' | 'actors' | 'operators' | 'noise' | 'modifiers' | 'sculpt' | 'layers';
type ScenarioKey = 'a' | 'b' | 'c' | 'custom';

export interface SimulationPlaygroundWorkspaceProps {
  activeModel: InfraModel;
  types: ComponentTypeDef[];
  rtypes: RelationshipTypeDef[];
  onSwitchToMainEditor?: () => void;
}

export function SimulationPlaygroundWorkspace({
  activeModel,
  types,
  rtypes,
  onSwitchToMainEditor,
}: SimulationPlaygroundWorkspaceProps) {
  const viewState = useWorkspaceStore((s) => s.view);
  const [useRetryStormModel, setUseRetryStormModel] = useState(true);
  const [viewDim, setViewDim] = useState<'3d' | '2d'>('3d');
  const [dockTab, setDockTab] = useState<DockTab>('retry_storm');
  const [chartsOpen, setChartsOpen] = useState(true);

  const [params, setParams] = useState<RetryStormParams>(DEFAULT_RETRY_STORM_PARAMS);
  const [activeScenarioKey, setActiveScenarioKey] = useState<ScenarioKey>('b');
  const [engineSource, setEngineSource] = useState<'backend_api' | 'local_deterministic'>('local_deterministic');
  const [running, setRunning] = useState(false);

  // Shared immutable base model (either Retry Storm reference model or active studio model!)
  const baseModel = useMemo<InfraModel>(
    () => (useRetryStormModel || activeModel.components.length === 0 ? buildRetryStormModelLocal(params) : activeModel),
    [useRetryStormModel, activeModel, params]
  );
  const baseDomainSig = useMemo(() => computeDomainSignature(baseModel), [baseModel]);

  // Procedural states: Actors, Operators, Noise, Sculpt, Non-Destructive Modifier Stack (Undo/Redo)
  const [actor, setActor] = useState<ActorProfile>(() => ({
    id: 'end_users_1000',
    name: 'End Users (1000)',
    role: 'end_user',
    granularity: 'cohort',
    population_size: DEFAULT_RETRY_STORM_PARAMS.population_size,
    base_request_rate_rps: DEFAULT_RETRY_STORM_PARAMS.base_rps,
    activity_distribution: 'poisson',
    allowed_actions: ['http_get', 'http_post'],
    target_component_ids: ['lb_1'],
    constraints: {},
    patience_sec: 15,
    retry_probability: DEFAULT_RETRY_STORM_PARAMS.retry_probability,
    wait_probability: DEFAULT_RETRY_STORM_PARAMS.wait_probability,
    abandon_probability: DEFAULT_RETRY_STORM_PARAMS.abandon_probability,
    interaction_mechanism: 'http_retry',
    retry_policy: {
      strategy: 'fixed_interval',
      base_delay_sec: DEFAULT_RETRY_STORM_PARAMS.fixed_retry_delay_sec,
      max_delay_sec: 16,
      jitter_ratio: 0,
      max_retries: DEFAULT_RETRY_STORM_PARAMS.fixed_max_retries,
      retry_multiplier: 2,
      timeout_sec: DEFAULT_RETRY_STORM_PARAMS.timeout_sec,
    },
    error_reaction: 'retry_policy',
    enabled: true,
  }));

  const [operatorGraph, setOperatorGraph] = useState<OperatorGraph>(buildDefaultOperatorGraph);
  const [noiseSpec, setNoiseSpec] = useState<NoiseGeneratorSpec>({
    kind: 'burst',
    mode: 'temporal',
    amplitude: 18,
    frequency: 0.18,
    seed: 42,
    bias: 0,
    scale: 1,
    persistence: 0.65,
    correlation: 0,
  });

  const [modHistory, setModHistory] = useState<ModifierHistoryState>(() =>
    createModifierHistory(buildRetryStormDefaultModifiers(DEFAULT_RETRY_STORM_PARAMS, true))
  );
  const modifiers = modHistory.present;

  // Sculpt state
  const [sculptActive, setSculptActive] = useState(false);
  const [sculptTool, setSculptTool] = useState<SculptToolKind>('degrade');
  const [sculptBrush, setSculptBrush] = useState<SculptBrushParams>({
    radius: 180,
    strength: 0.7,
    falloff: 'smooth',
    probability: 1,
    seed: 42,
    start_sec: 0,
    duration_sec: null,
    target_component_types: [],
    target_layers: [],
    target_state_dimensions: ['availability', 'performance'],
    selection_mode: 'graph_distance',
    max_hops: 1,
  });
  const [sculptPreview, setSculptPreview] = useState<SculptPreviewResult | null>(null);

  // Heatmap & Particles
  const [heatmapConfig, setHeatmapConfig] = useState<HeatmapConfig>(DEFAULT_HEATMAP_CONFIG);
  const [particleConfig, setParticleConfig] = useState<ParticleVisualConfig>(DEFAULT_PARTICLE_CONFIG);
  const [hiddenLayers, setHiddenLayers] = useState<Record<string, boolean>>({});

  // Simulation Results + Deterministic Timeline Playback
  const [comparison, setComparison] = useState<RetryStormComparisonResult>(() =>
    runRetryStormLocal(DEFAULT_RETRY_STORM_PARAMS)
  );
  const [customResult, setCustomResult] = useState<PlaygroundSimulationResult | null>(null);
  const [currentTick, setCurrentTick] = useState(40);
  const [playing, setPlaying] = useState(false);
  const [playbackSpeed, setPlaybackSpeed] = useState<number>(1);
  const [selection, setSelection] = useState<Selection>({ kind: 'node', id: 'app_1' });
  const [telemetry3d, setTelemetry3d] = useState<Scene3DTelemetry | null>(null);
  const [visualPhaseSec, setVisualPhaseSec] = useState(0);
  const [fpsEstimate, setFpsEstimate] = useState(60);

  const projectedSceneRef = useRef<ProjectedScene3D | null>(null);
  const layerElevationsRef = useRef<Float32Array | null>(null);
  const particlePoolRef = useRef<Float32Array>(new Float32Array(10_000 * 8));
  const [projectedSceneVersion, setProjectedSceneVersion] = useState(0);

  const activeResult: PlaygroundSimulationResult = useMemo(() => {
    if (activeScenarioKey === 'custom' && customResult) return customResult;
    if (activeScenarioKey === 'a') return comparison.scenario_a_normal;
    if (activeScenarioKey === 'c') return comparison.scenario_c_exp_backoff_jitter;
    return comparison.scenario_b_fixed_retry;
  }, [activeScenarioKey, customResult, comparison]);

  const maxTick = Math.max(0, activeResult.frames.length - 1);
  const clampedTick = Math.max(0, Math.min(maxTick, currentTick));
  const currentFrame = activeResult.frames[clampedTick] ?? null;

  // Execute Retry Storm (backend API primary, deterministic local fallback)
  const executeRetryStorm = useCallback(async (nextParams: RetryStormParams) => {
    setRunning(true);
    try {
      const apiRes = await api.playgroundRunRetryStorm(nextParams);
      setComparison(apiRes);
      setEngineSource('backend_api');
    } catch {
      setComparison(runRetryStormLocal(nextParams));
      setEngineSource('local_deterministic');
    } finally {
      setRunning(false);
    }
  }, []);

  // Execute Custom Scenario with current Modifier Stack & Actor Profile
  const executeCustomScenario = useCallback(
    async (nextMods: ModifierStackItem[] = modifiers, nextActor: ActorProfile = actor) => {
      setRunning(true);
      const req = {
        scenario_id: 'playground_custom',
        scenario_name: 'Custom Playground Scenario',
        model: baseModel,
        duration_sec: params.duration_sec,
        dt_sec: 1,
        seed: params.seed,
        actors: [nextActor],
        modifiers: nextMods,
        operators: [operatorGraph],
      };
      try {
        const apiRes = await api.playgroundSimulate(req);
        setCustomResult(apiRes);
        setActiveScenarioKey('custom');
        setEngineSource('backend_api');
      } catch {
        setCustomResult(runPlaygroundSimulationLocal(req));
        setActiveScenarioKey('custom');
        setEngineSource('local_deterministic');
      } finally {
        setRunning(false);
      }
    },
    [modifiers, actor, baseModel, params.duration_sec, params.seed, operatorGraph]
  );

  // Initial sync with backend API if running (non-blocking)
  useEffect(() => {
    void executeRetryStorm(DEFAULT_RETRY_STORM_PARAMS);
  }, [executeRetryStorm]);

  // Deterministic timeline playback timer (reads recorded frames[tick] — never mutates simulation state!)
  useEffect(() => {
    if (!playing) return;
    const ms = Math.max(80, Math.round(600 / playbackSpeed));
    const timer = window.setInterval(() => {
      setCurrentTick((t) => {
        if (t >= maxTick) {
          setPlaying(false);
          return maxTick;
        }
        return t + 1;
      });
    }, ms);
    return () => window.clearInterval(timer);
  }, [playing, playbackSpeed, maxTick]);

  // Smooth GPU particle animation clock (strictly presentation-only; independent of simulation!)
  useEffect(() => {
    if (!particleConfig.enabled || viewDim !== '3d' || viewState.overlayReducedMotion) return;
    let rafId = 0;
    let lastTs = performance.now();
    let frameAcc = 0;
    let secAcc = 0;
    const tickAnim = (now: number) => {
      const dt = Math.min(0.1, Math.max(0.001, (now - lastTs) / 1000));
      lastTs = now;
      frameAcc += 1;
      secAcc += dt;
      if (secAcc >= 0.5) {
        setFpsEstimate(Math.round(frameAcc / secAcc));
        frameAcc = 0;
        secAcc = 0;
      }
      setVisualPhaseSec((p) => (p + dt * (playing ? playbackSpeed : 0.45)) % 1000);
      rafId = requestAnimationFrame(tickAnim);
    };
    rafId = requestAnimationFrame(tickAnim);
    return () => cancelAnimationFrame(rafId);
  }, [particleConfig.enabled, viewDim, playing, playbackSpeed, viewState.overlayReducedMotion]);

  // Build shared Layer3D props from the EXACT SAME `baseModel`
  const typeMap = useMemo(() => {
    const m = new Map<string, ComponentTypeDef>();
    for (const t of types) m.set(`${t.key}@${t.version}`, t);
    const fallbacks: Array<[string, string, 'provider' | 'consumer' | 'logical']> = [
      ['load_balancer', 'Network', 'provider'],
      ['app_service', 'Application', 'consumer'],
      ['postgresql', 'Database', 'provider'],
    ];
    for (const [k, cat, role] of fallbacks) {
      if (!m.has(`${k}@1`)) {
        m.set(`${k}@1`, { key: k, version: 1, label: k, category: cat, resource_role: role, schema: { properties: {} } });
      }
    }
    return m;
  }, [types]);

  const primaryLayerByCompId = useMemo(() => {
    const map = new Map<string, string>();
    for (const c of baseModel.components) {
      const tdef = typeMap.get(`${c.type_key}@${c.type_version}`);
      const layers = resolveComponentBuiltinLayers(c.type_key, tdef?.category, c.properties);
      map.set(c.id, layers[0]?.layer_key ?? 'application');
    }
    return map;
  }, [baseModel.components, typeMap]);

  const visibilityByNode = useMemo(() => {
    const map = new Map<string, ResolvedComponentVisibility>();
    for (const c of baseModel.components) {
      const tdef = typeMap.get(`${c.type_key}@${c.type_version}`);
      const layers = resolveComponentBuiltinLayers(c.type_key, tdef?.category, c.properties);
      const primary = layers[0]?.layer_key ?? 'application';
      const isHidden = Boolean(hiddenLayers[primary]);
      const visMode: 'visible' | 'hidden' = isHidden ? 'hidden' : 'visible';
      map.set(c.id, {
        component_id: c.id,
        component_uid: c.component_uid ?? null,
        effective_visibility: visMode,
        node_opacity: isHidden ? 0 : 1,
        label_opacity: isHidden ? 0 : 1,
        temp_revealed: false,
        solo_readonly: false,
        winning_rule: 'playground_layer',
        reason_code: 'playground',
        reason_text: primary,
        member_layers: layers.map((l) => ({
          layer_ref: `builtin:${l.layer_key}`,
          layer_key: l.layer_key,
          layer_name: l.layer_key,
          layer_name_pl: l.layer_key,
          role: l.role,
          match_source: l.match_source,
          configured_mode: visMode,
          strict_exclude: false,
          lock_layout: false,
          lock_config: false,
          lock_edit: false,
        })),
        locks: {
          layout_locked: false,
          edit_locked: false,
          locked_layout_by_layers: [],
          locked_edit_by_layers: [],
          lock_note: '',
        },
      });
    }
    return map;
  }, [baseModel.components, typeMap, hiddenLayers]);

  const liveLayoutById = useMemo(() => {
    const map = new Map<string, Position>();
    for (const c of baseModel.components) map.set(c.id, c.layout);
    return map;
  }, [baseModel.components]);

  const deactivatedSet = useMemo(
    () => new Set(activeResult.delta.deactivated_relationship_ids),
    [activeResult.delta.deactivated_relationship_ids]
  );

  const resolvedEdges = useMemo<ResolvedEdgeDisplay[]>(
    () =>
      baseModel.relationships.map((r) => {
        const srcL = primaryLayerByCompId.get(r.source) ?? 'application';
        const tgtL = primaryLayerByCompId.get(r.target) ?? 'application';
        const isCut = deactivatedSet.has(r.id);
        return {
          edge: r,
          visible: true,
          isGhost: isCut,
          isCrossLayer: srcL !== tgtL,
          opacity: isCut ? 0.2 : 0.9,
          labelOpacity: isCut ? 0.3 : 0.9,
          dashed: isCut,
          sourcePrimaryLayer: srcL,
          targetPrimaryLayer: tgtL,
        };
      }),
    [baseModel.relationships, deactivatedSet, primaryLayerByCompId]
  );

  // Unified 2D & 3D Heatmap Output (exact parity!)
  const heatmapOutput = useMemo(
    () => buildPlaygroundHeatmap(baseModel, currentFrame, heatmapConfig, projectedSceneRef.current),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [baseModel, currentFrame, heatmapConfig, projectedSceneVersion]
  );

  // GPU Particle Buffer (presentation-only!)
  const particleBuffer = useMemo(
    () =>
      buildParticleBuffer3D(
        currentFrame?.edge_flows ?? [],
        projectedSceneRef.current,
        layerElevationsRef.current,
        visualPhaseSec,
        particleConfig,
        particlePoolRef.current
      ),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [currentFrame, visualPhaseSec, particleConfig, projectedSceneVersion]
  );

  // Sculpt Brush 3D Preview Halo
  const brushPreview3D = useMemo<SculptBrushPreview3D | null>(() => {
    if (!sculptPreview || !projectedSceneRef.current) return null;
    const anchorId = sculptPreview.affected_components[0]?.component_id ?? (selection?.kind === 'node' ? selection.id : null);
    const inst = anchorId
      ? projectedSceneRef.current.nodes.find((n) => n.componentId === anchorId)
      : projectedSceneRef.current.nodes[0];
    if (!inst) return null;
    return {
      anchorX: inst.x,
      anchorZ: inst.z,
      layerIndex: inst.layerIndex,
      radiusWorld: Math.max(1.8, sculptBrush.radius / 40),
      color: sculptTool === 'heal' ? '#10b981' : sculptTool === 'mask' ? '#38bdf8' : '#f43f5e',
      toolLabel: sculptPreview.tool,
      affectedComponentIds: new Set(sculptPreview.affected_components.map((t) => t.component_id)),
      maskedComponentIds: new Set(sculptPreview.excluded_masked_ids),
    };
  }, [sculptPreview, selection, sculptBrush.radius, sculptTool, projectedSceneVersion]);

  const handleSculptPreview = useCallback(
    (anchorId: string | null) => {
      const existingMasked = activeResult.delta.masked_component_ids;
      const prev = previewSculptLocal(baseModel, {
        tool: sculptTool,
        anchor_component_id: anchorId,
        explicit_component_ids: anchorId ? [anchorId] : [],
        explicit_relationship_ids: [],
        brush: sculptBrush,
        existing_masked_ids: existingMasked,
        noise_spec: sculptTool === 'noise' ? noiseSpec : null,
      });
      setSculptPreview(prev);
    },
    [baseModel, sculptTool, sculptBrush, activeResult.delta.masked_component_ids, noiseSpec]
  );

  const commitSculptPreview = () => {
    if (!sculptPreview?.modifier_preview) return;
    const nextMod: ModifierStackItem = {
      ...sculptPreview.modifier_preview,
      order: (modifiers[modifiers.length - 1]?.order ?? 0) + 10,
    };
    const nextList = [...modifiers, nextMod];
    setModHistory((h) => pushModifierHistory(h, nextList));
    setSculptPreview(null);
    void executeCustomScenario(nextList, actor);
  };

  const applyModifierChange = (nextList: ModifierStackItem[]) => {
    setModHistory((h) => pushModifierHistory(h, nextList));
    void executeCustomScenario(nextList, actor);
  };

  // Scenario Export / Import (P1)
  const exportScenarioJson = () => {
    const payload = JSON.stringify({ params, actor, modifiers, operatorGraph, noiseSpec }, null, 2);
    const blob = new Blob([payload], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `infratwin-playground-${activeScenarioKey}-seed-${params.seed}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const importFileRef = useRef<HTMLInputElement>(null);
  const handleImportScenario = (file: File | undefined) => {
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      try {
        const parsed = JSON.parse(String(reader.result));
        if (parsed.params) setParams(parsed.params);
        if (parsed.actor) setActor(parsed.actor);
        if (Array.isArray(parsed.modifiers)) {
          setModHistory((h) => pushModifierHistory(h, parsed.modifiers));
          void executeCustomScenario(parsed.modifiers, parsed.actor ?? actor);
        }
        if (parsed.operatorGraph) setOperatorGraph(parsed.operatorGraph);
      } catch {
        // Ignore malformed scenario file safely
      }
    };
    reader.readAsText(file);
  };

  const selectedCompId = selection?.kind === 'node' ? selection.id : null;
  const selectedComp = baseModel.components.find((c) => c.id === selectedCompId) ?? null;
  const selectedSnap = selectedCompId && currentFrame ? currentFrame.components[selectedCompId] ?? null : null;

  const availableLayers = useMemo(() => {
    const counts = new Map<string, number>();
    for (const layerKey of primaryLayerByCompId.values()) {
      counts.set(layerKey, (counts.get(layerKey) ?? 0) + 1);
    }
    return Array.from(counts.entries());
  }, [primaryLayerByCompId]);

  return (
    <div className="pg-workspace" data-testid="simulation-playground-workspace">
      {/* Mandatory visible experiment warning banner */}
      <div className="pg-experimental-banner" role="status" data-testid="playground-experimental-banner">
        <span className="pg-banner-text">{PLAYGROUND_BANNER}</span>
        <div className="pg-banner-actions">
          <span className="pg-pill">Engine: {engineSource === 'backend_api' ? 'Backend SimEngine' : 'Deterministic Local'}</span>
          <span className="pg-pill">FPS: {fpsEstimate}</span>
          <span className="pg-pill" data-testid="pg-particle-count">Particles: {particleBuffer.count}</span>
          <div className="pg-seg-row">
            <button
              type="button"
              className={`btn-xs${viewDim === '3d' ? ' btn-primary' : ''}`}
              data-testid="pg-view-3d-btn"
              onClick={() => setViewDim('3d')}
            >
              <Box size={11} /> 3D View
            </button>
            <button
              type="button"
              className={`btn-xs${viewDim === '2d' ? ' btn-primary' : ''}`}
              data-testid="pg-view-2d-btn"
              onClick={() => setViewDim('2d')}
            >
              2D View
            </button>
            {onSwitchToMainEditor && (
              <button type="button" className="btn-xs" onClick={onSwitchToMainEditor}>
                Edytor główny 2D
              </button>
            )}
          </div>
          <button type="button" className="btn-xs" onClick={exportScenarioJson} title="Eksportuj scenariusz JSON">
            <Download size={11} />
          </button>
          <button type="button" className="btn-xs" onClick={() => importFileRef.current?.click()} title="Importuj scenariusz JSON">
            <Upload size={11} />
          </button>
          <input
            ref={importFileRef}
            type="file"
            accept=".json"
            hidden
            onChange={(e) => handleImportScenario(e.target.files?.[0])}
          />
        </div>
      </div>

      {/* Main 3-column workspace: Left Dock | Center 3D/2D Viewport | Right Component Inspector */}
      <div className="pg-main-grid">
        <aside className="pg-left-dock" aria-label="Narzędzia Simulation Playground">
          <div className="pg-dock-tabs">
            {(
              [
                ['retry_storm', 'Retry Storm', Activity],
                ['heatmap', 'Heatmap', Flame],
                ['sculpt', 'Sculpt', Hammer],
                ['modifiers', 'Modifiers', Layers],
                ['actors', 'Actors', Users],
                ['operators', 'Operators', Sliders],
                ['noise', 'Noise', Waves],
                ['layers', 'Layers', Sparkles],
              ] as const
            ).map(([key, label, Icon]) => (
              <button
                key={key}
                type="button"
                data-testid={`pg-dock-tab-${key}`}
                className={`pg-dock-tab${dockTab === key ? ' is-active' : ''}`}
                onClick={() => setDockTab(key)}
              >
                <Icon size={12} />
                <span>{label}</span>
              </button>
            ))}
          </div>

          <div className="pg-dock-body">
            {dockTab === 'retry_storm' && (
              <div className="pg-panel" data-testid="pg-retry-storm-panel">
                <div className="pg-panel-header">
                  <strong>Eksperyment: Retry Storm</strong>
                  <button
                    type="button"
                    className="btn-xs btn-primary"
                    disabled={running}
                    data-testid="pg-run-retry-storm-btn"
                    onClick={() => void executeRetryStorm(params)}
                  >
                    {running ? 'Liczenie…' : 'Uruchom A/B/C'}
                  </button>
                </div>

                <label className="pg-check">
                  <input
                    type="checkbox"
                    checked={useRetryStormModel}
                    onChange={(e) => setUseRetryStormModel(e.target.checked)}
                  />
                  <span>Użyj referencyjnej topologii (1 LB, 2 App, 1 DB)</span>
                </label>

                <div className="pg-scenario-cards">
                  {(
                    [
                      ['a', 'A. Normal Operation', comparison.scenario_a_normal],
                      ['b', 'B. Failure + Fixed Retry', comparison.scenario_b_fixed_retry],
                      ['c', 'C. Exp Backoff + Jitter', comparison.scenario_c_exp_backoff_jitter],
                    ] as const
                  ).map(([k, title, res]) => (
                    <button
                      key={k}
                      type="button"
                      data-testid={`pg-scenario-${k}`}
                      className={`pg-scenario-card${activeScenarioKey === k ? ' is-active' : ''}`}
                      onClick={() => setActiveScenarioKey(k)}
                    >
                      <strong>{title}</strong>
                      <small>
                        Retry: {res.summary.total_retry_requests} · Błędy: {res.summary.total_failed_attempts} · p95: {res.summary.p95_latency_ms} ms
                      </small>
                    </button>
                  ))}
                  {customResult && (
                    <button
                      type="button"
                      className={`pg-scenario-card${activeScenarioKey === 'custom' ? ' is-active' : ''}`}
                      onClick={() => setActiveScenarioKey('custom')}
                    >
                      <strong>Custom (Modifier Stack)</strong>
                      <small>
                        Retry: {customResult.summary.total_retry_requests} · Błędy: {customResult.summary.total_failed_attempts}
                      </small>
                    </button>
                  )}
                </div>

                <div className="pg-form-grid">
                  <label>
                    <span>Populacja</span>
                    <input
                      type="number"
                      min={10}
                      max={100000}
                      value={params.population_size}
                      onChange={(e) => setParams({ ...params, population_size: Math.max(10, Number(e.target.value) || 1000) })}
                    />
                  </label>
                  <label>
                    <span>Ruch bazowy (RPS)</span>
                    <input
                      type="number"
                      min={1}
                      value={params.base_rps}
                      onChange={(e) => setParams({ ...params, base_rps: Math.max(1, Number(e.target.value) || 100) })}
                    />
                  </label>
                  <label>
                    <span>Max RPS / App</span>
                    <input
                      type="number"
                      min={1}
                      value={params.app_capacity_rps}
                      onChange={(e) => setParams({ ...params, app_capacity_rps: Math.max(1, Number(e.target.value) || 75) })}
                    />
                  </label>
                  <label>
                    <span>Seed</span>
                    <input
                      type="number"
                      min={0}
                      value={params.seed}
                      onChange={(e) => setParams({ ...params, seed: Math.max(0, Number(e.target.value) || 42) })}
                    />
                  </label>
                </div>

                <details className="pg-collapsible">
                  <summary>Parametry awarii i kolejek (Zaawansowane)</summary>
                  <div className="pg-form-grid">
                    <label>
                      <span>T zaburzenia (s)</span>
                      <input type="number" value={params.disturbance_start_sec} onChange={(e) => setParams({ ...params, disturbance_start_sec: Number(e.target.value) || 15 })} />
                    </label>
                    <label>
                      <span>T awarii (s)</span>
                      <input type="number" value={params.failure_start_sec} onChange={(e) => setParams({ ...params, failure_start_sec: Number(e.target.value) || 30 })} />
                    </label>
                    <label>
                      <span>T recovery (s)</span>
                      <input type="number" value={params.recovery_sec} onChange={(e) => setParams({ ...params, recovery_sec: Number(e.target.value) || 75 })} />
                    </label>
                    <label>
                      <span>Limit kolejki</span>
                      <input type="number" value={params.queue_limit} onChange={(e) => setParams({ ...params, queue_limit: Math.max(5, Number(e.target.value) || 150) })} />
                    </label>
                  </div>
                </details>
              </div>
            )}

            {dockTab === 'heatmap' && (
              <HeatmapControlPanel
                config={heatmapConfig}
                output={heatmapOutput}
                particleConfig={particleConfig}
                onChangeHeatmap={setHeatmapConfig}
                onChangeParticles={setParticleConfig}
              />
            )}

            {dockTab === 'actors' && (
              <ActorProfilePanel
                actor={actor}
                onChange={(next) => {
                  setActor(next);
                  void executeCustomScenario(modifiers, next);
                }}
              />
            )}

            {dockTab === 'operators' && (
              <OperatorEditorPanel
                graph={operatorGraph}
                simTimeSec={currentFrame?.time_sec ?? 0}
                seed={params.seed}
                componentMetrics={currentFrame?.components ?? {}}
                onChange={setOperatorGraph}
              />
            )}

            {dockTab === 'noise' && (
              <NoiseConfigPanel
                spec={noiseSpec}
                onChange={setNoiseSpec}
                onAddModifier={(spec) => {
                  const nextMod: ModifierStackItem = {
                    id: `mod_noise_${Date.now().toString(36).slice(-4)}`,
                    order: (modifiers[modifiers.length - 1]?.order ?? 0) + 10,
                    enabled: true,
                    name: `Noise: ${spec.kind} (amp=${spec.amplitude})`,
                    modifier_type: 'noise_injection',
                    params: { noise: spec },
                    scope: { component_ids: [], relationship_ids: [], layers: [], component_types: [], selection_mode: 'explicit_selection' },
                    time_window: { start_sec: currentFrame?.time_sec ?? 0, end_sec: params.duration_sec },
                    priority: 120,
                    conflict_policy: 'priority_wins',
                  };
                  applyModifierChange([...modifiers, nextMod]);
                }}
              />
            )}

            {dockTab === 'modifiers' && (
              <ModifierStackPanel
                modifiers={modifiers}
                canUndo={modHistory.past.length > 0}
                canRedo={modHistory.future.length > 0}
                baseSignature={baseDomainSig}
                chronologicalEvents={activeResult.delta.chronological_event_order}
                onToggleEnable={(id) =>
                  applyModifierChange(modifiers.map((m) => (m.id === id ? { ...m, enabled: !m.enabled } : m)))
                }
                onMove={(id, dir) => {
                  const idx = modifiers.findIndex((m) => m.id === id);
                  if (idx < 0 || idx + dir < 0 || idx + dir >= modifiers.length) return;
                  const copy = modifiers.slice();
                  const [moved] = copy.splice(idx, 1);
                  copy.splice(idx + dir, 0, moved);
                  applyModifierChange(copy.map((m, i) => ({ ...m, order: (i + 1) * 10 })));
                }}
                onDelete={(id) => applyModifierChange(modifiers.filter((m) => m.id !== id))}
                onUndo={() => {
                  const prev = undoModifierHistory(modHistory);
                  setModHistory(prev);
                  void executeCustomScenario(prev.present, actor);
                }}
                onRedo={() => {
                  const next = redoModifierHistory(modHistory);
                  setModHistory(next);
                  void executeCustomScenario(next.present, actor);
                }}
                onReset={() => {
                  const baseMods = buildRetryStormDefaultModifiers(params, true);
                  setModHistory(createModifierHistory(baseMods));
                  void executeCustomScenario(baseMods, actor);
                }}
              />
            )}

            {dockTab === 'sculpt' && (
              <SculptToolbar
                activeTool={sculptTool}
                brush={sculptBrush}
                sculptActive={sculptActive}
                preview={sculptPreview}
                selectedComponentId={selectedCompId}
                model={baseModel}
                onToggleActive={setSculptActive}
                onSelectTool={setSculptTool}
                onChangeBrush={setSculptBrush}
                onTriggerPreview={handleSculptPreview}
                onCommitPreview={commitSculptPreview}
                onCancelPreview={() => setSculptPreview(null)}
              />
            )}

            {dockTab === 'layers' && (
              <div className="pg-panel" data-testid="pg-layers-panel">
                <div className="pg-panel-header">
                  <strong>Warstwy modelu (2D & 3D)</strong>
                </div>
                {availableLayers.map(([layerKey, count]) => (
                  <label key={layerKey} className="pg-layer-row">
                    <input
                      type="checkbox"
                      checked={!hiddenLayers[layerKey]}
                      onChange={(e) => setHiddenLayers({ ...hiddenLayers, [layerKey]: !e.target.checked })}
                    />
                    <span>{layerKey}</span>
                    <span className="pg-pill">{count}</span>
                  </label>
                ))}
              </div>
            )}
          </div>
        </aside>

        {/* Center Viewport: 3D WebGL2 OR Synchronized 2D Topology View over the EXACT SAME InfraModel */}
        <section className="pg-viewport-column">
          <div className="pg-canvas-stage">
            {viewDim === '3d' ? (
              <LazyErrorBoundary resetKey={`pg3d-${baseDomainSig}`}>
                <Suspense fallback={<div className="tab-loading-fallback">Ładowanie widoku 3D…</div>}>
                  <LazyLayer3DViewport
                    contextKey={`playground:${baseDomainSig.slice(0, 12)}`}
                    components={baseModel.components}
                    allComponents={baseModel.components}
                    relationships={baseModel.relationships}
                    resolvedEdges={resolvedEdges}
                    typeMap={typeMap}
                    rtypes={rtypes}
                    visibilityByNode={visibilityByNode}
                    liveLayoutById={liveLayoutById}
                    selection={selection}
                    onSelect={(sel: Selection) => {
                      setSelection(sel);
                      if (sculptActive && sel?.kind === 'node') handleSculptPreview(sel.id);
                    }}
                    activeOverlayEval={heatmapOutput.overlayEval}
                    graphDetail="standard"
                    playgroundParticles={particleBuffer}
                    playgroundSpatialHeat={heatmapOutput.spatialSamples}
                    playgroundBrushPreview={brushPreview3D}
                    playgroundNoDataNodeIds={heatmapOutput.noDataNodeIds}
                    onTelemetry={setTelemetry3d}
                    onSceneProjected={(scene: ProjectedScene3D, elev: Float32Array) => {
                      projectedSceneRef.current = scene;
                      layerElevationsRef.current = elev;
                      setProjectedSceneVersion((v) => v + 1);
                    }}
                    onSculptClick={(cid: string | null) => {
                      if (sculptActive && cid) handleSculptPreview(cid);
                    }}
                  />
                </Suspense>
              </LazyErrorBoundary>
            ) : (
              <div className="pg-2d-viewport" data-testid="pg-2d-viewport" aria-label="Widok 2D zsynchronizowany z 3D">
                <svg className="pg-2d-svg" viewBox="0 0 820 380">
                  {baseModel.relationships.map((rel) => {
                    const src = baseModel.components.find((c) => c.id === rel.source);
                    const tgt = baseModel.components.find((c) => c.id === rel.target);
                    if (!src || !tgt) return null;
                    const edgeEval = heatmapOutput.overlayEval?.edges.get(rel.id);
                    const isCut = deactivatedSet.has(rel.id);
                    return (
                      <g key={rel.id}>
                        <line
                          x1={src.layout.x + 65}
                          y1={src.layout.y + 26}
                          x2={tgt.layout.x + 65}
                          y2={tgt.layout.y + 26}
                          className={`pg-2d-edge${isCut ? ' is-cut' : ''}`}
                          style={edgeEval ? { stroke: edgeEval.stroke, strokeWidth: edgeEval.strokeWidth } : undefined}
                        />
                        {edgeEval?.label && (
                          <text
                            x={(src.layout.x + tgt.layout.x) * 0.5 + 65}
                            y={(src.layout.y + tgt.layout.y) * 0.5 + 18}
                            className="pg-2d-edge-label"
                          >
                            {edgeEval.label}
                          </text>
                        )}
                      </g>
                    );
                  })}
                  {baseModel.components.map((comp) => {
                    const vis = visibilityByNode.get(comp.id);
                    if (vis?.effective_visibility === 'hidden') return null;
                    const nodeEval = heatmapOutput.overlayEval?.nodes.get(comp.id);
                    const snap = currentFrame?.components[comp.id];
                    const isSel = selectedCompId === comp.id;
                    return (
                      <g
                        key={comp.id}
                        transform={`translate(${comp.layout.x}, ${comp.layout.y})`}
                        className={`pg-2d-node${isSel ? ' is-selected' : ''}`}
                        data-testid={`pg-2d-node-${comp.id}`}
                        onClick={() => {
                          setSelection({ kind: 'node', id: comp.id });
                          if (sculptActive) handleSculptPreview(comp.id);
                        }}
                      >
                        <rect
                          width={136}
                          height={54}
                          rx={8}
                          className="pg-2d-node-box"
                          style={nodeEval ? { stroke: nodeEval.borderColor } : undefined}
                        />
                        <text x={10} y={20} className="pg-2d-node-title">{comp.name}</text>
                        <text x={10} y={38} className="pg-2d-node-sub">
                          {nodeEval ? nodeEval.badgeText : snap?.availability ?? 'operational'}
                        </text>
                      </g>
                    );
                  })}
                </svg>
              </div>
            )}

            {/* Compact Live Telemetry HUD Strip */}
            {currentFrame && (
              <div className="pg-hud-kpi-strip" data-testid="pg-live-kpi-strip">
                <span>T = <strong>{currentFrame.time_sec}s</strong></span>
                <span>Orig: <strong>{currentFrame.original_requests}</strong></span>
                <span>Retry: <strong>{currentFrame.retry_requests}</strong></span>
                <span>Queue: <strong>{currentFrame.queue_length}</strong></span>
                <span>Err: <strong>{currentFrame.error_rate_pct}%</strong></span>
                <span>p95: <strong>{currentFrame.p95_latency_ms} ms</strong></span>
                {telemetry3d && <span>DC: <strong>{telemetry3d.drawCalls}</strong></span>}
              </div>
            )}
          </div>

          {/* Deterministic Timeline Scrubbing Bar */}
          <div className="pg-timeline-bar" data-testid="pg-timeline-bar">
            <div className="pg-btn-group">
              <button
                type="button"
                className={`btn-xs${playing ? ' btn-primary' : ''}`}
                data-testid="pg-play-pause-btn"
                onClick={() => {
                  if (clampedTick >= maxTick) setCurrentTick(0);
                  setPlaying((p) => !p);
                }}
              >
                {playing ? <Pause size={12} /> : <Play size={12} />}
                <span>{playing ? 'Pause' : 'Play'}</span>
              </button>
              <button
                type="button"
                className="btn-xs"
                data-testid="pg-stop-btn"
                onClick={() => {
                  setPlaying(false);
                  setCurrentTick(0);
                }}
                title="Stop"
              >
                <Square size={11} />
              </button>
              <button
                type="button"
                className="btn-xs"
                data-testid="pg-step-btn"
                disabled={clampedTick >= maxTick}
                onClick={() => {
                  setPlaying(false);
                  setCurrentTick((t) => Math.min(maxTick, t + 1));
                }}
                title="Step Forward (+1s)"
              >
                <StepForward size={12} />
              </button>
              <button
                type="button"
                className="btn-xs"
                data-testid="pg-reset-btn"
                onClick={() => {
                  setPlaying(false);
                  setCurrentTick(0);
                  setParams(DEFAULT_RETRY_STORM_PARAMS);
                  const defMods = buildRetryStormDefaultModifiers(DEFAULT_RETRY_STORM_PARAMS, true);
                  setModHistory(createModifierHistory(defMods));
                  void executeRetryStorm(DEFAULT_RETRY_STORM_PARAMS);
                }}
                title="Resetuj symulację"
              >
                <RotateCcw size={12} />
              </button>
            </div>

            <input
              type="range"
              className="pg-timeline-slider"
              data-testid="pg-timeline-scrubber"
              min={0}
              max={maxTick}
              value={clampedTick}
              aria-label="Oś czasu symulacji (deterministyczny odczyt klatek)"
              onChange={(e) => {
                setPlaying(false);
                setCurrentTick(Number(e.target.value));
              }}
            />

            <div className="pg-timeline-meta">
              <span>{currentFrame?.time_sec ?? 0}s / {activeResult.duration_sec}s</span>
              <select
                aria-label="Prędkość odtwarzania"
                value={playbackSpeed}
                onChange={(e) => setPlaybackSpeed(Number(e.target.value))}
              >
                {[0.25, 0.5, 1, 2, 4].map((sp) => (
                  <option key={sp} value={sp}>{sp}x</option>
                ))}
              </select>
              <button type="button" className="btn-xs" onClick={() => setChartsOpen((v) => !v)}>
                {chartsOpen ? 'Ukryj wykresy' : 'Pokaż wykresy'}
              </button>
            </div>
          </div>

          {chartsOpen && (
            <SimulationChartsPanel
              activeResult={activeResult}
              comparison={comparison}
              currentTick={clampedTick}
            />
          )}
        </section>

        {/* Right Component Inspector synchronized across 2D and 3D */}
        <aside className="pg-right-inspector" data-testid="pg-component-inspector">
          <div className="pg-panel-header">
            <strong>Inspektor komponentu</strong>
          </div>
          {!selectedComp ? (
            <div className="pg-hint">Kliknij komponent w widoku 3D lub 2D, aby podejrzeć jego stan i metryki w czasie T.</div>
          ) : (
            <div className="pg-inspector-body">
              <div className="pg-inspector-title">
                <strong>{selectedComp.name}</strong>
                <span className="pg-pill">{selectedComp.type_key}</span>
              </div>
              {selectedSnap ? (
                <dl className="pg-kv-list">
                  <div><dt>Dostępność</dt><dd>{selectedSnap.availability}</dd></div>
                  <div><dt>Przepustowość max</dt><dd>{selectedSnap.capacity_rps} rps</dd></div>
                  <div><dt>Ruch przychodzący</dt><dd>{selectedSnap.incoming_rps} rps</dd></div>
                  <div><dt>Ukończone / Błędy</dt><dd>{selectedSnap.completed_rps} / {selectedSnap.failed_rps} rps</dd></div>
                  <div><dt>Kolejka</dt><dd>{selectedSnap.queue_length}</dd></div>
                  <div><dt>Latency / p95</dt><dd>{selectedSnap.latency_ms} / {selectedSnap.p95_latency_ms} ms</dd></div>
                  <div><dt>Error Rate</dt><dd>{selectedSnap.error_rate_pct}%</dd></div>
                  <div>
                    <dt>CPU / Mem / Net</dt>
                    <dd>
                      {selectedSnap.metrics.cpu_utilization?.presence === 'not_applicable'
                        ? 'NO DATA'
                        : `${selectedSnap.cpu_utilization_pct}% / ${selectedSnap.memory_utilization_pct}% / ${selectedSnap.network_utilization_pct}%`}
                    </dd>
                  </div>
                  <div><dt>SPOF / Blast Radius</dt><dd>{selectedSnap.metrics.spof?.value ?? 0} / {selectedSnap.metrics.blast_radius?.value ?? 0}%</dd></div>
                </dl>
              ) : (
                <div className="pg-hint">Brak telemetrii dla bieżącej klatki.</div>
              )}

              <div className="pg-sub-section">
                <span className="pg-hint">Szybkie modyfikatory niedestrukcyjne:</span>
                <div className="pg-form-row">
                  <button
                    type="button"
                    className="btn-xs"
                    onClick={() => {
                      setSculptTool('failure_brush');
                      handleSculptPreview(selectedComp.id);
                      setDockTab('sculpt');
                    }}
                  >
                    Podgląd awarii
                  </button>
                  <button
                    type="button"
                    className="btn-xs"
                    onClick={() => {
                      setSculptTool('mask');
                      handleSculptPreview(selectedComp.id);
                      setDockTab('sculpt');
                    }}
                  >
                    Maskuj
                  </button>
                </div>
              </div>
            </div>
          )}
        </aside>
      </div>
    </div>
  );
}
