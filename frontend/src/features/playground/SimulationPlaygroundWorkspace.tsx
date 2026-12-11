/**
 * InfraTwin Studio – Simulation Playground V2: Procedural Behavior & Interactive Simulation
 * (EXPERIMENTAL – DO NOT MERGE)
 *
 * Modular Studio Workspace Architecture (Section 3):
 * - Top Banner: EXPERIMENTAL – SIMULATION PLAYGROUND V2 – DO NOT MERGE + Preset Switcher (Exp A / Exp B / Studio Model)
 * - Top Workspace Mode Switcher:
 *     Simulation | Actor Behavior | Blueprint Editor | Function Editor | Curve Editor | Noise Library | Timeline | History | Results & Metrics
 * - Default Simulation Layout (all docks resizable, collapsible, persisted via workspaceDocks):
 *     * Left Dock:   Sculpt Mode V2 & Selection (5 categories, explicit property/unit/op/magnitude)
 *     * Center:      Synchronized 3D WebGL2 / 2D Infrastructure Viewport + Live Sculpt Hover Tooltip
 *     * Right Dock:  Context Inspector (Live Brush Delta Preview, Selected Component, Heatmap V2 & Highlighting, Particles V2)
 *     * Bottom Dock: Multi-Track Timeline Editor (clips, point markers, keyframes, loop, checkpoints)
 * - Strictly separates History (user edit undo/redo), Timeline (what happens when), and Local Modifier Stack.
 * - Executes via `/api/v1/playground/v2/simulate` (existing Simulation Engine core) with deterministic local fallback.
 */
import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Box,
  ChevronLeft,
  ChevronRight,
  Cpu,
  FunctionSquare,
  GitBranch,
  History,
  Maximize2,
  Minimize2,
  Play,
  Redo2,
  Sliders,
  Spline,
  Undo2,
  Users,
  Waves,
} from 'lucide-react';
import { api } from '../../api/client';
import { LazyErrorBoundary } from '../../components/LazyErrorBoundary';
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
import { clampDockSize, dockLimits } from '../../utils/workspaceDocks';
import type { ProjectedScene3D, Scene3DTelemetry, SculptBrushPreview3D } from '../layer3d/types3d';
import { ActorBehaviorEditorV2 } from './ActorBehaviorEditorV2';
import { BlueprintEditorV2 } from './BlueprintEditorV2';
import { buildHeatmapV2Output, DEFAULT_HEATMAP_V2_CONFIG } from './heatmapV2Adapter';
import { buildParticleBufferV2, DEFAULT_PARTICLE_V2_CONFIG } from './particleSystemV2';
import {
  buildDefaultScenarioV2Local,
  createScenarioHistory,
  DEFAULT_SCULPT_V2_BRUSH,
  PLAYGROUND_V2_BANNER,
  previewSculptV2Local,
  pushScenarioHistory,
  runPlaygroundV2FallbackLocal,
} from './playgroundV2Local';
import { runRetryStormLocal, DEFAULT_RETRY_STORM_PARAMS } from './playgroundEngine';
import { CurveEditorV2, CustomFunctionEditorV2, NoiseLibraryEditorV2 } from './ProceduralEditorsV2';
import {
  ContextInspectorV2,
  HistoryPanelV2,
  ResultsMetricsV2,
  SculptDockV2,
} from './SculptAndInspectorsV2';
import { TimelineEditorV2 } from './TimelineEditorV2';
import type { RetryStormComparisonResult } from './types';
import type {
  ActorPopulationV2,
  BlueprintGraphSpec,
  CurveSpec,
  CustomExpressionSpec,
  HeatmapV2Config,
  NamedNoiseSource,
  ParticleV2Config,
  PlaygroundScenarioV2,
  PlaygroundV2EditorTab,
  PlaygroundV2LayoutPrefs,
  PlaygroundV2Result,
  ScenarioHistoryStack,
  SculptV2BrushConfig,
  TimelineSpec,
} from './typesV2';
import '../../styles/playground.css';

const LazyLayer3DViewport = lazy(() =>
  import('../layer3d/Layer3DViewport').then((m) => ({ default: m.Layer3DViewport }))
);

const LAYOUT_STORAGE_KEY = 'infratwin_pg_v2_layout_prefs';

const DEFAULT_LAYOUT: PlaygroundV2LayoutPrefs = {
  leftWidth: 265,
  rightWidth: 300,
  bottomHeight: 205,
  leftCollapsed: false,
  rightCollapsed: false,
  bottomCollapsed: false,
  maximizedEditor: false,
};

function loadLayoutPrefs(): PlaygroundV2LayoutPrefs {
  try {
    const raw = localStorage.getItem(LAYOUT_STORAGE_KEY);
    if (!raw) return DEFAULT_LAYOUT;
    return { ...DEFAULT_LAYOUT, ...JSON.parse(raw) };
  } catch {
    return DEFAULT_LAYOUT;
  }
}

export interface SimulationPlaygroundWorkspaceProps {
  activeModel: InfraModel;
  types: ComponentTypeDef[];
  rtypes: RelationshipTypeDef[];
  onSwitchToMainEditor?: () => void;
}

const EDITOR_TABS: { id: PlaygroundV2EditorTab; label: string; Icon: typeof Box }[] = [
  { id: 'simulation', label: 'Simulation', Icon: Box },
  { id: 'actors', label: 'Actor Behavior', Icon: Users },
  { id: 'blueprint', label: 'Blueprint Editor', Icon: GitBranch },
  { id: 'functions', label: 'Function Editor', Icon: FunctionSquare },
  { id: 'curves', label: 'Curve Editor', Icon: Spline },
  { id: 'noise', label: 'Noise Library', Icon: Waves },
  { id: 'timeline', label: 'Timeline', Icon: Sliders },
  { id: 'history', label: 'History', Icon: History },
  { id: 'results', label: 'Results & Metrics', Icon: Activity },
];

export function SimulationPlaygroundWorkspace({
  activeModel,
  types,
  rtypes,
  onSwitchToMainEditor,
}: SimulationPlaygroundWorkspaceProps) {
  const [activeTab, setActiveTab] = useState<PlaygroundV2EditorTab>('simulation');
  const [viewDim, setViewDim] = useState<'3d' | '2d'>('3d');
  const [presetMode, setPresetMode] = useState<'exp_a' | 'exp_b' | 'studio'>('exp_a');
  const [layout, setLayout] = useState<PlaygroundV2LayoutPrefs>(loadLayoutPrefs);

  // Authoring Scenario + Dedicated Chronological Edit History (Section 16)
  const [history, setHistory] = useState<ScenarioHistoryStack>(() =>
    createScenarioHistory(buildDefaultScenarioV2Local('exp_a'), 'Loaded Experiment A: Adaptive Actor Behavior')
  );
  const scenario = history.entries[history.cursor].snapshot;
  const [activeBlueprintId, setActiveBlueprintId] = useState<string>(scenario.blueprints[0]?.id ?? '');

  // Simulation runtime output & stale indicator (Section 22!)
  const [result, setResult] = useState<PlaygroundV2Result>(() => runPlaygroundV2FallbackLocal(scenario));
  const [resultsStale, setResultsStale] = useState(false);
  const [running, setRunning] = useState(false);
  const [engineSource, setEngineSource] = useState<'backend_api' | 'local_fallback'>('local_fallback');
  const [retryStormV1, setRetryStormV1] = useState<RetryStormComparisonResult | null>(null);

  // Transport & deterministic scrubbing
  const [currentTick, setCurrentTick] = useState(35); // Start at T=35s so user immediately sees outage & adaptive actor dynamics!
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState(1);
  const [animTimeSec, setAnimTimeSec] = useState(0);

  // Selection, Sculpt V2 stroke & live cursor tooltip (Section 14)
  const [selectedComponentId, setSelectedComponentId] = useState<string | null>('app_2');
  const [sculptActive, setSculptActive] = useState(false);
  const [sculptBrush, setSculptBrush] = useState<SculptV2BrushConfig>(DEFAULT_SCULPT_V2_BRUSH);
  const [hoveredCompId, setHoveredCompId] = useState<string | null>(null);
  const [cursorPos, setCursorPos] = useState<{ x: number; y: number } | null>(null);
  const [strokeComponentIds, setStrokeComponentIds] = useState<string[]>([]);
  const [maskedIds, setMaskedIds] = useState<string[]>([]);

  // Heatmap V2 & Particles V2 (Sections 18 & 19)
  const [heatmapConfig, setHeatmapConfig] = useState<HeatmapV2Config>(DEFAULT_HEATMAP_V2_CONFIG);
  const [particleConfig, setParticleConfig] = useState<ParticleV2Config>(DEFAULT_PARTICLE_V2_CONFIG);
  const [projectedScene, setProjectedScene] = useState<ProjectedScene3D | null>(null);
  const [layerElevations, setLayerElevations] = useState<Float32Array | null>(null);
  const [telemetry3d, setTelemetry3d] = useState<Scene3DTelemetry | null>(null);

  // Persist dock layout preferences
  useEffect(() => {
    try {
      localStorage.setItem(LAYOUT_STORAGE_KEY, JSON.stringify(layout));
    } catch {
      /* ignore */
    }
  }, [layout]);

  const commitScenarioChange = useCallback(
    (next: PlaygroundScenarioV2, category: ScenarioHistoryStack['entries'][number]['category'], label: string, detail = '') => {
      setHistory((prev) => pushScenarioHistory(prev, next, category, label, detail));
      setResultsStale(true);
    },
    []
  );

  // Run authoritative backend V2 simulation (falls back deterministically offline)
  const executeSimulationV2 = useCallback(
    async (targetScenario: PlaygroundScenarioV2) => {
      setRunning(true);
      try {
        const res = await api.playgroundV2Simulate(targetScenario);
        setResult(res);
        setEngineSource('backend_api');
        setResultsStale(false);
      } catch {
        const fallback = runPlaygroundV2FallbackLocal(targetScenario);
        setResult(fallback);
        setEngineSource('local_fallback');
        setResultsStale(false);
      } finally {
        setRunning(false);
      }
    },
    []
  );

  // Execute initial authoritative backend simulation on mount
  const didInitialRun = useRef(false);
  useEffect(() => {
    if (didInitialRun.current) return;
    didInitialRun.current = true;
    void executeSimulationV2(scenario);
  }, [executeSimulationV2, scenario]);

  const switchPreset = (mode: 'exp_a' | 'exp_b' | 'studio') => {
    setPresetMode(mode);
    const base = buildDefaultScenarioV2Local(mode === 'exp_b' ? 'exp_b' : 'exp_a');
    const nextScenario: PlaygroundScenarioV2 =
      mode === 'studio' && activeModel.components.length > 0
        ? { ...base, id: 'studio_active_model', name: 'Studio Active Infrastructure', model: activeModel }
        : base;
    setHistory(createScenarioHistory(nextScenario, `Switched preset: ${nextScenario.name}`));
    setActiveBlueprintId(nextScenario.blueprints[0]?.id ?? '');
    setStrokeComponentIds([]);
    setSelectedComponentId(nextScenario.model.components[0]?.id ?? null);
    if (mode === 'exp_b') setSculptActive(true);
    void executeSimulationV2(nextScenario);
  };

  // Playback loop (strictly read-only scrubbing over recorded ticks — never mutates simulation!)
  const maxTick = Math.max(0, result.frames.length - 1);
  const safeTick = Math.max(0, Math.min(maxTick, currentTick));
  const currentFrame = result.frames[safeTick] ?? null;

  useEffect(() => {
    if (!playing || result.frames.length === 0) return;
    const ms = Math.max(60, Math.round(500 / Math.max(0.25, speed)));
    const timer = window.setInterval(() => {
      setCurrentTick((prev) => {
        const loopEnd = scenario.timeline.loop_enabled ? Math.min(maxTick, Math.round(scenario.timeline.loop_end_sec)) : maxTick;
        const loopStart = scenario.timeline.loop_enabled ? Math.max(0, Math.round(scenario.timeline.loop_start_sec)) : 0;
        if (prev >= loopEnd) return scenario.timeline.loop_enabled ? loopStart : prev;
        return prev + 1;
      });
    }, ms);
    return () => window.clearInterval(timer);
  }, [playing, speed, maxTick, result.frames.length, scenario.timeline.loop_enabled, scenario.timeline.loop_start_sec, scenario.timeline.loop_end_sec]);

  // Smooth presentation-only animation timer for particles (strictly decoupled from simulation state!)
  useEffect(() => {
    if (!particleConfig.enabled || activeTab !== 'simulation') return;
    let raf = 0;
    let last = performance.now();
    const step = (now: number) => {
      const dt = Math.min(0.1, (now - last) / 1000);
      last = now;
      setAnimTimeSec((t) => t + dt);
      raf = requestAnimationFrame(step);
    };
    raf = requestAnimationFrame(step);
    return () => cancelAnimationFrame(raf);
  }, [particleConfig.enabled, activeTab]);

  // Sculpt V2 Live Preview (hover + aggregated stroke anchors)
  const previewAnchors = useMemo(() => {
    if (!sculptActive) return [];
    const merged = [...strokeComponentIds];
    if (hoveredCompId && !merged.includes(hoveredCompId)) merged.push(hoveredCompId);
    if (merged.length === 0 && selectedComponentId) merged.push(selectedComponentId);
    return merged;
  }, [sculptActive, strokeComponentIds, hoveredCompId, selectedComponentId]);

  const sculptPreview = useMemo(
    () =>
      sculptActive && previewAnchors.length > 0
        ? previewSculptV2Local(scenario.model, previewAnchors, sculptBrush, maskedIds, currentFrame)
        : null,
    [sculptActive, previewAnchors, scenario.model, sculptBrush, maskedIds, currentFrame]
  );

  const commitSculptStroke = useCallback(() => {
    if (!sculptPreview || sculptPreview.affected_components.length === 0) return;
    if (sculptBrush.tool === 'mask') {
      const next = Array.from(new Set([...maskedIds, ...sculptPreview.affected_components.map((a) => a.component_id)]));
      setMaskedIds(next);
      setStrokeComponentIds([]);
      return;
    }
    if (sculptBrush.tool === 'unmask') {
      const rem = new Set(sculptPreview.affected_components.map((a) => a.component_id));
      setMaskedIds((prev) => prev.filter((id) => !rem.has(id)));
      setStrokeComponentIds([]);
      return;
    }
    if (sculptPreview.generated_clip) {
      const nextScenario: PlaygroundScenarioV2 = {
        ...scenario,
        timeline: {
          ...scenario.timeline,
          clips: [...scenario.timeline.clips, sculptPreview.generated_clip],
        },
      };
      commitScenarioChange(
        nextScenario,
        'sculpt',
        `Sculpt ${sculptPreview.tool} (${sculptPreview.affected_count} comp)`,
        sculptPreview.affected_components.map((c) => `${c.component_name}: ${c.current_value}->${c.predicted_value}${c.unit}`).join('; ')
      );
      setStrokeComponentIds([]);
    }
  }, [sculptPreview, sculptBrush.tool, maskedIds, scenario, commitScenarioChange]);

  // Heatmap V2 + Particles V2 outputs
  const heatmapOutput = useMemo(
    () => buildHeatmapV2Output(scenario.model, currentFrame, heatmapConfig, projectedScene, selectedComponentId),
    [scenario.model, currentFrame, heatmapConfig, projectedScene, selectedComponentId]
  );

  const particleBuffer = useMemo(
    () => buildParticleBufferV2(currentFrame, projectedScene, layerElevations, particleConfig, animTimeSec),
    [currentFrame, projectedScene, layerElevations, particleConfig, animTimeSec]
  );

  // 3D Viewport props adapted from shared InfraModel
  const liveLayoutById = useMemo<Map<string, Position>>(() => {
    const out = new Map<string, Position>();
    for (const c of scenario.model.components) out.set(c.id, c.layout ?? { x: 0, y: 0 });
    return out;
  }, [scenario.model.components]);

  const typeMap = useMemo(() => {
    const m = new Map<string, ComponentTypeDef>();
    for (const t of types) m.set(`${t.key}@${t.version}`, t);
    return m;
  }, [types]);

  const primaryLayerByCompId = useMemo(() => {
    const map = new Map<string, string>();
    for (const c of scenario.model.components) {
      const tdef = typeMap.get(`${c.type_key}@${c.type_version}`);
      const layers = resolveComponentBuiltinLayers(c.type_key, tdef?.category, c.properties);
      map.set(c.id, layers[0]?.layer_key ?? 'application');
    }
    return map;
  }, [scenario.model.components, typeMap]);

  const componentVisibility = useMemo(() => {
    const map = new Map<string, ResolvedComponentVisibility>();
    for (const c of scenario.model.components) {
      const tdef = typeMap.get(`${c.type_key}@${c.type_version}`);
      const layers = resolveComponentBuiltinLayers(c.type_key, tdef?.category, c.properties);
      const primary = layers[0]?.layer_key ?? 'application';
      const isolatedOut = heatmapOutput.isolatedOutNodeIds.has(c.id);
      const visMode: 'visible' | 'ghost' = isolatedOut ? 'ghost' : 'visible';
      map.set(c.id, {
        component_id: c.id,
        component_uid: c.component_uid ?? null,
        effective_visibility: visMode,
        node_opacity: isolatedOut ? 0.22 : 1,
        label_opacity: isolatedOut ? 0.35 : 1,
        temp_revealed: false,
        solo_readonly: false,
        winning_rule: isolatedOut ? 'critical_isolation' : 'playground_v2',
        reason_code: 'playground_v2',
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
  }, [scenario.model.components, typeMap, heatmapOutput.isolatedOutNodeIds]);

  const resolvedEdges = useMemo<ResolvedEdgeDisplay[]>(
    () =>
      scenario.model.relationships.map((edge) => {
        const srcL = primaryLayerByCompId.get(edge.source) ?? 'application';
        const tgtL = primaryLayerByCompId.get(edge.target) ?? 'application';
        return {
          edge,
          isCrossLayer: srcL !== tgtL,
          isGhost: false,
          opacity: 0.92,
          labelOpacity: 0.9,
          sourcePrimaryLayer: srcL,
          targetPrimaryLayer: tgtL,
        };
      }),
    [scenario.model.relationships, primaryLayerByCompId]
  );

  const graphDetail = 'standard' as const;

  const selectionObj: Selection = useMemo(
    () => (selectedComponentId ? { kind: 'node', id: selectedComponentId } : null),
    [selectedComponentId]
  );

  const brush3DPreview = useMemo<SculptBrushPreview3D | null>(() => {
    if (!sculptActive || !sculptPreview || !projectedScene) return null;
    const anchor = previewAnchors[0];
    const pNode = projectedScene.nodes.find((n) => n.componentId === anchor);
    if (!pNode) return null;
    return {
      anchorX: pNode.x,
      anchorZ: pNode.z,
      layerIndex: pNode.layerIndex,
      radiusWorld: Math.max(0.9, sculptBrush.radius / 95),
      color: sculptBrush.tool === 'failure' || sculptBrush.tool === 'cut' ? '#f43f5e' : '#f59e0b',
      toolLabel: sculptBrush.tool,
      affectedComponentIds: new Set(sculptPreview.affected_components.map((a) => a.component_id)),
      maskedComponentIds: new Set(maskedIds),
    };
  }, [sculptActive, sculptPreview, projectedScene, previewAnchors, sculptBrush.radius, sculptBrush.tool, maskedIds]);

  // Dock drag resize helper (using existing workspaceDocks utilities!)
  const startDockResize = (dock: 'left' | 'right' | 'bottom', startEvent: React.PointerEvent) => {
    startEvent.preventDefault();
    const startX = startEvent.clientX;
    const startY = startEvent.clientY;
    const initSize = dock === 'left' ? layout.leftWidth : dock === 'right' ? layout.rightWidth : layout.bottomHeight;
    const bounds = dockLimits(dock, { width: window.innerWidth, height: window.innerHeight });

    const onMove = (e: PointerEvent) => {
      const delta = dock === 'left' ? e.clientX - startX : dock === 'right' ? startX - e.clientX : startY - e.clientY;
      const next = clampDockSize(dock, initSize + delta, bounds);
      setLayout((prev) =>
        dock === 'left' ? { ...prev, leftWidth: next } : dock === 'right' ? { ...prev, rightWidth: next } : { ...prev, bottomHeight: next }
      );
    };
    const onUp = () => {
      window.removeEventListener('pointermove', onMove);
      window.removeEventListener('pointerup', onUp);
    };
    window.addEventListener('pointermove', onMove);
    window.addEventListener('pointerup', onUp);
  };

  // Undo / Redo actions on History Stack
  const handleUndo = () => {
    if (history.cursor <= 0) return;
    setHistory((prev) => ({ ...prev, cursor: Math.max(0, prev.cursor - 1) }));
    setResultsStale(true);
  };
  const handleRedo = () => {
    if (history.cursor >= history.entries.length - 1) return;
    setHistory((prev) => ({ ...prev, cursor: Math.min(prev.entries.length - 1, prev.cursor + 1) }));
    setResultsStale(true);
  };

  // Editor callbacks
  const handleChangePopulations = (nextPops: ActorPopulationV2[], label: string) =>
    commitScenarioChange({ ...scenario, populations: nextPops }, 'actor', label, `${nextPops.length} populations`);

  const handleChangeBlueprint = (nextBp: BlueprintGraphSpec, label: string) =>
    commitScenarioChange(
      { ...scenario, blueprints: scenario.blueprints.map((b) => (b.id === nextBp.id ? nextBp : b)) },
      'blueprint',
      label,
      `${nextBp.nodes.length} nodes, ${nextBp.edges.length} edges`
    );

  const handleAddBlueprint = (bp: BlueprintGraphSpec) => {
    commitScenarioChange({ ...scenario, blueprints: [...scenario.blueprints, bp] }, 'blueprint', `Added Blueprint '${bp.name}'`);
    setActiveBlueprintId(bp.id);
  };

  const handleChangeFunctions = (nextFns: CustomExpressionSpec[], label: string) =>
    commitScenarioChange({ ...scenario, custom_functions: nextFns }, 'function', label);

  const handleInsertFnAsBlueprintTile = (fn: CustomExpressionSpec) => {
    const bp = scenario.blueprints.find((b) => b.id === activeBlueprintId) ?? scenario.blueprints[0];
    if (!bp) return;
    const tile = {
      id: `n_fn_${fn.id}_${Date.now().toString(36).slice(-3)}`,
      op_type: 'custom_function',
      label: `${fn.name}()`,
      params: { function_id: fn.id, version: fn.version },
      x: 240 + (bp.nodes.length % 3) * 180,
      y: 120 + Math.floor(bp.nodes.length / 3) * 110,
    };
    handleChangeBlueprint({ ...bp, nodes: [...bp.nodes, tile] }, `Inserted custom function tile '${fn.name}'`);
    setActiveTab('blueprint');
  };

  const handleChangeCurves = (nextCurves: CurveSpec[], label: string) =>
    commitScenarioChange({ ...scenario, curves: nextCurves }, 'curve', label);

  const handleChangeNoiseLibrary = (nextNoise: NamedNoiseSource[], label: string) =>
    commitScenarioChange({ ...scenario, noise_library: nextNoise }, 'noise', label);

  const handleChangeTimeline = (nextTl: TimelineSpec, label: string) =>
    commitScenarioChange({ ...scenario, timeline: nextTl }, 'timeline', label);

  const handleRunRetryStormV1 = async () => {
    try {
      const r = await api.playgroundRunRetryStorm(DEFAULT_RETRY_STORM_PARAMS);
      setRetryStormV1(r);
    } catch {
      setRetryStormV1(runRetryStormLocal(DEFAULT_RETRY_STORM_PARAMS));
    }
  };

  return (
    <div className="pg2-workspace" data-testid="simulation-playground-workspace">
      {/* Persistent Experimental Banner + Global Controls */}
      <div className="pg-experimental-banner" data-testid="playground-experimental-banner">
        <span className="pg-banner-text">{PLAYGROUND_V2_BANNER}</span>
        <div className="pg-banner-actions">
          <div className="pg2-segmented">
            <button type="button" className={presetMode === 'exp_a' ? 'active' : ''} onClick={() => switchPreset('exp_a')}>
              Exp A: Adaptive Actors
            </button>
            <button type="button" className={presetMode === 'exp_b' ? 'active' : ''} onClick={() => switchPreset('exp_b')}>
              Exp B: Topology Sculpting
            </button>
            <button
              type="button"
              className={presetMode === 'studio' ? 'active' : ''}
              disabled={activeModel.components.length === 0}
              onClick={() => switchPreset('studio')}
            >
              Studio Model ({activeModel.components.length})
            </button>
          </div>

          <label className="pg2-seed-pill">
            <span>Seed</span>
            <input
              type="number"
              value={scenario.seed}
              data-testid="pg2-seed-input"
              onChange={(e) => commitScenarioChange({ ...scenario, seed: Math.max(0, Number(e.target.value)) }, 'scenario', `Changed seed -> ${e.target.value}`)}
            />
          </label>

          <button
            type="button"
            className={`pg2-btn-sm ${resultsStale ? 'warn-pulse' : 'primary'}`}
            disabled={running}
            data-testid="pg2-run-sim-btn"
            onClick={() => void executeSimulationV2(scenario)}
          >
            <Play size={12} /> {running ? 'Computing...' : resultsStale ? 'Stale · Recompute' : 'Run Simulation'}
          </button>

          <button type="button" className="pg2-btn-sm" disabled={history.cursor <= 0} onClick={handleUndo} title="Undo (History)">
            <Undo2 size={12} />
          </button>
          <button type="button" className="pg2-btn-sm" disabled={history.cursor >= history.entries.length - 1} onClick={handleRedo} title="Redo (History)">
            <Redo2 size={12} />
          </button>

          <button
            type="button"
            className="pg2-btn-sm"
            title="Maximize active editor"
            onClick={() => setLayout((l) => ({ ...l, maximizedEditor: !l.maximizedEditor }))}
          >
            {layout.maximizedEditor ? <Minimize2 size={12} /> : <Maximize2 size={12} />}
          </button>

          <span className="pg2-engine-pill" title="Active execution backend">
            <Cpu size={11} /> {engineSource === 'backend_api' ? 'Backend API' : 'Local Deterministic'}
          </span>

          {onSwitchToMainEditor && (
            <button type="button" className="pg2-btn-sm" onClick={onSwitchToMainEditor}>
              Studio 2D Editor
            </button>
          )}
        </div>
      </div>

      {/* Top Primary Editor Mode Switcher (Section 3!) */}
      <nav className="pg2-editor-tabs" aria-label="Simulation Playground V2 Editors">
        {EDITOR_TABS.map(({ id, label, Icon }) => (
          <button
            key={id}
            type="button"
            className={`pg2-editor-tab ${activeTab === id ? 'active' : ''}`}
            data-testid={`pg2-tab-${id}`}
            onClick={() => setActiveTab(id)}
          >
            <Icon size={13} />
            <span>{label}</span>
            {id === 'history' && <span className="pg2-tab-count">{history.entries.length}</span>}
            {id === 'results' && resultsStale && <AlertTriangle size={11} />}
          </button>
        ))}

        {activeTab === 'simulation' && (
          <div className="pg2-viewport-switcher">
            <button type="button" className={viewDim === '3d' ? 'active' : ''} onClick={() => setViewDim('3d')} data-testid="pg2-view-3d-btn">
              3D View
            </button>
            <button type="button" className={viewDim === '2d' ? 'active' : ''} onClick={() => setViewDim('2d')} data-testid="pg2-view-2d-btn">
              2D View
            </button>
          </div>
        )}
      </nav>

      {/* Main Content Area */}
      {activeTab === 'simulation' ? (
        <div className="pg2-sim-shell">
          <div className="pg2-sim-middle">
            {/* Resizable & Collapsible Left Sculpt Dock */}
            {!layout.maximizedEditor && !layout.leftCollapsed && (
              <>
                <aside className="pg2-dock pg2-dock-left" style={{ width: layout.leftWidth }}>
                  <div className="pg2-dock-collapse-bar">
                    <span className="pg2-muted">Sculpt Tools</span>
                    <button type="button" className="pg2-icon-tiny" onClick={() => setLayout((l) => ({ ...l, leftCollapsed: true }))} title="Collapse left dock">
                      <ChevronLeft size={13} />
                    </button>
                  </div>
                  <SculptDockV2
                    brush={sculptBrush}
                    sculptActive={sculptActive}
                    strokeComponentIds={strokeComponentIds}
                    maskedIds={maskedIds}
                    noiseLibrary={scenario.noise_library}
                    customFunctions={scenario.custom_functions}
                    onToggleSculptActive={() => setSculptActive((v) => !v)}
                    onChangeBrush={setSculptBrush}
                    onCommitStroke={commitSculptStroke}
                    onCancelStroke={() => setStrokeComponentIds([])}
                    onClearMasks={() => setMaskedIds([])}
                  />
                </aside>
                <div className="pg2-resizer-v" onPointerDown={(e) => startDockResize('left', e)} />
              </>
            )}

            {/* Central 3D / 2D Infrastructure Viewport */}
            <main
              className="pg2-center-viewport"
              onMouseMove={(e) => {
                const r = e.currentTarget.getBoundingClientRect();
                setCursorPos({ x: e.clientX - r.left, y: e.clientY - r.top });
              }}
              onMouseLeave={() => {
                setHoveredCompId(null);
                setCursorPos(null);
              }}
            >
              {/* Quick dock restore pills when collapsed */}
              <div className="pg2-viewport-hud">
                {layout.leftCollapsed && !layout.maximizedEditor && (
                  <button type="button" className="pg2-btn-sm" onClick={() => setLayout((l) => ({ ...l, leftCollapsed: false }))}>
                    <ChevronRight size={12} /> Sculpt
                  </button>
                )}
                <span className="pg2-hud-pill">
                  T = <strong>{safeTick}s</strong> · Req {currentFrame?.original_requests ?? 0} · Retry {currentFrame?.retry_requests ?? 0} · Err {currentFrame?.error_rate_pct ?? 0}% · Lat {currentFrame?.latency_ms ?? 0}ms
                </span>
                {resultsStale && (
                  <span className="pg2-hud-pill warn" data-testid="pg2-viewport-stale-banner">
                    <AlertTriangle size={12} /> Scenario modified — click Recompute for updated simulation
                  </span>
                )}
                {telemetry3d && viewDim === '3d' && (
                  <span className="pg2-hud-pill">
                    {telemetry3d.lastFrameMs > 0 ? Math.min(120, Math.round(1000 / telemetry3d.lastFrameMs)) : 60} FPS · {particleBuffer.count} particles
                  </span>
                )}
                {layout.rightCollapsed && !layout.maximizedEditor && (
                  <button type="button" className="pg2-btn-sm" onClick={() => setLayout((l) => ({ ...l, rightCollapsed: false }))}>
                    <ChevronLeft size={12} /> Inspector
                  </button>
                )}
              </div>

              {viewDim === '3d' ? (
                <LazyErrorBoundary resetKey={scenario.id}>
                  <Suspense fallback={<div className="pg2-empty">Loading WebGL2 3D Viewport...</div>}>
                    <LazyLayer3DViewport
                      contextKey={`playground_v2_${scenario.id}`}
                      components={scenario.model.components}
                      relationships={scenario.model.relationships}
                      resolvedEdges={resolvedEdges}
                      typeMap={typeMap}
                      rtypes={rtypes}
                      visibilityByNode={componentVisibility}
                      liveLayoutById={liveLayoutById}
                      activeOverlayEval={heatmapOutput.overlayEval}
                      selection={selectionObj}
                      graphDetail={graphDetail}
                      onSelect={(sel) => {
                        if (sel?.kind === 'node') setSelectedComponentId(sel.id);
                      }}
                      onWebGLFallback={() => setViewDim('2d')}
                      onTelemetry={setTelemetry3d}
                      playgroundParticles={particleBuffer}
                      playgroundSpatialHeat={heatmapOutput.spatialSamples}
                      playgroundBrushPreview={brush3DPreview}
                      playgroundNoDataNodeIds={heatmapOutput.noDataNodeIds}
                      playgroundDefaultCollapsed
                      onSceneProjected={(sc, elev) => {
                        setProjectedScene(sc);
                        setLayerElevations(elev);
                      }}
                      onSculptHover={sculptActive ? setHoveredCompId : undefined}
                      onSculptClick={
                        sculptActive
                          ? (cid) => {
                              if (!cid) return;
                              setSelectedComponentId(cid);
                              setStrokeComponentIds((prev) => (prev.includes(cid) ? prev : [...prev, cid]));
                            }
                          : undefined
                      }
                    />
                  </Suspense>
                </LazyErrorBoundary>
              ) : (
                /* Synchronized 2D Infrastructure Canvas sharing the EXACT SAME InfraModel & Heatmap V2 */
                <div className="pg2-canvas-2d" data-testid="pg2-canvas-2d">
                  <svg viewBox="0 0 920 460" className="pg2-svg-2d">
                    {scenario.model.relationships.map((rel) => {
                      const s = scenario.model.components.find((c) => c.id === rel.source);
                      const t = scenario.model.components.find((c) => c.id === rel.target);
                      if (!s || !t) return null;
                      const sp = s.layout ?? { x: 40, y: 40 };
                      const tp = t.layout ?? { x: 240, y: 40 };
                      const ev = heatmapOutput.overlayEval?.edges.get(rel.id);
                      return (
                        <g key={rel.id}>
                          <line
                            x1={sp.x + 70}
                            y1={sp.y + 30}
                            x2={tp.x + 70}
                            y2={tp.y + 30}
                            stroke={ev?.stroke ?? 'var(--border-strong)'}
                            strokeWidth={ev?.strokeWidth ?? 2}
                            strokeDasharray={ev?.label === 'DOWN' ? '6 4' : undefined}
                          />
                          {ev?.label && (
                            <text
                              x={(sp.x + tp.x) / 2 + 70}
                              y={(sp.y + tp.y) / 2 + 24}
                              fontSize="10"
                              fill="var(--text-muted)"
                              textAnchor="middle"
                            >
                              {ev.label}
                            </text>
                          )}
                        </g>
                      );
                    })}
                    {scenario.model.components.map((c) => {
                      const pos = c.layout ?? { x: 40, y: 40 };
                      const ev = heatmapOutput.overlayEval?.nodes.get(c.id);
                      const snap = currentFrame?.components[c.id];
                      const isSel = c.id === selectedComponentId;
                      const inStroke = strokeComponentIds.includes(c.id);
                      const dimmed = heatmapOutput.isolatedOutNodeIds.has(c.id);
                      return (
                        <g
                          key={c.id}
                          transform={`translate(${pos.x}, ${pos.y})`}
                          style={{ cursor: sculptActive ? 'crosshair' : 'pointer', opacity: dimmed ? 0.28 : 1 }}
                          data-testid={`pg2-2d-node-${c.id}`}
                          onMouseEnter={() => sculptActive && setHoveredCompId(c.id)}
                          onClick={() => {
                            setSelectedComponentId(c.id);
                            if (sculptActive) {
                              setStrokeComponentIds((prev) => (prev.includes(c.id) ? prev : [...prev, c.id]));
                            }
                          }}
                        >
                          <rect
                            width="148"
                            height="64"
                            rx="10"
                            fill="var(--bg-node)"
                            stroke={inStroke ? '#f59e0b' : isSel ? '#38bdf8' : ev?.borderColor ?? 'var(--border-node)'}
                            strokeWidth={inStroke || isSel ? 3 : heatmapConfig.outlineMode ? heatmapConfig.outlineWidth : 1.5}
                          />
                          <text x="12" y="22" fontSize="12" fontWeight="700" fill="var(--text-strong)">
                            {c.name}
                          </text>
                          <text x="12" y="38" fontSize="10" fill="var(--text-muted)">
                            {c.type_key} · {snap?.availability ?? 'operational'}
                          </text>
                          <text x="12" y="54" fontSize="10.5" fontWeight="600" fill={ev?.borderColor ?? 'var(--accent)'}>
                            {ev?.badgeText ?? `${snap?.capacity_rps ?? 75} rps`}
                          </text>
                        </g>
                      );
                    })}
                  </svg>
                </div>
              )}

              {/* Contextual Live Sculpt Cursor Tooltip (Section 14.3) */}
              {sculptActive && sculptPreview && sculptPreview.affected_components.length > 0 && cursorPos && (
                <div
                  className="pg2-cursor-tooltip"
                  style={{ left: Math.min(cursorPos.x + 16, 480), top: Math.max(44, cursorPos.y - 12) }}
                  data-testid="pg2-sculpt-cursor-tooltip"
                >
                  <strong>{sculptPreview.tool.toUpperCase()} ({sculptPreview.affected_count} affected)</strong>
                  {sculptPreview.affected_components.slice(0, 3).map((item) => (
                    <div key={item.component_id} className="pg2-tooltip-row">
                      <span>{item.component_name}:</span>
                      <span>
                        {item.current_value} → <strong>{item.predicted_value} {item.unit}</strong> ({item.delta >= 0 ? '+' : ''}{item.delta})
                      </span>
                    </div>
                  ))}
                  <div className="pg2-tooltip-note">Direct parameter preview · Click to add to stroke</div>
                </div>
              )}
            </main>

            {/* Resizable & Collapsible Right Context Inspector */}
            {!layout.maximizedEditor && !layout.rightCollapsed && (
              <>
                <div className="pg2-resizer-v" onPointerDown={(e) => startDockResize('right', e)} />
                <aside className="pg2-dock pg2-dock-right" style={{ width: layout.rightWidth }}>
                  <div className="pg2-dock-collapse-bar">
                    <button type="button" className="pg2-icon-tiny" onClick={() => setLayout((l) => ({ ...l, rightCollapsed: true }))} title="Collapse right dock">
                      <ChevronRight size={13} />
                    </button>
                    <span className="pg2-muted">Context Inspector</span>
                  </div>
                  <ContextInspectorV2
                    model={scenario.model}
                    selectedComponentId={selectedComponentId}
                    currentFrame={currentFrame}
                    sculptPreview={sculptPreview}
                    heatmapConfig={heatmapConfig}
                    heatmapOutput={heatmapOutput}
                    particleConfig={particleConfig}
                    renderedParticles={particleBuffer.count}
                    onChangeHeatmap={setHeatmapConfig}
                    onChangeParticles={setParticleConfig}
                    onCommitStroke={commitSculptStroke}
                  />
                </aside>
              </>
            )}
          </div>

          {/* Resizable & Collapsible Bottom Multi-Track Timeline Dock */}
          {!layout.maximizedEditor && (
            <>
              {!layout.bottomCollapsed && <div className="pg2-resizer-h" onPointerDown={(e) => startDockResize('bottom', e)} />}
              <section
                className="pg2-dock-bottom"
                style={{ height: layout.bottomCollapsed ? 34 : layout.bottomHeight }}
              >
                <div className="pg2-dock-collapse-bar">
                  <strong>Multi-Track Timeline ({scenario.timeline.clips.length} clips · {scenario.timeline.markers.length} markers)</strong>
                  <div className="pg2-btn-row">
                    <button type="button" className="pg2-btn-sm" onClick={() => setActiveTab('timeline')}>Maximize Timeline</button>
                    <button type="button" className="pg2-btn-sm" onClick={() => setLayout((l) => ({ ...l, bottomCollapsed: !l.bottomCollapsed }))}>
                      {layout.bottomCollapsed ? 'Expand' : 'Collapse'}
                    </button>
                  </div>
                </div>
                {!layout.bottomCollapsed && (
                  <TimelineEditorV2
                    timeline={scenario.timeline}
                    currentTick={safeTick}
                    maxTick={maxTick}
                    playing={playing}
                    speed={speed}
                    checkpoints={result.checkpoints}
                    onSeekTick={(t) => { setPlaying(false); setCurrentTick(t); }}
                    onTogglePlay={() => setPlaying((p) => !p)}
                    onStop={() => { setPlaying(false); setCurrentTick(0); }}
                    onReset={() => { setPlaying(false); setCurrentTick(0); }}
                    onStepBackward={() => { setPlaying(false); setCurrentTick((t) => Math.max(0, t - 1)); }}
                    onStepForward={() => { setPlaying(false); setCurrentTick((t) => Math.min(maxTick, t + 1)); }}
                    onSpeedChange={setSpeed}
                    onChangeTimeline={handleChangeTimeline}
                  />
                )}
              </section>
            </>
          )}
        </div>
      ) : (
        /* Full-Area Dedicated Editors (Zero cramped sidebar forms!) */
        <div className="pg2-editor-stage">
          {activeTab === 'actors' && (
            <ActorBehaviorEditorV2
              populations={scenario.populations}
              blueprints={scenario.blueprints}
              customFunctions={scenario.custom_functions}
              curves={scenario.curves}
              noiseLibrary={scenario.noise_library}
              currentFrame={currentFrame}
              onChangePopulations={handleChangePopulations}
            />
          )}
          {activeTab === 'blueprint' && (
            <BlueprintEditorV2
              blueprints={scenario.blueprints}
              activeBlueprintId={activeBlueprintId}
              customFunctions={scenario.custom_functions}
              curves={scenario.curves}
              noiseLibrary={scenario.noise_library}
              currentFrame={currentFrame}
              onSelectBlueprint={setActiveBlueprintId}
              onChangeBlueprint={handleChangeBlueprint}
              onAddBlueprint={handleAddBlueprint}
            />
          )}
          {activeTab === 'functions' && (
            <CustomFunctionEditorV2
              functions={scenario.custom_functions}
              noiseLibrary={scenario.noise_library}
              curves={scenario.curves}
              onChangeFunctions={handleChangeFunctions}
              onInsertAsBlueprintTile={handleInsertFnAsBlueprintTile}
            />
          )}
          {activeTab === 'curves' && (
            <CurveEditorV2 curves={scenario.curves} onChangeCurves={handleChangeCurves} />
          )}
          {activeTab === 'noise' && (
            <NoiseLibraryEditorV2 noiseLibrary={scenario.noise_library} onChangeNoiseLibrary={handleChangeNoiseLibrary} />
          )}
          {activeTab === 'timeline' && (
            <TimelineEditorV2
              timeline={scenario.timeline}
              currentTick={safeTick}
              maxTick={maxTick}
              playing={playing}
              speed={speed}
              checkpoints={result.checkpoints}
              expanded
              onSeekTick={(t) => { setPlaying(false); setCurrentTick(t); }}
              onTogglePlay={() => setPlaying((p) => !p)}
              onStop={() => { setPlaying(false); setCurrentTick(0); }}
              onReset={() => { setPlaying(false); setCurrentTick(0); }}
              onStepBackward={() => { setPlaying(false); setCurrentTick((t) => Math.max(0, t - 1)); }}
              onStepForward={() => { setPlaying(false); setCurrentTick((t) => Math.min(maxTick, t + 1)); }}
              onSpeedChange={setSpeed}
              onChangeTimeline={handleChangeTimeline}
            />
          )}
          {activeTab === 'history' && (
            <HistoryPanelV2
              history={history}
              onUndo={handleUndo}
              onRedo={handleRedo}
              onJumpToIndex={(idx) => {
                setHistory((prev) => ({ ...prev, cursor: idx }));
                setResultsStale(true);
              }}
            />
          )}
          {activeTab === 'results' && (
            <ResultsMetricsV2
              result={result}
              stale={resultsStale}
              retryStormV1={retryStormV1}
              onRunSimulation={() => void executeSimulationV2(scenario)}
              onRunRetryStormV1={() => void handleRunRetryStormV1()}
            />
          )}
        </div>
      )}
    </div>
  );
}
