/**
 * VIEW-ARCH-03/04 (INFRA-151) + VIEW-MS-B (INFRA-154..157):
 * Decoupled 4-layer frontend workspace store.
 *
 * Strictly separates:
 * 1. Infrastructure Domain Model (components, relationships, revision, domain dirty flag)
 * 2. Simulation & Analysis Results Cache (keyed by twinId + revision + domainSignature; survives drag and tab switches)
 * 3. View & Layer State (active view, built-in layers, visibility/Solo restore stack/opacity/locks/master filters/temp reveals/edge modes/neighborhood)
 * 4. Visualization & Overlay State (active overlays, legend, channel overrides)
 */
import { useSyncExternalStore } from 'react';
import type {
  AnalysisReport,
  AppLocale,
  AttackSimulationResult,
  BuiltinLayersRegistryResponse,
  BuiltinOverlaysRegistryResponse,
  BuiltinPresetDef,
  BuiltinPresetsRegistryResponse,
  BuiltinWorkspacesRegistryResponse,
  ColorblindPalette,
  CustomLayerMembershipInput,
  EdgeVisibilityMode,
  ExplorerPerspective,
  FailureSimulationResult,
  FocusScopeEntry,
  ImpactResult,
  InfraModel,
  LayerLockState,
  LayerVisMode,
  LayoutAlgorithm,
  ModelVulnerabilityMatchResponse,
  MultiLayerLockPolicy,
  MultiLayerPolicy,
  Position,
  SimulationDimension,
  SimulationVisualizationOutput,
  SoloOthersMode,
  ThemeMode,
  ThreatAssessmentDetail,
  UiDensity,
} from '../types/infratwin';
import type { VisibilityMasterFilter } from '../utils/visibilityEngine';
import type { TimelinePlaybackSpeed } from '../utils/simulationTimeline';

export type LayerVisibilityMode = LayerVisMode | 'solo';

export interface SimTimelineState {
  currentStep: number | null;
  compareStep: number | null;
  playing: boolean;
  speed: TimelinePlaybackSpeed;
}

export interface SimulationCacheBucket {
  key: string;
  analysisReport: AnalysisReport | null;
  activeImpact: ImpactResult | null;
  vulnMatch: ModelVulnerabilityMatchResponse | null;
  attackResult: AttackSimulationResult | null;
  failureResult: FailureSimulationResult | null;
  baselineAttackResult?: AttackSimulationResult | null;
  baselineFailureResult?: FailureSimulationResult | null;
  securityAssessment: ThreatAssessmentDetail | null;
}

export interface CausalRevealState {
  active: boolean;
  revealedComponentIds: string[];
  addedComponentIds: string[];
  revealedEdgeIds: string[];
  dimUnrelated: boolean;
  reason: string;
  previousSnapshot: {
    tempRevealedComponentIds: string[];
    tempRevealedLayerKeys: string[];
    dimUnselected: boolean;
  };
}

export interface ViewHistorySnapshot {
  label: string;
  layoutPositions: Record<string, Position>;
  pinnedComponentIds: string[];
  layoutAlgorithm: LayoutAlgorithm;
  layerVisibility: Record<string, LayerVisMode>;
  layerOpacity: Record<string, number>;
  soloLayerKeys: string[];
  activeOverlayKey: string | null;
  camera: { x: number; y: number; zoom: number };
}

export interface WorkspaceViewState {
  activeViewId: string | null;
  activePresetKey: string | null;
  layoutDirty: boolean;
  layoutError: string | null;
  layoutPositions: Record<string, Position>;
  pinnedComponentIds: string[];
  layoutAlgorithm: LayoutAlgorithm;
  hasSavedCamera: boolean;
  viewHistory: {
    past: ViewHistorySnapshot[];
    future: ViewHistorySnapshot[];
  };
  builtinLayersRegistry: BuiltinLayersRegistryResponse | null;
  builtinOverlaysRegistry: BuiltinOverlaysRegistryResponse | null;
  builtinPresetsRegistry: BuiltinPresetsRegistryResponse | null;
  layerPanelOpen: boolean;
  overlayPanelOpen: boolean;
  activeOverlayKey: string | null;
  activeSimDimension: SimulationDimension | null;
  causalReveal: CausalRevealState | null;
  simTimeline: SimTimelineState;
  overlayReducedMotion: boolean;
  showEmptyLayers: boolean;
  layerVisibility: Record<string, LayerVisMode>;
  layerOpacity: Record<string, number>;
  soloLayerKeys: string[];
  soloOthersMode: SoloOthersMode;
  preSoloVisibilitySnapshot: Record<string, LayerVisMode> | null;
  inSoloVisibilityOverrides: Record<string, LayerVisMode>;
  customMembershipsByUid: Record<string, CustomLayerMembershipInput[]>;
  strictExcludeLayers: Record<string, boolean>;
  layerLocks: Record<string, LayerLockState>;
  multiLayerPolicy: MultiLayerPolicy;
  multiLayerLockPolicy: MultiLayerLockPolicy;
  globalGhostOpacity: number;
  elementOpacity: { components: number; edges: number; labels: number };
  dimUnselected: boolean;
  overrideHiddenComponentIds: string[];
  tempRevealedComponentIds: string[];
  tempRevealedLayerKeys: string[];
  masterFilter: VisibilityMasterFilter;
  edgeVisibilityMode: EdgeVisibilityMode;
  selectedEdgeTypes: string[];
  showHiddenDepStubs: boolean;
  neighborhoodHighlight: { rootId: string; hops: 1 | 2 | 3 } | null;
  activeOverlayIds: string[];
  camera: { x: number; y: number; zoom: number };
  uiMode: 'basic' | 'advanced';
  // INFRA-329: Role-Based Workspaces
  activeWorkspaceKey: string;
  builtinWorkspacesRegistry: BuiltinWorkspacesRegistryResponse | null;
  // INFRA-17: Focus / Navigation History / Project Explorer / Analysis Drawer
  focusScope: FocusScopeEntry | null;
  navHistory: FocusScopeEntry[];
  explorerPerspective: ExplorerPerspective;
  leftSidebarMode: 'catalog' | 'explorer';
  analysisDrawerOpen: boolean;
  // INFRA-182 & INFRA-391: Theme, Colorblind Palette, Locale & Density
  theme: ThemeMode;
  colorblindPalette: ColorblindPalette;
  locale: AppLocale;
  density: UiDensity;
  showMiniMap: boolean;
  resourceProfile: 'eco' | 'balanced' | 'performance' | 'custom';
  performanceProfilerEnabled: boolean;
  displayCurrency: 'PLN' | 'EUR' | 'USD' | 'GBP';
}

export interface WorkspaceStoreState {
  domain: {
    twinId: string;
    revision: number;
    dirty: boolean;
    domainSignature: string;
  };
  simulationCache: Record<string, SimulationCacheBucket>;
  latestSimByTwin: Record<
    string,
    {
      attack?: SimulationVisualizationOutput;
      failure?: SimulationVisualizationOutput;
    }
  >;
  view: WorkspaceViewState;
}

const VISUAL_NODE_KEYS = new Set(['custom_ports']);
const VISUAL_EDGE_KEYS = new Set(['source_handle', 'target_handle']);

/**
 * Deterministic domain-only signature ignoring pure presentation metadata (`layout`, `custom_ports`, `source_handle`, `target_handle`).
 * Changing layout coordinates, layer visibility, opacity, locks, or overlays NEVER alters this signature.
 */
export function computeDomainSignature(model: InfraModel): string {
  const comps = model.components
    .map((c) => {
      const cleanProps: Record<string, unknown> = {};
      for (const k of Object.keys(c.properties || {}).sort()) {
        if (!VISUAL_NODE_KEYS.has(k)) cleanProps[k] = c.properties[k];
      }
      return {
        id: c.id,
        uid: c.component_uid ?? null,
        name: c.name,
        type_key: c.type_key,
        type_version: c.type_version,
        parent_id: c.parent_id ?? null,
        properties: cleanProps,
      };
    })
    .sort((a, b) => a.id.localeCompare(b.id));

  const rels = model.relationships
    .map((r) => {
      const cleanProps: Record<string, unknown> = {};
      for (const k of Object.keys(r.properties || {}).sort()) {
        if (!VISUAL_EDGE_KEYS.has(k)) cleanProps[k] = r.properties[k];
      }
      return {
        id: r.id,
        uid: r.relationship_uid ?? null,
        source: r.source,
        target: r.target,
        type_key: r.type_key,
        properties: cleanProps,
      };
    })
    .sort((a, b) => a.id.localeCompare(b.id));

  return JSON.stringify({ comps, rels });
}

// INFRA-239 / INFRA-183: WeakMap caches avoid O(N) JSON.stringify on custom_ports during 60fps drag ticks
const _customPortsHashCache = new WeakMap<object, string>();
const _visualTopologyModelCache = new WeakMap<
  InfraModel,
  { twinId: string; domainSignature: string; result: string }
>();

function hashCustomPortsValue(value: unknown): string {
  if (value !== null && typeof value === 'object') {
    const cached = _customPortsHashCache.get(value as object);
    if (cached !== undefined) return cached;
    const hashed = simpleHash(JSON.stringify(value));
    _customPortsHashCache.set(value as object, hashed);
    return hashed;
  }
  return simpleHash(String(value));
}

/**
 * INFRA-200 / INFRA-239: Topology + visual-port/handle signature that ignores ONLY `layout.x / layout.y`.
 * Allows GraphCanvas to skip heavy graph/visibility recomputations during 60fps drag ticks
 * while immediately refreshing when twinId, domain fields, custom_ports, or edge handles change.
 * WeakMap memoization ensures zero `JSON.stringify` work on unchanged `custom_ports` across 5k-10k nodes.
 */
export function computeVisualTopologySignature(
  twinId: string,
  domainSignature: string,
  model: InfraModel
): string {
  const cachedModel = _visualTopologyModelCache.get(model);
  if (
    cachedModel &&
    cachedModel.twinId === twinId &&
    cachedModel.domainSignature === domainSignature
  ) {
    return cachedModel.result;
  }

  const customPortsParts: string[] = [];
  for (const c of model.components) {
    if (c.properties && 'custom_ports' in c.properties && c.properties.custom_ports !== undefined) {
      customPortsParts.push(`${c.id}:${hashCustomPortsValue(c.properties.custom_ports)}`);
    }
  }
  if (customPortsParts.length > 1) customPortsParts.sort();

  const handleParts: string[] = [];
  for (const r of model.relationships) {
    const sh = r.properties?.source_handle;
    const th = r.properties?.target_handle;
    if (sh !== undefined || th !== undefined) {
      handleParts.push(`${r.id}:${String(sh ?? '')}|${String(th ?? '')}`);
    }
  }
  if (handleParts.length > 1) handleParts.sort();

  const result = `${twinId}::${model.components.length}:${model.relationships.length}::${simpleHash(domainSignature)}::p=${simpleHash(customPortsParts.join(';'))}::h=${simpleHash(handleParts.join(';'))}`;
  _visualTopologyModelCache.set(model, { twinId, domainSignature, result });
  return result;
}

export function buildSimulationCacheKey(twinId: string, revision: number, domainSignature: string): string {
  return `${twinId}::rev=${revision}::${domainSignature.length}:${simpleHash(domainSignature)}`;
}

function simpleHash(input: string): string {
  let h = 2166136261;
  for (let i = 0; i < input.length; i += 1) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return (h >>> 0).toString(16);
}

function defaultMasterFilter(): VisibilityMasterFilter {
  return {
    searchQuery: '',
    categories: [],
    onlyWarnings: false,
    onlyWithCves: false,
  };
}

function detectPrefersReducedMotion(): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return false;
  return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
}

function defaultSimTimeline(speed: TimelinePlaybackSpeed = 1): SimTimelineState {
  return {
    currentStep: null,
    compareStep: null,
    playing: false,
    speed,
  };
}

function initialViewState(): WorkspaceViewState {
  return {
    activeViewId: null,
    activePresetKey: null,
    layoutDirty: false,
    layoutError: null,
    layoutPositions: {},
    pinnedComponentIds: [],
    layoutAlgorithm: 'manual',
    hasSavedCamera: false,
    viewHistory: { past: [], future: [] },
    builtinLayersRegistry: null,
    builtinOverlaysRegistry: null,
    builtinPresetsRegistry: null,
    layerPanelOpen: false,
    overlayPanelOpen: false,
    activeOverlayKey: null,
    activeSimDimension: null,
    causalReveal: null,
    simTimeline: defaultSimTimeline(),
    overlayReducedMotion: detectPrefersReducedMotion(),
    showEmptyLayers: false,
    layerVisibility: {},
    layerOpacity: {},
    soloLayerKeys: [],
    soloOthersMode: 'ghost',
    preSoloVisibilitySnapshot: null,
    inSoloVisibilityOverrides: {},
    customMembershipsByUid: {},
    strictExcludeLayers: {},
    layerLocks: {},
    multiLayerPolicy: 'union',
    multiLayerLockPolicy: 'any_locked',
    globalGhostOpacity: 0.28,
    elementOpacity: { components: 1, edges: 1, labels: 1 },
    dimUnselected: false,
    overrideHiddenComponentIds: [],
    tempRevealedComponentIds: [],
    tempRevealedLayerKeys: [],
    masterFilter: defaultMasterFilter(),
    edgeVisibilityMode: 'all',
    selectedEdgeTypes: [],
    showHiddenDepStubs: true,
    neighborhoodHighlight: null,
    activeOverlayIds: [],
    camera: { x: 0, y: 0, zoom: 1 },
    uiMode: 'basic',
    activeWorkspaceKey: 'general',
    builtinWorkspacesRegistry: null,
    focusScope: null,
    navHistory: [],
    explorerPerspective: 'infrastructure',
    leftSidebarMode: 'catalog',
    analysisDrawerOpen: false,
    theme: 'dark',
    colorblindPalette: 'default',
    locale: 'pl',
    density: 'comfortable',
    showMiniMap: true,
    resourceProfile: 'balanced',
    performanceProfilerEnabled: false,
    displayCurrency: 'PLN',
  };
}

function initialState(): WorkspaceStoreState {
  return {
    domain: {
      twinId: '',
      revision: 0,
      dirty: false,
      domainSignature: '',
    },
    simulationCache: {},
    latestSimByTwin: {},
    view: initialViewState(),
  };
}

function clamp01(val: number): number {
  return Math.round(Math.max(0, Math.min(1, val)) * 100) / 100;
}

class WorkspaceStore {
  private state: WorkspaceStoreState = initialState();
  private listeners = new Set<() => void>();

  getState = (): WorkspaceStoreState => this.state;

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  };

  private emit(): void {
    for (const listener of this.listeners) listener();
  }

  private patchView(patch: Partial<WorkspaceViewState>): void {
    this.state = {
      ...this.state,
      view: { ...this.state.view, ...patch },
    };
    this.emit();
  }

  reset(): void {
    this.state = initialState();
    this.emit();
  }

  syncDomain(twinId: string, revision: number, model: InfraModel, dirty: boolean): void {
    const domainSignature = computeDomainSignature(model);
    if (
      this.state.domain.twinId === twinId &&
      this.state.domain.revision === revision &&
      this.state.domain.dirty === dirty &&
      this.state.domain.domainSignature === domainSignature
    ) {
      return;
    }
    const twinChanged = this.state.domain.twinId !== '' && this.state.domain.twinId !== twinId;
    this.state = {
      ...this.state,
      domain: { twinId, revision, dirty, domainSignature },
      ...(twinChanged
        ? {
            view: {
              ...this.state.view,
              ...(this.state.view.causalReveal
                ? {
                    causalReveal: null,
                    tempRevealedComponentIds: [],
                    tempRevealedLayerKeys: [],
                  }
                : {}),
              layoutPositions: {},
              pinnedComponentIds: [],
              layoutAlgorithm: 'manual' as LayoutAlgorithm,
              layoutDirty: false,
              layoutError: null,
              hasSavedCamera: false,
              viewHistory: { past: [], future: [] },
              simTimeline: defaultSimTimeline(this.state.view.simTimeline.speed),
            },
          }
        : {}),
    };
    this.emit();
  }

  /**
   * Presentation-only layout update (drag / auto-layout):
   * NEVER marks `domain.dirty`, NEVER changes `domain.revision`, NEVER invalidates `simulationCache`.
   */
  updatePresentationLayout(positions: Record<string, Position>): void {
    this.patchView({
      layoutDirty: true,
      layoutError: null,
      layoutPositions: { ...this.state.view.layoutPositions, ...positions },
    });
  }

  markLayoutSaved(): void {
    if (!this.state.view.layoutDirty && this.state.view.layoutError === null) return;
    this.patchView({ layoutDirty: false, layoutError: null });
  }

  markLayoutSaveFailed(message: string): void {
    this.patchView({ layoutDirty: false, layoutError: message });
  }

  setBuiltinLayersRegistry(registry: BuiltinLayersRegistryResponse): void {
    this.patchView({ builtinLayersRegistry: registry });
  }

  setLayerPanelOpen(open: boolean): void {
    this.patchView({ layerPanelOpen: open });
  }

  toggleLayerPanel(): void {
    this.patchView({ layerPanelOpen: !this.state.view.layerPanelOpen });
  }

  setShowEmptyLayers(show: boolean): void {
    this.patchView({ showEmptyLayers: show });
  }

  setCustomMembershipsByUid(byUid: Record<string, CustomLayerMembershipInput[]>): void {
    this.patchView({ customMembershipsByUid: byUid });
  }

  unlockEditLayers(layerKeys: string[]): void {
    const nextLocks = { ...this.state.view.layerLocks };
    for (const k of layerKeys) {
      const cur = nextLocks[k] ?? { layout: false, config: false, edit: false };
      nextLocks[k] = { ...cur, edit: false };
    }
    const nextSoloOthers =
      this.state.view.soloOthersMode === 'ghost_readonly' ? 'ghost' : this.state.view.soloOthersMode;
    this.patchView({
      layerLocks: nextLocks,
      soloOthersMode: nextSoloOthers,
    });
  }

  private captureHistorySnapshot(label: string): ViewHistorySnapshot {
    const v = this.state.view;
    return {
      label,
      layoutPositions: { ...v.layoutPositions },
      pinnedComponentIds: [...v.pinnedComponentIds],
      layoutAlgorithm: v.layoutAlgorithm,
      layerVisibility: { ...v.layerVisibility },
      layerOpacity: { ...v.layerOpacity },
      soloLayerKeys: [...v.soloLayerKeys],
      activeOverlayKey: v.activeOverlayKey,
      camera: { ...v.camera },
    };
  }

  /**
   * VIEW-PRESET-21 (INFRA-177): Push presentation snapshot onto bounded View Undo/Redo stack (max 50).
   */
  pushViewHistory(label: string): void {
    const snap = this.captureHistorySnapshot(label);
    const nextPast = [...this.state.view.viewHistory.past, snap].slice(-50);
    this.patchView({
      viewHistory: { past: nextPast, future: [] },
    });
  }

  /**
   * VIEW-PRESET-17 (INFRA-177): Hydrate per-view positions, pinned nodes, and layout algorithm
   * when loading/switching a saved view without mutating domain model.
   */
  hydrateViewLayout(
    positions: Record<string, Position>,
    pinnedIds: string[],
    algorithm: LayoutAlgorithm = 'manual',
    camera?: { x: number; y: number; zoom: number } | null
  ): void {
    this.patchView({
      layoutPositions: { ...positions },
      pinnedComponentIds: Array.from(new Set(pinnedIds)),
      layoutAlgorithm: algorithm,
      layoutDirty: false,
      layoutError: null,
      ...(camera ? { camera: { ...camera }, hasSavedCamera: true } : {}),
      viewHistory: { past: [], future: [] },
    });
  }

  /**
   * VIEW-PRESET-20 (INFRA-177): Pin or unpin an individual component in the active view
   * so it stays fixed during drag and explicit auto-layout.
   */
  togglePinComponent(componentId: string): boolean {
    const cur = this.state.view.pinnedComponentIds;
    const isPinned = cur.includes(componentId);
    const snap = this.captureHistorySnapshot(isPinned ? 'Odepnij wezel' : 'Przypnij wezel');
    const nextPast = [...this.state.view.viewHistory.past, snap].slice(-50);
    const nextPinned = isPinned ? cur.filter((id) => id !== componentId) : [...cur, componentId];
    this.patchView({
      pinnedComponentIds: nextPinned,
      viewHistory: { past: nextPast, future: [] },
    });
    return !isPinned;
  }

  /**
   * VIEW-PRESET-19 (INFRA-177): Apply explicit auto-layout coordinates with undo support
   * without ever touching domain model, revision, or simulation cache.
   */
  applyAutoLayoutPositions(positions: Record<string, Position>, algorithm: LayoutAlgorithm): void {
    const snap = this.captureHistorySnapshot(`Auto-layout: ${algorithm}`);
    const nextPast = [...this.state.view.viewHistory.past, snap].slice(-50);
    this.patchView({
      layoutPositions: { ...this.state.view.layoutPositions, ...positions },
      layoutAlgorithm: algorithm,
      layoutDirty: true,
      layoutError: null,
      viewHistory: { past: nextPast, future: [] },
    });
  }

  /**
   * VIEW-PRESET-21 (INFRA-177): Undo last presentation change (drag, auto-layout, pin, visibility, camera).
   */
  undoViewAction(): {
    cameraChanged: boolean;
    camera: { x: number; y: number; zoom: number };
    layoutPositions: Record<string, Position>;
    pinnedComponentIds: string[];
    layoutAlgorithm: LayoutAlgorithm;
  } | null {
    const { past, future } = this.state.view.viewHistory;
    if (past.length === 0) return null;
    const prev = past[past.length - 1];
    const currentSnap = this.captureHistorySnapshot(prev.label);
    const curCam = this.state.view.camera;
    const cameraChanged =
      curCam.x !== prev.camera.x || curCam.y !== prev.camera.y || curCam.zoom !== prev.camera.zoom;

    this.patchView({
      layoutPositions: { ...prev.layoutPositions },
      pinnedComponentIds: [...prev.pinnedComponentIds],
      layoutAlgorithm: prev.layoutAlgorithm,
      layerVisibility: { ...prev.layerVisibility },
      layerOpacity: { ...prev.layerOpacity },
      soloLayerKeys: [...prev.soloLayerKeys],
      activeOverlayKey: prev.activeOverlayKey,
      activeOverlayIds: prev.activeOverlayKey ? [prev.activeOverlayKey] : [],
      camera: { ...prev.camera },
      viewHistory: {
        past: past.slice(0, -1),
        future: [currentSnap, ...future].slice(0, 50),
      },
    });
    return {
      cameraChanged,
      camera: { ...prev.camera },
      layoutPositions: { ...prev.layoutPositions },
      pinnedComponentIds: [...prev.pinnedComponentIds],
      layoutAlgorithm: prev.layoutAlgorithm,
    };
  }

  /**
   * VIEW-PRESET-21 (INFRA-177): Redo previously undone presentation change.
   */
  redoViewAction(): {
    cameraChanged: boolean;
    camera: { x: number; y: number; zoom: number };
    layoutPositions: Record<string, Position>;
    pinnedComponentIds: string[];
    layoutAlgorithm: LayoutAlgorithm;
  } | null {
    const { past, future } = this.state.view.viewHistory;
    if (future.length === 0) return null;
    const next = future[0];
    const currentSnap = this.captureHistorySnapshot(next.label);
    const curCam = this.state.view.camera;
    const cameraChanged =
      curCam.x !== next.camera.x || curCam.y !== next.camera.y || curCam.zoom !== next.camera.zoom;

    this.patchView({
      layoutPositions: { ...next.layoutPositions },
      pinnedComponentIds: [...next.pinnedComponentIds],
      layoutAlgorithm: next.layoutAlgorithm,
      layerVisibility: { ...next.layerVisibility },
      layerOpacity: { ...next.layerOpacity },
      soloLayerKeys: [...next.soloLayerKeys],
      activeOverlayKey: next.activeOverlayKey,
      activeOverlayIds: next.activeOverlayKey ? [next.activeOverlayKey] : [],
      camera: { ...next.camera },
      viewHistory: {
        past: [...past, currentSnap].slice(-50),
        future: future.slice(1),
      },
    });
    return {
      cameraChanged,
      camera: { ...next.camera },
      layoutPositions: { ...next.layoutPositions },
      pinnedComponentIds: [...next.pinnedComponentIds],
      layoutAlgorithm: next.layoutAlgorithm,
    };
  }

  /**
   * Set layer visibility mode. Respects Lock Config guard if enabled on that layer.
   * Deliberate changes made during Solo are tracked so clearSolo() merges them without data loss.
   */
  setLayerVisibility(layerKey: string, mode: LayerVisibilityMode): void {
    if (mode === 'solo') {
      this.toggleSoloLayer(layerKey);
      return;
    }
    if (this.state.view.layerLocks[layerKey]?.config) {
      return;
    }
    const prevMode = this.state.view.layerVisibility[layerKey] ?? 'visible';
    const historyPatch =
      prevMode !== mode
        ? {
            viewHistory: {
              past: [
                ...this.state.view.viewHistory.past,
                this.captureHistorySnapshot(`Warstwa ${layerKey}: ${mode}`),
              ].slice(-50),
              future: [],
            },
          }
        : {};
    const inSolo = this.state.view.soloLayerKeys.length > 0;
    this.patchView({
      layerVisibility: { ...this.state.view.layerVisibility, [layerKey]: mode },
      ...historyPatch,
      ...(inSolo
        ? {
            inSoloVisibilityOverrides: {
              ...this.state.view.inSoloVisibilityOverrides,
              [layerKey]: mode,
            },
          }
        : {}),
    });
  }

  /**
   * VIEW-LAYER-08..09: Toggle Solo / Focus mode on one or multiple layers while preserving
   * exact pre-Solo layerVisibility snapshot for lossless restoration upon exit.
   */
  toggleSoloLayer(layerKey: string): void {
    const curSolo = this.state.view.soloLayerKeys;
    const exists = curSolo.includes(layerKey);
    if (exists) {
      const remaining = curSolo.filter((k) => k !== layerKey);
      if (remaining.length === 0) {
        this.clearSolo();
      } else {
        this.patchView({ soloLayerKeys: remaining });
      }
      return;
    }
    const isEntering = curSolo.length === 0;
    const snapshot =
      this.state.view.preSoloVisibilitySnapshot ?? { ...this.state.view.layerVisibility };
    this.patchView({
      soloLayerKeys: [...curSolo, layerKey],
      preSoloVisibilitySnapshot: snapshot,
      ...(isEntering ? { inSoloVisibilityOverrides: {} } : {}),
    });
  }

  /**
   * INFRA-197: Exit Solo restoring pre-Solo snapshot while merging deliberate in-Solo edits
   * and strictly respecting Lock Config on locked layers.
   */
  clearSolo(): void {
    const snapshot = this.state.view.preSoloVisibilitySnapshot;
    const current = this.state.view.layerVisibility;
    const overrides = this.state.view.inSoloVisibilityOverrides;
    const locks = this.state.view.layerLocks;

    const merged: Record<string, LayerVisMode> = snapshot ? { ...snapshot } : { ...current };
    // Apply deliberate visibility edits made during Solo
    for (const [k, v] of Object.entries(overrides)) {
      merged[k] = v;
    }
    // Never overwrite layers protected by Lock Config
    for (const [k, lock] of Object.entries(locks)) {
      if (lock?.config) {
        if (k in current) merged[k] = current[k];
        else delete merged[k];
      }
    }

    this.patchView({
      soloLayerKeys: [],
      preSoloVisibilitySnapshot: null,
      inSoloVisibilityOverrides: {},
      layerVisibility: merged,
    });
  }

  setSoloOthersMode(mode: SoloOthersMode): void {
    this.patchView({ soloOthersMode: mode });
  }

  setLayerOpacity(layerKey: string, opacity: number): void {
    if (this.state.view.layerLocks[layerKey]?.config) return;
    this.patchView({
      layerOpacity: { ...this.state.view.layerOpacity, [layerKey]: clamp01(opacity) },
    });
  }

  clearLayerOpacity(layerKey: string): void {
    if (this.state.view.layerLocks[layerKey]?.config) return;
    const next = { ...this.state.view.layerOpacity };
    delete next[layerKey];
    this.patchView({ layerOpacity: next });
  }

  setGlobalGhostOpacity(opacity: number): void {
    this.patchView({ globalGhostOpacity: clamp01(opacity) });
  }

  setElementOpacity(patch: Partial<{ components: number; edges: number; labels: number }>): void {
    const cur = this.state.view.elementOpacity;
    this.patchView({
      elementOpacity: {
        components: patch.components !== undefined ? clamp01(patch.components) : cur.components,
        edges: patch.edges !== undefined ? clamp01(patch.edges) : cur.edges,
        labels: patch.labels !== undefined ? clamp01(patch.labels) : cur.labels,
      },
    });
  }

  setDimUnselected(dim: boolean): void {
    this.patchView({ dimUnselected: dim });
  }

  setLayerStrictExclude(layerKey: string, strict: boolean): void {
    if (this.state.view.layerLocks[layerKey]?.config) return;
    this.patchView({
      strictExcludeLayers: { ...this.state.view.strictExcludeLayers, [layerKey]: strict },
    });
  }

  setLayerLock(layerKey: string, patch: Partial<LayerLockState>): void {
    const cur = this.state.view.layerLocks[layerKey] ?? { layout: false, config: false, edit: false };
    this.patchView({
      layerLocks: {
        ...this.state.view.layerLocks,
        [layerKey]: { ...cur, ...patch },
      },
    });
  }

  setMultiLayerPolicy(policy: MultiLayerPolicy): void {
    this.patchView({ multiLayerPolicy: policy });
  }

  setMultiLayerLockPolicy(policy: MultiLayerLockPolicy): void {
    this.patchView({ multiLayerLockPolicy: policy });
  }

  toggleOverrideHideComponent(componentId: string): void {
    const cur = this.state.view.overrideHiddenComponentIds;
    const next = cur.includes(componentId)
      ? cur.filter((id) => id !== componentId)
      : [...cur, componentId];
    this.patchView({ overrideHiddenComponentIds: next });
  }

  revealComponentTemporarily(componentId: string): void {
    if (this.state.view.tempRevealedComponentIds.includes(componentId)) return;
    this.patchView({
      tempRevealedComponentIds: [...this.state.view.tempRevealedComponentIds, componentId],
    });
  }

  revealLayerTemporarily(layerKey: string): void {
    if (this.state.view.tempRevealedLayerKeys.includes(layerKey)) return;
    this.patchView({
      tempRevealedLayerKeys: [...this.state.view.tempRevealedLayerKeys, layerKey],
    });
  }

  clearTemporaryReveals(): void {
    this.patchView({
      tempRevealedComponentIds: [],
      tempRevealedLayerKeys: [],
    });
  }

  setMasterFilter(patch: Partial<VisibilityMasterFilter>): void {
    this.patchView({
      masterFilter: { ...this.state.view.masterFilter, ...patch },
    });
  }

  setEdgeVisibilityMode(mode: EdgeVisibilityMode): void {
    this.patchView({ edgeVisibilityMode: mode });
  }

  setSelectedEdgeTypes(types: string[]): void {
    this.patchView({ selectedEdgeTypes: [...types] });
  }

  toggleSelectedEdgeType(typeKey: string): void {
    const cur = this.state.view.selectedEdgeTypes;
    const next = cur.includes(typeKey) ? cur.filter((t) => t !== typeKey) : [...cur, typeKey];
    this.patchView({ selectedEdgeTypes: next });
  }

  setShowHiddenDepStubs(show: boolean): void {
    this.patchView({ showHiddenDepStubs: show });
  }

  setNeighborhoodHighlight(rootId: string, hops: 1 | 2 | 3 = 1): void {
    this.patchView({ neighborhoodHighlight: { rootId, hops } });
  }

  clearNeighborhoodHighlight(): void {
    if (!this.state.view.neighborhoodHighlight) return;
    this.patchView({ neighborhoodHighlight: null });
  }

  resetLayerView(): void {
    const keepRegistry = this.state.view.builtinLayersRegistry;
    const keepOverlayRegistry = this.state.view.builtinOverlaysRegistry;
    const keepPresetRegistry = this.state.view.builtinPresetsRegistry;
    const keepWorkspacesRegistry = this.state.view.builtinWorkspacesRegistry;
    const keepWorkspaceKey = this.state.view.activeWorkspaceKey;
    const keepOpen = this.state.view.layerPanelOpen;
    const keepOverlayOpen = this.state.view.overlayPanelOpen;
    const keepOverlayKey = this.state.view.activeOverlayKey;
    const keepOverlayIds = this.state.view.activeOverlayIds;
    const keepReducedMotion = this.state.view.overlayReducedMotion;
    const keepUiMode = this.state.view.uiMode;
    const keepTheme = this.state.view.theme;
    const keepPalette = this.state.view.colorblindPalette;
    const keepLocale = this.state.view.locale;
    const keepDensity = this.state.view.density;
    const keepMiniMap = this.state.view.showMiniMap;
    const keepResourceProfile = this.state.view.resourceProfile;
    const keepProfiler = this.state.view.performanceProfilerEnabled;
    const keepCurrency = this.state.view.displayCurrency;
    const keepSidebarMode = this.state.view.leftSidebarMode;
    const keepPerspective = this.state.view.explorerPerspective;
    const keepDrawer = this.state.view.analysisDrawerOpen;
    const keepCustom = this.state.view.customMembershipsByUid;
    this.patchView({
      ...initialViewState(),
      builtinLayersRegistry: keepRegistry,
      builtinOverlaysRegistry: keepOverlayRegistry,
      builtinPresetsRegistry: keepPresetRegistry,
      builtinWorkspacesRegistry: keepWorkspacesRegistry,
      activeWorkspaceKey: keepWorkspaceKey,
      layerPanelOpen: keepOpen,
      overlayPanelOpen: keepOverlayOpen,
      activeOverlayKey: keepOverlayKey,
      activeOverlayIds: keepOverlayIds,
      overlayReducedMotion: keepReducedMotion,
      uiMode: keepUiMode,
      theme: keepTheme,
      colorblindPalette: keepPalette,
      locale: keepLocale,
      density: keepDensity,
      showMiniMap: keepMiniMap,
      resourceProfile: keepResourceProfile,
      performanceProfilerEnabled: keepProfiler,
      displayCurrency: keepCurrency,
      leftSidebarMode: keepSidebarMode,
      explorerPerspective: keepPerspective,
      analysisDrawerOpen: keepDrawer,
      customMembershipsByUid: keepCustom,
    });
  }

  setBuiltinPresetsRegistry(registry: BuiltinPresetsRegistryResponse): void {
    this.patchView({ builtinPresetsRegistry: registry });
  }

  /**
   * VIEW-PRESET-01..12 (INFRA-175): Atomically apply one of the 11 built-in presets
   * without ever touching domain model, revision, or triggering model saves.
   * Respects Lock Config on locked layers, clears stale dim/neighborhood/causal reveal,
   * and preserves user search/category filters while applying preset flags.
   */
  applyBuiltinPreset(preset: BuiltinPresetDef): void {
    const curVis = this.state.view.layerVisibility;
    const locks = this.state.view.layerLocks;
    const nextVis: Record<string, LayerVisMode> = { ...preset.layer_visibility };
    for (const [layerKey, lock] of Object.entries(locks)) {
      if (lock?.config) {
        if (layerKey in curVis) nextVis[layerKey] = curVis[layerKey];
        else delete nextVis[layerKey];
      }
    }

    const curReveal = this.state.view.causalReveal;
    const addedSet = new Set(curReveal?.addedComponentIds ?? []);
    const remainingTemp = this.state.view.tempRevealedComponentIds.filter((id) => !addedSet.has(id));
    const leavingSavedView = this.state.view.activeViewId !== null;

    this.patchView({
      activeViewId: null,
      activePresetKey: preset.key,
      ...(leavingSavedView
        ? {
            layoutPositions: {},
            pinnedComponentIds: [],
            layoutAlgorithm: 'manual' as LayoutAlgorithm,
            layoutDirty: false,
            layoutError: null,
            hasSavedCamera: false,
            viewHistory: { past: [], future: [] },
          }
        : {}),
      layerVisibility: nextVis,
      soloLayerKeys: [],
      preSoloVisibilitySnapshot: null,
      inSoloVisibilityOverrides: {},
      strictExcludeLayers: {},
      overrideHiddenComponentIds: [],
      tempRevealedComponentIds: remainingTemp,
      tempRevealedLayerKeys: [],
      causalReveal: null,
      simTimeline: defaultSimTimeline(this.state.view.simTimeline.speed),
      dimUnselected: false,
      neighborhoodHighlight: null,
      activeOverlayKey: preset.active_overlay_key,
      activeOverlayIds: preset.active_overlay_key ? [preset.active_overlay_key] : [],
      activeSimDimension: null,
      edgeVisibilityMode: preset.edge_mode,
      masterFilter: {
        ...this.state.view.masterFilter,
        onlyWarnings: preset.master_filter.only_warnings,
        onlyWithCves: preset.master_filter.only_with_cves,
      },
    });
  }

  /**
   * VIEW-PRESET-13..16 (INFRA-176): Atomically apply a saved view configuration
   * without touching domain model, revision, or simulation cache.
   * Respects Lock Config on locked layers and preserves open panel state.
   */
  applySavedViewState(patch: Partial<WorkspaceViewState>): void {
    const curView = this.state.view;
    const base = initialViewState();

    // Respect Lock Config on currently locked layers (never alter visibility/opacity/strict/lock)
    const mergedVis: Record<string, LayerVisMode> = { ...(patch.layerVisibility ?? base.layerVisibility) };
    const mergedOp: Record<string, number> = { ...(patch.layerOpacity ?? base.layerOpacity) };
    const mergedStrict: Record<string, boolean> = { ...(patch.strictExcludeLayers ?? base.strictExcludeLayers) };
    const mergedLocks: Record<string, LayerLockState> = { ...(patch.layerLocks ?? base.layerLocks) };

    for (const [layerKey, lock] of Object.entries(curView.layerLocks)) {
      if (lock?.config) {
        if (layerKey in curView.layerVisibility) mergedVis[layerKey] = curView.layerVisibility[layerKey];
        else delete mergedVis[layerKey];
        if (layerKey in curView.layerOpacity) mergedOp[layerKey] = curView.layerOpacity[layerKey];
        else delete mergedOp[layerKey];
        if (layerKey in curView.strictExcludeLayers) {
          mergedStrict[layerKey] = curView.strictExcludeLayers[layerKey];
        } else {
          delete mergedStrict[layerKey];
        }
        mergedLocks[layerKey] = { ...lock };
      }
    }

    const switchingView =
      patch.activeViewId !== undefined && patch.activeViewId !== curView.activeViewId;

    this.patchView({
      ...base,
      builtinLayersRegistry: curView.builtinLayersRegistry,
      builtinOverlaysRegistry: curView.builtinOverlaysRegistry,
      builtinPresetsRegistry: curView.builtinPresetsRegistry,
      customMembershipsByUid: curView.customMembershipsByUid,
      overlayReducedMotion: curView.overlayReducedMotion,
      layerPanelOpen: curView.layerPanelOpen,
      overlayPanelOpen: curView.overlayPanelOpen,
      layoutPositions: switchingView ? {} : curView.layoutPositions,
      layoutDirty: switchingView ? false : curView.layoutDirty,
      layoutError: switchingView ? null : curView.layoutError,
      simTimeline: defaultSimTimeline(curView.simTimeline.speed),
      ...patch,
      layerVisibility: mergedVis,
      layerOpacity: mergedOp,
      strictExcludeLayers: mergedStrict,
      layerLocks: mergedLocks,
    });
  }

  setCamera(camera: { x: number; y: number; zoom: number }): void {
    const cur = this.state.view.camera;
    if (cur.x === camera.x && cur.y === camera.y && cur.zoom === camera.zoom) return;
    this.patchView({
      camera: {
        x: Number.isFinite(camera.x) ? camera.x : cur.x,
        y: Number.isFinite(camera.y) ? camera.y : cur.y,
        zoom: Number.isFinite(camera.zoom) ? camera.zoom : cur.zoom,
      },
    });
  }

  setActiveViewId(viewId: string | null): void {
    this.patchView({ activeViewId: viewId });
  }

  setSimTimelineStep(step: number | null): void {
    this.patchView({
      simTimeline: {
        ...this.state.view.simTimeline,
        currentStep: step === null ? null : Math.max(0, Math.floor(step)),
      },
    });
  }

  setSimTimelineCompareStep(step: number | null): void {
    this.patchView({
      simTimeline: {
        ...this.state.view.simTimeline,
        compareStep: step === null ? null : Math.max(0, Math.floor(step)),
      },
    });
  }

  setSimTimelinePlaying(playing: boolean): void {
    this.patchView({
      simTimeline: {
        ...this.state.view.simTimeline,
        playing,
      },
    });
  }

  setSimTimelineSpeed(speed: TimelinePlaybackSpeed): void {
    this.patchView({
      simTimeline: {
        ...this.state.view.simTimeline,
        speed,
      },
    });
  }

  resetSimTimeline(): void {
    this.patchView({
      simTimeline: defaultSimTimeline(this.state.view.simTimeline.speed),
    });
  }

  setActiveSimDimension(dimension: SimulationDimension | null): void {
    this.patchView({ activeSimDimension: dimension });
  }

  /**
   * VIEW-SIM-10 (INFRA-170): Losslessly reveal hidden causal path & root causes
   * WITHOUT permanently modifying layerVisibility or losing manual reveals made before/during reveal.
   */
  revealCausalPath(
    componentIds: string[],
    edgeIds: string[],
    reason: string,
    dimUnrelated = true
  ): void {
    const curTemp = this.state.view.tempRevealedComponentIds;
    const curTempSet = new Set(curTemp);
    const existing = this.state.view.causalReveal;
    const existingSnap = existing?.previousSnapshot ?? {
      tempRevealedComponentIds: [...curTemp],
      tempRevealedLayerKeys: [...this.state.view.tempRevealedLayerKeys],
      dimUnselected: this.state.view.dimUnselected,
    };

    const newlyAdded = componentIds.filter((id) => !curTempSet.has(id));
    const mergedTemp = Array.from(new Set([...curTemp, ...componentIds]));
    const mergedRevealedNodes = Array.from(
      new Set([...(existing?.revealedComponentIds ?? []), ...componentIds])
    );
    const mergedAdded = Array.from(
      new Set([...(existing?.addedComponentIds ?? []), ...newlyAdded])
    );
    const mergedEdges = Array.from(
      new Set([...(existing?.revealedEdgeIds ?? []), ...edgeIds])
    );

    this.patchView({
      tempRevealedComponentIds: mergedTemp,
      causalReveal: {
        active: true,
        revealedComponentIds: mergedRevealedNodes,
        addedComponentIds: mergedAdded,
        revealedEdgeIds: mergedEdges,
        dimUnrelated,
        reason,
        previousSnapshot: existingSnap,
      },
    });
  }

  /**
   * VIEW-SIM-10 (INFRA-170): Lossless 1-click "Wroc do widoku" removing ONLY IDs added by causal reveal
   * while preserving any manual reveals made by the user in the meantime.
   */
  restoreViewFromCausalReveal(): void {
    const cr = this.state.view.causalReveal;
    if (!cr) return;
    const addedSet = new Set(cr.addedComponentIds);
    const restoredTemp = this.state.view.tempRevealedComponentIds.filter((id) => !addedSet.has(id));
    this.patchView({
      tempRevealedComponentIds: restoredTemp,
      tempRevealedLayerKeys: [...cr.previousSnapshot.tempRevealedLayerKeys],
      dimUnselected: cr.previousSnapshot.dimUnselected,
      causalReveal: null,
    });
  }

  recordSimulationVisualization(twinId: string, output: SimulationVisualizationOutput): void {
    if (!twinId) return;
    const prev = this.state.latestSimByTwin[twinId] ?? {};
    const slot = output.simulation_kind === 'failure' ? 'failure' : 'attack';
    const activeOv = this.state.view.activeOverlayKey ?? '';
    const activeKindMatches =
      slot === 'failure'
        ? activeOv === 'sim_failure_propagation' ||
          activeOv === 'sim_recovery_sequence' ||
          activeOv === 'sim_scenario_diff'
        : activeOv === 'sim_attack_paths' ||
          activeOv === 'sim_blast_radius' ||
          activeOv === 'sim_scenario_diff';
    this.state = {
      ...this.state,
      latestSimByTwin: {
        ...this.state.latestSimByTwin,
        [twinId]: {
          ...prev,
          [slot]: output,
        },
      },
      ...(this.state.domain.twinId === twinId && activeKindMatches
        ? {
            view: {
              ...this.state.view,
              simTimeline: defaultSimTimeline(this.state.view.simTimeline.speed),
            },
          }
        : {}),
    };
    this.emit();
  }

  getLatestSimulationVisualization(
    twinId: string,
    kind: 'attack' | 'failure'
  ): SimulationVisualizationOutput | null {
    return this.state.latestSimByTwin[twinId]?.[kind] ?? null;
  }

  setBuiltinOverlaysRegistry(registry: BuiltinOverlaysRegistryResponse): void {
    this.patchView({ builtinOverlaysRegistry: registry });
  }

  setOverlayPanelOpen(open: boolean): void {
    this.patchView({ overlayPanelOpen: open });
  }

  toggleOverlayPanel(): void {
    this.patchView({ overlayPanelOpen: !this.state.view.overlayPanelOpen });
  }

  setActiveOverlayKey(overlayKey: string | null): void {
    const changed = this.state.view.activeOverlayKey !== overlayKey;
    this.patchView({
      activeOverlayKey: overlayKey,
      activeOverlayIds: overlayKey ? [overlayKey] : [],
      ...(changed
        ? { simTimeline: defaultSimTimeline(this.state.view.simTimeline.speed) }
        : {}),
    });
  }

  setOverlayReducedMotion(reduced: boolean): void {
    this.patchView({ overlayReducedMotion: reduced });
  }

  setActiveOverlays(overlayIds: string[]): void {
    this.patchView({
      activeOverlayIds: [...overlayIds],
      activeOverlayKey: overlayIds[0] ?? null,
    });
  }

  setUiMode(mode: 'basic' | 'advanced'): void {
    this.patchView({ uiMode: mode });
  }

  setBuiltinWorkspacesRegistry(registry: BuiltinWorkspacesRegistryResponse): void {
    this.patchView({ builtinWorkspacesRegistry: registry });
  }

  setActiveWorkspaceKey(workspaceKey: string): void {
    this.patchView({ activeWorkspaceKey: workspaceKey });
  }

  setTheme(theme: ThemeMode): void {
    this.patchView({ theme });
  }

  setColorblindPalette(colorblindPalette: ColorblindPalette): void {
    this.patchView({ colorblindPalette });
  }

  setLocale(locale: AppLocale): void {
    try {
      localStorage.setItem('infratwin_locale', locale);
    } catch {
      // ignore storage errors
    }
    this.patchView({ locale });
  }

  setDensity(density: UiDensity): void {
    this.patchView({ density });
  }

  setShowMiniMap(showMiniMap: boolean): void {
    this.patchView({ showMiniMap });
  }

  setResourceProfile(resourceProfile: 'eco' | 'balanced' | 'performance' | 'custom'): void {
    this.patchView({ resourceProfile });
  }

  setPerformanceProfilerEnabled(performanceProfilerEnabled: boolean): void {
    this.patchView({ performanceProfilerEnabled });
  }

  setDisplayCurrency(displayCurrency: 'PLN' | 'EUR' | 'USD' | 'GBP'): void {
    this.patchView({ displayCurrency });
  }

  setExplorerPerspective(explorerPerspective: ExplorerPerspective): void {
    this.patchView({ explorerPerspective });
  }

  setLeftSidebarMode(leftSidebarMode: 'catalog' | 'explorer'): void {
    this.patchView({ leftSidebarMode });
  }

  setAnalysisDrawerOpen(analysisDrawerOpen: boolean): void {
    this.patchView({ analysisDrawerOpen });
  }

  pushFocusScope(entry: FocusScopeEntry): void {
    const prev = this.state.view.focusScope;
    const nextHistory = prev
      ? [...this.state.view.navHistory.slice(-19), prev]
      : [...this.state.view.navHistory];
    this.patchView({
      focusScope: entry,
      navHistory: nextHistory,
    });
  }

  popFocusScope(): FocusScopeEntry | null {
    const hist = this.state.view.navHistory;
    if (hist.length === 0) {
      this.patchView({ focusScope: null, neighborhoodHighlight: null });
      return null;
    }
    const previous = hist[hist.length - 1];
    this.patchView({
      focusScope: previous,
      navHistory: hist.slice(0, -1),
    });
    return previous;
  }

  clearFocusScope(): void {
    this.patchView({
      focusScope: null,
      navHistory: [],
      neighborhoodHighlight: null,
    });
  }

  putSimulationCache(
    cacheKey: string,
    patch: Partial<Omit<SimulationCacheBucket, 'key'>>
  ): void {
    const existing: SimulationCacheBucket = this.state.simulationCache[cacheKey] ?? {
      key: cacheKey,
      analysisReport: null,
      activeImpact: null,
      vulnMatch: null,
      attackResult: null,
      failureResult: null,
      baselineAttackResult: null,
      baselineFailureResult: null,
      securityAssessment: null,
    };
    this.state = {
      ...this.state,
      simulationCache: {
        ...this.state.simulationCache,
        [cacheKey]: { ...existing, ...patch },
      },
    };
    this.emit();
  }

  pinAttackBaseline(cacheKey: string): void {
    const existing = this.state.simulationCache[cacheKey];
    if (!existing?.attackResult) return;
    this.putSimulationCache(cacheKey, { baselineAttackResult: existing.attackResult });
  }

  pinFailureBaseline(cacheKey: string): void {
    const existing = this.state.simulationCache[cacheKey];
    if (!existing?.failureResult) return;
    this.putSimulationCache(cacheKey, { baselineFailureResult: existing.failureResult });
  }

  getSimulationCache(cacheKey: string): SimulationCacheBucket | null {
    return this.state.simulationCache[cacheKey] ?? null;
  }
}

export const workspaceStore = new WorkspaceStore();

export interface LayoutSaveBatcherOptions {
  debounceMs?: number;
  saveFn: (
    twinId: string,
    positions: Record<string, Position>,
    options?: { keepalive?: boolean }
  ) => Promise<unknown>;
  onSaved?: (twinId: string) => void;
  onError?: (twinId: string, error: Error) => void;
}

/**
 * INFRA-193: Accumulates debounced presentation layout updates per twin without dropping earlier drags,
 * preserves in-flight mutations, reports persistence errors, and supports immediate/keepalive flush.
 */
export class LayoutSaveBatcher {
  private readonly debounceMs: number;
  private readonly saveFn: LayoutSaveBatcherOptions['saveFn'];
  private readonly onSaved?: LayoutSaveBatcherOptions['onSaved'];
  private readonly onError?: LayoutSaveBatcherOptions['onError'];
  private activeTwinId: string | null = null;
  private pending: Record<string, Position> = {};
  private timer: ReturnType<typeof setTimeout> | null = null;

  constructor(options: LayoutSaveBatcherOptions) {
    this.debounceMs = options.debounceMs ?? 400;
    this.saveFn = options.saveFn;
    this.onSaved = options.onSaved;
    this.onError = options.onError;
  }

  enqueue(twinId: string, positions: Record<string, Position>): void {
    if (!twinId || Object.keys(positions).length === 0) return;
    if (this.activeTwinId && this.activeTwinId !== twinId && Object.keys(this.pending).length > 0) {
      void this.flush({ keepalive: true });
    }
    this.activeTwinId = twinId;
    for (const [id, pos] of Object.entries(positions)) {
      this.pending[id] = { x: pos.x, y: pos.y };
    }
    if (this.timer) clearTimeout(this.timer);
    this.timer = setTimeout(() => {
      this.timer = null;
      void this.flush();
    }, this.debounceMs);
  }

  hasPending(): boolean {
    return Object.keys(this.pending).length > 0;
  }

  async flush(options?: { keepalive?: boolean }): Promise<void> {
    if (this.timer) {
      clearTimeout(this.timer);
      this.timer = null;
    }
    const twinId = this.activeTwinId;
    const keys = Object.keys(this.pending);
    if (!twinId || keys.length === 0) return;

    const batch: Record<string, Position> = {};
    for (const k of keys) {
      batch[k] = { ...this.pending[k] };
    }
    // Clear keys from pending before awaiting; if newer drags arrive during the request, they stay in `this.pending`.
    this.pending = {};

    try {
      await this.saveFn(twinId, batch, options);
      if (Object.keys(this.pending).length === 0) {
        this.onSaved?.(twinId);
      }
    } catch (err) {
      const error = err instanceof Error ? err : new Error(String(err));
      this.onError?.(twinId, error);
    }
  }

  dispose(): void {
    if (this.timer) {
      clearTimeout(this.timer);
      this.timer = null;
    }
    if (this.hasPending()) {
      void this.flush({ keepalive: true });
    }
  }
}

export function useWorkspaceStore<T>(selector: (state: WorkspaceStoreState) => T): T {
  return useSyncExternalStore(
    workspaceStore.subscribe,
    () => selector(workspaceStore.getState()),
    () => selector(workspaceStore.getState())
  );
}
