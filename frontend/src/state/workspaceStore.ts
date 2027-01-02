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
  BuiltinWorkspaceDef,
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
import { lookupLayerSetting, matchesLayerSet, type VisibilityMasterFilter } from '../utils/visibilityEngine';
import { findWorkspaceByKey } from '../utils/builtinWorkspaces';
import type { TimelinePlaybackSpeed } from '../utils/simulationTimeline';
import { DEFAULT_DOCK_SIZES, clampDockSize, type WorkspaceDock } from '../utils/workspaceDocks';
import type { GraphDetailMode } from '../utils/semanticZoom';
import {
  clampCameraState3D,
  createDefaultLayer3DState,
  DATA_GROWTH_OVERLAY_KEY,
  type CameraNavMode3D,
  type CameraPreset3D,
  type CameraProjection3D,
  type CameraState3D,
  type Layer3DState,
  type RenderMode,
  type ViewMode3D,
} from '../features/layer3d/types3d';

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
  selectedAttackPathId?: string | null;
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

export interface WorkspaceViewState {
  activeViewId: string | null;
  activePresetKey: string | null;
  layoutDirty: boolean;
  layoutError: string | null;
  layoutPositions: Record<string, Position>;
  pinnedComponentIds: string[];
  layoutAlgorithm: LayoutAlgorithm;
  hasSavedCamera: boolean;
  builtinLayersRegistry: BuiltinLayersRegistryResponse | null;
  builtinOverlaysRegistry: BuiltinOverlaysRegistryResponse | null;
  builtinPresetsRegistry: BuiltinPresetsRegistryResponse | null;
  layerPanelOpen: boolean;
  relationshipsPanelOpen: boolean;
  overlayPanelOpen: boolean;
  activeOverlayKey: string | null;
  activeSimDimension: SimulationDimension | null;
  causalReveal: CausalRevealState | null;
  simTimeline: SimTimelineState;
  overlayReducedMotion: boolean;
  showEmptyLayers: boolean;
  showOnlyPrimaryLayer: boolean;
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
  leftSidebarMode: 'catalog' | 'explorer' | 'signals' | 'actors' | 'flows' | 'sim_events' | null;
  behavioralLibrariesVersion: number;
  analysisDrawerOpen: boolean;
  inspectorPinned: boolean;
  dockSizes: Record<WorkspaceDock, number>;
  semanticZoomMode: GraphDetailMode;
  // INFRA-182 & INFRA-391: Theme, Colorblind Palette, Locale & Density
  theme: ThemeMode;
  colorblindPalette: ColorblindPalette;
  locale: AppLocale;
  density: UiDensity;
  showMiniMap: boolean;
  resourceProfile: 'eco' | 'balanced' | 'performance' | 'custom';
  performanceProfilerEnabled: boolean;
  displayCurrency: 'PLN' | 'EUR' | 'USD' | 'GBP';
  experimentalPlaygroundEnabled: boolean;
  // Experimental 3D Exploded Layer View (strictly presentation-only; never mutates InfraModel)
  layer3d: Layer3DState;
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
    builtinLayersRegistry: null,
    builtinOverlaysRegistry: null,
    builtinPresetsRegistry: null,
    layerPanelOpen: false,
    relationshipsPanelOpen: false,
    overlayPanelOpen: false,
    activeOverlayKey: null,
    activeSimDimension: null,
    causalReveal: null,
    simTimeline: defaultSimTimeline(),
    overlayReducedMotion: detectPrefersReducedMotion(),
    showEmptyLayers: false,
    showOnlyPrimaryLayer: false,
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
    leftSidebarMode: null,
    behavioralLibrariesVersion: 0,
    analysisDrawerOpen: false,
    inspectorPinned: false,
    dockSizes: { ...DEFAULT_DOCK_SIZES },
    semanticZoomMode: 'auto',
    theme: 'dark',
    colorblindPalette: 'default',
    locale: 'pl',
    density: 'comfortable',
    showMiniMap: false,
    resourceProfile: 'balanced',
    performanceProfilerEnabled: false,
    displayCurrency: 'PLN',
    experimentalPlaygroundEnabled: true,
    layer3d: createDefaultLayer3DState(),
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

type DockPreferences = Pick<WorkspaceViewState,
  'leftSidebarMode' | 'layerPanelOpen' | 'relationshipsPanelOpen' | 'overlayPanelOpen' | 'analysisDrawerOpen' |
  'dockSizes' | 'inspectorPinned' | 'semanticZoomMode'>;

type StoredDockPreferences = Partial<DockPreferences> & { showMiniMap?: boolean };
type ProjectPresentation = Pick<WorkspaceViewState, 'layerVisibility' | 'layerOpacity' | 'activeOverlayIds'>;
type PreferenceScope = { owner: string; projectId: string };
export type LayerTarget = string | { id: string; key: string };

const UNLOCKED_LAYER: LayerLockState = { layout: false, config: false, edit: false };

export function getWorkspaceLayerSetting<T>(settings: Record<string, T>, layer: LayerTarget, fallback: T): T {
  return typeof layer === 'string'
    ? lookupLayerSetting(settings, null, layer, fallback)
    : lookupLayerSetting(settings, layer.id, layer.key, fallback);
}

function layerStorageKey(layer: LayerTarget): string {
  return typeof layer === 'string' ? layer : layer.id;
}

function setLayerMapEntry<T>(map: Record<string, T>, layer: LayerTarget, value: T): Record<string, T> {
  const next = { ...map };
  if (typeof layer !== 'string' && layer.key !== layer.id) {
    delete next[layer.key];
  }
  next[layerStorageKey(layer)] = value;
  return next;
}

function deleteLayerMapEntry<T>(map: Record<string, T>, layer: LayerTarget): Record<string, T> {
  const next = { ...map };
  if (typeof layer !== 'string' && layer.key !== layer.id) {
    delete next[layer.key];
  }
  delete next[layerStorageKey(layer)];
  return next;
}

function dockPreferences(view: WorkspaceViewState): DockPreferences {
  return {
    leftSidebarMode: view.leftSidebarMode,
    layerPanelOpen: view.layerPanelOpen,
    relationshipsPanelOpen: view.relationshipsPanelOpen,
    overlayPanelOpen: view.overlayPanelOpen,
    analysisDrawerOpen: view.analysisDrawerOpen,
    dockSizes: view.dockSizes,
    inspectorPinned: view.inspectorPinned,
    semanticZoomMode: view.semanticZoomMode,
  };
}

function roleDockDefaults(workspace: BuiltinWorkspaceDef): DockPreferences {
  const defaults = dockPreferences(initialViewState());
  if (workspace.key === 'general') return defaults;
  const panels = workspace.default_panels;
  return {
    ...defaults,
    leftSidebarMode: panels.layers || panels.overlays ? null : panels.explorer ? 'explorer' : panels.catalog ? 'catalog' : null,
    layerPanelOpen: panels.layers,
    overlayPanelOpen: !panels.layers && panels.overlays,
    analysisDrawerOpen: panels.analysis_drawer,
  };
}

function readPreference<T>(key: string | null): T | null {
  if (!key) return null;
  try {
    return JSON.parse(localStorage.getItem(key) ?? 'null') as T | null;
  } catch {
    return null;
  }
}

function writePreference(key: string | null, value: unknown): void {
  if (!key) return;
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch {
    // The current view remains usable when storage is disabled.
  }
}

function loadDockPreferences(key: string | null): StoredDockPreferences {
    const saved = readPreference<StoredDockPreferences>(key);
    if (!saved || typeof saved !== 'object') return {};
    const left = saved.leftSidebarMode;
    const mode = saved.semanticZoomMode;
    const result: StoredDockPreferences = {};
    for (const field of ['layerPanelOpen', 'relationshipsPanelOpen', 'overlayPanelOpen', 'analysisDrawerOpen', 'inspectorPinned', 'showMiniMap'] as const) {
      if (typeof saved[field] === 'boolean') result[field] = saved[field];
    }
    if (
      left === null ||
      left === 'catalog' ||
      left === 'explorer' ||
      left === 'signals' ||
      left === 'actors' ||
      left === 'flows' ||
      left === 'sim_events'
    ) {
      result.leftSidebarMode = left;
    }
    if (mode === 'auto' || mode === 'overview' || mode === 'standard' || mode === 'detailed') result.semanticZoomMode = mode;
    if (saved.dockSizes) {
      result.dockSizes = {
        left: clampDockSize('left', saved.dockSizes.left),
        right: clampDockSize('right', saved.dockSizes.right),
        bottom: clampDockSize('bottom', saved.dockSizes.bottom),
      };
    }
    return result;
}

function loadProjectPresentation(key: string | null): ProjectPresentation | null {
  const stored = readPreference<Partial<ProjectPresentation>>(key);
  if (!stored || typeof stored !== 'object') return null;
  const visibility = Object.entries(stored.layerVisibility ?? {}).filter(
    ([, mode]) => mode === 'visible' || mode === 'ghost' || mode === 'hidden'
  );
  const opacity = Object.entries(stored.layerOpacity ?? {}).filter(
    ([, value]) => Number.isFinite(value) && value >= 0 && value <= 1
  );
  const overlays = Array.isArray(stored.activeOverlayIds)
    ? stored.activeOverlayIds.filter((id) => typeof id === 'string' && id.length > 0)
    : [];
  return {
    layerVisibility: Object.fromEntries(visibility),
    layerOpacity: Object.fromEntries(opacity),
    activeOverlayIds: overlays,
  };
}

class WorkspaceStore {
  private state: WorkspaceStoreState = initialState();
  private listeners = new Set<() => void>();
  private preferenceScope: PreferenceScope | null = null;
  private customLayerTargets: ReadonlyArray<Exclude<LayerTarget, string>> = [];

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
    this.preferenceScope = null;
    this.customLayerTargets = [];
    this.emit();
  }

  private dockStorageKey(workspace = this.state.view.activeWorkspaceKey): string | null {
    const scope = this.preferenceScope;
    return scope ? `infratwin_workspace_layout:${encodeURIComponent(scope.owner)}:${workspace}` : null;
  }

  private presentationStorageKey(): string | null {
    const scope = this.preferenceScope;
    const dockKey = this.dockStorageKey();
    return scope?.projectId && dockKey ? `${dockKey}:project:${encodeURIComponent(scope.projectId)}` : null;
  }

  private saveDockPreferences(patch: StoredDockPreferences = {}): void {
    const key = this.dockStorageKey();
    const { showMiniMap } = loadDockPreferences(key);
    writePreference(key, { ...dockPreferences(this.state.view), showMiniMap, ...patch });
  }

  private saveProjectPresentation(): void {
    const view = this.state.view;
    if (view.activeViewId) return;
    const preferences: ProjectPresentation = {
      layerVisibility: view.layerVisibility,
      layerOpacity: view.layerOpacity,
      activeOverlayIds: view.activeOverlayIds,
    };
    writePreference(this.presentationStorageKey(), preferences);
  }

  restoreProjectPresentation(): void {
    if (this.state.view.activeViewId) return;
    const saved = loadProjectPresentation(this.presentationStorageKey());
    if (!saved) return;
    const view = this.state.view;
    const layerVisibility = { ...saved.layerVisibility };
    const layerOpacity = { ...saved.layerOpacity };
    // Applying a profile may carry a Lock Config flag on a layer in the current view.
    for (const [key, lock] of Object.entries(view.layerLocks)) {
      if (!lock.config) continue;
      if (key in view.layerVisibility) layerVisibility[key] = view.layerVisibility[key];
      else delete layerVisibility[key];
      if (key in view.layerOpacity) layerOpacity[key] = view.layerOpacity[key];
      else delete layerOpacity[key];
    }
    this.patchView({
      ...saved,
      layerVisibility,
      layerOpacity,
      activeOverlayKey: saved.activeOverlayIds[0] ?? null,
      activeSimDimension: null,
      simTimeline: defaultSimTimeline(view.simTimeline.speed),
    });
  }

  invalidateWorkspacePreferences(resetDocks = false): void {
    this.preferenceScope = null;
    const base = initialViewState();
    const curL3 = this.state.view.layer3d;
    this.patchView({
      ...(resetDocks ? { ...dockPreferences(base), activeWorkspaceKey: base.activeWorkspaceKey } : {}),
      showMiniMap: base.showMiniMap,
      activeViewId: null,
      activePresetKey: null,
      showOnlyPrimaryLayer: base.showOnlyPrimaryLayer,
      layerVisibility: base.layerVisibility,
      layerOpacity: base.layerOpacity,
      edgeVisibilityMode: base.edgeVisibilityMode,
      selectedEdgeTypes: base.selectedEdgeTypes,
      customMembershipsByUid: {},
      strictExcludeLayers: base.strictExcludeLayers,
      layerLocks: base.layerLocks,
      soloLayerKeys: base.soloLayerKeys,
      preSoloVisibilitySnapshot: null,
      inSoloVisibilityOverrides: base.inSoloVisibilityOverrides,
      activeOverlayKey: null,
      activeOverlayIds: base.activeOverlayIds,
      activeSimDimension: null,
      causalReveal: null,
      simTimeline: base.simTimeline,
      focusScope: null,
      navHistory: base.navHistory,
      tempRevealedComponentIds: base.tempRevealedComponentIds,
      tempRevealedLayerKeys: base.tempRevealedLayerKeys,
      overrideHiddenComponentIds: base.overrideHiddenComponentIds,
      neighborhoodHighlight: null,
      layer3d: {
        ...createDefaultLayer3DState(),
        enabled: curL3.enabled,
        renderMode: resetDocks ? '2d' : curL3.renderMode,
      },
    });
  }

  restoreWorkspaceDocks(workspace: BuiltinWorkspaceDef, owner: string | null, projectId = ''): void {
    this.preferenceScope = owner ? { owner, projectId } : null;
    const saved = loadDockPreferences(this.dockStorageKey(workspace.key));
    this.patchView({ ...roleDockDefaults(workspace), showMiniMap: false, ...saved, activeWorkspaceKey: workspace.key });
  }

  setDockSize(dock: WorkspaceDock, size: number, save: boolean): void {
    const next = clampDockSize(dock, size);
    if (this.state.view.dockSizes[dock] !== next) {
      this.patchView({ dockSizes: { ...this.state.view.dockSizes, [dock]: next } });
    }
    if (save) this.saveDockPreferences();
  }

  resetWorkspaceDocks(): void {
    const { activeWorkspaceKey, builtinWorkspacesRegistry } = this.state.view;
    const { semanticZoomMode, ...defaultDocks } = roleDockDefaults(findWorkspaceByKey(activeWorkspaceKey, builtinWorkspacesRegistry));
    this.patchView(defaultDocks);
    this.saveDockPreferences();
  }

  setInspectorPinned(inspectorPinned: boolean): void {
    this.patchView({ inspectorPinned });
    this.saveDockPreferences();
  }

  setSemanticZoomMode(semanticZoomMode: GraphDetailMode): void {
    this.patchView({ semanticZoomMode });
    this.saveDockPreferences();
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
              simTimeline: defaultSimTimeline(this.state.view.simTimeline.speed),
              layer3d: {
                ...this.state.view.layer3d,
                selectedLayerKey: null,
                isolatedLayerKey: null,
                webglFallbackReason: null,
              },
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
    this.patchView({
      layerPanelOpen: open,
      ...(open && { leftSidebarMode: null, relationshipsPanelOpen: false, overlayPanelOpen: false }),
    });
    this.saveDockPreferences();
  }

  toggleLayerPanel(): void {
    this.setLayerPanelOpen(!this.state.view.layerPanelOpen);
  }

  setRelationshipsPanelOpen(open: boolean): void {
    this.patchView({
      relationshipsPanelOpen: open,
      ...(open && { leftSidebarMode: null, layerPanelOpen: false, overlayPanelOpen: false }),
    });
    this.saveDockPreferences();
  }

  toggleRelationshipsPanel(): void {
    this.setRelationshipsPanelOpen(!this.state.view.relationshipsPanelOpen);
  }

  showAllLayers(): void {
    this.clearSolo();
    const { layerVisibility, layerLocks } = this.state.view;
    const lockedVisibility = Object.fromEntries(Object.entries(layerVisibility).filter(([key]) => layerLocks[key]?.config));
    for (const layer of this.customLayerTargets) {
      const mode = getWorkspaceLayerSetting(layerVisibility, layer, undefined);
      if (mode && getWorkspaceLayerSetting(layerLocks, layer, UNLOCKED_LAYER).config) {
        lockedVisibility[layer.id] = mode;
      }
    }
    this.patchView({
      layerVisibility: lockedVisibility,
    });
    this.saveProjectPresentation();
  }

  setShowEmptyLayers(show: boolean): void {
    this.patchView({ showEmptyLayers: show });
  }

  setShowOnlyPrimaryLayer(show: boolean): void {
    this.patchView({ showOnlyPrimaryLayer: show });
  }

  setCustomMembershipsByUid(
    byUid: Record<string, CustomLayerMembershipInput[]>,
    layers: ReadonlyArray<Exclude<LayerTarget, string>> = []
  ): void {
    this.customLayerTargets = layers;
    this.patchView({ customMembershipsByUid: byUid });
  }

  private resolveLayerTarget(target: LayerTarget): LayerTarget {
    return typeof target === 'string'
      ? this.customLayerTargets.find((layer) => layer.id === target) ?? target
      : target;
  }

  unlockEditLayers(layerKeys: string[]): void {
    let nextLocks = { ...this.state.view.layerLocks };
    for (const k of layerKeys) {
      const target = this.resolveLayerTarget(k);
      const cur = getWorkspaceLayerSetting(nextLocks, target, UNLOCKED_LAYER);
      nextLocks = setLayerMapEntry(nextLocks, target, { ...cur, edit: false });
      if (k in nextLocks && k !== layerStorageKey(target)) {
        nextLocks[k] = { ...nextLocks[k], edit: false };
      }
    }
    const nextSoloOthers =
      this.state.view.soloOthersMode === 'ghost_readonly' ? 'ghost' : this.state.view.soloOthersMode;
    this.patchView({
      layerLocks: nextLocks,
      soloOthersMode: nextSoloOthers,
    });
  }

  clearLayoutPositions(): void {
    this.patchView({
      layoutPositions: {},
      layoutAlgorithm: 'manual',
      layoutDirty: false,
      layoutError: null,
    });
  }

  /**
   * Apply explicit auto-layout coordinates without touching domain model, revision, or simulation cache.
   */
  applyAutoLayoutPositions(positions: Record<string, Position>, algorithm: LayoutAlgorithm): void {
    this.patchView({
      layoutPositions: { ...this.state.view.layoutPositions, ...positions },
      layoutAlgorithm: algorithm,
      layoutDirty: true,
      layoutError: null,
    });
  }

  /**
   * Set layer visibility mode. Respects Lock Config guard if enabled on that layer.
   * Deliberate changes made during Solo are tracked so clearSolo() merges them without data loss.
   */
  setLayerVisibility(target: LayerTarget, mode: LayerVisibilityMode): void {
    const layer = this.resolveLayerTarget(target);
    if (mode === 'solo') {
      this.toggleSoloLayer(layer);
      return;
    }
    if (getWorkspaceLayerSetting(this.state.view.layerLocks, layer, UNLOCKED_LAYER).config) {
      return;
    }
    const inSolo = this.state.view.soloLayerKeys.length > 0;
    this.patchView({
      layerVisibility: setLayerMapEntry(this.state.view.layerVisibility, layer, mode),
      ...(inSolo
        ? {
            inSoloVisibilityOverrides: setLayerMapEntry(this.state.view.inSoloVisibilityOverrides, layer, mode),
          }
        : {}),
    });
    this.saveProjectPresentation();
  }

  /**
   * VIEW-LAYER-08..09: Toggle Solo / Focus mode on one or multiple layers while preserving
   * exact pre-Solo layerVisibility snapshot for lossless restoration upon exit.
   */
  toggleSoloLayer(target: LayerTarget): void {
    const layer = this.resolveLayerTarget(target);
    const layerKey = layerStorageKey(layer);
    const curSolo = this.state.view.soloLayerKeys;
    const matches = (key: string) => typeof layer === 'string'
      ? key === layer
      : matchesLayerSet(new Set([key]), layer.id, layer.key);
    const exists = curSolo.some(matches);
    if (exists) {
      const remaining = curSolo.filter((key) => !matches(key));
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

  setLayerOpacity(target: LayerTarget, opacity: number): void {
    const layer = this.resolveLayerTarget(target);
    if (getWorkspaceLayerSetting(this.state.view.layerLocks, layer, UNLOCKED_LAYER).config) return;
    this.patchView({
      layerOpacity: setLayerMapEntry(this.state.view.layerOpacity, layer, clamp01(opacity)),
    });
    this.saveProjectPresentation();
  }

  clearLayerOpacity(target: LayerTarget): void {
    const layer = this.resolveLayerTarget(target);
    if (getWorkspaceLayerSetting(this.state.view.layerLocks, layer, UNLOCKED_LAYER).config) return;
    this.patchView({ layerOpacity: deleteLayerMapEntry(this.state.view.layerOpacity, layer) });
    this.saveProjectPresentation();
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

  setLayerStrictExclude(target: LayerTarget, strict: boolean): void {
    const layer = this.resolveLayerTarget(target);
    if (getWorkspaceLayerSetting(this.state.view.layerLocks, layer, UNLOCKED_LAYER).config) return;
    this.patchView({
      strictExcludeLayers: setLayerMapEntry(this.state.view.strictExcludeLayers, layer, strict),
    });
  }

  setLayerLock(target: LayerTarget, patch: Partial<LayerLockState>): void {
    const layer = this.resolveLayerTarget(target);
    const cur = getWorkspaceLayerSetting(this.state.view.layerLocks, layer, UNLOCKED_LAYER);
    this.patchView({
      layerLocks: setLayerMapEntry(this.state.view.layerLocks, layer, { ...cur, ...patch }),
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

  resetEdgeFilters(): void {
    this.patchView({
      edgeVisibilityMode: 'all',
      selectedEdgeTypes: [],
      showHiddenDepStubs: true,
      layer3d: {
        ...this.state.view.layer3d,
        hiddenEdgeTypes: [],
      },
    });
  }

  setNeighborhoodHighlight(rootId: string, hops: 1 | 2 | 3 = 1): void {
    this.patchView({ neighborhoodHighlight: { rootId, hops } });
  }

  clearNeighborhoodHighlight(): void {
    if (!this.state.view.neighborhoodHighlight) return;
    this.patchView({ neighborhoodHighlight: null });
  }

  /**
   * Global View Reset: restores clean full graph presentation (layers, solo, overlay, edges, focus scope,
   * preset/saved-view selection) while preserving node layout positions, panel sizes, and app preferences.
   */
  resetView(): void {
    const cur = this.state.view;
    this.patchView({
      activeViewId: null,
      activePresetKey: null,
      showOnlyPrimaryLayer: false,
      layerVisibility: {},
      layerOpacity: {},
      soloLayerKeys: [],
      soloOthersMode: 'ghost',
      preSoloVisibilitySnapshot: null,
      inSoloVisibilityOverrides: {},
      strictExcludeLayers: {},
      layerLocks: {},
      multiLayerPolicy: 'union',
      multiLayerLockPolicy: 'any_locked',
      dimUnselected: false,
      overrideHiddenComponentIds: [],
      tempRevealedComponentIds: [],
      tempRevealedLayerKeys: [],
      masterFilter: defaultMasterFilter(),
      edgeVisibilityMode: 'all',
      selectedEdgeTypes: [],
      neighborhoodHighlight: null,
      activeOverlayKey: null,
      activeOverlayIds: [],
      activeSimDimension: null,
      causalReveal: null,
      simTimeline: defaultSimTimeline(cur.simTimeline.speed),
      focusScope: null,
      navHistory: [],
      layer3d: {
        ...createDefaultLayer3DState(),
        enabled: cur.layer3d.enabled,
        renderMode: cur.layer3d.renderMode,
      },
    });
    this.saveProjectPresentation();
  }

  resetLayerView(): void {
    this.resetView();
  }

  setBuiltinPresetsRegistry(registry: BuiltinPresetsRegistryResponse): void {
    this.patchView({ builtinPresetsRegistry: registry });
  }

  /**
   * Atomically apply a built-in view preset without touching domain model, revision,
   * simulation cache, or node layout positions.
   */
  applyBuiltinPreset(preset: BuiltinPresetDef): void {
    const edgeMode: EdgeVisibilityMode = preset.edge_mode === 'none' ? 'none' : 'all';

    this.patchView({
      activeViewId: null,
      activePresetKey: preset.key,
      showOnlyPrimaryLayer: false,
      layerVisibility: { ...preset.layer_visibility },
      layerOpacity: {},
      soloLayerKeys: [],
      preSoloVisibilitySnapshot: null,
      inSoloVisibilityOverrides: {},
      strictExcludeLayers: {},
      layerLocks: {},
      overrideHiddenComponentIds: [],
      tempRevealedComponentIds: [],
      tempRevealedLayerKeys: [],
      causalReveal: null,
      simTimeline: defaultSimTimeline(this.state.view.simTimeline.speed),
      dimUnselected: false,
      neighborhoodHighlight: null,
      focusScope: null,
      navHistory: [],
      activeOverlayKey: preset.active_overlay_key,
      activeOverlayIds: preset.active_overlay_key ? [preset.active_overlay_key] : [],
      activeSimDimension: null,
      edgeVisibilityMode: edgeMode,
      selectedEdgeTypes: [],
      masterFilter: defaultMasterFilter(),
      layer3d: {
        ...this.state.view.layer3d,
        viewMode:
          this.state.view.layer3d.viewMode === 'isolated'
            ? 'exploded'
            : this.state.view.layer3d.viewMode,
        isolatedLayerKey: null,
        hiddenEdgeTypes: [],
        layerOpacityOverrides: {},
      },
    });
    this.saveProjectPresentation();
  }

  /**
   * Atomically apply a saved view bookmark without touching domain model, revision,
   * simulation cache, or node layout positions.
   */
  applySavedViewState(patch: Partial<WorkspaceViewState>): void {
    const curView = this.state.view;
    const base = initialViewState();

    this.patchView({
      ...base,
      ...dockPreferences(curView),
      activeWorkspaceKey: curView.activeWorkspaceKey,
      builtinWorkspacesRegistry: curView.builtinWorkspacesRegistry,
      theme: curView.theme,
      colorblindPalette: curView.colorblindPalette,
      locale: curView.locale,
      density: curView.density,
      showMiniMap: curView.showMiniMap,
      resourceProfile: curView.resourceProfile,
      performanceProfilerEnabled: curView.performanceProfilerEnabled,
      displayCurrency: curView.displayCurrency,
      experimentalPlaygroundEnabled: curView.experimentalPlaygroundEnabled,
      uiMode: 'basic',
      explorerPerspective: curView.explorerPerspective,
      builtinLayersRegistry: curView.builtinLayersRegistry,
      builtinOverlaysRegistry: curView.builtinOverlaysRegistry,
      builtinPresetsRegistry: curView.builtinPresetsRegistry,
      overlayReducedMotion: curView.overlayReducedMotion,
      layerPanelOpen: curView.layerPanelOpen,
      relationshipsPanelOpen: curView.relationshipsPanelOpen,
      overlayPanelOpen: curView.overlayPanelOpen,
      layoutPositions: curView.layoutPositions,
      layoutAlgorithm: curView.layoutAlgorithm,
      layoutDirty: curView.layoutDirty,
      layoutError: curView.layoutError,
      simTimeline: defaultSimTimeline(curView.simTimeline.speed),
      focusScope: null,
      navHistory: [],
      neighborhoodHighlight: null,
      layer3d: {
        ...createDefaultLayer3DState(),
        enabled: curView.layer3d.enabled,
        renderMode: '2d',
        cameraByContext: curView.layer3d.cameraByContext,
      },
      ...patch,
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
    this.patchView({
      overlayPanelOpen: open,
      ...(open && { leftSidebarMode: null, layerPanelOpen: false, relationshipsPanelOpen: false }),
    });
    this.saveDockPreferences();
  }

  toggleOverlayPanel(): void {
    this.setOverlayPanelOpen(!this.state.view.overlayPanelOpen);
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
    this.saveProjectPresentation();
  }

  setOverlayReducedMotion(reduced: boolean): void {
    this.patchView({ overlayReducedMotion: reduced });
  }

  setActiveOverlays(overlayIds: string[]): void {
    this.patchView({
      activeOverlayIds: [...overlayIds],
      activeOverlayKey: overlayIds[0] ?? null,
    });
    this.saveProjectPresentation();
  }

  setUiMode(mode: 'basic' | 'advanced'): void {
    this.patchView({ uiMode: mode });
  }

  setBuiltinWorkspacesRegistry(registry: BuiltinWorkspacesRegistryResponse): void {
    this.patchView({ builtinWorkspacesRegistry: registry });
  }

  setActiveWorkspaceKey(workspaceKey: string): void {
    if (workspaceKey === this.state.view.activeWorkspaceKey) return;
    const scope = this.preferenceScope;
    if (!scope) {
      this.patchView({ activeWorkspaceKey: workspaceKey });
      return;
    }
    const workspace = findWorkspaceByKey(workspaceKey, this.state.view.builtinWorkspacesRegistry);
    this.restoreWorkspaceDocks(workspace, scope.owner, scope.projectId);
    this.restoreProjectPresentation();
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
    this.saveDockPreferences({ showMiniMap });
  }

  hydrateShowMiniMap(value: boolean, explicit: boolean): void {
    this.patchView({ showMiniMap: explicit ? value : loadDockPreferences(this.dockStorageKey()).showMiniMap ?? false });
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

  setExperimentalPlaygroundEnabled(enabled: boolean): void {
    this.patchView({ experimentalPlaygroundEnabled: enabled });
  }

  // Experimental 3D Exploded Layer View presentation-only mutators
  private patchLayer3D(patch: Partial<Layer3DState>): void {
    this.patchView({
      layer3d: {
        ...this.state.view.layer3d,
        ...patch,
      },
    });
  }

  setLayer3DEnabled(enabled: boolean): void {
    const curView = this.state.view;
    const nextRenderMode: RenderMode = enabled ? curView.layer3d.renderMode : '2d';
    const returningTo2D = !enabled && curView.layer3d.renderMode === '3d';
    const needsEdgeReset =
      returningTo2D &&
      (curView.edgeVisibilityMode === 'cross_layer' ||
        curView.edgeVisibilityMode === 'internal' ||
        curView.edgeVisibilityMode === 'selected_components');
    const needsOverlayReset = returningTo2D && curView.activeOverlayKey === DATA_GROWTH_OVERLAY_KEY;
    this.patchView({
      ...(needsEdgeReset ? { edgeVisibilityMode: 'all' } : {}),
      ...(needsOverlayReset ? { activeOverlayKey: null, activeOverlayIds: [] } : {}),
      layer3d: {
        ...curView.layer3d,
        enabled,
        renderMode: nextRenderMode,
      },
    });
  }

  setRenderMode(renderMode: RenderMode): void {
    const curView = this.state.view;
    if (renderMode === '3d' && !curView.layer3d.enabled) return;
    const returningTo2D = renderMode === '2d' && curView.layer3d.renderMode === '3d';
    const needsEdgeReset =
      returningTo2D &&
      (curView.edgeVisibilityMode === 'cross_layer' ||
        curView.edgeVisibilityMode === 'internal' ||
        curView.edgeVisibilityMode === 'selected_components');
    const needsOverlayReset = returningTo2D && curView.activeOverlayKey === DATA_GROWTH_OVERLAY_KEY;
    this.patchView({
      ...(needsEdgeReset ? { edgeVisibilityMode: 'all' } : {}),
      ...(needsOverlayReset ? { activeOverlayKey: null, activeOverlayIds: [] } : {}),
      layer3d: {
        ...curView.layer3d,
        renderMode,
        ...(renderMode === '3d' ? { webglFallbackReason: null } : {}),
        ...(returningTo2D ? { selectedLayerKey: null } : {}),
      },
    });
  }

  setLayer3DViewMode(viewMode: ViewMode3D, preferredIsolatedLayerKey?: string | null): void {
    const cur = this.state.view.layer3d;
    const remembered =
      cur.viewMode !== 'flattened' && cur.explodeFactor > 0
        ? cur.explodeFactor
        : cur.lastNonFlatExplodeFactor || 65;
    let nextExplode: number;
    if (viewMode === 'flattened') {
      nextExplode = 0;
    } else if (viewMode === 'stacked') {
      nextExplode = Math.min(remembered, 24);
    } else if (viewMode === 'exploded') {
      nextExplode = cur.viewMode === 'flattened' ? remembered : cur.explodeFactor < 25 ? Math.max(remembered, 65) : cur.explodeFactor;
    } else {
      // isolated
      nextExplode = cur.viewMode === 'flattened' ? remembered : cur.explodeFactor;
    }
    const nextIsolatedLayerKey =
      viewMode === 'isolated'
        ? (cur.selectedLayerKey ??
            preferredIsolatedLayerKey ??
            cur.isolatedLayerKey ??
            this.state.view.soloLayerKeys[0] ??
            null)
        : cur.isolatedLayerKey;
    this.patchLayer3D({
      viewMode,
      explodeFactor: nextExplode,
      lastNonFlatExplodeFactor: remembered,
      ...(viewMode === 'isolated' ? { isolatedLayerKey: nextIsolatedLayerKey } : {}),
    });
  }

  setExplodeFactor(explodeFactor: number): void {
    const clamped = Number.isFinite(explodeFactor)
      ? Math.max(0, Math.min(100, Math.round(explodeFactor)))
      : 0;
    this.patchLayer3D({
      explodeFactor: clamped,
      ...(clamped > 0 ? { lastNonFlatExplodeFactor: clamped } : {}),
    });
  }

  setIsolatedLayerKey(isolatedLayerKey: string | null): void {
    this.patchLayer3D({ isolatedLayerKey });
  }

  setShowExternalDepsInIsolated(showExternalDepsInIsolated: boolean): void {
    this.patchLayer3D({ showExternalDepsInIsolated });
  }

  setLayer3DOrder(layerOrder: string[]): void {
    const deduped: string[] = [];
    const seen = new Set<string>();
    for (const k of layerOrder) {
      if (typeof k !== 'string') continue;
      const trimmed = k.trim();
      if (!trimmed || seen.has(trimmed)) continue;
      seen.add(trimmed);
      deduped.push(trimmed);
      if (deduped.length >= 64) break;
    }
    this.patchLayer3D({ layerOrder: deduped });
  }

  moveLayer3DOrder(
    layerKey: string,
    direction: 'up' | 'down',
    currentOrderedKeys: string[],
    visibleKeys?: ReadonlySet<string>
  ): void {
    const list = [...currentOrderedKeys];
    const idx = list.indexOf(layerKey);
    if (idx === -1) return;
    // Stack index 0 is bottom, N-1 is top (LayerPanel renders top-to-bottom: N-1 at top).
    // 'up' moves to a higher elevation index (+1); 'down' moves to a lower elevation index (-1).
    // Skip hidden/empty layers when visibleKeys is provided so every click produces an immediate visual move.
    const step = direction === 'up' ? 1 : -1;
    let targetIdx = idx + step;
    if (visibleKeys && visibleKeys.size > 0) {
      while (targetIdx >= 0 && targetIdx < list.length && !visibleKeys.has(list[targetIdx])) {
        targetIdx += step;
      }
    }
    if (targetIdx < 0 || targetIdx >= list.length) return;
    const tmp = list[idx];
    list[idx] = list[targetIdx];
    list[targetIdx] = tmp;
    this.patchLayer3D({ layerOrder: list });
  }

  setLayer3DSpacing(layerKey: string, spacing: number): void {
    const safe = Number.isFinite(spacing) ? Math.max(0.25, Math.min(3.0, Math.round(spacing * 20) / 20)) : 1.0;
    this.patchLayer3D({
      layerSpacingOverrides: {
        ...this.state.view.layer3d.layerSpacingOverrides,
        [layerKey]: safe,
      },
    });
  }

  setLayer3DOpacity(layerKey: string, opacity: number | null): void {
    const next = { ...this.state.view.layer3d.layerOpacityOverrides };
    if (opacity === null || !Number.isFinite(opacity)) {
      delete next[layerKey];
    } else {
      next[layerKey] = Math.max(0.05, Math.min(1.0, Math.round(opacity * 100) / 100));
    }
    this.patchLayer3D({ layerOpacityOverrides: next });
  }

  setLayer3DColorOverride(layerKey: string, color: string | null): void {
    const next = { ...this.state.view.layer3d.layerColorOverrides };
    if (color && /^#[0-9a-fA-F]{6}$/.test(color.trim())) {
      next[layerKey] = color.trim().toLowerCase();
    } else {
      delete next[layerKey];
    }
    this.patchLayer3D({ layerColorOverrides: next });
  }

  setLayer3DShowGrid(layerKey: string, show: boolean): void {
    this.patchLayer3D({
      layerShowGrid: {
        ...this.state.view.layer3d.layerShowGrid,
        [layerKey]: show,
      },
    });
  }

  setLayer3DShowBorder(layerKey: string, show: boolean): void {
    this.patchLayer3D({
      layerShowBorder: {
        ...this.state.view.layer3d.layerShowBorder,
        [layerKey]: show,
      },
    });
  }

  setSelectedLayer3DKey(selectedLayerKey: string | null): void {
    this.patchLayer3D({
      selectedLayerKey,
      ...(this.state.view.layer3d.viewMode === 'isolated' && selectedLayerKey
        ? { isolatedLayerKey: selectedLayerKey }
        : {}),
    });
  }

  toggleHiddenEdgeType3D(typeKey: string): void {
    const cur = this.state.view.layer3d.hiddenEdgeTypes;
    const next = cur.includes(typeKey) ? cur.filter((k) => k !== typeKey) : [...cur, typeKey];
    this.patchLayer3D({ hiddenEdgeTypes: next });
  }

  setHiddenEdgeTypes3D(types: string[]): void {
    this.patchLayer3D({ hiddenEdgeTypes: Array.from(new Set(types)) });
  }

  setCamera3DProjection(cameraProjection: CameraProjection3D, contextKey?: string): void {
    const cur = this.state.view.layer3d;
    const nextByContext =
      contextKey
        ? {
            ...cur.cameraByContext,
            [contextKey]: {
              cameraState: cur.cameraByContext[contextKey]?.cameraState ?? cur.cameraState,
              cameraProjection,
              cameraPreset: cur.cameraByContext[contextKey]?.cameraPreset ?? cur.cameraPreset,
            },
          }
        : cur.cameraByContext;
    this.patchLayer3D({
      cameraProjection,
      cameraByContext: nextByContext,
    });
  }

  setCamera3DPreset(cameraPreset: CameraPreset3D): void {
    this.patchLayer3D({ cameraPreset });
  }

  setCamera3DNavMode(cameraNavMode: CameraNavMode3D): void {
    this.patchLayer3D({ cameraNavMode });
  }

  setCamera3DState(cameraState: CameraState3D, contextKey?: string, preset?: CameraPreset3D): void {
    const cur = this.state.view.layer3d;
    const safeState = clampCameraState3D(cameraState, cur.cameraState);
    const nextPreset = preset ?? cur.cameraPreset;
    const nextByContext = contextKey
      ? {
          ...cur.cameraByContext,
          [contextKey]: {
            cameraState: safeState,
            cameraProjection: cur.cameraProjection,
            cameraPreset: nextPreset,
          },
        }
      : cur.cameraByContext;
    this.patchLayer3D({
      cameraState: safeState,
      cameraPreset: nextPreset,
      cameraByContext: nextByContext,
    });
  }

  restoreCamera3DForContext(contextKey: string): boolean {
    const saved = this.state.view.layer3d.cameraByContext[contextKey];
    if (!saved) return false;
    this.patchLayer3D({
      cameraState: {
        ...saved.cameraState,
        target: [...saved.cameraState.target],
      },
      cameraProjection: saved.cameraProjection,
      cameraPreset: saved.cameraPreset,
    });
    return true;
  }

  setWebGLFallbackReason(reason: string | null): void {
    this.patchLayer3D({
      webglFallbackReason: reason,
      ...(reason ? { renderMode: '2d' } : {}),
    });
  }

  resetLayer3DView(): void {
    const cur = this.state.view.layer3d;
    this.patchLayer3D({
      ...createDefaultLayer3DState(),
      enabled: cur.enabled,
      renderMode: cur.renderMode,
    });
  }

  setExplorerPerspective(explorerPerspective: ExplorerPerspective): void {
    const allowed: ExplorerPerspective =
      explorerPerspective === 'layers' || explorerPerspective === 'types'
        ? explorerPerspective
        : 'infrastructure';
    this.patchView({ explorerPerspective: allowed });
  }

  setLeftSidebarMode(leftSidebarMode: WorkspaceViewState['leftSidebarMode']): void {
    this.patchView({
      leftSidebarMode,
      ...(leftSidebarMode && { layerPanelOpen: false, relationshipsPanelOpen: false, overlayPanelOpen: false }),
    });
    this.saveDockPreferences();
  }

  setAnalysisDrawerOpen(analysisDrawerOpen: boolean): void {
    this.patchView({ analysisDrawerOpen });
    this.saveDockPreferences();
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

  bumpBehavioralLibrariesVersion(): void {
    this.patchView({
      behavioralLibrariesVersion: this.state.view.behavioralLibrariesVersion + 1,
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
      selectedAttackPathId: null,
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
