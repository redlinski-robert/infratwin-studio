/**
 * VIEW-PRESET-13..16,22 (INFRA-176): Saved View Config Serialization, Restoration & JSON Import Parser.
 *
 * Strictly presentation-only:
 * - Captures layers, opacity, locks, solo, edge mode, overlay, dimension, filters, camera, and canvas grouping
 * - Restores 100% of presentation config via workspaceStore.applySavedViewState without EVER modifying domain model
 */
import { BUILTIN_PRESETS_FALLBACK } from './builtinPresets';
import type {
  EdgeVisibilityMode,
  LayerLockState,
  LayerVisMode,
  LayoutAlgorithm,
  MultiLayerLockPolicy,
  MultiLayerPolicy,
  SimulationDimension,
  SoloOthersMode,
  ViewDefinitionItem,
} from '../types/infratwin';
import type { WorkspaceViewState } from '../state/workspaceStore';
import { workspaceStore } from '../state/workspaceStore';

export interface SavedViewConfig {
  schema_version: '1.0';
  active_preset_key: string | null;
  layer_visibility: Record<string, LayerVisMode>;
  layer_opacity: Record<string, number>;
  strict_exclude_layers: Record<string, boolean>;
  layer_locks: Record<string, LayerLockState>;
  solo_layer_keys: string[];
  solo_others_mode: SoloOthersMode;
  multi_layer_policy: MultiLayerPolicy;
  multi_layer_lock_policy: MultiLayerLockPolicy;
  global_ghost_opacity: number;
  element_opacity: { components: number; edges: number; labels: number };
  dim_unselected: boolean;
  override_hidden_component_ids: string[];
  active_overlay_key: string | null;
  active_sim_dimension: SimulationDimension | null;
  edge_visibility_mode: EdgeVisibilityMode;
  selected_edge_types: string[];
  show_hidden_dep_stubs: boolean;
  master_filter: {
    search_query: string;
    categories: string[];
    only_warnings: boolean;
    only_with_cves: boolean;
  };
  camera: { x: number; y: number; zoom: number };
  layout_algorithm?: LayoutAlgorithm;
  ui_mode: 'basic' | 'advanced';
  group_by_host: boolean;
  hide_host_edges: boolean;
}

const VALID_VIS_MODES = new Set<LayerVisMode>(['visible', 'ghost', 'hidden']);
const VALID_SOLO_OTHERS = new Set<SoloOthersMode>(['ghost', 'hidden', 'ghost_readonly']);
const VALID_MULTI_POLICY = new Set<MultiLayerPolicy>(['union', 'intersection']);
const VALID_LOCK_POLICY = new Set<MultiLayerLockPolicy>(['any_locked', 'all_locked']);
const VALID_EDGE_MODES = new Set<EdgeVisibilityMode>([
  'all',
  'internal',
  'cross_layer',
  'selected_types',
  'selected_components',
  'none',
]);
const VALID_SIM_DIMS = new Set<SimulationDimension>([
  'availability',
  'confidentiality',
  'integrity',
  'performance',
  'reachability',
  'security',
  'recoverability',
]);

function clamp01(val: unknown, fallback: number): number {
  if (typeof val !== 'number' || !Number.isFinite(val)) return fallback;
  return Math.round(Math.max(0, Math.min(1, val)) * 100) / 100;
}

/**
 * Generates a backend-compliant ViewKey (`^[a-z0-9][a-z0-9_.:-]{0,79}$`) from a human-readable view name,
 * avoiding reserved built-in preset keys.
 */
export function slugifyViewKey(name: string): string {
  const ascii = name
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9_.:-]+/g, '-')
    .replace(/^[^a-z0-9]+/, '')
    .replace(/-+/g, '-')
    .replace(/-$/, '')
    .slice(0, 68);
  let base = ascii || 'custom-view';
  if (BUILTIN_PRESETS_FALLBACK.some((p) => p.key === base)) {
    base = `${base}-custom`;
  }
  return base.slice(0, 80);
}

/**
 * Captures the complete presentation state of the workspace into a serializable SavedViewConfig.
 */
export function captureWorkspaceViewConfig(
  view: WorkspaceViewState,
  opts?: { groupByHost?: boolean; hideHostEdges?: boolean }
): SavedViewConfig {
  return {
    schema_version: '1.0',
    active_preset_key: view.activePresetKey,
    layer_visibility: { ...view.layerVisibility },
    layer_opacity: { ...view.layerOpacity },
    strict_exclude_layers: { ...view.strictExcludeLayers },
    layer_locks: Object.fromEntries(
      Object.entries(view.layerLocks).map(([k, v]) => [
        k,
        { layout: Boolean(v.layout), config: Boolean(v.config), edit: Boolean(v.edit) },
      ])
    ),
    solo_layer_keys: [...view.soloLayerKeys],
    solo_others_mode: view.soloOthersMode,
    multi_layer_policy: view.multiLayerPolicy,
    multi_layer_lock_policy: view.multiLayerLockPolicy,
    global_ghost_opacity: clamp01(view.globalGhostOpacity, 0.28),
    element_opacity: {
      components: clamp01(view.elementOpacity.components, 1),
      edges: clamp01(view.elementOpacity.edges, 1),
      labels: clamp01(view.elementOpacity.labels, 1),
    },
    dim_unselected: Boolean(view.dimUnselected),
    override_hidden_component_ids: [...view.overrideHiddenComponentIds],
    active_overlay_key: view.activeOverlayKey,
    active_sim_dimension: view.activeSimDimension,
    edge_visibility_mode: view.edgeVisibilityMode,
    selected_edge_types: [...view.selectedEdgeTypes],
    show_hidden_dep_stubs: Boolean(view.showHiddenDepStubs),
    master_filter: {
      search_query: String(view.masterFilter.searchQuery || ''),
      categories: [...view.masterFilter.categories],
      only_warnings: Boolean(view.masterFilter.onlyWarnings),
      only_with_cves: Boolean(view.masterFilter.onlyWithCves),
    },
    camera: {
      x: Number.isFinite(view.camera.x) ? view.camera.x : 0,
      y: Number.isFinite(view.camera.y) ? view.camera.y : 0,
      zoom: Number.isFinite(view.camera.zoom) ? view.camera.zoom : 1,
    },
    layout_algorithm: view.layoutAlgorithm,
    ui_mode: view.uiMode,
    group_by_host: Boolean(opts?.groupByHost ?? false),
    hide_host_edges: Boolean(opts?.hideHostEdges ?? true),
  };
}

/**
 * Restores 100% of a saved view's presentation configuration into workspaceStore
 * without mutating domain model, revision, or simulation cache.
 */
export function applySavedViewToWorkspace(
  viewItem: ViewDefinitionItem,
  opts?: {
    onGroupByHost?: (value: boolean) => void;
    onHideHostEdges?: (value: boolean) => void;
    onSetCamera?: (camera: { x: number; y: number; zoom: number }) => void;
  }
): void {
  const raw = (viewItem.config ?? {}) as Record<string, unknown>;

  const layerVisibility: Record<string, LayerVisMode> = {};
  if (raw.layer_visibility && typeof raw.layer_visibility === 'object') {
    for (const [k, v] of Object.entries(raw.layer_visibility as Record<string, unknown>)) {
      if (typeof v === 'string' && VALID_VIS_MODES.has(v as LayerVisMode)) {
        layerVisibility[k] = v as LayerVisMode;
      }
    }
  }

  const layerOpacity: Record<string, number> = {};
  if (raw.layer_opacity && typeof raw.layer_opacity === 'object') {
    for (const [k, v] of Object.entries(raw.layer_opacity as Record<string, unknown>)) {
      if (typeof v === 'number' && Number.isFinite(v)) {
        layerOpacity[k] = clamp01(v, 1);
      }
    }
  }

  const strictExcludeLayers: Record<string, boolean> = {};
  if (raw.strict_exclude_layers && typeof raw.strict_exclude_layers === 'object') {
    for (const [k, v] of Object.entries(raw.strict_exclude_layers as Record<string, unknown>)) {
      strictExcludeLayers[k] = Boolean(v);
    }
  }

  const layerLocks: Record<string, LayerLockState> = {};
  if (raw.layer_locks && typeof raw.layer_locks === 'object') {
    for (const [k, v] of Object.entries(raw.layer_locks as Record<string, unknown>)) {
      if (v && typeof v === 'object') {
        const obj = v as Record<string, unknown>;
        layerLocks[k] = {
          layout: Boolean(obj.layout),
          config: Boolean(obj.config),
          edit: Boolean(obj.edit),
        };
      }
    }
  }

  const soloLayerKeys = Array.isArray(raw.solo_layer_keys)
    ? raw.solo_layer_keys.filter((x): x is string => typeof x === 'string')
    : [];

  const soloOthersMode: SoloOthersMode =
    typeof raw.solo_others_mode === 'string' && VALID_SOLO_OTHERS.has(raw.solo_others_mode as SoloOthersMode)
      ? (raw.solo_others_mode as SoloOthersMode)
      : 'ghost';

  const multiLayerPolicy: MultiLayerPolicy =
    typeof raw.multi_layer_policy === 'string' && VALID_MULTI_POLICY.has(raw.multi_layer_policy as MultiLayerPolicy)
      ? (raw.multi_layer_policy as MultiLayerPolicy)
      : 'union';

  const multiLayerLockPolicy: MultiLayerLockPolicy =
    typeof raw.multi_layer_lock_policy === 'string' &&
    VALID_LOCK_POLICY.has(raw.multi_layer_lock_policy as MultiLayerLockPolicy)
      ? (raw.multi_layer_lock_policy as MultiLayerLockPolicy)
      : 'any_locked';

  const rawEdgeMode = (raw.edge_visibility_mode ?? raw.edge_mode) as string | undefined;
  const edgeVisibilityMode: EdgeVisibilityMode =
    typeof rawEdgeMode === 'string' && VALID_EDGE_MODES.has(rawEdgeMode as EdgeVisibilityMode)
      ? (rawEdgeMode as EdgeVisibilityMode)
      : 'all';

  const selectedEdgeTypes = Array.isArray(raw.selected_edge_types)
    ? raw.selected_edge_types.filter((x): x is string => typeof x === 'string')
    : [];

  const rawElOp = (raw.element_opacity ?? {}) as Record<string, unknown>;
  const elementOpacity = {
    components: clamp01(rawElOp.components, 1),
    edges: clamp01(rawElOp.edges, 1),
    labels: clamp01(rawElOp.labels, 1),
  };

  const activeOverlayKey =
    typeof raw.active_overlay_key === 'string' && raw.active_overlay_key.trim() !== ''
      ? raw.active_overlay_key
      : null;

  const activeSimDimension =
    typeof raw.active_sim_dimension === 'string' &&
    VALID_SIM_DIMS.has(raw.active_sim_dimension as SimulationDimension)
      ? (raw.active_sim_dimension as SimulationDimension)
      : null;

  const rawFilter = (raw.master_filter ?? {}) as Record<string, unknown>;
  const masterFilter = {
    searchQuery: typeof rawFilter.search_query === 'string' ? rawFilter.search_query : '',
    categories: Array.isArray(rawFilter.categories)
      ? rawFilter.categories.filter((x): x is string => typeof x === 'string')
      : [],
    onlyWarnings: Boolean(rawFilter.only_warnings),
    onlyWithCves: Boolean(rawFilter.only_with_cves),
  };

  const rawCamera = (raw.camera ?? {}) as Record<string, unknown>;
  const hasSavedCamera =
    typeof rawCamera.x === 'number' &&
    Number.isFinite(rawCamera.x) &&
    typeof rawCamera.y === 'number' &&
    Number.isFinite(rawCamera.y) &&
    typeof rawCamera.zoom === 'number' &&
    Number.isFinite(rawCamera.zoom) &&
    rawCamera.zoom > 0;
  const camera = {
    x: hasSavedCamera ? (rawCamera.x as number) : 0,
    y: hasSavedCamera ? (rawCamera.y as number) : 0,
    zoom: hasSavedCamera ? (rawCamera.zoom as number) : 1,
  };

  const overrideHiddenComponentIds = Array.isArray(raw.override_hidden_component_ids)
    ? raw.override_hidden_component_ids.filter((x): x is string => typeof x === 'string')
    : [];

  const uiMode: 'basic' | 'advanced' = raw.ui_mode === 'advanced' ? 'advanced' : 'basic';
  const activePresetKey =
    typeof raw.active_preset_key === 'string' && raw.active_preset_key.trim() !== ''
      ? raw.active_preset_key
      : null;

  workspaceStore.applySavedViewState({
    activeViewId: viewItem.id,
    activePresetKey,
    layerVisibility,
    layerOpacity,
    strictExcludeLayers,
    layerLocks,
    soloLayerKeys,
    soloOthersMode,
    multiLayerPolicy,
    multiLayerLockPolicy,
    globalGhostOpacity: clamp01(raw.global_ghost_opacity, 0.28),
    elementOpacity,
    dimUnselected: Boolean(raw.dim_unselected),
    overrideHiddenComponentIds,
    activeOverlayKey,
    activeOverlayIds: activeOverlayKey ? [activeOverlayKey] : [],
    activeSimDimension,
    edgeVisibilityMode,
    selectedEdgeTypes,
    showHiddenDepStubs: raw.show_hidden_dep_stubs !== undefined ? Boolean(raw.show_hidden_dep_stubs) : true,
    masterFilter,
    camera,
    hasSavedCamera,
    layoutAlgorithm:
      typeof raw.layout_algorithm === 'string'
        ? (raw.layout_algorithm as LayoutAlgorithm)
        : 'manual',
    uiMode,
  });

  if (hasSavedCamera && opts?.onSetCamera) {
    opts.onSetCamera(camera);
  }
  if (typeof raw.group_by_host === 'boolean' && opts?.onGroupByHost) {
    opts.onGroupByHost(raw.group_by_host);
  }
  if (typeof raw.hide_host_edges === 'boolean' && opts?.onHideHostEdges) {
    opts.onHideHostEdges(raw.hide_host_edges);
  }
}

export interface ParsedViewImportBundle {
  schema_version: '1.0';
  views: Record<string, unknown>[];
  layers: Record<string, unknown>[];
  overlays: Record<string, unknown>[];
}

const ALLOWED_VIEW_CREATE_FIELDS = new Set([
  'key',
  'name',
  'view_mode',
  'perspective',
  'scope',
  'description',
  'config',
  'is_default',
]);

function sanitizeViewCreateItem(item: Record<string, unknown>, forceScope?: 'private' | 'project'): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(item)) {
    if (ALLOWED_VIEW_CREATE_FIELDS.has(k) && v !== undefined) {
      out[k] = v;
    }
  }
  if (!out.name || typeof out.name !== 'string') {
    throw new Error('Kazdy importowany widok musi zawierac pole "name".');
  }
  if (!out.key || typeof out.key !== 'string') {
    out.key = slugifyViewKey(out.name);
  }
  if (forceScope) {
    out.scope = forceScope;
  } else if (!out.scope) {
    out.scope = 'private';
  }
  return out;
}

/**
 * Parses and normalizes an exported view JSON (either single-view export `{ view, views }`
 * or bundle `{ schema_version: "1.0", views, layers, overlays }`) into a strict `ViewImportRequest`.
 */
export function parseImportedViewBundle(
  rawJson: string,
  opts?: { forceScope?: 'private' | 'project' }
): ParsedViewImportBundle {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    throw new Error('Nieprawidlowy format JSON. Sprawdz skladnie pliku.');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Plik importu widoku musi byc obiektem JSON.');
  }
  const obj = parsed as Record<string, unknown>;
  let rawViews: unknown[] = [];
  if (Array.isArray(obj.views) && obj.views.length > 0) {
    rawViews = obj.views;
  } else if (obj.view && typeof obj.view === 'object' && !Array.isArray(obj.view)) {
    rawViews = [obj.view];
  } else if (typeof obj.name === 'string' && typeof obj.config === 'object') {
    rawViews = [obj];
  }

  const views = rawViews.map((v) => {
    if (!v || typeof v !== 'object' || Array.isArray(v)) {
      throw new Error('Element na liscie "views" musi byc obiektem.');
    }
    return sanitizeViewCreateItem(v as Record<string, unknown>, opts?.forceScope);
  });

  const layers = Array.isArray(obj.layers)
    ? obj.layers.filter((x): x is Record<string, unknown> => Boolean(x) && typeof x === 'object' && !Array.isArray(x))
    : [];
  const overlays = Array.isArray(obj.overlays)
    ? obj.overlays.filter((x): x is Record<string, unknown> => Boolean(x) && typeof x === 'object' && !Array.isArray(x))
    : [];

  if (views.length === 0 && layers.length === 0 && overlays.length === 0) {
    throw new Error('Brak widokow, warstw ani nakladek do zaimportowania.');
  }

  return {
    schema_version: '1.0',
    views,
    layers,
    overlays,
  };
}

/**
 * INFRA-372: Determine whether the current actor may persist layout/config changes to a saved view.
 * Shared scopes ('project' and 'org') require shared-view write or project admin permission;
 * private views require ownership (or open-mode fallback when user identity is unset),
 * matching backend `is_definition_visible_to_actor` + `_require_scope_write_permission`.
 */
export function canEditSavedView(
  target: Pick<ViewDefinitionItem, 'scope' | 'owner_user_id'> | null | undefined,
  opts: {
    canWriteSharedViews: boolean;
    isProjectAdminViews: boolean;
    currentUserId: string | null;
  }
): boolean {
  if (!target) return false;
  if (target.scope === 'project' || target.scope === 'org') {
    return opts.canWriteSharedViews || opts.isProjectAdminViews;
  }
  if (target.scope === 'private') {
    return (
      !opts.currentUserId ||
      !target.owner_user_id ||
      target.owner_user_id === opts.currentUserId
    );
  }
  return false;
}

/**
 * INFRA-372: Strictly isolate saved-view layout persistence from base twin persistence.
 * When any saved view is active (or switched mid-async operation), NEVER fall through to PUT /twins/{id}/layout.
 */
export function resolveLayoutPersistenceTarget(opts: {
  activeViewId: string | null;
  startViewId?: string | null;
  projectId: string | null;
  twinId: string | null;
  canEditView: boolean;
}): 'saved_view' | 'base_twin' | 'none' {
  if (opts.startViewId !== undefined && opts.activeViewId !== opts.startViewId) {
    return 'none';
  }
  if (opts.activeViewId) {
    return opts.projectId && opts.canEditView ? 'saved_view' : 'none';
  }
  return opts.twinId ? 'base_twin' : 'none';
}

export interface ViewLayoutMutationContext {
  generation: number;
  hasPendingEntriesSaves: boolean;
}

export interface ViewLayoutPatchQueue {
  /** Invalidate all queued and in-flight callbacks when switching view/project/preset/auth or resetting. */
  cancelAll(): number;
  /** Current generation token. */
  getGeneration(): number;
  /**
   * INFRA-372 (M1/L1): Serialize saved-view layout mutations so debounced `PATCH { camera }`
   * can never overtake `PATCH { entries }` on the wire, overwrite cached entries with stale data,
   * or suppress `markLayoutSaved()` while an earlier entries patch settles.
   */
  enqueue<T>(opts: {
    tracksDirty?: boolean;
    shouldRun?: () => boolean;
    run: () => Promise<T>;
    onSuccess?: (result: T, ctx: ViewLayoutMutationContext) => void;
    onError?: (err: unknown, ctx: ViewLayoutMutationContext) => void;
  }): Promise<void>;
}

export function createViewLayoutPatchQueue(): ViewLayoutPatchQueue {
  let generation = 0;
  let pendingEntriesSaves = 0;
  let tail: Promise<void> = Promise.resolve();

  return {
    cancelAll(): number {
      generation += 1;
      pendingEntriesSaves = 0;
      return generation;
    },
    getGeneration(): number {
      return generation;
    },
    enqueue<T>(opts: {
      tracksDirty?: boolean;
      shouldRun?: () => boolean;
      run: () => Promise<T>;
      onSuccess?: (result: T, ctx: ViewLayoutMutationContext) => void;
      onError?: (err: unknown, ctx: ViewLayoutMutationContext) => void;
    }): Promise<void> {
      const gen = generation;
      const tracksDirty = Boolean(opts.tracksDirty);
      if (tracksDirty) {
        pendingEntriesSaves += 1;
      }

      const next = tail.then(async () => {
        if (generation !== gen) {
          return;
        }
        if (opts.shouldRun && !opts.shouldRun()) {
          if (tracksDirty && generation === gen) {
            pendingEntriesSaves = Math.max(0, pendingEntriesSaves - 1);
          }
          return;
        }
        try {
          const result = await opts.run();
          if (generation !== gen) return;
          if (tracksDirty) {
            pendingEntriesSaves = Math.max(0, pendingEntriesSaves - 1);
          }
          opts.onSuccess?.(result, {
            generation: gen,
            hasPendingEntriesSaves: pendingEntriesSaves > 0,
          });
        } catch (err) {
          if (generation !== gen) return;
          if (tracksDirty) {
            pendingEntriesSaves = Math.max(0, pendingEntriesSaves - 1);
          }
          opts.onError?.(err, {
            generation: gen,
            hasPendingEntriesSaves: pendingEntriesSaves > 0,
          });
        }
      });

      tail = next.catch(() => {
        // Keep queue chain alive even if a callback throws unexpectedly
      });
      return tail;
    },
  };
}
