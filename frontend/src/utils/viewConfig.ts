/**
 * Simplified Saved Views Lite configuration serializer & restorer.
 *
 * Strictly presentation-only and backward-compatible with backend `/projects/{pid}/views`:
 * - Captures only layers, solo, active overlay, edge visibility mode/types, active preset, and group_by_host.
 * - Never touches domain model, revision, simulation cache, or per-view node positions.
 */
import { BUILTIN_PRESETS_FALLBACK } from './builtinPresets';
import type {
  EdgeVisibilityMode,
  LayerVisMode,
  ViewDefinitionItem,
} from '../types/infratwin';
import type { WorkspaceViewState } from '../state/workspaceStore';
import { workspaceStore } from '../state/workspaceStore';
import {
  clampCameraState3D,
  createDefaultLayer3DState,
  type CameraPreset3D,
  type CameraProjection3D,
  type CameraState3D,
  type Layer3DState,
  type RenderMode,
  type ViewMode3D,
} from '../features/layer3d/types3d';

export type SimpleEdgeVisibilityMode = 'all' | 'selected_types' | 'none';

export interface SavedLayer3DConfig {
  render_mode: RenderMode;
  view_mode: ViewMode3D;
  explode_factor: number;
  isolated_layer_key: string | null;
  show_external_deps?: boolean;
  layer_order: string[];
  layer_spacing?: Record<string, number>;
  layer_opacity?: Record<string, number>;
  layer_colors?: Record<string, string>;
  layer_show_grid?: Record<string, boolean>;
  layer_show_border?: Record<string, boolean>;
  hidden_edge_types?: string[];
  edge_visibility_mode_3d?: EdgeVisibilityMode;
  camera_projection: CameraProjection3D;
  camera_preset: CameraPreset3D;
  camera_state: CameraState3D;
}

export interface SavedViewConfig {
  schema_version: '1.0';
  active_preset_key: string | null;
  layer_visibility: Record<string, LayerVisMode>;
  solo_layer_keys: string[];
  active_overlay_key: string | null;
  edge_visibility_mode: SimpleEdgeVisibilityMode;
  selected_edge_types: string[];
  group_by_host: boolean;
  layer3d?: SavedLayer3DConfig;
}

const VALID_VIS_MODES = new Set<LayerVisMode>(['visible', 'ghost', 'hidden']);

export function normalizeSimpleEdgeMode(raw: unknown): SimpleEdgeVisibilityMode {
  if (raw === 'selected_types' || raw === 'none') return raw;
  return 'all';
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
 * Captures the lightweight presentation bookmark state into a serializable SavedViewConfig.
 */
export function captureWorkspaceViewConfig(
  view: WorkspaceViewState,
  opts?: { groupByHost?: boolean }
): SavedViewConfig {
  const base: SavedViewConfig = {
    schema_version: '1.0',
    active_preset_key: view.activePresetKey,
    layer_visibility: { ...view.layerVisibility },
    solo_layer_keys: [...view.soloLayerKeys],
    active_overlay_key: view.activeOverlayKey,
    edge_visibility_mode: normalizeSimpleEdgeMode(view.edgeVisibilityMode),
    selected_edge_types: [...view.selectedEdgeTypes],
    group_by_host: Boolean(opts?.groupByHost ?? false),
  };
  if (view.layer3d.enabled && view.layer3d.renderMode === '3d') {
    base.layer3d = {
      render_mode: view.layer3d.renderMode,
      view_mode: view.layer3d.viewMode,
      explode_factor: view.layer3d.viewMode === 'flattened' ? 0 : view.layer3d.explodeFactor,
      isolated_layer_key: view.layer3d.isolatedLayerKey,
      show_external_deps: view.layer3d.showExternalDepsInIsolated,
      layer_order: [...view.layer3d.layerOrder],
      layer_spacing: { ...view.layer3d.layerSpacingOverrides },
      layer_opacity: { ...view.layer3d.layerOpacityOverrides },
      layer_colors: { ...view.layer3d.layerColorOverrides },
      layer_show_grid: { ...view.layer3d.layerShowGrid },
      layer_show_border: { ...view.layer3d.layerShowBorder },
      hidden_edge_types: [...view.layer3d.hiddenEdgeTypes],
      edge_visibility_mode_3d: view.edgeVisibilityMode,
      camera_projection: view.layer3d.cameraProjection,
      camera_preset: view.layer3d.cameraPreset,
      camera_state: {
        ...view.layer3d.cameraState,
        target: [...view.layer3d.cameraState.target],
      },
    };
  }
  return base;
}

/**
 * Restores a saved view bookmark into workspaceStore without modifying domain model,
 * twin revision, node layout positions, or simulation cache.
 */
export function applySavedViewToWorkspace(
  viewItem: ViewDefinitionItem,
  opts?: {
    onGroupByHost?: (value: boolean) => void;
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

  const soloLayerKeys = Array.isArray(raw.solo_layer_keys)
    ? raw.solo_layer_keys.filter((x): x is string => typeof x === 'string')
    : [];

  const edgeVisibilityMode: EdgeVisibilityMode = normalizeSimpleEdgeMode(
    raw.edge_visibility_mode ?? raw.edge_mode
  );

  const selectedEdgeTypes = Array.isArray(raw.selected_edge_types)
    ? raw.selected_edge_types.filter((x): x is string => typeof x === 'string')
    : [];

  const activeOverlayKey =
    typeof raw.active_overlay_key === 'string' && raw.active_overlay_key.trim() !== ''
      ? raw.active_overlay_key
      : null;

  const activePresetKey =
    typeof raw.active_preset_key === 'string' && raw.active_preset_key.trim() !== ''
      ? raw.active_preset_key
      : null;

  const curLayer3D = workspaceStore.getState().view.layer3d;
  let finalEdgeVisibilityMode: EdgeVisibilityMode = edgeVisibilityMode;
  let nextLayer3D: Layer3DState = {
    ...createDefaultLayer3DState(),
    enabled: curLayer3D.enabled,
    renderMode: '2d',
    cameraByContext: curLayer3D.cameraByContext,
    savedViewCameraNonce: curLayer3D.savedViewCameraNonce,
  };

  // Restore optional presentation-only 3D camera & view configuration atomically
  if (
    raw.layer3d &&
    typeof raw.layer3d === 'object' &&
    !Array.isArray(raw.layer3d) &&
    curLayer3D.enabled
  ) {
    const l3 = raw.layer3d as Record<string, unknown>;
    const renderMode: RenderMode = l3.render_mode === '3d' ? '3d' : '2d';
    const viewMode: ViewMode3D =
      l3.view_mode === 'stacked' ||
      l3.view_mode === 'exploded' ||
      l3.view_mode === 'isolated' ||
      l3.view_mode === 'flattened'
        ? l3.view_mode
        : 'exploded';
    const rawExplode =
      typeof l3.explode_factor === 'number' && Number.isFinite(l3.explode_factor)
        ? Math.max(0, Math.min(100, Math.round(l3.explode_factor)))
        : nextLayer3D.explodeFactor;
    const explodeFactor = viewMode === 'flattened' ? 0 : rawExplode;
    const isolatedLayerKey =
      typeof l3.isolated_layer_key === 'string' && l3.isolated_layer_key.trim().length > 0
        ? l3.isolated_layer_key.trim()
        : null;
    const showExternalDepsInIsolated =
      typeof l3.show_external_deps === 'boolean' ? l3.show_external_deps : true;

    const layerOrder: string[] = [];
    if (Array.isArray(l3.layer_order)) {
      const seen = new Set<string>();
      for (const k of l3.layer_order) {
        if (typeof k !== 'string') continue;
        const trimmed = k.trim();
        if (!trimmed || seen.has(trimmed)) continue;
        seen.add(trimmed);
        layerOrder.push(trimmed);
        if (layerOrder.length >= 64) break;
      }
    }

    const sanitizeNumberMap = (src: unknown, min: number, max: number): Record<string, number> => {
      const out: Record<string, number> = {};
      if (!src || typeof src !== 'object' || Array.isArray(src)) return out;
      for (const [k, v] of Object.entries(src as Record<string, unknown>)) {
        if (typeof v === 'number' && Number.isFinite(v)) {
          out[k] = Math.max(min, Math.min(max, v));
        }
      }
      return out;
    };
    const sanitizeBoolMap = (src: unknown): Record<string, boolean> => {
      const out: Record<string, boolean> = {};
      if (!src || typeof src !== 'object' || Array.isArray(src)) return out;
      for (const [k, v] of Object.entries(src as Record<string, unknown>)) {
        if (typeof v === 'boolean') out[k] = v;
      }
      return out;
    };
    const sanitizeColorMap = (src: unknown): Record<string, string> => {
      const out: Record<string, string> = {};
      if (!src || typeof src !== 'object' || Array.isArray(src)) return out;
      for (const [k, v] of Object.entries(src as Record<string, unknown>)) {
        if (typeof v === 'string' && /^#[0-9a-fA-F]{6}$/.test(v.trim())) {
          out[k] = v.trim().toLowerCase();
        }
      }
      return out;
    };

    const hiddenEdgeTypes = Array.isArray(l3.hidden_edge_types)
      ? Array.from(
          new Set(
            l3.hidden_edge_types
              .filter((k): k is string => typeof k === 'string')
              .map((k) => k.trim())
              .filter(Boolean)
          )
        )
      : [];

    const cameraProjection: CameraProjection3D =
      l3.camera_projection === 'orthographic' ? 'orthographic' : 'perspective';
    const cameraPreset: CameraPreset3D =
      l3.camera_preset === 'isometric' ||
      l3.camera_preset === 'top' ||
      l3.camera_preset === 'front' ||
      l3.camera_preset === 'side' ||
      l3.camera_preset === 'free'
        ? l3.camera_preset
        : 'isometric';

    const hasSavedCamera = Boolean(
      l3.camera_state &&
        typeof l3.camera_state === 'object' &&
        !Array.isArray(l3.camera_state) &&
        Array.isArray((l3.camera_state as { target?: unknown }).target) &&
        (l3.camera_state as { target: unknown[] }).target.length === 3
    );
    const cameraState = hasSavedCamera
      ? clampCameraState3D(l3.camera_state as Partial<CameraState3D>, nextLayer3D.cameraState)
      : nextLayer3D.cameraState;

    if (
      renderMode === '3d' &&
      (l3.edge_visibility_mode_3d === 'all' ||
        l3.edge_visibility_mode_3d === 'cross_layer' ||
        l3.edge_visibility_mode_3d === 'internal' ||
        l3.edge_visibility_mode_3d === 'selected_components' ||
        l3.edge_visibility_mode_3d === 'selected_types' ||
        l3.edge_visibility_mode_3d === 'none')
    ) {
      finalEdgeVisibilityMode = l3.edge_visibility_mode_3d;
    }

    nextLayer3D = {
      ...nextLayer3D,
      renderMode,
      viewMode,
      explodeFactor,
      lastNonFlatExplodeFactor: explodeFactor > 0 ? explodeFactor : 65,
      isolatedLayerKey,
      showExternalDepsInIsolated,
      layerOrder,
      layerSpacingOverrides: sanitizeNumberMap(l3.layer_spacing, 0.25, 3.0),
      layerOpacityOverrides: sanitizeNumberMap(l3.layer_opacity, 0.05, 1.0),
      layerColorOverrides: sanitizeColorMap(l3.layer_colors),
      layerShowGrid: sanitizeBoolMap(l3.layer_show_grid),
      layerShowBorder: sanitizeBoolMap(l3.layer_show_border),
      hiddenEdgeTypes,
      cameraProjection,
      cameraPreset,
      cameraState,
      savedViewCameraNonce: hasSavedCamera
        ? curLayer3D.savedViewCameraNonce + 1
        : curLayer3D.savedViewCameraNonce,
    };
  }

  workspaceStore.applySavedViewState({
    activeViewId: viewItem.id,
    activePresetKey,
    layerVisibility,
    soloLayerKeys,
    activeOverlayKey,
    activeOverlayIds: activeOverlayKey ? [activeOverlayKey] : [],
    edgeVisibilityMode: finalEdgeVisibilityMode,
    selectedEdgeTypes,
    layer3d: nextLayer3D,
  });

  if (opts?.onGroupByHost) {
    opts.onGroupByHost(Boolean(raw.group_by_host));
  }
}

/**
 * Determine whether the current actor may modify or delete a saved view.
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
