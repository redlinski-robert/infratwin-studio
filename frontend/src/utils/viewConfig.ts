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

export type SimpleEdgeVisibilityMode = 'all' | 'selected_types' | 'none';

export interface SavedViewConfig {
  schema_version: '1.0';
  active_preset_key: string | null;
  layer_visibility: Record<string, LayerVisMode>;
  solo_layer_keys: string[];
  active_overlay_key: string | null;
  edge_visibility_mode: SimpleEdgeVisibilityMode;
  selected_edge_types: string[];
  group_by_host: boolean;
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
  return {
    schema_version: '1.0',
    active_preset_key: view.activePresetKey,
    layer_visibility: { ...view.layerVisibility },
    solo_layer_keys: [...view.soloLayerKeys],
    active_overlay_key: view.activeOverlayKey,
    edge_visibility_mode: normalizeSimpleEdgeMode(view.edgeVisibilityMode),
    selected_edge_types: [...view.selectedEdgeTypes],
    group_by_host: Boolean(opts?.groupByHost ?? false),
  };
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

  workspaceStore.applySavedViewState({
    activeViewId: viewItem.id,
    activePresetKey,
    layerVisibility,
    soloLayerKeys,
    activeOverlayKey,
    activeOverlayIds: activeOverlayKey ? [activeOverlayKey] : [],
    edgeVisibilityMode,
    selectedEdgeTypes,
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
