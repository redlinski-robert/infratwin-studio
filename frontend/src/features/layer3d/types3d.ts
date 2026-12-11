/**
 * Experimental 3D Exploded Layer View - Core Presentation & Projection Types.
 *
 * Strictly presentation-only: never embedded inside InfraModel domain records
 * and never mutating component/relationship domain identifiers or revisions.
 */
import type { LayerVisMode, OverlaySeverity } from '../../types/infratwin';

export type RenderMode = '2d' | '3d';

export type ViewMode3D = 'stacked' | 'exploded' | 'isolated' | 'flattened';

export type CameraProjection3D = 'perspective' | 'orthographic';

export type CameraPreset3D = 'isometric' | 'top' | 'front' | 'side' | 'free';

export interface CameraState3D {
  /** Azimuth angle around Y axis in radians. */
  yaw: number;
  /** Elevation angle from XZ plane in radians (clamped to avoid gimbal lock). */
  pitch: number;
  /** Orbit distance from target in world units. */
  distance: number;
  /** Look-at target in world coordinates (X, Y, Z). */
  target: [number, number, number];
  /** Orthographic frustum half-height multiplier. */
  orthoZoom: number;
}

export interface Layer3DState {
  /** Feature flag allowing the experimental 3D view to be cleanly disabled. */
  enabled: boolean;
  /** Active canvas renderer; always starts in '2d'. */
  renderMode: RenderMode;
  /** Spatial presentation mode when renderMode === '3d'. */
  viewMode: ViewMode3D;
  /** Continuous vertical layer separation factor (0..100%). */
  explodeFactor: number;
  /** Layer key/id focused in 'isolated' mode (null falls back to solo or first non-empty layer). */
  isolatedLayerKey: string | null;
  /** Whether external dependencies are shown as translucent anchors in 'isolated' mode. */
  showExternalDepsInIsolated: boolean;
  /** Custom bottom-to-top ordering of layer keys/ids (empty = default architectural order). */
  layerOrder: string[];
  /** Optional per-layer spacing multiplier (0.25..3.0, default 1.0). */
  layerSpacingOverrides: Record<string, number>;
  /** Optional per-layer 3D-scoped opacity override (0.05..1.0); never leaks into 2D localStorage. */
  layerOpacityOverrides: Record<string, number>;
  /** Optional per-layer visual tint override (hex color) in 3D view only. */
  layerColorOverrides: Record<string, string>;
  /** Per-layer plane grid toggle (default true). */
  layerShowGrid: Record<string, boolean>;
  /** Per-layer plane border toggle (default true). */
  layerShowBorder: Record<string, boolean>;
  /** Currently selected layer in 3D for highlighting & fit-to-layer camera action. */
  selectedLayerKey: string | null;
  /** Individually hidden relationship type_keys (layered on top of existing edgeVisibilityMode). */
  hiddenEdgeTypes: string[];
  /** Perspective vs Orthographic camera projection. */
  cameraProjection: CameraProjection3D;
  /** Active camera preset indicator. */
  cameraPreset: CameraPreset3D;
  /** Current live camera parameters (never persisted inside InfraModel). */
  cameraState: CameraState3D;
  /** Saved camera bookmarks keyed by workspace/twin context for tab switching. */
  cameraByContext: Record<string, {
    cameraState: CameraState3D;
    cameraProjection: CameraProjection3D;
    cameraPreset: CameraPreset3D;
  }>;
  /** Monotonic nonce bumped when a Saved View explicitly restores a 3D camera so mount auto-fit never clobbers it. */
  savedViewCameraNonce: number;
  /** Remembered non-zero explodeFactor restored when leaving 'flattened' mode. */
  lastNonFlatExplodeFactor: number;
  /** Non-null when WebGL initialization failed or context was lost and fallback to 2D engaged. */
  webglFallbackReason: string | null;
}

export type EdgeSemanticCategory3D =
  | 'hosting'
  | 'containment'
  | 'network'
  | 'functional'
  | 'data'
  | 'resilience'
  | 'security'
  | 'observability'
  | 'other';

export interface CustomLayerMeta3D {
  id: string;
  key: string;
  name: string;
  description?: string;
  color?: string;
  order?: number;
}

export interface ProjectedLayer3D {
  /** Canonical lookup key: built-in layer key or custom layer id. */
  key: string;
  /** Canonical namespace ref (`builtin:<key>` or `custom:<id>`). */
  layerRef: string;
  /** Display name in active locale. */
  name: string;
  /** English display name. */
  nameEn: string;
  /** Polish display name. */
  namePl: string;
  /** Whether this layer originates from a custom project layer. */
  isCustom: boolean;
  /** Index in GPU uniform arrays (0..MAX_LAYERS-1). */
  layerIndex: number;
  /** Bottom-to-top stack rank. */
  stackOrder: number;
  /** Visual accent color (hex). */
  color: string;
  /** Effective visibility mode from workspaceStore. */
  visibility: LayerVisMode;
  /** Effective layer opacity (0..1). */
  opacity: number;
  /** Per-layer vertical gap multiplier. */
  spacingScale: number;
  /** Plane Y elevation in world units. */
  elevationY: number;
  /** Number of component representations assigned to this layer. */
  componentCount: number;
  /** Whether the layer plane renders its subtle grid. */
  showGrid: boolean;
  /** Whether the layer plane renders its perimeter border. */
  showBorder: boolean;
  /** Whether this layer is currently isolated/soloed. */
  isIsolated: boolean;
  /** Whether this layer is selected. */
  isSelected: boolean;
}

export interface ProjectedNodeInstance3D {
  /** Unique visual representation key (`${componentId}@${layerRef}` or `${componentId}@flattened`). */
  instanceKey: string;
  /** Exact original domain component ID (never altered or duplicated in domain). */
  componentId: string;
  /** Durable component UID if present. */
  componentUid: string | null;
  /** Sanitized display label. */
  name: string;
  /** Domain component type_key. */
  typeKey: string;
  /** Domain category. */
  category: string;
  /** Resource role ('provider' | 'consumer' | 'logical'). */
  resourceRole: 'provider' | 'consumer' | 'logical';
  /** Layer key where this representation sits. */
  layerKey: string;
  /** Layer ref (`builtin:<key>` or `custom:<id>`). */
  layerRef: string;
  /** GPU uniform layer index (0..MAX_LAYERS-1). */
  layerIndex: number;
  /** Membership role on this layer. */
  membershipRole: 'primary' | 'secondary' | 'custom' | 'merged';
  /** Total number of visible layers containing this component (for multi-layer highlight & badges). */
  representationCount: number;
  /** All layer keys this component belongs to. */
  allLayerKeys: string[];
  /** Base horizontal X position on layer plane (world units). */
  x: number;
  /** Base depth Z position on layer plane (world units). */
  z: number;
  /** Block dimensions (width X, height Y, depth Z) in world units. */
  scaleX: number;
  scaleY: number;
  scaleZ: number;
  /** Primary visual color (layer color or overlay severity color). */
  accentColor: string;
  /** Opacity resolved from visibility engine (0..1). */
  opacity: number;
  /** Whether rendered in ghost mode (including external anchors in isolated mode). */
  isGhost: boolean;
  /** Whether component is selected. */
  isSelected: boolean;
  /** Whether component is part of neighborhood/focus highlight. */
  isHighlighted: boolean;
  /** Whether component is an external anchor shown around an isolated layer. */
  isExternalAnchor: boolean;
  /** Active overlay severity if an overlay is active. */
  overlaySeverity?: OverlaySeverity;
  /** Compact overlay badge text (e.g. '3 CVE', 'SPOF', '1 200 zl/m'). */
  overlayBadge?: string;
  /** Safe plain-text overlay tooltip. */
  overlayTooltip?: string;
}

export interface ProjectedEdge3D {
  /** Exact original domain relationship ID (never altered). */
  id: string;
  /** Durable relationship UID if present. */
  relationshipUid: string | null;
  /** Exact original source component ID. */
  sourceComponentId: string;
  /** Exact original target component ID. */
  targetComponentId: string;
  /** Deterministically chosen source visual instance index in ProjectedScene3D.nodes. */
  sourceInstanceIndex: number;
  /** Deterministically chosen target visual instance index in ProjectedScene3D.nodes. */
  targetInstanceIndex: number;
  /** Source layer GPU index. */
  sourceLayerIndex: number;
  /** Target layer GPU index. */
  targetLayerIndex: number;
  /** Domain relationship type_key. */
  typeKey: string;
  /** Semantic category for visual styling & filtering. */
  semanticCategory: EdgeSemanticCategory3D;
  /** True if endpoints lie on different 3D layer planes. */
  isInterLayer: boolean;
  /** Resolved stroke color (hex). */
  color: string;
  /** Whether edge renders dashed in fragment shader. */
  dashed: boolean;
  /** Line visual weight hint (1.0..2.5). */
  weight: number;
  /** Effective opacity (0..1). */
  opacity: number;
  /** Whether edge is highlighted (selection, neighborhood, focusScope, or overlay). */
  isHighlighted: boolean;
  /** Whether edge connects to an external anchor in isolated layer mode. */
  isExternalDependency: boolean;
  /** Optional overlay edge label. */
  overlayLabel?: string;
}

export interface ProjectedTether3D {
  /** Original component ID shared by the tethered representations. */
  componentId: string;
  x: number;
  z: number;
  fromLayerIndex: number;
  toLayerIndex: number;
  color: string;
  isSelected: boolean;
}

export interface SceneBounds3D {
  minX: number;
  maxX: number;
  minY: number;
  maxY: number;
  minZ: number;
  maxZ: number;
  centerX: number;
  centerY: number;
  centerZ: number;
  planeHalfWidth: number;
  planeHalfDepth: number;
  radius: number;
}

export interface ProjectedScene3D {
  viewMode: ViewMode3D;
  layers: ProjectedLayer3D[];
  layerIndexByKey: Map<string, number>;
  nodes: ProjectedNodeInstance3D[];
  /** Lookup from domain componentId -> indices in `nodes` (multi-layer representations). */
  instanceIndicesByComponentId: Map<string, number[]>;
  edges: ProjectedEdge3D[];
  /** Vertical connector tethers between multiple representations of the same component. */
  tethers: ProjectedTether3D[];
  bounds: SceneBounds3D;
  /** Guardrail metadata when a huge graph exceeds GPU safety caps. */
  truncatedNodes: number;
  truncatedEdges: number;
  truncatedLayers: number;
  /** Count of sanitized invalid (NaN/Infinity/out-of-range) source coordinates. */
  sanitizedCoordinates: number;
  /** Projection time in milliseconds for telemetry. */
  projectionTimeMs: number;
}

export interface Scene3DTelemetry {
  drawCalls: number;
  renderedInstances: number;
  renderedEdges: number;
  renderedPlanes: number;
  renderedLabels: number;
  renderedParticles?: number;
  lastFrameMs: number;
  sceneInitMs: number;
  gpuBuffersAllocated: number;
  gpuProgramsAllocated: number;
  gpuVaosAllocated: number;
}

/** GPU-instanced particle buffer (8 floats per particle: x, y, z, r, g, b, size, alpha). */
export interface ParticleBuffer3D {
  data: Float32Array;
  count: number;
}

/** Purely visual spatial heatmap aid sample projected onto a layer plane (never fabricates domain data). */
export interface HeatmapPlaneSample3D {
  componentId: string;
  x: number;
  z: number;
  layerIndex: number;
  intensity: number; // 0..1
  color: string;
}

/** Non-destructive Sculpt Mode brush preview in 3D before committing a scenario modifier. */
export interface SculptBrushPreview3D {
  anchorX: number;
  anchorZ: number;
  layerIndex: number;
  radiusWorld: number;
  color: string;
  toolLabel: string;
  affectedComponentIds: ReadonlySet<string>;
  maskedComponentIds: ReadonlySet<string>;
}

export const LAYER3D_LIMITS = {
  MAX_LAYERS: 32,
  MAX_INSTANCES: 100_000,
  MAX_EDGES: 250_000,
  MAX_HUD_LABELS_OVERVIEW: 16,
  MAX_HUD_LABELS_STANDARD: 56,
  MAX_HUD_LABELS_DETAILED: 140,
  MAX_LABEL_LENGTH: 48,
  MAX_COORD_ABS: 1_000_000,
  COORD_SCALE: 1 / 40,
} as const;

export const DATA_GROWTH_OVERLAY_KEY = 'analysis_data_growth';

export const CAMERA_BOUNDS_3D = {
  MIN_PITCH: -Math.PI * 0.485,
  MAX_PITCH: Math.PI * 0.485,
  MIN_DISTANCE: 3.5,
  MAX_DISTANCE: 650,
  MIN_ORTHO_ZOOM: 2.0,
  MAX_ORTHO_ZOOM: 380,
  MAX_TARGET_ABS: LAYER3D_LIMITS.MAX_COORD_ABS * LAYER3D_LIMITS.COORD_SCALE,
} as const;

export const DEFAULT_CAMERA_STATE_3D: CameraState3D = {
  yaw: Math.PI * 0.25,
  pitch: 0.56,
  distance: 32,
  target: [0, 3, 0],
  orthoZoom: 16,
};

/**
 * Lightweight, zero-dependency camera sanitizer safe to import from workspaceStore / viewConfig
 * without pulling math3d.ts or WebGL code into the eager 2D bundle.
 */
export function clampCameraState3D(
  cam: Partial<CameraState3D> | null | undefined,
  fallback: CameraState3D = DEFAULT_CAMERA_STATE_3D
): CameraState3D {
  const clampNum = (v: unknown, min: number, max: number, fb: number): number => {
    if (typeof v !== 'number' || !Number.isFinite(v)) return fb;
    return v < min ? min : v > max ? max : v;
  };
  const maxT = CAMERA_BOUNDS_3D.MAX_TARGET_ABS;
  const rawTarget = Array.isArray(cam?.target) && cam.target.length === 3 ? cam.target : fallback.target;
  const rawYaw = typeof cam?.yaw === 'number' && Number.isFinite(cam.yaw) ? cam.yaw : fallback.yaw;
  const normalizedYaw = ((rawYaw + Math.PI) % (Math.PI * 2) + Math.PI * 2) % (Math.PI * 2) - Math.PI;
  return {
    yaw: normalizedYaw,
    pitch: clampNum(cam?.pitch, CAMERA_BOUNDS_3D.MIN_PITCH, CAMERA_BOUNDS_3D.MAX_PITCH, fallback.pitch),
    distance: clampNum(cam?.distance, CAMERA_BOUNDS_3D.MIN_DISTANCE, CAMERA_BOUNDS_3D.MAX_DISTANCE, fallback.distance),
    orthoZoom: clampNum(cam?.orthoZoom, CAMERA_BOUNDS_3D.MIN_ORTHO_ZOOM, CAMERA_BOUNDS_3D.MAX_ORTHO_ZOOM, fallback.orthoZoom),
    target: [
      clampNum(rawTarget[0], -maxT, maxT, fallback.target[0]),
      clampNum(rawTarget[1], -maxT, maxT, fallback.target[1]),
      clampNum(rawTarget[2], -maxT, maxT, fallback.target[2]),
    ],
  };
}

export function createDefaultLayer3DState(): Layer3DState {
  return {
    enabled: true,
    renderMode: '2d',
    viewMode: 'exploded',
    explodeFactor: 65,
    isolatedLayerKey: null,
    showExternalDepsInIsolated: true,
    layerOrder: [],
    layerSpacingOverrides: {},
    layerOpacityOverrides: {},
    layerColorOverrides: {},
    layerShowGrid: {},
    layerShowBorder: {},
    selectedLayerKey: null,
    hiddenEdgeTypes: [],
    cameraProjection: 'perspective',
    cameraPreset: 'isometric',
    cameraState: {
      ...DEFAULT_CAMERA_STATE_3D,
      target: [...DEFAULT_CAMERA_STATE_3D.target],
    },
    cameraByContext: {},
    savedViewCameraNonce: 0,
    lastNonFlatExplodeFactor: 65,
    webglFallbackReason: null,
  };
}
