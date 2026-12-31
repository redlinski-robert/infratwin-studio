/**
 * Experimental 3D Exploded Layer View - Lazy-Loaded Interactive WebGL2 Viewport.
 *
 * Strictly loaded via React.lazy() ONLY when renderMode === '3d'.
 * Standard 2D view pays ZERO download or runtime cost for this module.
 *
 * Integrates cleanly with existing InfraTwin Studio infrastructure:
 * - Single shared InfraModel (zero domain duplication or mutation)
 * - Shared visibilityEngine, crossLayerEdges, overlayEngine, semanticZoom, focusScope, selection
 * - True zero-rebuild GPU fast paths for Explode Factor, Per-Layer Spacing, Opacity, Selection,
 *   Selected Layer, and node-only Analytical Overlays
 * - Automatic safe fallback to 2D on WebGL unavailability, initialization error, or context loss
 * - Explicit GPU resource and event listener cleanup on unmount / renderer switching
 */
import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type PointerEvent as ReactPointerEvent,
} from 'react';
import { AlertTriangle, Layers } from 'lucide-react';
import type {
  AnalysisReport,
  AttackSimulationResult,
  ComponentNode,
  ComponentTypeDef,
  FailureSimulationResult,
  ImpactResult,
  ModelVulnerabilityMatchResponse,
  OverlayEvaluationResult,
  Position,
  RelationshipEdge,
  RelationshipTypeDef,
  ResolvedComponentVisibility,
  Selection,
  ThreatAssessmentDetail,
} from '../../types/infratwin';
import type { ResolvedEdgeDisplay } from '../../utils/crossLayerEdges';
import type { GraphDetail } from '../../utils/semanticZoom';
import { useI18n } from '../../i18n';
import { useWorkspaceStore, workspaceStore } from '../../state/workspaceStore';
import {
  buildCameraPresetState,
  buildFitTargetCamera,
  clamp,
  computeCameraMatrices,
  MAX_DISTANCE,
  MAX_ORTHO_ZOOM,
  MAX_PITCH,
  MIN_DISTANCE,
  MIN_ORTHO_ZOOM,
  MIN_PITCH,
  sanitizeLabelText,
} from './math3d';
import {
  resolveOverlay3DEvaluation,
  type Overlay3DDataContext,
} from './overlay3dAdapter';
import { computeDynamicBounds3D, projectGraphTo3D } from './projection3d';
import {
  type CameraPreset3D,
  type CameraProjection3D,
  type CameraState3D,
  type CustomLayerMeta3D,
  type HeatmapPlaneSample3D,
  type ParticleBuffer3D,
  type ProjectedNodeInstance3D,
  type ProjectedScene3D,
  type Scene3DTelemetry,
} from './types3d';
import { Layer3DControlPanel } from './Layer3DControlPanel';
import {
  isWebGL2Supported,
  Layer3DWebGLEngine,
  readThemePaletteFromDom,
} from './webglEngine3d';
import '../../styles/layer3d.css';

export interface Layer3DViewportProps {
  contextKey: string;
  components: ComponentNode[];
  allComponents?: ComponentNode[];
  relationships: RelationshipEdge[];
  resolvedEdges: ResolvedEdgeDisplay[];
  typeMap: Map<string, ComponentTypeDef>;
  rtypes?: RelationshipTypeDef[];
  visibilityByNode: Map<string, ResolvedComponentVisibility>;
  liveLayoutById: Map<string, Position>;
  customLayers?: CustomLayerMeta3D[];
  selection: Selection;
  onSelect: (selection: Selection) => void;
  highlightedNodeIds?: ReadonlySet<string> | null;
  highlightedEdgeIds?: ReadonlySet<string> | null;
  isolatedAllowedIds?: ReadonlySet<string> | null;
  activeOverlayEval: OverlayEvaluationResult | null;
  analysisReport?: AnalysisReport | null;
  vulnMatch?: ModelVulnerabilityMatchResponse | null;
  securityAssessment?: ThreatAssessmentDetail | null;
  attackResult?: AttackSimulationResult | null;
  selectedAttackPathId?: string | null;
  failureResult?: FailureSimulationResult | null;
  activeImpact?: ImpactResult | null;
  hasLatestSim?: boolean;
  providerUtil?: Map<string, { cpu?: number | null; ram?: number | null }>;
  graphDetail: GraphDetail;
  hasSimContextBar?: boolean;
  fitLayerRequestNonce?: number;
  fitSceneRequestNonce?: number;
  onWebGLFallback?: (reason: string) => void;
  onTelemetry?: (telemetry: Scene3DTelemetry) => void;
  onEffectiveOverlayEval?: (evalResult: OverlayEvaluationResult | null) => void;
  /** Optional Simulation Playground visual extensions (strictly presentation-only). */
  playgroundParticles?: ParticleBuffer3D | null;
  playgroundSpatialHeat?: HeatmapPlaneSample3D[] | null;
  playgroundNoDataNodeIds?: ReadonlySet<string> | null;
  onSceneProjected?: (scene: ProjectedScene3D, layerElevations: Float32Array) => void;
  playgroundDefaultCollapsed?: boolean;
  /** When true, render `activeOverlayEval` directly instead of resolving `workspaceStore.view.activeOverlayKey`. */
  useExternalOverlayEval?: boolean;
  /** When true, ignore global Studio Editor layer/edge hide filters (useful when Editor docks are not mounted). */
  isolateEditorFilters?: boolean;
}

interface TooltipState {
  node: ProjectedNodeInstance3D;
  x: number;
  y: number;
}

function resolve3DAutoGraphDetail(
  cam: CameraState3D,
  projection: CameraProjection3D,
  sceneRadius: number
): GraphDetail {
  const safeRadius = Math.max(6, sceneRadius);
  const span = projection === 'orthographic' ? cam.orthoZoom : cam.distance * 0.52;
  const ratio = span / safeRadius;
  if (ratio > 1.75) return 'overview';
  if (ratio < 0.72) return 'detailed';
  return 'standard';
}

export function Layer3DViewport({
  contextKey,
  components,
  allComponents,
  relationships,
  resolvedEdges,
  typeMap,
  visibilityByNode,
  liveLayoutById,
  customLayers,
  selection,
  onSelect,
  highlightedNodeIds,
  highlightedEdgeIds,
  isolatedAllowedIds,
  activeOverlayEval,
  analysisReport,
  vulnMatch,
  securityAssessment,
  attackResult,
  selectedAttackPathId,
  failureResult,
  activeImpact,
  hasLatestSim = false,
  providerUtil,
  graphDetail,
  hasSimContextBar = false,
  fitLayerRequestNonce = 0,
  fitSceneRequestNonce = 0,
  onWebGLFallback,
  onTelemetry,
  onEffectiveOverlayEval,
  playgroundParticles,
  playgroundSpatialHeat,
  playgroundNoDataNodeIds,
  onSceneProjected,
  playgroundDefaultCollapsed = false,
  useExternalOverlayEval = false,
  isolateEditorFilters = false,
}: Layer3DViewportProps) {
  const { locale, t } = useI18n();
  const viewState = useWorkspaceStore((s) => s.view);
  const layer3d = viewState.layer3d;

  const containerRef = useRef<HTMLDivElement | null>(null);
  const glCanvasRef = useRef<HTMLCanvasElement | null>(null);
  const hudCanvasRef = useRef<HTMLCanvasElement | null>(null);
  const engineRef = useRef<Layer3DWebGLEngine | null>(null);

  const [webglError, setWebglError] = useState<string | null>(null);
  const [dragging, setDragging] = useState(false);
  const [tooltip, setTooltip] = useState<TooltipState | null>(null);
  const [telemetry, setTelemetry] = useState<Scene3DTelemetry | null>(null);

  const selectedComponentId = selection?.kind === 'node' ? selection.id : null;
  const selectedEdgeId = selection?.kind === 'edge' ? selection.id : null;

  const dragRef = useRef<{
    active: boolean;
    pointerId: number;
    mode: 'orbit' | 'pan';
    startX: number;
    startY: number;
    moved: boolean;
    startCamera: CameraState3D;
    camRight: [number, number, number];
    camUp: [number, number, number];
  } | null>(null);

  const hoveredComponentIdRef = useRef<string | null>(null);
  const joystickActiveRef = useRef(false);
  const liveCameraRef = useRef<CameraState3D>(layer3d.cameraState);
  const cameraProjectionRef = useRef(layer3d.cameraProjection);
  cameraProjectionRef.current = layer3d.cameraProjection;
  const cameraPresetRef = useRef(layer3d.cameraPreset);
  cameraPresetRef.current = layer3d.cameraPreset;
  const cameraNavModeRef = useRef(layer3d.cameraNavMode);
  cameraNavModeRef.current = layer3d.cameraNavMode;
  const contextKeyRef = useRef(contextKey);
  contextKeyRef.current = contextKey;
  const onWebGLFallbackRef = useRef(onWebGLFallback);
  onWebGLFallbackRef.current = onWebGLFallback;
  const onTelemetryRef = useRef(onTelemetry);
  onTelemetryRef.current = onTelemetry;
  const onEffectiveOverlayEvalRef = useRef(onEffectiveOverlayEval);
  onEffectiveOverlayEvalRef.current = onEffectiveOverlayEval;
  const onSceneProjectedRef = useRef(onSceneProjected);
  onSceneProjectedRef.current = onSceneProjected;
  const wheelCommitTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const tRef = useRef(t);
  tRef.current = t;

  const translateWebGLError = useCallback((rawReason: string): string => {
    if (rawReason === 'WEBGL2_UNSUPPORTED') return tRef.current('layer3d.webglUnsupportedError');
    if (rawReason === 'WEBGL_CONTEXT_LOST') return tRef.current('layer3d.webglContextLostError');
    return rawReason;
  }, []);

  // Build read-only analytical overlay context & evaluation (reuses existing overlayEngine)
  const overlayDataCtx = useMemo<Overlay3DDataContext>(
    () => ({
      components,
      allComponents,
      relationships,
      typeMap,
      registry: viewState.builtinOverlaysRegistry,
      analysisReport,
      vulnMatch,
      securityAssessment,
      attackResult,
      selectedAttackPathId,
      failureResult,
      activeImpact,
      hasLatestSim,
      providerUtil,
      reducedMotion: viewState.overlayReducedMotion,
      palette: viewState.colorblindPalette,
    }),
    [
      components,
      allComponents,
      relationships,
      typeMap,
      viewState.builtinOverlaysRegistry,
      analysisReport,
      vulnMatch,
      securityAssessment,
      attackResult,
      selectedAttackPathId,
      failureResult,
      activeImpact,
      hasLatestSim,
      providerUtil,
      viewState.overlayReducedMotion,
      viewState.colorblindPalette,
    ]
  );

  const effectiveOverlayEval = useMemo(
    () =>
      useExternalOverlayEval
        ? activeOverlayEval
        : resolveOverlay3DEvaluation(viewState.activeOverlayKey, activeOverlayEval, overlayDataCtx),
    [useExternalOverlayEval, viewState.activeOverlayKey, activeOverlayEval, overlayDataCtx]
  );

  useEffect(() => {
    onEffectiveOverlayEvalRef.current?.(effectiveOverlayEval);
  }, [effectiveOverlayEval]);

  // Only trigger edge-topology projection rebuild when an overlay actually colors/dashes edges
  const overlayEdgeEval = useMemo(() => {
    if (!effectiveOverlayEval || effectiveOverlayEval.edges.size === 0) return null;
    return effectiveOverlayEval;
  }, [effectiveOverlayEval]);

  // Keep latest values in refs so Stage A topology projection never rebuilds on Explode, Spacing,
  // Opacity, Selection, Selected Layer, or node-only Overlay changes!
  const latestExplodeRef = useRef(layer3d.explodeFactor);
  latestExplodeRef.current = layer3d.explodeFactor;
  const latestSpacingRef = useRef(layer3d.layerSpacingOverrides);
  latestSpacingRef.current = layer3d.layerSpacingOverrides;
  const latestOpacity3DRef = useRef(layer3d.layerOpacityOverrides);
  latestOpacity3DRef.current = layer3d.layerOpacityOverrides;
  const latestSharedOpacityRef = useRef(viewState.layerOpacity);
  latestSharedOpacityRef.current = viewState.layerOpacity;
  const latestSelectedLayerRef = useRef(layer3d.selectedLayerKey);
  latestSelectedLayerRef.current = layer3d.selectedLayerKey;
  const latestSelectedCompRef = useRef(selectedComponentId);
  latestSelectedCompRef.current = selectedComponentId;
  const latestHighlightedNodesRef = useRef(highlightedNodeIds);
  latestHighlightedNodesRef.current = highlightedNodeIds;
  const latestOverlayEvalRef = useRef(effectiveOverlayEval);
  latestOverlayEvalRef.current = effectiveOverlayEval;

  // Stage A: Memoized topology + layer projection.
  // Deliberately EXCLUDES explodeFactor, layerSpacingOverrides, layerOpacity, selectedLayerKey,
  // selectedComponentId, highlightedNodeIds, node-only overlay switches, and cameraState!
  const projectedScene = useMemo(() => {
    return projectGraphTo3D({
      components,
      relationships,
      resolvedEdges,
      typeMap,
      visibilityByNode,
      liveLayoutById,
      builtinLayersRegistry: viewState.builtinLayersRegistry,
      customLayers,
      customMembershipsByUid: viewState.customMembershipsByUid,
      layerVisibility: isolateEditorFilters ? {} : viewState.layerVisibility,
      layerOpacity: latestSharedOpacityRef.current,
      soloLayerKeys: isolateEditorFilters ? [] : viewState.soloLayerKeys,
      showEmptyLayers: viewState.showEmptyLayers,
      primaryLayerOnly: isolateEditorFilters ? false : viewState.showOnlyPrimaryLayer,
      layer3d: {
        viewMode: layer3d.viewMode,
        explodeFactor: latestExplodeRef.current,
        isolatedLayerKey: layer3d.isolatedLayerKey,
        showExternalDepsInIsolated: layer3d.showExternalDepsInIsolated,
        layerOrder: layer3d.layerOrder,
        layerSpacingOverrides: latestSpacingRef.current,
        layerOpacityOverrides: latestOpacity3DRef.current,
        layerColorOverrides: layer3d.layerColorOverrides,
        layerShowGrid: layer3d.layerShowGrid,
        layerShowBorder: layer3d.layerShowBorder,
        selectedLayerKey: latestSelectedLayerRef.current,
        hiddenEdgeTypes: isolateEditorFilters
          ? []
          : viewState.edgeVisibilityMode === 'selected_types'
            ? []
            : layer3d.hiddenEdgeTypes,
      },
      selectedComponentId: latestSelectedCompRef.current,
      selectedEdgeId,
      highlightedNodeIds: latestHighlightedNodesRef.current,
      highlightedEdgeIds,
      isolatedAllowedIds,
      activeOverlayEval: overlayEdgeEval ?? latestOverlayEvalRef.current,
      locale,
    });
  }, [
    components,
    relationships,
    resolvedEdges,
    typeMap,
    visibilityByNode,
    liveLayoutById,
    viewState.builtinLayersRegistry,
    customLayers,
    viewState.customMembershipsByUid,
    viewState.layerVisibility,
    viewState.soloLayerKeys,
    viewState.showEmptyLayers,
    viewState.showOnlyPrimaryLayer,
    isolateEditorFilters,
    layer3d.viewMode,
    layer3d.isolatedLayerKey,
    layer3d.showExternalDepsInIsolated,
    layer3d.layerOrder,
    layer3d.layerColorOverrides,
    layer3d.layerShowGrid,
    layer3d.layerShowBorder,
    layer3d.hiddenEdgeTypes,
    viewState.edgeVisibilityMode,
    selectedEdgeId,
    highlightedEdgeIds,
    isolatedAllowedIds,
    overlayEdgeEval,
    locale,
  ]);

  const selectedComponentLayerKey = useMemo(() => {
    if (!selectedComponentId) return null;
    const indices = projectedScene.instanceIndicesByComponentId.get(selectedComponentId);
    if (!indices || indices.length === 0) return null;
    const primary =
      indices
        .map((idx) => projectedScene.nodes[idx])
        .find((n) => n && n.membershipRole === 'primary') ?? projectedScene.nodes[indices[0]];
    return primary?.layerKey ?? null;
  }, [selectedComponentId, projectedScene]);

  const resolvedIsolatedKey = useMemo(() => {
    if (layer3d.viewMode !== 'isolated') return layer3d.isolatedLayerKey;
    return (
      projectedScene.layers.find((l) => l.isIsolated)?.key ?? layer3d.isolatedLayerKey
    );
  }, [layer3d.viewMode, layer3d.isolatedLayerKey, projectedScene.layers]);

  const getLiveSceneBounds = useCallback(() => {
    const elevations = engineRef.current?.getElevations();
    if (!elevations) return projectedScene.bounds;
    return computeDynamicBounds3D(projectedScene.bounds, projectedScene.layers, elevations);
  }, [projectedScene.bounds, projectedScene.layers]);

  const commitCamera = useCallback((nextCam: CameraState3D, preset?: CameraPreset3D) => {
    liveCameraRef.current = nextCam;
    if (preset) cameraPresetRef.current = preset;
    engineRef.current?.setCamera(nextCam, cameraProjectionRef.current);
    workspaceStore.setCamera3DState(nextCam, contextKeyRef.current, preset);
  }, []);

  const handleChangeCameraProjection = useCallback((proj: CameraProjection3D) => {
    cameraProjectionRef.current = proj;
    engineRef.current?.setCamera(liveCameraRef.current, proj);
    workspaceStore.setCamera3DProjection(proj, contextKeyRef.current);
  }, []);

  const handleSelectCameraPreset = useCallback(
    (preset: Exclude<CameraPreset3D, 'free'>) => {
      const next = buildCameraPresetState(preset, getLiveSceneBounds());
      commitCamera(next, preset);
    },
    [getLiveSceneBounds, commitCamera]
  );

  const handleFitScene = useCallback(() => {
    const activePreset = layer3d.cameraPreset === 'free' ? 'isometric' : layer3d.cameraPreset;
    const next = buildCameraPresetState(activePreset, getLiveSceneBounds());
    commitCamera(next, activePreset);
  }, [layer3d.cameraPreset, getLiveSceneBounds, commitCamera]);

  const handleFitSelectedComponent = useCallback(() => {
    if (!selectedComponentId) return;
    const indices = projectedScene.instanceIndicesByComponentId.get(selectedComponentId);
    if (!indices || indices.length === 0) return;
    const elevations = engineRef.current?.getElevations();
    let sumX = 0;
    let sumY = 0;
    let sumZ = 0;
    for (const idx of indices) {
      const n = projectedScene.nodes[idx];
      sumX += n.x;
      sumY += (elevations ? elevations[n.layerIndex] : projectedScene.layers[n.layerIndex]?.elevationY ?? 0) + n.scaleY * 0.5;
      sumZ += n.z;
    }
    const cx = sumX / indices.length;
    const cy = sumY / indices.length;
    const cz = sumZ / indices.length;
    const next = buildFitTargetCamera(liveCameraRef.current, [cx, cy, cz], indices.length > 1 ? 7 : 4.5);
    commitCamera(next, 'free');
  }, [selectedComponentId, projectedScene, commitCamera]);

  const handleFitSelectedLayer = useCallback(() => {
    const targetLayer =
      projectedScene.layers.find((l) => l.key === layer3d.selectedLayerKey) ??
      (layer3d.viewMode === 'isolated' ? projectedScene.layers.find((l) => l.isIsolated) : null);
    if (!targetLayer) return;
    const elevations = engineRef.current?.getElevations();
    const y = elevations ? elevations[targetLayer.layerIndex] : targetLayer.elevationY;
    const layerRadius = Math.hypot(
      projectedScene.bounds.planeHalfWidth,
      projectedScene.bounds.planeHalfDepth
    ) * 0.9;
    const next = buildFitTargetCamera(
      liveCameraRef.current,
      [projectedScene.bounds.centerX, y, projectedScene.bounds.centerZ],
      layerRadius
    );
    commitCamera(next, 'free');
  }, [projectedScene, layer3d.selectedLayerKey, layer3d.viewMode, commitCamera]);

  const handleResetCamera = useCallback(() => {
    const next = buildCameraPresetState('isometric', getLiveSceneBounds());
    cameraProjectionRef.current = 'perspective';
    workspaceStore.setCamera3DProjection('perspective', contextKeyRef.current);
    commitCamera(next, 'isometric');
  }, [getLiveSceneBounds, commitCamera]);

  const handleJoystickStart = useCallback(() => {
    if (wheelCommitTimerRef.current) {
      clearTimeout(wheelCommitTimerRef.current);
      wheelCommitTimerRef.current = null;
    }
    joystickActiveRef.current = true;
    if (cameraPresetRef.current !== 'free') {
      cameraPresetRef.current = 'free';
      workspaceStore.setCamera3DPreset('free');
    }
  }, []);

  const handleJoystickStep = useCallback(
    (nx: number, ny: number, mode: 'orbit' | 'pan', dtSec: number) => {
      if (nx === 0 && ny === 0) return;
      const cur = liveCameraRef.current;
      const clampedDt = clamp(dtSec, 0.004, 0.06);
      if (cameraPresetRef.current !== 'free') {
        cameraPresetRef.current = 'free';
        workspaceStore.setCamera3DPreset('free');
      }
      if (mode === 'orbit') {
        const nextCam: CameraState3D = {
          ...cur,
          yaw: cur.yaw - nx * 1.95 * clampedDt,
          pitch: clamp(cur.pitch + ny * 1.55 * clampedDt, MIN_PITCH, MAX_PITCH),
          target: [...cur.target],
        };
        liveCameraRef.current = nextCam;
        engineRef.current?.setCamera(nextCam, cameraProjectionRef.current);
      } else {
        const rect = glCanvasRef.current?.getBoundingClientRect();
        const w = rect?.width || 800;
        const h = rect?.height || 520;
        const mats = computeCameraMatrices(cur, cameraProjectionRef.current, w, h);
        const speed =
          (cameraProjectionRef.current === 'orthographic' ? cur.orthoZoom : cur.distance) *
          0.95 *
          clampedDt;
        const nextCam: CameraState3D = {
          ...cur,
          target: [
            cur.target[0] + (nx * mats.view[0] - ny * mats.view[1]) * speed,
            cur.target[1] + (nx * mats.view[4] - ny * mats.view[5]) * speed,
            cur.target[2] + (nx * mats.view[8] - ny * mats.view[9]) * speed,
          ],
        };
        liveCameraRef.current = nextCam;
        engineRef.current?.setCamera(nextCam, cameraProjectionRef.current);
      }
    },
    []
  );

  const handleJoystickEnd = useCallback(() => {
    if (!joystickActiveRef.current) return;
    joystickActiveRef.current = false;
    workspaceStore.setCamera3DState(liveCameraRef.current, contextKeyRef.current, 'free');
  }, []);

  const handleJoystickZoom = useCallback(
    (direction: -1 | 1) => {
      if (wheelCommitTimerRef.current) {
        clearTimeout(wheelCommitTimerRef.current);
        wheelCommitTimerRef.current = null;
      }
      const factor = direction < 0 ? 0.84 : 1.18;
      const cur = liveCameraRef.current;
      const nextCam: CameraState3D = {
        ...cur,
        distance: clamp(cur.distance * factor, MIN_DISTANCE, MAX_DISTANCE),
        orthoZoom: clamp(cur.orthoZoom * factor, MIN_ORTHO_ZOOM, MAX_ORTHO_ZOOM),
        target: [...cur.target],
      };
      commitCamera(nextCam, cameraPresetRef.current);
    },
    [commitCamera]
  );

  // Restore saved per-context camera across workspace/twin switches while protecting Saved View cameras
  // and handling async twin model loads (empty -> populated).
  const fittedContextRef = useRef<string | null>(null);
  const handledSavedViewNonceRef = useRef<number>(0);

  useEffect(() => {
    const curL3 = workspaceStore.getState().view.layer3d;
    if (curL3.savedViewCameraNonce > handledSavedViewNonceRef.current) {
      handledSavedViewNonceRef.current = curL3.savedViewCameraNonce;
      fittedContextRef.current = contextKey;
      workspaceStore.setCamera3DProjection(curL3.cameraProjection, contextKey);
      workspaceStore.setCamera3DState(curL3.cameraState, contextKey, curL3.cameraPreset);
      return;
    }

    const prevContext = fittedContextRef.current;
    if (prevContext === contextKey) return;

    if (prevContext) {
      workspaceStore.setCamera3DProjection(cameraProjectionRef.current, prevContext);
      workspaceStore.setCamera3DState(liveCameraRef.current, prevContext, cameraPresetRef.current);
    }

    const restored = workspaceStore.restoreCamera3DForContext(contextKey);
    if (restored) {
      fittedContextRef.current = contextKey;
      return;
    }

    // Wait for async twin load before marking context as fitted
    if (projectedScene.nodes.length === 0) return;

    fittedContextRef.current = contextKey;
    const freshL3 = workspaceStore.getState().view.layer3d;
    if (prevContext === null && freshL3.cameraPreset !== 'isometric') {
      workspaceStore.setCamera3DProjection(freshL3.cameraProjection, contextKey);
      workspaceStore.setCamera3DState(freshL3.cameraState, contextKey, freshL3.cameraPreset);
    } else {
      const next = buildCameraPresetState('isometric', projectedScene.bounds);
      workspaceStore.setCamera3DProjection(freshL3.cameraProjection, contextKey);
      workspaceStore.setCamera3DState(next, contextKey, 'isometric');
    }
  }, [contextKey, layer3d.savedViewCameraNonce, projectedScene.nodes.length, projectedScene.bounds]);

  // Persist camera + projection cleanly on unmount (e.g., workspace tab switch or 2D toggle)
  useEffect(() => {
    return () => {
      if (wheelCommitTimerRef.current) {
        clearTimeout(wheelCommitTimerRef.current);
        wheelCommitTimerRef.current = null;
      }
      const ctx = contextKeyRef.current;
      if (ctx && fittedContextRef.current === ctx) {
        workspaceStore.setCamera3DProjection(cameraProjectionRef.current, ctx);
        workspaceStore.setCamera3DState(liveCameraRef.current, ctx, cameraPresetRef.current);
      }
    };
  }, []);

  // Initialize WebGL2 engine strictly ONCE on mount; dispose 100% of GPU resources on unmount
  useEffect(() => {
    const glCanvas = glCanvasRef.current;
    const hudCanvas = hudCanvasRef.current;
    const container = containerRef.current;
    if (!glCanvas || !container) return;

    if (!isWebGL2Supported()) {
      const msg = translateWebGLError('WEBGL2_UNSUPPORTED');
      setWebglError(msg);
      onWebGLFallbackRef.current?.(msg);
      return;
    }

    let engine: Layer3DWebGLEngine | null = null;
    try {
      engine = new Layer3DWebGLEngine(glCanvas, hudCanvas, {
        onContextLost: (reason) => {
          const localized = translateWebGLError(reason);
          setWebglError(localized);
          onWebGLFallbackRef.current?.(localized);
        },
        onContextRestored: () => {
          setWebglError(null);
        },
      });
      engineRef.current = engine;
      const rect = container.getBoundingClientRect();
      engine.resize(rect.width || 800, rect.height || 520);
      engine.setTheme(readThemePaletteFromDom(container, workspaceStore.getState().view.theme));
    } catch (err) {
      const raw = err instanceof Error ? err.message : String(err);
      const msg = translateWebGLError(raw);
      setWebglError(msg);
      onWebGLFallbackRef.current?.(msg);
      return;
    }

    const resizeObserver =
      typeof ResizeObserver !== 'undefined'
        ? new ResizeObserver((entries) => {
            const entry = entries[0];
            if (!entry || !engineRef.current) return;
            engineRef.current.resize(entry.contentRect.width, entry.contentRect.height);
          })
        : null;
    resizeObserver?.observe(container);

    const themeObserver =
      typeof MutationObserver !== 'undefined'
        ? new MutationObserver(() => {
            if (!engineRef.current) return;
            engineRef.current.setTheme(readThemePaletteFromDom(container));
          })
        : null;
    themeObserver?.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ['data-theme', 'data-palette'],
    });

    const onWindowBlur = () => {
      if (dragRef.current?.active) {
        dragRef.current = null;
        setDragging(false);
      }
    };
    window.addEventListener('blur', onWindowBlur);

    return () => {
      window.removeEventListener('blur', onWindowBlur);
      resizeObserver?.disconnect();
      themeObserver?.disconnect();
      engine?.dispose();
      engineRef.current = null;
    };
  }, [translateWebGLError]);

  // Native non-passive wheel listener (prevents Chrome passive-listener warnings & zooms smoothly)
  useEffect(() => {
    const glCanvas = glCanvasRef.current;
    if (!glCanvas) return;
    const onNativeWheel = (e: WheelEvent) => {
      if (e.deltaY === 0) return;
      e.preventDefault();
      const rawDelta =
        e.deltaMode === 1 ? e.deltaY * 16 : e.deltaMode === 2 ? e.deltaY * 120 : e.deltaY;
      const clampedDelta = clamp(rawDelta, -140, 140);
      const zoomFactor = Math.exp(clampedDelta * 0.0012);
      const cur = liveCameraRef.current;
      const nextCam: CameraState3D = {
        ...cur,
        distance: clamp(cur.distance * zoomFactor, MIN_DISTANCE, MAX_DISTANCE),
        orthoZoom: clamp(cur.orthoZoom * zoomFactor, MIN_ORTHO_ZOOM, MAX_ORTHO_ZOOM),
        target: [...cur.target],
      };
      liveCameraRef.current = nextCam;
      engineRef.current?.setCamera(nextCam, cameraProjectionRef.current);

      if (wheelCommitTimerRef.current) clearTimeout(wheelCommitTimerRef.current);
      wheelCommitTimerRef.current = setTimeout(() => {
        wheelCommitTimerRef.current = null;
        workspaceStore.setCamera3DState(
          liveCameraRef.current,
          contextKeyRef.current,
          cameraPresetRef.current
        );
      }, 100);
    };

    glCanvas.addEventListener('wheel', onNativeWheel, { passive: false });
    return () => {
      glCanvas.removeEventListener('wheel', onNativeWheel);
    };
  }, []);

  // Upload projected scene whenever Stage A topology changes (single synchronous initial frame)
  const hasUploadedSceneRef = useRef(false);
  useEffect(() => {
    const engine = engineRef.current;
    if (!engine) return;
    try {
      engine.uploadScene(projectedScene);
      engine.updateExplodeFactorFast(
        layer3d.viewMode,
        latestExplodeRef.current,
        resolvedIsolatedKey,
        latestSpacingRef.current
      );
      engine.updateLayerOpacitiesFast(latestOpacity3DRef.current, latestSharedOpacityRef.current);
      engine.updateOverlayVisualsFast(latestOverlayEvalRef.current, latestHighlightedNodesRef.current);
      engine.updateInteractionHighlightFast(latestSelectedCompRef.current, hoveredComponentIdRef.current);
      engine.setCamera(liveCameraRef.current, cameraProjectionRef.current);
      const snap = engine.renderFrameNow();
      hasUploadedSceneRef.current = true;
      setTelemetry(snap);
      onTelemetryRef.current?.(snap);
      if (onSceneProjectedRef.current && typeof engine.getLayerElevations === 'function') {
        onSceneProjectedRef.current(projectedScene, engine.getLayerElevations());
      }
    } catch (err) {
      const msg = translateWebGLError(err instanceof Error ? err.message : String(err));
      setWebglError(msg);
      onWebGLFallbackRef.current?.(msg);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [projectedScene]);

  // Stage B: O(L) Explode Factor & Per-Layer Spacing GPU uniform update (ZERO scene rebuild!)
  useEffect(() => {
    const engine = engineRef.current;
    if (!engine || !hasUploadedSceneRef.current) return;
    engine.updateExplodeFactorFast(
      layer3d.viewMode,
      layer3d.explodeFactor,
      resolvedIsolatedKey,
      layer3d.layerSpacingOverrides
    );
    const snap = engine.renderFrameNow();
    setTelemetry(snap);
    if (onSceneProjectedRef.current && typeof engine.getLayerElevations === 'function') {
      onSceneProjectedRef.current(projectedScene, engine.getLayerElevations());
    }
  }, [layer3d.explodeFactor, layer3d.viewMode, resolvedIsolatedKey, layer3d.layerSpacingOverrides]);

  // Stage B: O(L) Layer Opacity GPU uniform update (ZERO scene rebuild!)
  useEffect(() => {
    const engine = engineRef.current;
    if (!engine || !hasUploadedSceneRef.current) return;
    engine.updateLayerOpacitiesFast(layer3d.layerOpacityOverrides, viewState.layerOpacity);
  }, [layer3d.layerOpacityOverrides, viewState.layerOpacity]);

  // Stage B: O(k) Selection highlight GPU patch (ZERO scene rebuild!)
  useEffect(() => {
    const engine = engineRef.current;
    if (!engine || !hasUploadedSceneRef.current) return;
    engine.updateInteractionHighlightFast(selectedComponentId, hoveredComponentIdRef.current);
  }, [selectedComponentId]);

  // Stage B: Selected layer ring GPU update (ZERO scene rebuild!)
  useEffect(() => {
    const engine = engineRef.current;
    if (!engine || !hasUploadedSceneRef.current) return;
    engine.updateSelectedLayerFast(layer3d.selectedLayerKey);
  }, [layer3d.selectedLayerKey]);

  // Stage B: Node-only Analytical Overlay & Highlight visual patch (ZERO scene rebuild!)
  useEffect(() => {
    const engine = engineRef.current;
    if (!engine || !hasUploadedSceneRef.current) return;
    engine.updateOverlayVisualsFast(effectiveOverlayEval, highlightedNodeIds);
  }, [effectiveOverlayEval, highlightedNodeIds]);

  // Stage B: Playground GPU Particles & Spatial Heatmap HUD sync (ZERO scene rebuild!)
  useEffect(() => {
    const engine = engineRef.current;
    if (!engine || !hasUploadedSceneRef.current || typeof engine.uploadParticles !== 'function') return;
    if (playgroundParticles) {
      engine.uploadParticles(playgroundParticles.data, playgroundParticles.count);
    } else {
      engine.uploadParticles(new Float32Array(0), 0);
    }
  }, [playgroundParticles]);

  useEffect(() => {
    const engine = engineRef.current;
    if (!engine || !hasUploadedSceneRef.current || typeof engine.setPlaygroundOverlays !== 'function') return;
    engine.setPlaygroundOverlays({
      spatialHeatSamples: playgroundSpatialHeat ?? [],
      noDataNodeIds: playgroundNoDataNodeIds ?? null,
    });
  }, [playgroundSpatialHeat, playgroundNoDataNodeIds]);

  // Camera state & projection sync + live 3D Semantic Zoom 'auto' LOD
  // Guarded while pointer-dragging or using the joystick so instant preset un-highlight never snaps camera back mid-drag.
  useEffect(() => {
    if (dragRef.current?.active || joystickActiveRef.current) return;
    liveCameraRef.current = layer3d.cameraState;
    const engine = engineRef.current;
    if (!engine) return;
    engine.setCamera(layer3d.cameraState, layer3d.cameraProjection);
    if (viewState.semanticZoomMode === 'auto') {
      const nextDetail = resolve3DAutoGraphDetail(
        layer3d.cameraState,
        layer3d.cameraProjection,
        projectedScene.bounds.radius
      );
      engine.setGraphDetail(nextDetail);
    }
  }, [
    layer3d.cameraState,
    layer3d.cameraProjection,
    viewState.semanticZoomMode,
    projectedScene.bounds.radius,
  ]);

  // Explicit semantic zoom mode sync
  useEffect(() => {
    const engine = engineRef.current;
    if (!engine) return;
    if (viewState.semanticZoomMode === 'auto') {
      engine.setGraphDetail(
        resolve3DAutoGraphDetail(
          liveCameraRef.current,
          cameraProjectionRef.current,
          projectedScene.bounds.radius
        )
      );
    } else {
      engine.setGraphDetail(graphDetail);
    }
  }, [graphDetail, viewState.semanticZoomMode, projectedScene.bounds.radius]);

  // Theme sync (pass explicit theme so child-before-parent effect order never reads stale DOM attr)
  useEffect(() => {
    const engine = engineRef.current;
    if (!engine) return;
    engine.setTheme(readThemePaletteFromDom(containerRef.current, viewState.theme));
  }, [viewState.theme, viewState.colorblindPalette]);

  // External fit-to-layer / fit-to-scene triggers (e.g. from LayerPanel or WorkspaceContextBar)
  const prevFitLayerRef = useRef(fitLayerRequestNonce);
  useEffect(() => {
    if (fitLayerRequestNonce !== prevFitLayerRef.current) {
      prevFitLayerRef.current = fitLayerRequestNonce;
      handleFitSelectedLayer();
    }
  }, [fitLayerRequestNonce, handleFitSelectedLayer]);

  const prevFitSceneRef = useRef(fitSceneRequestNonce);
  useEffect(() => {
    if (fitSceneRequestNonce !== prevFitSceneRef.current) {
      prevFitSceneRef.current = fitSceneRequestNonce;
      handleFitScene();
    }
  }, [fitSceneRequestNonce, handleFitScene]);

  const cancelActiveDrag = useCallback((el?: HTMLCanvasElement | null, pointerId?: number) => {
    if (dragRef.current?.active) {
      if (pointerId === undefined || dragRef.current.pointerId === pointerId) {
        dragRef.current = null;
        setDragging(false);
        if (el && pointerId !== undefined) {
          try {
            el.releasePointerCapture?.(pointerId);
          } catch {
            // Ignore synthetic pointer events
          }
        }
      }
    }
  }, []);

  // Pointer Orbit / True Screen-Space Pan / Pick Interaction
  const handlePointerDown = (e: ReactPointerEvent<HTMLCanvasElement>) => {
    if (dragRef.current?.active) return;
    const btn = typeof e.button === 'number' ? e.button : 0;
    if (btn !== 0 && btn !== 1 && btn !== 2) return;
    if (wheelCommitTimerRef.current) {
      clearTimeout(wheelCommitTimerRef.current);
      wheelCommitTimerRef.current = null;
    }
    const primaryMode: 'orbit' | 'pan' = cameraNavModeRef.current;
    const secondaryMode: 'orbit' | 'pan' = primaryMode === 'orbit' ? 'pan' : 'orbit';
    const mode: 'orbit' | 'pan' = btn === 2 || btn === 1 || e.shiftKey ? secondaryMode : primaryMode;
    const rect = e.currentTarget.getBoundingClientRect();
    const startCamera: CameraState3D = {
      ...liveCameraRef.current,
      target: [...liveCameraRef.current.target],
    };
    const mats = computeCameraMatrices(
      startCamera,
      cameraProjectionRef.current,
      rect.width || 800,
      rect.height || 520
    );
    // Extract exact camera screen basis (view matrix rows 0 and 1 in column-major layout)
    const camRight: [number, number, number] = [mats.view[0], mats.view[4], mats.view[8]];
    const camUp: [number, number, number] = [mats.view[1], mats.view[5], mats.view[9]];

    dragRef.current = {
      active: true,
      pointerId: e.pointerId,
      mode,
      startX: e.clientX,
      startY: e.clientY,
      moved: false,
      startCamera,
      camRight,
      camUp,
    };
    setDragging(true);
    try {
      e.currentTarget.setPointerCapture?.(e.pointerId);
    } catch {
      // Ignore synthetic pointer events without an active OS pointer id
    }
  };

  const handlePointerMove = (e: ReactPointerEvent<HTMLCanvasElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    const ox = e.clientX - rect.left;
    const oy = e.clientY - rect.top;

    const drag = dragRef.current;
    if (drag?.active) {
      if (e.pointerId !== drag.pointerId) return;
      const dx = e.clientX - drag.startX;
      const dy = e.clientY - drag.startY;
      if (!drag.moved && Math.hypot(dx, dy) > 3) {
        drag.moved = true;
        if (cameraPresetRef.current !== 'free') {
          cameraPresetRef.current = 'free';
          workspaceStore.setCamera3DPreset('free');
        }
      }

      if (drag.mode === 'orbit') {
        const nextCam: CameraState3D = {
          ...drag.startCamera,
          yaw: drag.startCamera.yaw - dx * 0.0075,
          pitch: clamp(drag.startCamera.pitch + dy * 0.0065, MIN_PITCH, MAX_PITCH),
          target: [...drag.startCamera.target],
        };
        liveCameraRef.current = nextCam;
        engineRef.current?.setCamera(nextCam, cameraProjectionRef.current);
      } else {
        // True screen-aligned 3D pan along camera right & camera up (supports vertical Y stack pan
        // and orthographic Front/Side views identically)
        const safeH = Math.max(1, rect.height);
        const panScale =
          cameraProjectionRef.current === 'orthographic'
            ? (drag.startCamera.orthoZoom * 2) / safeH
            : (2 * drag.startCamera.distance * Math.tan((44 * Math.PI) / 360)) / safeH;
        const { camRight, camUp } = drag;
        const nextCam: CameraState3D = {
          ...drag.startCamera,
          target: [
            drag.startCamera.target[0] - dx * panScale * camRight[0] + dy * panScale * camUp[0],
            drag.startCamera.target[1] - dx * panScale * camRight[1] + dy * panScale * camUp[1],
            drag.startCamera.target[2] - dx * panScale * camRight[2] + dy * panScale * camUp[2],
          ],
        };
        liveCameraRef.current = nextCam;
        engineRef.current?.setCamera(nextCam, cameraProjectionRef.current);
      }
      setTooltip(null);
      return;
    }

    // Hover picking (fast O(1) spatial grid + incremental GPU highlight patch!)
    const hit = engineRef.current?.pickAtClientOffset(ox, oy);
    if (hit?.node) {
      hoveredComponentIdRef.current = hit.node.componentId;
      engineRef.current?.updateInteractionHighlightFast(selectedComponentId, hit.node.componentId);
      setTooltip({
        node: hit.node,
        x: Math.max(8, Math.min(rect.width - 296, ox + 14)),
        y: Math.max(8, Math.min(rect.height - 132, oy + 14)),
      });
    } else {
      hoveredComponentIdRef.current = null;
      engineRef.current?.updateInteractionHighlightFast(selectedComponentId, null);
      setTooltip(null);
    }
  };

  const handlePointerUp = (e: ReactPointerEvent<HTMLCanvasElement>) => {
    const drag = dragRef.current;
    if (drag && e.pointerId !== drag.pointerId) return;
    dragRef.current = null;
    setDragging(false);
    try {
      e.currentTarget.releasePointerCapture?.(e.pointerId);
    } catch {
      // Ignore synthetic pointer events without an active OS pointer id
    }

    if (!drag) return;
    if (drag.moved) {
      workspaceStore.setCamera3DState(liveCameraRef.current, contextKeyRef.current, 'free');
      return;
    }

    // Clean click -> pick component or layer plane
    const rect = e.currentTarget.getBoundingClientRect();
    const ox = e.clientX - rect.left;
    const oy = e.clientY - rect.top;
    const hit = engineRef.current?.pickAtClientOffset(ox, oy);
    if (hit?.node) {
      onSelect({ kind: 'node', id: hit.node.componentId });
      engineRef.current?.updateInteractionHighlightFast(hit.node.componentId, hoveredComponentIdRef.current);
    } else if (hit?.layerKey) {
      const curSelLayer = workspaceStore.getState().view.layer3d.selectedLayerKey;
      workspaceStore.setSelectedLayer3DKey(curSelLayer === hit.layerKey ? null : hit.layerKey);
      onSelect(null);
      engineRef.current?.updateInteractionHighlightFast(null, null);
    } else {
      workspaceStore.setSelectedLayer3DKey(null);
      onSelect(null);
      engineRef.current?.updateInteractionHighlightFast(null, null);
    }
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    // Never hijack browser shortcuts (Ctrl+R, Ctrl+F, Cmd+1..4, Alt+Left, etc.)
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    const target = e.target as HTMLElement | null;
    if (
      target instanceof HTMLInputElement ||
      target instanceof HTMLSelectElement ||
      target instanceof HTMLTextAreaElement ||
      target?.isContentEditable
    ) {
      return;
    }

    const key = e.key.toLowerCase();
    if (key === 'r') {
      e.preventDefault();
      handleResetCamera();
    } else if (key === 'f') {
      e.preventDefault();
      handleFitScene();
    } else if (key === 'o') {
      e.preventDefault();
      handleChangeCameraProjection(
        layer3d.cameraProjection === 'perspective' ? 'orthographic' : 'perspective'
      );
    } else if (key === '1') {
      e.preventDefault();
      handleSelectCameraPreset('isometric');
    } else if (key === '2') {
      e.preventDefault();
      handleSelectCameraPreset('top');
    } else if (key === '3') {
      e.preventDefault();
      handleSelectCameraPreset('front');
    } else if (key === '4') {
      e.preventDefault();
      handleSelectCameraPreset('side');
    } else if (e.key === '+' || e.key === '=' || e.key === '-') {
      e.preventDefault();
      const factor = e.key === '-' ? 1.14 : 0.88;
      const cur = liveCameraRef.current;
      commitCamera(
        {
          ...cur,
          distance: clamp(cur.distance * factor, MIN_DISTANCE, MAX_DISTANCE),
          orthoZoom: clamp(cur.orthoZoom * factor, MIN_ORTHO_ZOOM, MAX_ORTHO_ZOOM),
          target: [...cur.target],
        },
        cameraPresetRef.current
      );
    } else if (
      e.key === 'ArrowLeft' ||
      e.key === 'ArrowRight' ||
      e.key === 'ArrowUp' ||
      e.key === 'ArrowDown'
    ) {
      e.preventDefault();
      const cur = liveCameraRef.current;
      const arrowMode: 'orbit' | 'pan' = e.shiftKey
        ? cameraNavModeRef.current === 'orbit'
          ? 'pan'
          : 'orbit'
        : cameraNavModeRef.current;
      if (arrowMode === 'pan') {
        const mats = computeCameraMatrices(cur, cameraProjectionRef.current, 800, 520);
        const step = cur.distance * 0.06;
        const dirX = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0;
        const dirY = e.key === 'ArrowUp' ? 1 : e.key === 'ArrowDown' ? -1 : 0;
        commitCamera(
          {
            ...cur,
            target: [
              cur.target[0] + (dirX * mats.view[0] + dirY * mats.view[1]) * step,
              cur.target[1] + (dirX * mats.view[4] + dirY * mats.view[5]) * step,
              cur.target[2] + (dirX * mats.view[8] + dirY * mats.view[9]) * step,
            ],
          },
          'free'
        );
      } else {
        const dYaw = e.key === 'ArrowLeft' ? 0.14 : e.key === 'ArrowRight' ? -0.14 : 0;
        const dPitch = e.key === 'ArrowUp' ? 0.1 : e.key === 'ArrowDown' ? -0.1 : 0;
        commitCamera(
          {
            ...cur,
            yaw: cur.yaw + dYaw,
            pitch: clamp(cur.pitch + dPitch, MIN_PITCH, MAX_PITCH),
            target: [...cur.target],
          },
          'free'
        );
      }
    }
  };

  const liveTooltipOverlayText = tooltip
    ? (() => {
        const liveOv = effectiveOverlayEval?.nodes.get(tooltip.node.componentId);
        return liveOv ? sanitizeLabelText(liveOv.tooltip, 180) : tooltip.node.overlayTooltip;
      })()
    : undefined;

  return (
    <div
      ref={containerRef}
      className={`layer3d-viewport${hasSimContextBar ? ' has-sim-context-bar' : ''}`}
      tabIndex={0}
      role="region"
      aria-label={t('layer3d.panelTitle')}
      data-testid="layer3d-viewport"
      data-view-mode={layer3d.viewMode}
      data-explode-factor={layer3d.explodeFactor}
      data-camera-preset={layer3d.cameraPreset}
      data-camera-projection={layer3d.cameraProjection}
      data-camera-nav-mode={layer3d.cameraNavMode}
      data-theme={viewState.theme}
      data-rendered-instances={telemetry?.renderedInstances ?? projectedScene.nodes.length}
      data-rendered-edges={telemetry?.renderedEdges ?? projectedScene.edges.length}
      data-draw-calls={telemetry?.drawCalls ?? 0}
      onKeyDown={handleKeyDown}
    >
      <canvas
        ref={glCanvasRef}
        className={`layer3d-webgl-canvas${layer3d.cameraNavMode === 'pan' ? ' is-pan-mode' : ''}${dragging ? ' is-dragging' : ''}`}
        data-testid="layer3d-webgl-canvas"
        onContextMenu={(e) => e.preventDefault()}
        onPointerDown={handlePointerDown}
        onPointerMove={handlePointerMove}
        onPointerUp={handlePointerUp}
        onPointerCancel={(e) => cancelActiveDrag(e.currentTarget, e.pointerId)}
        onPointerLeave={() => {
          if (!dragRef.current?.active) {
            hoveredComponentIdRef.current = null;
            setTooltip(null);
            engineRef.current?.updateInteractionHighlightFast(selectedComponentId, null);
          }
        }}
      />
      <canvas ref={hudCanvasRef} className="layer3d-hud-canvas" aria-hidden="true" />

      {(projectedScene.truncatedNodes > 0 ||
        projectedScene.truncatedEdges > 0 ||
        projectedScene.truncatedLayers > 0) && (
        <div className="layer3d-guardrail-pill" role="status" data-testid="layer3d-guardrail-pill">
          <AlertTriangle size={12} />
          <span>{t('layer3d.truncatedWarning')}</span>
        </div>
      )}

      {!webglError && projectedScene.nodes.length === 0 && (
        <div className="layer3d-empty-stage" data-testid="layer3d-empty-state">
          <Layers size={28} aria-hidden="true" />
          <strong>{t('layer3d.emptyTitle')}</strong>
          <small>{t('layer3d.emptyHint')}</small>
        </div>
      )}

      {webglError && (
        <div className="layer3d-fallback-banner" role="alert" data-testid="layer3d-webgl-fallback">
          <div className="layer3d-fallback-card">
            <AlertTriangle size={22} aria-hidden="true" />
            <strong>{t('layer3d.webglFallbackTitle')}</strong>
            <small>{webglError}</small>
            <button
              type="button"
              className="btn-xs btn-primary"
              data-testid="layer3d-fallback-2d-btn"
              onClick={() => workspaceStore.setRenderMode('2d')}
            >
              {t('layer3d.webglFallbackAction')}
            </button>
          </div>
        </div>
      )}

      {!webglError && (
        <Layer3DControlPanel
          layers={projectedScene.layers}
          hasSelectedComponent={Boolean(selectedComponentId)}
          selectedComponentLayerKey={selectedComponentLayerKey}
          onChangeCameraProjection={handleChangeCameraProjection}
          onSelectCameraPreset={handleSelectCameraPreset}
          onFitScene={handleFitScene}
          onFitSelectedComponent={handleFitSelectedComponent}
          onFitSelectedLayer={handleFitSelectedLayer}
          onResetCamera={handleResetCamera}
          onJoystickStart={handleJoystickStart}
          onJoystickStep={handleJoystickStep}
          onJoystickEnd={handleJoystickEnd}
          onJoystickZoom={handleJoystickZoom}
          defaultCollapsed={playgroundDefaultCollapsed}
        />
      )}

      {tooltip && !webglError && (
        <div
          className="layer3d-tooltip"
          data-testid="layer3d-tooltip"
          style={{ left: Math.max(8, tooltip.x), top: Math.max(8, tooltip.y) }}
        >
          <span className="layer3d-tooltip-title">{tooltip.node.name}</span>
          <span className="layer3d-tooltip-meta">
            {sanitizeLabelText(tooltip.node.typeKey, 48)} · ID: {sanitizeLabelText(tooltip.node.componentId, 48)}
          </span>
          <span className="layer3d-tooltip-meta">
            {t('layer3d.multiLayerLabel')}:{' '}
            {tooltip.node.allLayerKeys.map((k) => sanitizeLabelText(k, 32)).join(', ')}
            {tooltip.node.representationCount > 1 ? ` (×${tooltip.node.representationCount})` : ''}
          </span>
          {liveTooltipOverlayText && (
            <span className="layer3d-tooltip-overlay">{liveTooltipOverlayText}</span>
          )}
        </div>
      )}

      {!webglError && telemetry && (
        <div className="layer3d-telemetry-bar" data-testid="layer3d-telemetry-bar">
          <span>{projectedScene.layers.length}L</span>
          <span>·</span>
          <span>{telemetry.renderedInstances} inst</span>
          <span>·</span>
          <span>{telemetry.renderedEdges} rel</span>
          <span>·</span>
          <span>{telemetry.drawCalls} DC</span>
          <span>·</span>
          <span>{telemetry.lastFrameMs.toFixed(1)} ms</span>
        </div>
      )}
    </div>
  );
}

export default Layer3DViewport;
