/**
 * Experimental 3D Exploded Layer View - Pure Graph-to-3D Scene Projection Engine.
 *
 * Principle: "One Infrastructure Model, Multiple Visual Representations."
 * - Reads existing InfraModel, ComponentTypeDef, visibilityEngine output,
 *   crossLayerEdges output, and overlayEngine output WITHOUT mutating any of them.
 * - Preserves 100% original component & relationship IDs.
 * - Supports multi-layer membership with deterministic edge endpoint selection
 *   (NEVER produces Cartesian products of multi-layer representations).
 * - Decouples topology projection from O(L) Explode Factor elevation updates.
 * - Enforces coordinate sanitization (NaN/Infinity) and large-graph guardrails.
 */
import type {
  AppLocale,
  BuiltinLayerDef,
  BuiltinLayersRegistryResponse,
  ComponentNode,
  ComponentTypeDef,
  CustomLayerMembershipInput,
  LayerVisMode,
  OverlayEvaluationResult,
  Position,
  RelationshipEdge,
  ResolvedComponentVisibility,
} from '../../types/infratwin';
import {
  BUILTIN_LAYERS_FALLBACK,
  DEFAULT_LAYER_COLOR,
  resolveComponentBuiltinLayers,
} from '../../utils/builtinLayers';
import type { ResolvedEdgeDisplay } from '../../utils/crossLayerEdges';
import { EDGE_STYLES } from '../../utils/format';
import {
  clamp,
  rayIntersectAABB,
  rayIntersectAABBInterval,
  sanitizeCoordinate,
  sanitizeLabelText,
  type Ray3D,
} from './math3d';
import {
  LAYER3D_LIMITS,
  type CustomLayerMeta3D,
  type EdgeSemanticCategory3D,
  type Layer3DState,
  type ProjectedEdge3D,
  type ProjectedLayer3D,
  type ProjectedNodeInstance3D,
  type ProjectedScene3D,
  type ProjectedTether3D,
  type SceneBounds3D,
  type ViewMode3D,
} from './types3d';

export interface ProjectGraphTo3DInput {
  components: ComponentNode[];
  relationships: RelationshipEdge[];
  resolvedEdges?: ResolvedEdgeDisplay[];
  typeMap: Map<string, ComponentTypeDef>;
  visibilityByNode: Map<string, ResolvedComponentVisibility>;
  liveLayoutById?: Map<string, Position>;
  builtinLayersRegistry?: BuiltinLayersRegistryResponse | null;
  customLayers?: CustomLayerMeta3D[];
  customMembershipsByUid?: Record<string, CustomLayerMembershipInput[]>;
  layerVisibility: Record<string, LayerVisMode>;
  layerOpacity: Record<string, number>;
  soloLayerKeys: string[];
  showEmptyLayers: boolean;
  primaryLayerOnly?: boolean;
  layer3d: Pick<
    Layer3DState,
    | 'viewMode'
    | 'explodeFactor'
    | 'isolatedLayerKey'
    | 'showExternalDepsInIsolated'
    | 'layerOrder'
    | 'layerSpacingOverrides'
    | 'layerColorOverrides'
    | 'layerShowGrid'
    | 'layerShowBorder'
    | 'selectedLayerKey'
    | 'hiddenEdgeTypes'
  > & {
    layerOpacityOverrides?: Record<string, number>;
  };
  selectedComponentId: string | null;
  selectedEdgeId?: string | null;
  highlightedNodeIds?: ReadonlySet<string> | null;
  highlightedEdgeIds?: ReadonlySet<string> | null;
  isolatedAllowedIds?: ReadonlySet<string> | null;
  activeOverlayEval?: OverlayEvaluationResult | null;
  locale?: AppLocale;
  maxInstances?: number;
  maxEdges?: number;
}

export function classifyEdgeSemanticCategory(typeKey: string): EdgeSemanticCategory3D {
  switch (typeKey) {
    case 'HOSTED_ON':
      return 'hosting';
    case 'CONTAINS':
    case 'PART_OF':
      return 'containment';
    case 'CONNECTS_TO':
    case 'ROUTES_TO':
    case 'CALLS_API':
      return 'network';
    case 'REQUIRES':
    case 'OPTIONAL':
    case 'STARTS_AFTER':
      return 'functional';
    case 'READS_FROM':
    case 'WRITES_TO':
    case 'READS_WRITES':
    case 'REPLICATES_TO':
      return 'data';
    case 'FAILOVER_TO':
    case 'BACKED_UP_BY':
      return 'resilience';
    case 'PROTECTED_BY':
    case 'AUTHENTICATES_VIA':
      return 'security';
    case 'MONITORED_BY':
      return 'observability';
    default:
      return 'other';
  }
}

export interface ResolvedLayerSpec3D {
  key: string;
  layerRef: string;
  name: string;
  nameEn: string;
  namePl: string;
  isCustom: boolean;
  defaultOrder: number;
  color: string;
}

/**
 * Resolves the canonical ordered list of built-in + custom layers.
 */
export function resolveOrderedLayerSpecs3D(params: {
  builtinLayersRegistry?: BuiltinLayersRegistryResponse | null;
  customLayers?: CustomLayerMeta3D[];
  customMembershipsByUid?: Record<string, CustomLayerMembershipInput[]>;
  layerOrder: string[];
  layerColorOverrides: Record<string, string>;
  locale?: AppLocale;
}): ResolvedLayerSpec3D[] {
  const {
    builtinLayersRegistry,
    customLayers = [],
    customMembershipsByUid = {},
    layerOrder,
    layerColorOverrides,
    locale = 'pl',
  } = params;

  const builtins: BuiltinLayerDef[] =
    Array.isArray(builtinLayersRegistry?.layers) && builtinLayersRegistry.layers.length > 0
      ? builtinLayersRegistry.layers
      : BUILTIN_LAYERS_FALLBACK;

  const specs: ResolvedLayerSpec3D[] = builtins.map((layer) => ({
    key: layer.key,
    layerRef: `builtin:${layer.key}`,
    name: locale === 'pl' ? layer.name_pl : layer.name,
    nameEn: layer.name,
    namePl: layer.name_pl,
    isCustom: false,
    defaultOrder: layer.order,
    color: layerColorOverrides[layer.key] ?? layer.color ?? DEFAULT_LAYER_COLOR,
  }));

  const builtinKeys = new Set(builtins.map((b) => b.key));
  const seenCustomIds = new Set<string>();
  let customOrder = 200;

  for (const cl of customLayers) {
    if (!cl.id || seenCustomIds.has(cl.id) || builtinKeys.has(cl.id)) continue;
    seenCustomIds.add(cl.id);
    specs.push({
      key: cl.id,
      layerRef: `custom:${cl.id}`,
      name: sanitizeLabelText(cl.name || cl.key),
      nameEn: sanitizeLabelText(cl.name || cl.key),
      namePl: sanitizeLabelText(cl.name || cl.key),
      isCustom: true,
      defaultOrder: cl.order ?? (customOrder += 10),
      color: layerColorOverrides[cl.id] ?? cl.color ?? DEFAULT_LAYER_COLOR,
    });
  }

  // Also discover custom layers referenced directly by memberships even if customLayers list wasn't fetched
  // Use a fixed defaultOrder so sorting breaks ties deterministically by key regardless of object insertion order.
  for (const memberships of Object.values(customMembershipsByUid)) {
    for (const m of memberships) {
      if (m.mode !== 'include') continue;
      const lid = (m.layer_id || m.layer_key || '').trim();
      if (!lid || seenCustomIds.has(lid) || builtinKeys.has(lid)) continue;
      seenCustomIds.add(lid);
      specs.push({
        key: lid,
        layerRef: `custom:${lid}`,
        name: sanitizeLabelText(m.layer_name || m.layer_key),
        nameEn: sanitizeLabelText(m.layer_name || m.layer_key),
        namePl: sanitizeLabelText(m.layer_name || m.layer_key),
        isCustom: true,
        defaultOrder: 250,
        color: layerColorOverrides[lid] ?? DEFAULT_LAYER_COLOR,
      });
    }
  }

  const orderIndex = new Map<string, number>();
  layerOrder.forEach((k, idx) => orderIndex.set(k, idx));

  specs.sort((a, b) => {
    const ia = orderIndex.get(a.key);
    const ib = orderIndex.get(b.key);
    if (ia !== undefined && ib !== undefined) return ia - ib;
    if (ia !== undefined) return -1;
    if (ib !== undefined) return 1;
    return a.defaultOrder - b.defaultOrder || a.key.localeCompare(b.key);
  });

  return specs;
}

/**
 * Pure O(L) elevation solver: updates ONLY layer Y heights when Explode Factor,
 * View Mode, or per-layer spacing changes — zero topology or X/Z recomputation.
 */
export function computeLayerElevations(params: {
  layers: ReadonlyArray<Pick<ProjectedLayer3D, 'key' | 'spacingScale'> & { isIsolated?: boolean }>;
  viewMode: ViewMode3D;
  explodeFactor: number;
  isolatedLayerKey: string | null;
}): Float32Array {
  const { layers, viewMode, explodeFactor, isolatedLayerKey } = params;
  const elevations = new Float32Array(LAYER3D_LIMITS.MAX_LAYERS);
  const clampedExplode = clamp(explodeFactor, 0, 100);
  const factor01 = clampedExplode / 100;

  if (layers.length === 0 || viewMode === 'flattened') {
    return elevations;
  }

  if (viewMode === 'isolated') {
    let isoIdx = isolatedLayerKey ? layers.findIndex((l) => l.key === isolatedLayerKey) : -1;
    if (isoIdx < 0) {
      isoIdx = layers.findIndex((l) => Boolean(l.isIsolated));
    }
    if (isoIdx < 0) isoIdx = 0;
    const count = Math.min(layers.length, LAYER3D_LIMITS.MAX_LAYERS);
    const isoScale = clamp(layers[isoIdx]?.spacingScale ?? 1.0, 0.25, 3.0);
    // Keep vertical spacing harmonious with Exploded mode so entering/switching Isolated feels steady
    const baseExtOffset = 1.65 + factor01 * 2.55;
    const baseStepIso = 1.15 + factor01 * 2.25;
    elevations[isoIdx] = 0;

    // Step upward from isolated layer respecting each layer's spacingScale with block clearance floor
    let upY = 0;
    for (let i = isoIdx + 1; i < count; i += 1) {
      const sLayer = clamp(layers[i].spacingScale, 0.25, 3.0);
      if (i === isoIdx + 1) {
        upY += Math.max(0.9, baseExtOffset * clamp(isoScale * sLayer, 0.35, 3.5));
      } else {
        const sPrev = clamp(layers[i - 1].spacingScale, 0.25, 3.0);
        upY += Math.max(0.62, baseStepIso * clamp(sPrev * sLayer, 0.25, 3.5));
      }
      elevations[i] = upY;
    }

    // Step downward from isolated layer respecting each layer's spacingScale with block clearance floor
    let downY = 0;
    for (let i = isoIdx - 1; i >= 0; i -= 1) {
      const sLayer = clamp(layers[i].spacingScale, 0.25, 3.0);
      if (i === isoIdx - 1) {
        downY -= Math.max(0.9, baseExtOffset * clamp(isoScale * sLayer, 0.35, 3.5));
      } else {
        const sPrev = clamp(layers[i + 1].spacingScale, 0.25, 3.0);
        downY -= Math.max(0.62, baseStepIso * clamp(sPrev * sLayer, 0.25, 3.5));
      }
      elevations[i] = downY;
    }
    return elevations;
  }

  // Stacked vs Exploded vertical spacing — centered symmetrically around Y = 0.
  // Uses multiplicative neighbor scaling (sCur * sNext) so adjusting a single layer's spacing
  // from 0.25x to 3.0x produces an immediate, unmistakable 1:1 visual delta on its adjacent gaps.
  const baseStep =
    viewMode === 'stacked'
      ? 1.05 + factor01 * 1.15
      : 1.15 + factor01 * 4.05;

  let currentY = 0;
  const count = Math.min(layers.length, LAYER3D_LIMITS.MAX_LAYERS);
  for (let i = 0; i < count; i += 1) {
    elevations[i] = currentY;
    if (i < count - 1) {
      const sCur = clamp(layers[i].spacingScale, 0.25, 3.0);
      const sNext = clamp(layers[i + 1].spacingScale, 0.25, 3.0);
      const pairScale = clamp(sCur * sNext, 0.25, 4.0);
      currentY += Math.max(0.62, baseStep * pairScale);
    }
  }
  const midY = count > 1 ? elevations[count - 1] * 0.5 : 0;
  for (let i = 0; i < count; i += 1) {
    elevations[i] -= midY;
  }
  return elevations;
}

/**
 * Computes live SceneBounds3D from cached XZ bounds + current GPU layer elevations in O(L),
 * ensuring Fit Scene / Camera Presets remain accurate after fast-path Explode or Spacing changes.
 */
export function computeDynamicBounds3D(
  baseBounds: SceneBounds3D,
  layers: ReadonlyArray<Pick<ProjectedLayer3D, 'layerIndex' | 'visibility'>>,
  elevations: Float32Array
): SceneBounds3D {
  let minY = Infinity;
  let maxY = -Infinity;
  for (let i = 0; i < layers.length; i += 1) {
    const l = layers[i];
    if (l.visibility === 'hidden') continue;
    const y = elevations[l.layerIndex] ?? 0;
    if (y < minY) minY = y;
    if (y > maxY) maxY = y;
  }
  if (!Number.isFinite(minY) || !Number.isFinite(maxY)) {
    minY = 0;
    maxY = 0;
  }
  const centerY = (minY + maxY) * 0.5;
  const radius = Math.hypot(baseBounds.planeHalfWidth, Math.max(2, (maxY - minY) * 0.55), baseBounds.planeHalfDepth);
  return {
    ...baseBounds,
    minY,
    maxY,
    centerY,
    radius,
  };
}

/**
 * Deterministic endpoint pair selector for multi-layer components.
 * Guarantees 1 visual edge per domain relationship (NEVER Cartesian product)
 * and strict permutation invariance.
 */
export function selectDeterministicEdgeEndpoints(
  srcIndices: readonly number[],
  dstIndices: readonly number[],
  nodes: readonly ProjectedNodeInstance3D[]
): { srcIndex: number; dstIndex: number } | null {
  if (srcIndices.length === 0 || dstIndices.length === 0) return null;
  if (srcIndices.length === 1 && dstIndices.length === 1) {
    return { srcIndex: srcIndices[0], dstIndex: dstIndices[0] };
  }

  // 1. Prefer a shared layer (keeps true intra-layer relationships cleanly inside their shared plane)
  //    with primary-role match prioritized, then lowest canonical layerIndex.
  let bestShared: { srcIndex: number; dstIndex: number; score: number } | null = null;
  for (const si of srcIndices) {
    const sn = nodes[si];
    for (const di of dstIndices) {
      const dn = nodes[di];
      if (sn.layerRef === dn.layerRef) {
        const primaryScore =
          (sn.membershipRole === 'primary' ? 0 : 2) +
          (dn.membershipRole === 'primary' ? 0 : 2);
        const score = primaryScore * 1000 + sn.layerIndex;
        if (!bestShared || score < bestShared.score) {
          bestShared = { srcIndex: si, dstIndex: di, score };
        }
      }
    }
  }
  if (bestShared) {
    return { srcIndex: bestShared.srcIndex, dstIndex: bestShared.dstIndex };
  }

  // 2. Otherwise deterministically choose each endpoint's primary representation (or lowest layerIndex).
  const pickPrimary = (indices: readonly number[]): number => {
    let best = indices[0];
    let bestRank =
      (nodes[best].membershipRole === 'primary' ? 0 : 1000) + nodes[best].layerIndex;
    for (let i = 1; i < indices.length; i += 1) {
      const idx = indices[i];
      const rank = (nodes[idx].membershipRole === 'primary' ? 0 : 1000) + nodes[idx].layerIndex;
      if (rank < bestRank) {
        best = idx;
        bestRank = rank;
      }
    }
    return best;
  };

  return { srcIndex: pickPrimary(srcIndices), dstIndex: pickPrimary(dstIndices) };
}

function resolveMemberLayerRefs(
  comp: ComponentNode,
  compType: ComponentTypeDef | undefined,
  vis: ResolvedComponentVisibility | undefined,
  registry?: BuiltinLayersRegistryResponse | null,
  customMembershipsByUid?: Record<string, CustomLayerMembershipInput[]>
): { layerKey: string; layerRef: string; role: 'primary' | 'secondary' | 'custom' }[] {
  if (vis && vis.member_layers.length > 0) {
    return vis.member_layers.map((m) => ({
      layerKey: m.layer_id || m.layer_key,
      layerRef: m.layer_ref ?? (m.layer_id ? `custom:${m.layer_id}` : `builtin:${m.layer_key}`),
      role: m.role,
    }));
  }
  const builtins = resolveComponentBuiltinLayers(
    comp.type_key,
    compType?.category,
    comp.properties,
    registry
  );
  const out: { layerKey: string; layerRef: string; role: 'primary' | 'secondary' | 'custom' }[] =
    builtins.map((b) => ({
      layerKey: b.layer_key,
      layerRef: `builtin:${b.layer_key}`,
      role: b.role,
    }));
  if (comp.component_uid && customMembershipsByUid) {
    const extras = customMembershipsByUid[comp.component_uid] ?? [];
    const excluded = new Set(
      extras.filter((e) => e.mode === 'exclude').map((e) => (e.layer_id || e.layer_key || '').trim())
    );
    const seenCustom = new Set<string>();
    for (const ex of extras) {
      if (ex.mode !== 'include') continue;
      const lid = (ex.layer_id || ex.layer_key || '').trim();
      if (!lid || excluded.has(lid) || seenCustom.has(lid)) continue;
      seenCustom.add(lid);
      out.push({ layerKey: lid, layerRef: `custom:${lid}`, role: 'custom' });
    }
  }
  return out;
}

/**
 * Projects the shared InfraModel + visibility + overlay + layer state into a 3D scene structure.
 * Strictly pure and non-mutating.
 */
export function projectGraphTo3D(input: ProjectGraphTo3DInput): ProjectedScene3D {
  const tStart = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const maxInstances = input.maxInstances ?? LAYER3D_LIMITS.MAX_INSTANCES;
  const maxEdges = input.maxEdges ?? LAYER3D_LIMITS.MAX_EDGES;
  const { layer3d } = input;
  const hiddenEdgeTypeSet = new Set(layer3d.hiddenEdgeTypes);

  const orderedSpecs = resolveOrderedLayerSpecs3D({
    builtinLayersRegistry: input.builtinLayersRegistry,
    customLayers: input.customLayers,
    customMembershipsByUid: input.customMembershipsByUid,
    layerOrder: layer3d.layerOrder,
    layerColorOverrides: layer3d.layerColorOverrides,
    locale: input.locale,
  });

  // Step 1: Collect sanitized XZ coordinates and centroid for visible components
  let sanitizedCoordinates = 0;
  const sanitizedCoords = new Map<string, { x: number; z: number }>();
  const visibleComponents: ComponentNode[] = [];

  let sumX = 0;
  let sumZ = 0;

  for (let i = 0; i < input.components.length; i += 1) {
    const comp = input.components[i];
    if (input.isolatedAllowedIds && !input.isolatedAllowedIds.has(comp.id)) {
      continue;
    }
    const vis = input.visibilityByNode.get(comp.id);
    if (vis && vis.effective_visibility === 'hidden') {
      continue;
    }
    visibleComponents.push(comp);
    const rawPos = input.liveLayoutById?.get(comp.id) ?? comp.layout;
    const fallbackX = (i % 8) * 220;
    const fallbackY = Math.floor(i / 8) * 150;
    const sx = sanitizeCoordinate(rawPos?.x, fallbackX);
    const sz = sanitizeCoordinate(rawPos?.y, fallbackY);
    if (sx.sanitized) sanitizedCoordinates += 1;
    if (sz.sanitized) sanitizedCoordinates += 1;
    const wx = sx.value * LAYER3D_LIMITS.COORD_SCALE;
    const wz = sz.value * LAYER3D_LIMITS.COORD_SCALE;
    sanitizedCoords.set(comp.id, { x: wx, z: wz });
    sumX += wx;
    sumZ += wz;
  }

  const centroidX = visibleComponents.length > 0 ? sumX / visibleComponents.length : 0;
  const centroidZ = visibleComponents.length > 0 ? sumZ / visibleComponents.length : 0;

  // Step 2: Resolve component-to-layer memberships & count per layerRef (avoids builtin/custom key collision)
  const componentMemberships = new Map<
    string,
    { layerKey: string; layerRef: string; role: 'primary' | 'secondary' | 'custom' }[]
  >();
  const countByLayerRef = new Map<string, number>();

  for (const comp of visibleComponents) {
    const ct = input.typeMap.get(`${comp.type_key}@${comp.type_version}`);
    const vis = input.visibilityByNode.get(comp.id);
    const rawMembers = resolveMemberLayerRefs(
      comp,
      ct,
      vis,
      input.builtinLayersRegistry,
      input.customMembershipsByUid
    );
    const members = input.primaryLayerOnly
      ? (() => {
          const primary = rawMembers.find((m) => m.role === 'primary') ?? rawMembers[0];
          return primary ? [primary] : [];
        })()
      : rawMembers;
    componentMemberships.set(comp.id, members);
    for (const m of members) {
      countByLayerRef.set(m.layerRef, (countByLayerRef.get(m.layerRef) ?? 0) + 1);
    }
  }

  // Step 3: Build active layers list (respecting showEmptyLayers, tempRevealed/Solo precedence & MAX_LAYERS guardrail)
  const soloSet = new Set(input.soloLayerKeys);
  const opacityOverrides3D = layer3d.layerOpacityOverrides ?? {};
  const candidateLayers: ProjectedLayer3D[] = [];
  let truncatedLayers = 0;

  for (let i = 0; i < orderedSpecs.length; i += 1) {
    const spec = orderedSpecs[i];
    const count = countByLayerRef.get(spec.layerRef) ?? 0;
    const rawVisMode: LayerVisMode = input.layerVisibility[spec.key] ?? 'visible';
    const isSoloed = soloSet.has(spec.key);
    if (!input.showEmptyLayers && count === 0) continue;
    // Keep hidden layers if visible components were explicitly revealed on them (causal reveal / Solo precedence)
    if (rawVisMode === 'hidden' && layer3d.viewMode !== 'isolated' && count === 0 && !isSoloed) {
      continue;
    }
    if (candidateLayers.length >= LAYER3D_LIMITS.MAX_LAYERS) {
      truncatedLayers += 1;
      continue;
    }

    const effectiveVisMode: LayerVisMode =
      rawVisMode === 'hidden' && (count > 0 || isSoloed) ? 'visible' : rawVisMode;
    const configuredOpacity = opacityOverrides3D[spec.key] ?? input.layerOpacity[spec.key];
    const baseOpacity =
      configuredOpacity !== undefined
        ? clamp(configuredOpacity, 0.05, 1)
        : effectiveVisMode === 'ghost'
          ? 0.28
          : 1.0;

    candidateLayers.push({
      key: spec.key,
      layerRef: spec.layerRef,
      name: spec.name,
      nameEn: spec.nameEn,
      namePl: spec.namePl,
      isCustom: spec.isCustom,
      layerIndex: candidateLayers.length,
      stackOrder: i,
      color: spec.color,
      visibility: effectiveVisMode,
      opacity: baseOpacity,
      spacingScale: clamp(layer3d.layerSpacingOverrides[spec.key] ?? 1.0, 0.25, 3.0),
      elevationY: 0,
      componentCount: count,
      showGrid: layer3d.layerShowGrid[spec.key] ?? true,
      showBorder: layer3d.layerShowBorder[spec.key] ?? true,
      isIsolated:
        layer3d.viewMode === 'isolated'
          ? layer3d.isolatedLayerKey === spec.key
          : isSoloed,
      isSelected: layer3d.selectedLayerKey === spec.key,
    });
  }

  // Determine effective isolated layer key in 'isolated' mode
  let effectiveIsolatedKey = layer3d.isolatedLayerKey;
  if (layer3d.viewMode === 'isolated') {
    if (!effectiveIsolatedKey || !candidateLayers.some((l) => l.key === effectiveIsolatedKey)) {
      const selectedCompPrimaryLayer = input.selectedComponentId
        ? (() => {
            const members = componentMemberships.get(input.selectedComponentId) ?? [];
            const primary = members.find((m) => m.role === 'primary') ?? members[0];
            return primary && candidateLayers.some((l) => l.key === primary.layerKey)
              ? primary.layerKey
              : null;
          })()
        : null;
      effectiveIsolatedKey =
        (layer3d.selectedLayerKey && candidateLayers.some((l) => l.key === layer3d.selectedLayerKey)
          ? layer3d.selectedLayerKey
          : null) ??
        selectedCompPrimaryLayer ??
        input.soloLayerKeys.find((k) => candidateLayers.some((l) => l.key === k)) ??
        candidateLayers.find((l) => l.visibility === 'visible')?.key ??
        candidateLayers[0]?.key ??
        null;
    }
    for (const l of candidateLayers) {
      l.isIsolated = l.key === effectiveIsolatedKey;
    }
  }

  const elevations = computeLayerElevations({
    layers: candidateLayers,
    viewMode: layer3d.viewMode,
    explodeFactor: layer3d.explodeFactor,
    isolatedLayerKey: effectiveIsolatedKey,
  });

  const layerIndexByKey = new Map<string, number>();
  const layerIndexByRef = new Map<string, number>();
  const layerByRef = new Map<string, ProjectedLayer3D>();
  for (const layer of candidateLayers) {
    layer.elevationY = elevations[layer.layerIndex];
    layerIndexByKey.set(layer.key, layer.layerIndex);
    layerIndexByRef.set(layer.layerRef, layer.layerIndex);
    layerByRef.set(layer.layerRef, layer);
  }

  // If in 'isolated' mode, identify which components sit on the isolated layer vs external dependencies
  const effectiveIsolatedRef = effectiveIsolatedKey
    ? candidateLayers.find((l) => l.key === effectiveIsolatedKey)?.layerRef ?? null
    : null;
  const isolatedDirectCompIds = new Set<string>();
  const isolatedExternalCompIds = new Set<string>();

  if (layer3d.viewMode === 'isolated' && effectiveIsolatedRef) {
    for (const comp of visibleComponents) {
      const members = componentMemberships.get(comp.id) ?? [];
      if (members.some((m) => m.layerRef === effectiveIsolatedRef)) {
        isolatedDirectCompIds.add(comp.id);
      }
    }
    if (layer3d.showExternalDepsInIsolated) {
      const edgeSourceList = input.resolvedEdges
        ? input.resolvedEdges.map((re) => re.edge)
        : input.relationships;
      for (const rel of edgeSourceList) {
        if (hiddenEdgeTypeSet.has(rel.type_key)) continue;
        const srcIn = isolatedDirectCompIds.has(rel.source);
        const dstIn = isolatedDirectCompIds.has(rel.target);
        if (srcIn && !dstIn) isolatedExternalCompIds.add(rel.target);
        else if (dstIn && !srcIn) isolatedExternalCompIds.add(rel.source);
      }
    }
  }

  // Step 4: Project visual node instances (1 per component-layer membership, or merged in Flattened 3D)
  const nodes: ProjectedNodeInstance3D[] = [];
  const instanceIndicesByComponentId = new Map<string, number[]>();
  const tethers: ProjectedTether3D[] = [];
  let truncatedNodes = 0;

  // Compute stable horizontal footprint across ALL visible components so switching Isolated layers
  // never shrinks or teleports the layer planes horizontally.
  let minX = Infinity;
  let maxX = -Infinity;
  let minZ = Infinity;
  let maxZ = -Infinity;
  for (const comp of visibleComponents) {
    const c = sanitizedCoords.get(comp.id);
    if (!c) continue;
    const cx = c.x - centroidX;
    const cz = c.z - centroidZ;
    if (cx < minX) minX = cx;
    if (cx > maxX) maxX = cx;
    if (cz < minZ) minZ = cz;
    if (cz > maxZ) maxZ = cz;
  }

  for (const comp of visibleComponents) {
    const ct = input.typeMap.get(`${comp.type_key}@${comp.type_version}`);
    const vis = input.visibilityByNode.get(comp.id);
    const members = (componentMemberships.get(comp.id) ?? []).filter((m) => layerIndexByRef.has(m.layerRef));
    if (members.length === 0) continue;

    const coords = sanitizedCoords.get(comp.id)!;
    const x = coords.x - centroidX;
    const z = coords.z - centroidZ;

    const overlayNode = input.activeOverlayEval?.nodes.get(comp.id);
    const resourceRole = ct?.resource_role ?? 'consumer';
    const isProvider = resourceRole === 'provider';
    const scaleX = isProvider ? 1.55 : 1.15;
    const scaleY = isProvider ? 0.56 : 0.42;
    const scaleZ = isProvider ? 1.15 : 0.85;
    const isSelected = input.selectedComponentId === comp.id;
    const isHighlighted = Boolean(input.highlightedNodeIds?.has(comp.id));
    const safeName = sanitizeLabelText(comp.name || comp.id);
    const allLayerKeys = members.map((m) => m.layerKey);

    let targetMembers: {
      layerKey: string;
      layerRef: string;
      role: 'primary' | 'secondary' | 'custom' | 'merged';
      externalAnchor: boolean;
    }[];

    if (layer3d.viewMode === 'flattened') {
      // Merge overlapping multi-layer representations visually into one clean block without duplicating data
      const primary = members.find((m) => m.role === 'primary') ?? members[0];
      targetMembers = [
        {
          layerKey: primary.layerKey,
          layerRef: primary.layerRef,
          role: members.length > 1 ? 'merged' : primary.role,
          externalAnchor: false,
        },
      ];
    } else if (layer3d.viewMode === 'isolated' && effectiveIsolatedRef) {
      if (isolatedDirectCompIds.has(comp.id)) {
        const isoMember = members.find((m) => m.layerRef === effectiveIsolatedRef)!;
        targetMembers = [{ ...isoMember, externalAnchor: false }];
      } else if (isolatedExternalCompIds.has(comp.id)) {
        const primary = members.find((m) => m.role === 'primary') ?? members[0];
        targetMembers = [{ ...primary, externalAnchor: true }];
      } else {
        continue;
      }
    } else {
      targetMembers = members.map((m) => ({ ...m, externalAnchor: false }));
    }

    const compIndices: number[] = [];

    for (const tm of targetMembers) {
      if (nodes.length >= maxInstances) {
        truncatedNodes += 1;
        continue;
      }
      const layer = layerByRef.get(tm.layerRef)!;
      // Per-layer opacity is applied ONCE in GPU shader via uLayerOpacity[layerIndex];
      // node.opacity carries ONLY non-layer attenuation (external anchor / component-level ghost / secondary-layer echo).
      const isGhost =
        tm.externalAnchor ||
        vis?.effective_visibility === 'ghost' ||
        (layer3d.viewMode !== 'flattened' && layer.visibility === 'ghost');
      const nodeOpacity = tm.externalAnchor
        ? 0.72
        : vis?.effective_visibility === 'ghost' && layer.visibility !== 'ghost'
          ? 0.35
          : tm.role === 'secondary'
            ? 0.54
            : 1.0;

      const accentColor = overlayNode?.borderColor ?? layer.color ?? DEFAULT_LAYER_COLOR;

      const instanceIndex = nodes.length;
      nodes.push({
        instanceKey:
          layer3d.viewMode === 'flattened'
            ? `${comp.id}@flattened`
            : `${comp.id}@${tm.layerRef}`,
        componentId: comp.id,
        componentUid: comp.component_uid ?? null,
        name: safeName,
        typeKey: comp.type_key,
        category: ct?.category ?? 'Custom',
        resourceRole,
        layerKey: tm.layerKey,
        layerRef: tm.layerRef,
        layerIndex: layer.layerIndex,
        membershipRole: tm.role,
        representationCount: members.length,
        allLayerKeys,
        x,
        z,
        scaleX,
        scaleY,
        scaleZ,
        accentColor,
        opacity: nodeOpacity,
        isGhost,
        isSelected,
        isHighlighted,
        isExternalAnchor: tm.externalAnchor,
        overlaySeverity: overlayNode?.severity,
        overlayBadge: overlayNode ? sanitizeLabelText(overlayNode.badgeText, 22) : undefined,
        overlayTooltip: overlayNode ? sanitizeLabelText(overlayNode.tooltip, 180) : undefined,
      });

      compIndices.push(instanceIndex);
      if (x < minX) minX = x;
      if (x > maxX) maxX = x;
      if (z < minZ) minZ = z;
      if (z > maxZ) maxZ = z;
    }

    // Reconcile representationCount if maxInstances truncated mid-component
    if (compIndices.length > 0 && compIndices.length < targetMembers.length) {
      for (const ci of compIndices) {
        nodes[ci].representationCount = compIndices.length;
      }
    }

    if (compIndices.length > 0) {
      instanceIndicesByComponentId.set(comp.id, compIndices);
    }

    // Add vertical multi-layer sync tethers connecting all representations of the same component
    if (compIndices.length > 1) {
      const sortedByLayer = [...compIndices].sort(
        (a, b) => nodes[a].layerIndex - nodes[b].layerIndex
      );
      const tetherColor = overlayNode?.borderColor ?? nodes[sortedByLayer[0]].accentColor;
      for (let k = 0; k < sortedByLayer.length - 1; k += 1) {
        tethers.push({
          componentId: comp.id,
          x,
          z,
          fromLayerIndex: nodes[sortedByLayer[k]].layerIndex,
          toLayerIndex: nodes[sortedByLayer[k + 1]].layerIndex,
          color: tetherColor,
          isSelected,
        });
      }
    }
  }

  // In isolated mode, reveal the isolated plane cleanly, soften external anchor planes,
  // and keep remaining stack layers softly dimmed instead of removing them (unless explicitly hidden by user)
  if (layer3d.viewMode === 'isolated' && effectiveIsolatedRef) {
    const activeExternalLayers = new Set<number>();
    for (const n of nodes) {
      if (n.isExternalAnchor) activeExternalLayers.add(n.layerIndex);
    }
    for (const layer of candidateLayers) {
      if (layer.layerRef === effectiveIsolatedRef) {
        layer.visibility = 'visible';
        layer.opacity = Math.max(layer.opacity, 0.92);
      } else if (activeExternalLayers.has(layer.layerIndex)) {
        layer.visibility = 'ghost';
        layer.opacity = Math.min(layer.opacity, 0.38);
        layer.showGrid = false;
      } else if (input.layerVisibility[layer.key] === 'hidden') {
        layer.visibility = 'hidden';
        layer.opacity = 0;
      } else {
        layer.visibility = 'ghost';
        layer.opacity = Math.min(layer.opacity, 0.18);
        layer.showGrid = false;
      }
    }
  }

  // Step 5: Project relationships with deterministic endpoint selection (1 edge per domain relationship)
  const edges: ProjectedEdge3D[] = [];
  let truncatedEdges = 0;

  const edgeInputs: { edge: RelationshipEdge; opacity: number }[] = input.resolvedEdges
    ? input.resolvedEdges.map((re) => ({ edge: re.edge, opacity: re.opacity }))
    : input.relationships.map((edge) => ({ edge, opacity: 0.9 }));

  for (const { edge, opacity } of edgeInputs) {
    if (hiddenEdgeTypeSet.has(edge.type_key)) continue;

    const srcIndices = instanceIndicesByComponentId.get(edge.source);
    const dstIndices = instanceIndicesByComponentId.get(edge.target);
    if (!srcIndices || !dstIndices) continue;

    // In isolated layer mode, only render edges touching at least one direct component on the isolated layer
    if (layer3d.viewMode === 'isolated' && effectiveIsolatedKey) {
      const touchesIsolated =
        isolatedDirectCompIds.has(edge.source) || isolatedDirectCompIds.has(edge.target);
      if (!touchesIsolated) continue;
    }

    if (edges.length >= maxEdges) {
      truncatedEdges += 1;
      continue;
    }

    const endpoints = selectDeterministicEdgeEndpoints(srcIndices, dstIndices, nodes);
    if (!endpoints) continue;

    const srcNode = nodes[endpoints.srcIndex];
    const dstNode = nodes[endpoints.dstIndex];
    const isInterLayer =
      layer3d.viewMode !== 'flattened' && srcNode.layerIndex !== dstNode.layerIndex;
    const isExternalDependency = srcNode.isExternalAnchor || dstNode.isExternalAnchor;
    const style = EDGE_STYLES[edge.type_key] ?? { color: '#64748b', dashed: false };
    const overlayEdge = input.activeOverlayEval?.edges.get(edge.id);

    const isHighlighted = Boolean(
      input.selectedEdgeId === edge.id ||
        input.selectedComponentId === edge.source ||
        input.selectedComponentId === edge.target ||
        input.highlightedEdgeIds?.has(edge.id) ||
        overlayEdge
    );

    edges.push({
      id: edge.id,
      relationshipUid: edge.relationship_uid ?? null,
      sourceComponentId: edge.source,
      targetComponentId: edge.target,
      sourceInstanceIndex: endpoints.srcIndex,
      targetInstanceIndex: endpoints.dstIndex,
      sourceLayerIndex: srcNode.layerIndex,
      targetLayerIndex: dstNode.layerIndex,
      typeKey: edge.type_key,
      semanticCategory: classifyEdgeSemanticCategory(edge.type_key),
      isInterLayer,
      color: overlayEdge?.stroke ?? style.color,
      dashed: Boolean(overlayEdge ? overlayEdge.strokeDasharray : (style.dashed || isExternalDependency)),
      weight: overlayEdge?.strokeWidth ? clamp(overlayEdge.strokeWidth / 1.5, 1, 2.5) : isInterLayer ? 1.45 : 1.1,
      opacity: clamp(isExternalDependency ? Math.min(opacity, 0.55) : opacity, 0.12, 1),
      isHighlighted,
      isExternalDependency,
      overlayLabel: overlayEdge?.label ? sanitizeLabelText(overlayEdge.label, 32) : undefined,
    });
  }

  // Step 6: Compute overall scene bounds (preserve stable XZ footprint across modes)
  const hasFootprint = Number.isFinite(minX) && Number.isFinite(maxX) && Number.isFinite(minZ) && Number.isFinite(maxZ);
  const safeMinX = hasFootprint ? minX : -6;
  const safeMaxX = hasFootprint ? maxX : 6;
  const safeMinZ = hasFootprint ? minZ : -4;
  const safeMaxZ = hasFootprint ? maxZ : 4;

  let minY = Infinity;
  let maxY = -Infinity;
  for (const l of candidateLayers) {
    if (l.visibility === 'hidden') continue;
    if (l.elevationY < minY) minY = l.elevationY;
    if (l.elevationY > maxY) maxY = l.elevationY;
  }
  if (!Number.isFinite(minY) || !Number.isFinite(maxY)) {
    minY = 0;
    maxY = 0;
  }

  const spanX = Math.max(10, safeMaxX - safeMinX + 6);
  const spanZ = Math.max(8, safeMaxZ - safeMinZ + 5);
  const planeHalfWidth = spanX * 0.5 + 1.5;
  const planeHalfDepth = spanZ * 0.5 + 1.5;
  const centerX = (safeMinX + safeMaxX) * 0.5;
  const centerY = (minY + maxY) * 0.5;
  const centerZ = (safeMinZ + safeMaxZ) * 0.5;
  const radius = Math.hypot(planeHalfWidth, Math.max(2, (maxY - minY) * 0.55), planeHalfDepth);

  const bounds: SceneBounds3D = {
    minX: safeMinX,
    maxX: safeMaxX,
    minY,
    maxY,
    minZ: safeMinZ,
    maxZ: safeMaxZ,
    centerX,
    centerY,
    centerZ,
    planeHalfWidth,
    planeHalfDepth,
    radius,
  };

  const tEnd = typeof performance !== 'undefined' ? performance.now() : Date.now();

  return {
    viewMode: layer3d.viewMode,
    layers: candidateLayers,
    layerIndexByKey,
    nodes,
    instanceIndicesByComponentId,
    edges,
    tethers,
    bounds,
    truncatedNodes,
    truncatedEdges,
    truncatedLayers,
    sanitizedCoordinates,
    projectionTimeMs: Math.max(0, tEnd - tStart),
  };
}

/**
 * Fast spatial hash grid in XZ with exact 2D Amanatides-Woo DDA traversal
 * clipped to the scene 3D AABB — works accurately in both Orthographic
 * (near = -900) and arbitrarily distant Perspective cameras across 10,000+ nodes.
 */
export class SpatialPickIndex3D {
  private readonly cellSize: number;
  private readonly buckets = new Map<string, number[]>();
  private readonly nodes: readonly ProjectedNodeInstance3D[];
  private readonly minX: number;
  private readonly maxX: number;
  private readonly minZ: number;
  private readonly maxZ: number;
  private readonly maxNodeHeight: number;
  private readonly usedLayerIndices: number[];
  private readonly visitedStamp: Uint32Array;
  private stampCounter = 0;

  constructor(nodes: readonly ProjectedNodeInstance3D[], cellSize = 4.0) {
    this.nodes = nodes;
    this.cellSize = Math.max(1.0, Number.isFinite(cellSize) ? cellSize : 4.0);
    this.visitedStamp = new Uint32Array(nodes.length);

    let minX = Infinity;
    let maxX = -Infinity;
    let minZ = Infinity;
    let maxZ = -Infinity;
    let maxH = 0.6;
    const layerSet = new Set<number>();

    for (let i = 0; i < nodes.length; i += 1) {
      const n = nodes[i];
      const hw = n.scaleX * 0.56;
      const hd = n.scaleZ * 0.56;
      const x0 = n.x - hw;
      const x1 = n.x + hw;
      const z0 = n.z - hd;
      const z1 = n.z + hd;
      if (x0 < minX) minX = x0;
      if (x1 > maxX) maxX = x1;
      if (z0 < minZ) minZ = z0;
      if (z1 > maxZ) maxZ = z1;
      if (n.scaleY > maxH) maxH = n.scaleY;
      layerSet.add(n.layerIndex);

      const cx0 = Math.floor(x0 / this.cellSize);
      const cx1 = Math.floor(x1 / this.cellSize);
      const cz0 = Math.floor(z0 / this.cellSize);
      const cz1 = Math.floor(z1 / this.cellSize);
      for (let cx = cx0; cx <= cx1; cx += 1) {
        for (let cz = cz0; cz <= cz1; cz += 1) {
          const key = `${cx},${cz}`;
          let list = this.buckets.get(key);
          if (!list) {
            list = [];
            this.buckets.set(key, list);
          }
          list.push(i);
        }
      }
    }

    this.minX = Number.isFinite(minX) ? minX : 0;
    this.maxX = Number.isFinite(maxX) ? maxX : 0;
    this.minZ = Number.isFinite(minZ) ? minZ : 0;
    this.maxZ = Number.isFinite(maxZ) ? maxZ : 0;
    this.maxNodeHeight = maxH;
    this.usedLayerIndices = [...layerSet];
  }

  /**
   * Picks the closest component instance hit by `ray` using current GPU layer elevations.
   */
  pickNode(ray: Ray3D, elevations: Float32Array): { node: ProjectedNodeInstance3D; index: number; distance: number } | null {
    if (this.nodes.length === 0) return null;
    let bestIdx = -1;
    let bestT = Infinity;

    if (this.nodes.length <= 1500) {
      for (let i = 0; i < this.nodes.length; i += 1) {
        const n = this.nodes[i];
        const yBase = elevations[n.layerIndex] ?? 0;
        const hw = n.scaleX * 0.56;
        const hd = n.scaleZ * 0.56;
        const t = rayIntersectAABB(
          ray,
          n.x - hw,
          yBase,
          n.z - hd,
          n.x + hw,
          yBase + n.scaleY + 0.15,
          n.z + hd
        );
        if (t !== null && t < bestT) {
          bestT = t;
          bestIdx = i;
        }
      }
    } else {
      let minY = Infinity;
      let maxY = -Infinity;
      for (let i = 0; i < this.usedLayerIndices.length; i += 1) {
        const y = elevations[this.usedLayerIndices[i]] ?? 0;
        if (y < minY) minY = y;
        if (y > maxY) maxY = y;
      }
      if (!Number.isFinite(minY) || !Number.isFinite(maxY)) {
        minY = 0;
        maxY = 0;
      }
      const interval = rayIntersectAABBInterval(
        ray,
        this.minX - 0.1,
        minY - 0.1,
        this.minZ - 0.1,
        this.maxX + 0.1,
        maxY + this.maxNodeHeight + 0.25,
        this.maxZ + 0.1
      );
      if (!interval) return null;

      const tStart = Math.max(0, interval[0]);
      const tEnd = interval[1];
      if (tEnd < tStart) return null;

      this.stampCounter += 1;
      if (this.stampCounter >= 0xffffffff) {
        this.visitedStamp.fill(0);
        this.stampCounter = 1;
      }
      const stamp = this.stampCounter;

      const cs = this.cellSize;
      const startX = ray.origin[0] + ray.dir[0] * tStart;
      const startZ = ray.origin[2] + ray.dir[2] * tStart;
      let cx = Math.floor(startX / cs);
      let cz = Math.floor(startZ / cs);

      const dx = ray.dir[0];
      const dz = ray.dir[2];
      const stepX = dx > 1e-8 ? 1 : dx < -1e-8 ? -1 : 0;
      const stepZ = dz > 1e-8 ? 1 : dz < -1e-8 ? -1 : 0;

      const tDeltaX = stepX !== 0 ? Math.abs(cs / dx) : Infinity;
      const tDeltaZ = stepZ !== 0 ? Math.abs(cs / dz) : Infinity;
      let tMaxX =
        stepX > 0
          ? tStart + ((cx + 1) * cs - startX) / dx
          : stepX < 0
            ? tStart + (cx * cs - startX) / dx
            : Infinity;
      let tMaxZ =
        stepZ > 0
          ? tStart + ((cz + 1) * cs - startZ) / dz
          : stepZ < 0
            ? tStart + (cz * cs - startZ) / dz
            : Infinity;

      let tCurrent = tStart;
      const maxDdaSteps = Math.max(
        64,
        Math.ceil((this.maxX - this.minX + (this.maxZ - this.minZ)) / cs) + 16
      );

      for (let step = 0; step < maxDdaSteps; step += 1) {
        const list = this.buckets.get(`${cx},${cz}`);
        if (list) {
          for (let j = 0; j < list.length; j += 1) {
            const idx = list[j];
            if (this.visitedStamp[idx] === stamp) continue;
            this.visitedStamp[idx] = stamp;
            const n = this.nodes[idx];
            const yBase = elevations[n.layerIndex] ?? 0;
            const hw = n.scaleX * 0.56;
            const hd = n.scaleZ * 0.56;
            const t = rayIntersectAABB(
              ray,
              n.x - hw,
              yBase,
              n.z - hd,
              n.x + hw,
              yBase + n.scaleY + 0.15,
              n.z + hd
            );
            if (t !== null && t < bestT) {
              bestT = t;
              bestIdx = idx;
            }
          }
        }

        const tNext = Math.min(tMaxX, tMaxZ);
        if (tNext > tEnd || (bestIdx !== -1 && tNext > bestT)) break;
        tCurrent = tNext;
        if (tMaxX < tMaxZ) {
          tMaxX += tDeltaX;
          cx += stepX;
        } else {
          tMaxZ += tDeltaZ;
          cz += stepZ;
        }
        if (tCurrent > tEnd) break;
      }
    }

    if (bestIdx === -1) return null;
    return { node: this.nodes[bestIdx], index: bestIdx, distance: bestT };
  }
}
