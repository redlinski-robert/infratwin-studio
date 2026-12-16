/**
 * VIEW-REL-01..09 (INFRA-157): Cross-Layer Edge Classifier, 6 Edge Visibility Modes,
 * Hidden Dependency Stub/Counter Resolver, and Fast O(V + E) Neighborhood & Path Highlighting.
 */
import type {
  ComponentNode,
  EdgeVisibilityMode,
  HiddenDependencyItem,
  RelationshipEdge,
  ResolvedComponentVisibility,
  VirtualMainEdge,
} from '../types/infratwin';

export interface ResolvedEdgeDisplay {
  edge: RelationshipEdge;
  isCrossLayer: boolean;
  isGhost: boolean;
  opacity: number;
  labelOpacity: number;
  sourcePrimaryLayer: string | null;
  targetPrimaryLayer: string | null;
}

export interface HiddenNodeDependenciesSummary {
  nodeId: string;
  incomingCount: number;
  outgoingCount: number;
  totalCount: number;
  items: HiddenDependencyItem[];
}

export interface CrossLayerEdgesResult {
  edges: ResolvedEdgeDisplay[];
  visibleVirtualEdges: VirtualMainEdge[];
  hiddenDepsByNode: Map<string, HiddenNodeDependenciesSummary>;
}

function clampOpacity(val: number): number {
  return Math.round(Math.max(0, Math.min(1, val)) * 10000) / 10000;
}

function areNodesCrossLayer(
  srcRes: ResolvedComponentVisibility,
  tgtRes: ResolvedComponentVisibility
): boolean {
  const srcRefs = new Set(srcRes.member_layers.map((m) => m.layer_ref ?? m.layer_key));
  const tgtRefs = new Set(tgtRes.member_layers.map((m) => m.layer_ref ?? m.layer_key));
  for (const r of srcRefs) {
    if (tgtRefs.has(r)) return false;
  }
  return srcRefs.size > 0 && tgtRefs.size > 0;
}

function edgePassesMode(params: {
  edgeMode: EdgeVisibilityMode;
  isCrossLayer: boolean;
  typeKeys: string[];
  source: string;
  target: string;
  selectedEdgeTypes: Set<string>;
  hiddenEdgeTypes?: Set<string>;
  selectedComponentIds: Set<string>;
}): boolean {
  const { edgeMode, isCrossLayer, typeKeys, source, target, selectedEdgeTypes, hiddenEdgeTypes, selectedComponentIds } = params;
  if (edgeMode === 'none') return false;
  if (edgeMode === 'internal' && isCrossLayer) return false;
  if (edgeMode === 'cross_layer' && !isCrossLayer) return false;
  if (edgeMode === 'selected_types') {
    if (selectedEdgeTypes.size > 0 && !typeKeys.some((tk) => selectedEdgeTypes.has(tk))) {
      return false;
    }
  } else if (hiddenEdgeTypes && hiddenEdgeTypes.size > 0) {
    if (typeKeys.length > 0 && typeKeys.every((tk) => hiddenEdgeTypes.has(tk))) {
      return false;
    }
  }
  if (
    edgeMode === 'selected_components' &&
    selectedComponentIds.size > 0 &&
    !selectedComponentIds.has(source) &&
    !selectedComponentIds.has(target)
  ) {
    return false;
  }
  return true;
}

export function resolveCrossLayerEdges(params: {
  relationships: RelationshipEdge[];
  /** Optional extra relationships (e.g. suppressed HOSTED_ON in groupByHost) used ONLY to report hidden dependencies. */
  hiddenOnlyRelationships?: RelationshipEdge[];
  /** Optional cross-blueprint aggregated edges filtered through the exact same 6 visibility modes (INFRA-199). */
  virtualMainEdges?: VirtualMainEdge[];
  componentsById: Map<string, ComponentNode>;
  visibilityByNode: Map<string, ResolvedComponentVisibility>;
  edgeMode: EdgeVisibilityMode;
  selectedEdgeTypes: Set<string>;
  /** Optional per-type deny-list applied in all non-`selected_types` modes (unified across 2D and 3D). */
  hiddenEdgeTypes?: Set<string>;
  selectedComponentIds: Set<string>;
  edgeOpacity: number;
  labelOpacity: number;
  ghostOpacity: number;
}): CrossLayerEdgesResult {
  const {
    relationships,
    hiddenOnlyRelationships = [],
    virtualMainEdges = [],
    componentsById,
    visibilityByNode,
    edgeMode,
    selectedEdgeTypes,
    hiddenEdgeTypes,
    selectedComponentIds,
    edgeOpacity,
    labelOpacity,
    ghostOpacity,
  } = params;

  const edges: ResolvedEdgeDisplay[] = [];
  const visibleVirtualEdges: VirtualMainEdge[] = [];
  const hiddenDepsByNode = new Map<string, HiddenNodeDependenciesSummary>();
  const seenHiddenKeys = new Set<string>();

  const pushHidden = (visibleNodeId: string, item: HiddenDependencyItem) => {
    const dedupe = `${visibleNodeId}::${item.relationship_id}::${item.hidden_component_id}`;
    if (seenHiddenKeys.has(dedupe)) return;
    seenHiddenKeys.add(dedupe);
    let summary = hiddenDepsByNode.get(visibleNodeId);
    if (!summary) {
      summary = {
        nodeId: visibleNodeId,
        incomingCount: 0,
        outgoingCount: 0,
        totalCount: 0,
        items: [],
      };
      hiddenDepsByNode.set(visibleNodeId, summary);
    }
    summary.items.push(item);
    summary.totalCount += 1;
    if (item.direction === 'incoming') summary.incomingCount += 1;
    else summary.outgoingCount += 1;
  };

  const trackIfOneEndpointHidden = (
    id: string,
    relUid: string | null | undefined,
    src: string,
    tgt: string,
    typeKey: string,
    srcRes: ResolvedComponentVisibility,
    tgtRes: ResolvedComponentVisibility
  ): boolean => {
    const srcVis = srcRes.effective_visibility;
    const tgtVis = tgtRes.effective_visibility;
    if (srcVis !== 'hidden' && tgtVis === 'hidden') {
      const tgtComp = componentsById.get(tgt);
      pushHidden(src, {
        relationship_id: id,
        relationship_uid: relUid ?? null,
        type_key: typeKey,
        direction: 'outgoing',
        hidden_component_id: tgt,
        hidden_component_name: tgtComp?.name ?? tgt,
        hidden_component_type: tgtComp?.type_key ?? '',
        hidden_layer_keys: Array.from(new Set(tgtRes.member_layers.map((m) => m.layer_key))).sort(),
      });
      return true;
    }
    if (tgtVis !== 'hidden' && srcVis === 'hidden') {
      const srcComp = componentsById.get(src);
      pushHidden(tgt, {
        relationship_id: id,
        relationship_uid: relUid ?? null,
        type_key: typeKey,
        direction: 'incoming',
        hidden_component_id: src,
        hidden_component_name: srcComp?.name ?? src,
        hidden_component_type: srcComp?.type_key ?? '',
        hidden_layer_keys: Array.from(new Set(srcRes.member_layers.map((m) => m.layer_key))).sort(),
      });
      return true;
    }
    return srcVis === 'hidden' && tgtVis === 'hidden';
  };

  for (const rel of relationships) {
    const srcRes = visibilityByNode.get(rel.source);
    const tgtRes = visibilityByNode.get(rel.target);
    if (!srcRes || !tgtRes) continue;

    if (
      trackIfOneEndpointHidden(
        rel.id,
        rel.relationship_uid,
        rel.source,
        rel.target,
        rel.type_key,
        srcRes,
        tgtRes
      )
    ) {
      continue;
    }

    const isCrossLayer = areNodesCrossLayer(srcRes, tgtRes);
    if (
      !edgePassesMode({
        edgeMode,
        isCrossLayer,
        typeKeys: [rel.type_key],
        source: rel.source,
        target: rel.target,
        selectedEdgeTypes,
        hiddenEdgeTypes,
        selectedComponentIds,
      })
    ) {
      continue;
    }

    const srcVis = srcRes.effective_visibility;
    const tgtVis = tgtRes.effective_visibility;
    const isGhost = srcVis === 'ghost' || tgtVis === 'ghost';
    let effOpacity: number;
    let effLabelOpacity: number;
    if ((srcVis === 'visible' && tgtVis === 'ghost') || (srcVis === 'ghost' && tgtVis === 'visible')) {
      effOpacity = clampOpacity(Math.max(ghostOpacity + 0.27, 0.55) * edgeOpacity);
      effLabelOpacity = clampOpacity(Math.max(ghostOpacity + 0.32, 0.6) * labelOpacity);
    } else if (isGhost) {
      effOpacity = clampOpacity(ghostOpacity * edgeOpacity);
      effLabelOpacity = clampOpacity(Math.max(ghostOpacity, 0.35) * labelOpacity);
    } else {
      effOpacity = clampOpacity(edgeOpacity);
      effLabelOpacity = clampOpacity(labelOpacity);
    }

    const srcPrimary = srcRes.member_layers.find((m) => m.role === 'primary')?.layer_key ?? null;
    const tgtPrimary = tgtRes.member_layers.find((m) => m.role === 'primary')?.layer_key ?? null;

    edges.push({
      edge: rel,
      isCrossLayer,
      isGhost,
      opacity: effOpacity,
      labelOpacity: effLabelOpacity,
      sourcePrimaryLayer: srcPrimary,
      targetPrimaryLayer: tgtPrimary,
    });
  }

  // Track hidden dependencies for suppressed structural edges (e.g. HOSTED_ON when groupByHost hides parent)
  for (const rel of hiddenOnlyRelationships) {
    const srcRes = visibilityByNode.get(rel.source);
    const tgtRes = visibilityByNode.get(rel.target);
    if (!srcRes || !tgtRes) continue;
    trackIfOneEndpointHidden(
      rel.id,
      rel.relationship_uid,
      rel.source,
      rel.target,
      rel.type_key,
      srcRes,
      tgtRes
    );
  }

  // Filter aggregated cross-blueprint virtual edges through the exact same 6 modes + hidden dep tracking
  for (const ve of virtualMainEdges) {
    const srcRes = visibilityByNode.get(ve.source);
    const tgtRes = visibilityByNode.get(ve.target);
    if (!srcRes || !tgtRes) continue;
    if (
      trackIfOneEndpointHidden(
        ve.id,
        null,
        ve.source,
        ve.target,
        ve.primary_type_key,
        srcRes,
        tgtRes
      )
    ) {
      continue;
    }
    const isCrossLayer = areNodesCrossLayer(srcRes, tgtRes);
    const typeKeys = ve.type_keys?.length ? ve.type_keys : [ve.primary_type_key];
    if (
      edgePassesMode({
        edgeMode,
        isCrossLayer,
        typeKeys,
        source: ve.source,
        target: ve.target,
        selectedEdgeTypes,
        hiddenEdgeTypes,
        selectedComponentIds,
      })
    ) {
      visibleVirtualEdges.push(ve);
    }
  }

  return { edges, visibleVirtualEdges, hiddenDepsByNode };
}

export interface NeighborhoodHighlightResult {
  rootId: string;
  hops: number;
  nodeIds: Set<string>;
  edgeIds: Set<string>;
  hopsByNode: Map<string, number>;
}

/**
 * Fast O(V + E) BFS neighborhood highlighter (1-hop / N-hop) - completes in <5 ms on 1 000 nodes.
 */
export function computeNeighborhoodHighlight(
  relationships: RelationshipEdge[],
  rootId: string,
  maxHops = 1
): NeighborhoodHighlightResult {
  const adj = new Map<string, { neighbor: string; edgeId: string }[]>();
  for (const rel of relationships) {
    let listA = adj.get(rel.source);
    if (!listA) {
      listA = [];
      adj.set(rel.source, listA);
    }
    listA.push({ neighbor: rel.target, edgeId: rel.id });

    let listB = adj.get(rel.target);
    if (!listB) {
      listB = [];
      adj.set(rel.target, listB);
    }
    listB.push({ neighbor: rel.source, edgeId: rel.id });
  }

  const nodeIds = new Set<string>([rootId]);
  const edgeIds = new Set<string>();
  const hopsByNode = new Map<string, number>([[rootId, 0]]);
  const queue: { id: string; depth: number }[] = [{ id: rootId, depth: 0 }];
  let head = 0;

  while (head < queue.length) {
    const cur = queue[head++];
    if (cur.depth >= maxHops) continue;
    for (const link of adj.get(cur.id) ?? []) {
      edgeIds.add(link.edgeId);
      if (!hopsByNode.has(link.neighbor)) {
        hopsByNode.set(link.neighbor, cur.depth + 1);
        nodeIds.add(link.neighbor);
        queue.push({ id: link.neighbor, depth: cur.depth + 1 });
      }
    }
  }

  return { rootId, hops: maxHops, nodeIds, edgeIds, hopsByNode };
}

/**
 * Fast O(V + E) shortest undirected dependency path between two components.
 */
export function computeShortestDependencyPath(
  relationships: RelationshipEdge[],
  fromId: string,
  toId: string
): { nodeIds: string[]; edgeIds: string[] } | null {
  if (fromId === toId) return { nodeIds: [fromId], edgeIds: [] };
  const adj = new Map<string, { neighbor: string; edgeId: string }[]>();
  for (const rel of relationships) {
    let listA = adj.get(rel.source);
    if (!listA) {
      listA = [];
      adj.set(rel.source, listA);
    }
    listA.push({ neighbor: rel.target, edgeId: rel.id });
    let listB = adj.get(rel.target);
    if (!listB) {
      listB = [];
      adj.set(rel.target, listB);
    }
    listB.push({ neighbor: rel.source, edgeId: rel.id });
  }

  const parent = new Map<string, { prev: string; edgeId: string }>();
  const visited = new Set<string>([fromId]);
  const queue: string[] = [fromId];
  let head = 0;

  while (head < queue.length) {
    const cur = queue[head++];
    for (const link of adj.get(cur) ?? []) {
      if (visited.has(link.neighbor)) continue;
      visited.add(link.neighbor);
      parent.set(link.neighbor, { prev: cur, edgeId: link.edgeId });
      if (link.neighbor === toId) {
        const nodeIds: string[] = [toId];
        const edgeIds: string[] = [];
        let walker = toId;
        while (walker !== fromId) {
          const step = parent.get(walker)!;
          edgeIds.push(step.edgeId);
          nodeIds.push(step.prev);
          walker = step.prev;
        }
        nodeIds.reverse();
        edgeIds.reverse();
        return { nodeIds, edgeIds };
      }
      queue.push(link.neighbor);
    }
  }
  return null;
}
