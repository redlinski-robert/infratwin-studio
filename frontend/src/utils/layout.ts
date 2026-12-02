import type {
  ComponentNode,
  ComponentTypeDef,
  InfraModel,
  LayoutAlgorithm,
  Position,
} from '../types/infratwin';

export interface AutoLayoutModeMeta {
  key: Exclude<LayoutAlgorithm, 'manual'>;
  label: string;
  description: string;
}

export const AUTO_LAYOUT_MODES: AutoLayoutModeMeta[] = [
  { key: 'layered', label: 'Warstwowy (architektura)', description: 'Uklad od uslug biznesowych i sieci po compute i bazy' },
  { key: 'hierarchical', label: 'Hierarchiczny (zaleznosci)', description: 'Uklad topologiczny wzdluz krawedzi HOSTED_ON/DEPENDS_ON/ROUTES_TO' },
  { key: 'grid', label: 'Siatkowy (kompaktowy)', description: 'Rowna siatka posortowana wg kategorii i nazwy' },
  { key: 'zone', label: 'Wg stref bezpieczenstwa', description: 'Kolumny DMZ / Public, Internal, Restricted / Data' },
  { key: 'stage', label: 'Wg etapow wdrozen', description: 'Grupy Production, Staging, Test, Dev, Shared' },
  { key: 'location', label: 'Wg lokalizacji / regionow', description: 'Grupy wg wlasciwosci location / region / datacenter' },
  { key: 'business', label: 'Wg uslug biznesowych', description: 'Grupy wg business_service / system / krytycznosci' },
];

const CATEGORY_TIER: Record<string, number> = {
  Business: 0,
  Network: 1,
  Security: 1,
  Application: 2,
  Messaging: 2,
  Observability: 2,
  Cache: 3,
  Database: 3,
  Storage: 3,
  Platform: 4,
  'Operating system': 4,
  Compute: 5,
  Custom: 2,
};

/**
 * Computes clean layered architectural positions from top (Business/Edge) to bottom (Compute/Storage).
 */
export function autoLayoutModel(
  model: InfraModel,
  types: ComponentTypeDef[]
): InfraModel {
  const typeMap = new Map(types.map((t) => [`${t.key}@${t.version}`, t]));
  const tiers = new Map<number, ComponentNode[]>();

  for (const node of model.components) {
    const t = typeMap.get(`${node.type_key}@${node.type_version}`);
    const tier = t ? (CATEGORY_TIER[t.category] ?? 2) : 2;
    const list = tiers.get(tier) ?? [];
    list.push(node);
    tiers.set(tier, list);
  }

  const sortedTiers = [...tiers.entries()].sort((a, b) => a[0] - b[0]);
  const posMap = new Map<string, { x: number; y: number }>();

  const colWidth = 250;
  const rowHeight = 165;

  sortedTiers.forEach(([, list], rowIdx) => {
    const sorted = [...list].sort((a, b) => a.name.localeCompare(b.name));
    const totalWidth = (sorted.length - 1) * colWidth;
    const startX = Math.max(40, 420 - totalWidth / 2);
    sorted.forEach((node, colIdx) => {
      posMap.set(node.id, {
        x: Math.round(startX + colIdx * colWidth),
        y: 40 + rowIdx * rowHeight,
      });
    });
  });

  return {
    ...model,
    components: model.components.map((c) => ({
      ...c,
      layout: posMap.get(c.id) ?? c.layout,
    })),
  };
}

export interface HostGroupLayout {
  hostIds: Set<string>;
  parentByNode: Map<string, string>;
  nodePositions: Map<string, { x: number; y: number }>;
  groupSizes: Map<string, { width: number; height: number }>;
}

/**
 * Computes visual nesting layout where providers with hosted children become
 * styled containers wrapping their children (supports nested Host -> VM -> Service!).
 */
export function computeHostGroupLayout(model: InfraModel): HostGroupLayout {
  const childrenByHost = new Map<string, string[]>();
  const parentByNode = new Map<string, string>();
  const nodeMap = new Map(model.components.map((n) => [n.id, n]));

  for (const rel of model.relationships) {
    if (rel.type_key === 'HOSTED_ON' && nodeMap.has(rel.source) && nodeMap.has(rel.target)) {
      parentByNode.set(rel.source, rel.target);
      const list = childrenByHost.get(rel.target) ?? [];
      list.push(rel.source);
      childrenByHost.set(rel.target, list);
    }
  }

  const hostIds = new Set(childrenByHost.keys());
  const nodePositions = new Map<string, { x: number; y: number }>();
  const groupSizes = new Map<string, { width: number; height: number }>();

  const CARD_W = 215;
  const CARD_H = 104;
  const PAD_X = 24;
  const PAD_TOP = 64;
  const PAD_BOTTOM = 24;
  const GAP = 22;

  function measure(id: string): { width: number; height: number } {
    if (groupSizes.has(id)) return groupSizes.get(id)!;
    const kids = childrenByHost.get(id);
    if (!kids || kids.length === 0) {
      return { width: CARD_W, height: CARD_H };
    }
    const sortedKids = [...kids].sort((a, b) =>
      (nodeMap.get(a)?.name ?? a).localeCompare(nodeMap.get(b)?.name ?? b)
    );
    const cols = sortedKids.length <= 2 ? sortedKids.length : Math.min(3, Math.ceil(Math.sqrt(sortedKids.length)));
    const kidSizes = sortedKids.map((k) => ({ id: k, ...measure(k) }));

    // Arrange in rows of `cols`
    let curY = PAD_TOP;
    let maxRowW = 0;
    for (let i = 0; i < kidSizes.length; i += cols) {
      const row = kidSizes.slice(i, i + cols);
      let curX = PAD_X;
      let rowH = 0;
      for (const item of row) {
        nodePositions.set(item.id, { x: curX, y: curY });
        curX += item.width + GAP;
        rowH = Math.max(rowH, item.height);
      }
      maxRowW = Math.max(maxRowW, curX - GAP + PAD_X);
      curY += rowH + GAP;
    }

    const size = {
      width: Math.max(300, maxRowW),
      height: Math.max(180, curY - GAP + PAD_BOTTOM),
    };
    groupSizes.set(id, size);
    return size;
  }

  const roots = model.components.filter((n) => !parentByNode.has(n.id));
  const rootGroups = roots.filter((n) => hostIds.has(n.id));
  const standaloneRoots = roots.filter((n) => !hostIds.has(n.id));

  let cursorX = 40;
  let maxGroupH = 0;
  for (const g of rootGroups) {
    const sz = measure(g.id);
    nodePositions.set(g.id, { x: cursorX, y: 40 });
    cursorX += sz.width + 44;
    maxGroupH = Math.max(maxGroupH, sz.height);
  }

  // Place standalone (unhosted / business) nodes neatly to the right or top-right
  standaloneRoots.forEach((n, idx) => {
    const col = idx % 2;
    const row = Math.floor(idx / 2);
    nodePositions.set(n.id, {
      x: (rootGroups.length ? cursorX + 20 : 40) + col * (CARD_W + 24),
      y: 40 + row * (CARD_H + 24),
    });
  });

  // Fallback for any untouched node
  void maxGroupH;
  for (const n of model.components) {
    if (!nodePositions.has(n.id)) {
      nodePositions.set(n.id, n.layout);
    }
  }

  return { hostIds, parentByNode, nodePositions, groupSizes };
}

/**
 * INFRA-199: Resolve a node's display position and parentId in groupByHost mode.
 * When a host ancestor is Hidden, accumulates ancestor offsets so orphaned visible children
 * remain at their exact absolute canvas coordinates instead of stacking at top-left.
 */
export function resolveGroupNodePosition(
  nodeId: string,
  fallbackLayout: { x: number; y: number },
  groupLayout: HostGroupLayout | null,
  renderedIds: Set<string>
): { pos: { x: number; y: number }; parentId: string | undefined } {
  if (!groupLayout) {
    return { pos: fallbackLayout, parentId: undefined };
  }
  const base = groupLayout.nodePositions.get(nodeId) ?? fallbackLayout;
  let x = base.x;
  let y = base.y;
  let ancestor = groupLayout.parentByNode.get(nodeId);
  const visited = new Set<string>([nodeId]);
  while (ancestor && !renderedIds.has(ancestor) && !visited.has(ancestor)) {
    visited.add(ancestor);
    const ancPos = groupLayout.nodePositions.get(ancestor);
    if (ancPos) {
      x += ancPos.x;
      y += ancPos.y;
    }
    ancestor = groupLayout.parentByNode.get(ancestor);
  }
  return {
    pos: { x: Math.round(x), y: Math.round(y) },
    parentId: ancestor && renderedIds.has(ancestor) ? ancestor : undefined,
  };
}


function pickStringProp(comp: ComponentNode, keys: string[]): string | null {
  const props = comp.properties ?? {};
  for (const k of keys) {
    const val = props[k];
    if (typeof val === 'string' && val.trim() !== '') {
      return val.trim();
    }
  }
  return null;
}

function classifySwimlane(
  comp: ComponentNode,
  typeDef: ComponentTypeDef | undefined,
  mode: 'zone' | 'stage' | 'location' | 'business'
): string {
  if (mode === 'zone') {
    const explicit = pickStringProp(comp, ['security_zone', 'network_zone', 'zone', 'trust_zone']);
    if (explicit) return explicit;
    if (comp.properties?.exposed_public === true) return 'DMZ / Public';
    if (typeDef?.category === 'Database' || typeDef?.category === 'Storage') return 'Restricted / Data';
    if (typeDef?.category === 'Security' || typeDef?.category === 'Network') return 'Perimeter / Network';
    return 'Internal';
  }
  if (mode === 'stage') {
    const explicit = pickStringProp(comp, ['deployment_stage', 'environment', 'stage', 'env']);
    return explicit ?? 'Shared / Unassigned';
  }
  if (mode === 'location') {
    const explicit = pickStringProp(comp, ['location', 'region', 'datacenter', 'availability_zone', 'site']);
    return explicit ?? 'Default Location';
  }
  const explicit = pickStringProp(comp, ['business_service', 'system', 'service_domain', 'owner']);
  if (explicit) return explicit;
  if (typeDef?.category === 'Business') return 'Business Processes';
  const crit = pickStringProp(comp, ['criticality', 'tier']);
  return crit ? `Tier: ${crit}` : 'Shared Platform';
}

function computeSwimlanePositions(
  unpinned: ComponentNode[],
  typeMap: Map<string, ComponentTypeDef>,
  mode: 'zone' | 'stage' | 'location' | 'business'
): Record<string, Position> {
  const groups = new Map<string, ComponentNode[]>();
  for (const comp of unpinned) {
    const t = typeMap.get(`${comp.type_key}@${comp.type_version}`);
    const lane = classifySwimlane(comp, t, mode);
    const list = groups.get(lane) ?? [];
    list.push(comp);
    groups.set(lane, list);
  }
  const sortedLanes = Array.from(groups.entries()).sort((a, b) => a[0].localeCompare(b[0]));
  const result: Record<string, Position> = {};
  const colW = 240;
  const rowH = 150;
  const laneGapX = 90;
  let cursorX = 40;

  for (const [, comps] of sortedLanes) {
    const ordered = [...comps].sort((a, b) => a.name.localeCompare(b.name));
    const cols = ordered.length <= 2 ? Math.max(1, ordered.length) : Math.min(3, Math.ceil(Math.sqrt(ordered.length)));
    ordered.forEach((comp, idx) => {
      const col = idx % cols;
      const row = Math.floor(idx / cols);
      result[comp.id] = {
        x: Math.round(cursorX + col * colW),
        y: Math.round(40 + row * rowH),
      };
    });
    cursorX += cols * colW + laneGapX;
  }
  return result;
}

function computeHierarchicalPositions(
  unpinned: ComponentNode[],
  model: InfraModel
): Record<string, Position> {
  if (unpinned.length === 0) return {};

  const sortedUnpinned = [...unpinned].sort(
    (a, b) => a.name.localeCompare(b.name) || a.id.localeCompare(b.id)
  );
  const nameById = new Map(sortedUnpinned.map((c) => [c.id, c.name]));
  const unpinnedIds = new Set(sortedUnpinned.map((c) => c.id));
  const outEdges = new Map<string, string[]>();
  const edgeSeen = new Map<string, Set<string>>();
  const inDegree = new Map<string, number>();
  for (const c of sortedUnpinned) {
    outEdges.set(c.id, []);
    edgeSeen.set(c.id, new Set<string>());
    inDegree.set(c.id, 0);
  }

  let edgeCount = 0;
  for (const rel of model.relationships) {
    if (!unpinnedIds.has(rel.source) || !unpinnedIds.has(rel.target) || rel.source === rel.target) {
      continue;
    }
    const seen = edgeSeen.get(rel.source)!;
    if (seen.has(rel.target)) continue;
    seen.add(rel.target);
    // Place consumer / upstream callers above providers / targets
    outEdges.get(rel.source)!.push(rel.target);
    inDegree.set(rel.target, (inDegree.get(rel.target) ?? 0) + 1);
    edgeCount += 1;
  }

  for (const targets of outEdges.values()) {
    targets.sort(
      (a, b) => (nameById.get(a) ?? a).localeCompare(nameById.get(b) ?? b) || a.localeCompare(b)
    );
  }

  const maxDepth = Math.max(0, sortedUnpinned.length - 1);
  const maxOps = Math.max(
    sortedUnpinned.length * 4,
    sortedUnpinned.length * Math.max(1, edgeCount) * 2
  );
  const depthById = new Map<string, number>();
  const processed = new Set<string>();

  // Phase 1: Kahn's topological longest-path pass (strictly O(V + E) on any DAG, including diamond chains)
  const remInDegree = new Map(inDegree);
  const topoQueue: string[] = [];
  const inQueue = new Set<string>();
  for (const c of sortedUnpinned) {
    if ((remInDegree.get(c.id) ?? 0) === 0) {
      depthById.set(c.id, 0);
      topoQueue.push(c.id);
      inQueue.add(c.id);
    }
  }

  let ops = 0;
  let head = 0;
  while (head < topoQueue.length && ops < maxOps) {
    const cur = topoQueue[head++];
    inQueue.delete(cur);
    processed.add(cur);
    const curDepth = depthById.get(cur) ?? 0;
    for (const nxt of outEdges.get(cur) ?? []) {
      ops += 1;
      const candidate = Math.min(maxDepth, curDepth + 1);
      if (!depthById.has(nxt) || depthById.get(nxt)! < candidate) {
        depthById.set(nxt, candidate);
      }
      const nextIn = (remInDegree.get(nxt) ?? 1) - 1;
      remInDegree.set(nxt, nextIn);
      if (nextIn === 0 && !inQueue.has(nxt)) {
        topoQueue.push(nxt);
        inQueue.add(nxt);
      }
    }
  }

  // Phase 2: Deterministically traverse every remaining cyclic component (including disconnected cycles)
  const remaining = sortedUnpinned
    .filter((c) => !processed.has(c.id))
    .sort((a, b) => {
      const aReached = depthById.has(a.id) ? 0 : 1;
      const bReached = depthById.has(b.id) ? 0 : 1;
      if (aReached !== bReached) return aReached - bReached;
      return a.name.localeCompare(b.name) || a.id.localeCompare(b.id);
    });

  for (const seed of remaining) {
    if (processed.has(seed.id) || ops >= maxOps) continue;
    if (!depthById.has(seed.id)) {
      depthById.set(seed.id, 0);
    }
    processed.add(seed.id);
    const cycQueue: string[] = [seed.id];
    const cycInQueue = new Set<string>([seed.id]);
    let cycHead = 0;
    while (cycHead < cycQueue.length && ops < maxOps) {
      const cur = cycQueue[cycHead++];
      cycInQueue.delete(cur);
      const curDepth = depthById.get(cur) ?? 0;
      for (const nxt of outEdges.get(cur) ?? []) {
        ops += 1;
        if (ops >= maxOps) break;
        if (!processed.has(nxt)) {
          processed.add(nxt);
          const candidate = Math.min(maxDepth, curDepth + 1);
          const existing = depthById.get(nxt);
          depthById.set(nxt, existing === undefined ? candidate : Math.max(existing, candidate));
          if (!cycInQueue.has(nxt)) {
            cycQueue.push(nxt);
            cycInQueue.add(nxt);
          }
        }
      }
    }
  }

  const levels = new Map<number, ComponentNode[]>();
  for (const c of sortedUnpinned) {
    const d = depthById.get(c.id) ?? 0;
    const list = levels.get(d) ?? [];
    list.push(c);
    levels.set(d, list);
  }

  const result: Record<string, Position> = {};
  const colW = 250;
  const rowH = 165;
  const sortedLevels = Array.from(levels.entries()).sort((a, b) => a[0] - b[0]);
  sortedLevels.forEach(([, comps], rowIdx) => {
    const sorted = [...comps].sort((a, b) => a.name.localeCompare(b.name) || a.id.localeCompare(b.id));
    const totalW = (sorted.length - 1) * colW;
    const startX = Math.max(40, 460 - totalW / 2);
    sorted.forEach((comp, colIdx) => {
      result[comp.id] = {
        x: Math.round(startX + colIdx * colW),
        y: Math.round(40 + rowIdx * rowH),
      };
    });
  });
  return result;
}

/**
 * VIEW-PRESET-19/20 (INFRA-177): Pure, explicit multi-mode auto-layout engine.
 * - NEVER mutates domain model or relationships
 * - Strictly preserves exact (x, y) coordinates of all pinned/locked components
 */
export function computeViewAutoLayout(
  model: InfraModel,
  types: ComponentTypeDef[],
  algorithm: LayoutAlgorithm,
  pinnedIds: Set<string> = new Set(),
  currentPositions: Record<string, Position> = {}
): Record<string, Position> {
  const result: Record<string, Position> = {};
  const unpinned: ComponentNode[] = [];

  for (const comp of model.components) {
    const existing = currentPositions[comp.id] ?? comp.layout;
    if (pinnedIds.has(comp.id) || algorithm === 'manual') {
      result[comp.id] = { x: Math.round(existing.x), y: Math.round(existing.y) };
    } else {
      unpinned.push(comp);
    }
  }

  if (unpinned.length === 0 || algorithm === 'manual') {
    return result;
  }

  const typeMap = new Map(types.map((t) => [`${t.key}@${t.version}`, t]));

  if (algorithm === 'layered') {
    const subModel: InfraModel = {
      schema_version: model.schema_version,
      components: unpinned,
      relationships: model.relationships,
    };
    const laid = autoLayoutModel(subModel, types);
    for (const c of laid.components) {
      result[c.id] = { x: Math.round(c.layout.x), y: Math.round(c.layout.y) };
    }
    return result;
  }

  if (algorithm === 'hierarchical') {
    return { ...result, ...computeHierarchicalPositions(unpinned, model) };
  }

  if (algorithm === 'grid') {
    const sorted = [...unpinned].sort((a, b) => {
      const catA = typeMap.get(`${a.type_key}@${a.type_version}`)?.category ?? 'Custom';
      const catB = typeMap.get(`${b.type_key}@${b.type_version}`)?.category ?? 'Custom';
      return catA.localeCompare(catB) || a.name.localeCompare(b.name);
    });
    const cols = Math.max(1, Math.ceil(Math.sqrt(sorted.length)));
    const colW = 245;
    const rowH = 155;
    sorted.forEach((comp, idx) => {
      result[comp.id] = {
        x: Math.round(40 + (idx % cols) * colW),
        y: Math.round(40 + Math.floor(idx / cols) * rowH),
      };
    });
    return result;
  }

  return {
    ...result,
    ...computeSwimlanePositions(unpinned, typeMap, algorithm),
  };
}

let workerSeq = 0;

/**
 * VIEW-PRESET-19 (INFRA-177): Cancellable async auto-layout runner.
 * Offloads large graphs (>= 250 nodes) to a Web Worker when available in browser environments,
 * with AbortSignal cancellation and instant synchronous fallback for smaller graphs / tests.
 */
export function computeViewAutoLayoutAsync(
  model: InfraModel,
  types: ComponentTypeDef[],
  algorithm: LayoutAlgorithm,
  pinnedIds: Set<string>,
  currentPositions: Record<string, Position>,
  signal?: AbortSignal
): Promise<Record<string, Position>> {
  if (signal?.aborted) {
    return Promise.reject(new DOMException('Auto-layout cancelled', 'AbortError'));
  }

  const canUseWorker =
    typeof Worker !== 'undefined' &&
    model.components.length >= 250 &&
    typeof import.meta !== 'undefined' &&
    Boolean(import.meta.url);

  if (!canUseWorker) {
    return Promise.resolve(
      computeViewAutoLayout(model, types, algorithm, pinnedIds, currentPositions)
    );
  }

  return new Promise((resolve, reject) => {
    let worker: Worker | null = null;
    try {
      worker = new Worker(new URL('./layoutWorker.ts', import.meta.url), { type: 'module' });
    } catch {
      resolve(computeViewAutoLayout(model, types, algorithm, pinnedIds, currentPositions));
      return;
    }

    const reqId = ++workerSeq;
    const cleanup = () => {
      if (worker) {
        worker.terminate();
        worker = null;
      }
      signal?.removeEventListener('abort', onAbort);
    };
    const onAbort = () => {
      cleanup();
      reject(new DOMException('Auto-layout cancelled', 'AbortError'));
    };

    if (signal) {
      signal.addEventListener('abort', onAbort, { once: true });
    }

    worker.onmessage = (ev: MessageEvent<{ requestId: number; positions: Record<string, Position> }>) => {
      if (ev.data?.requestId !== reqId) return;
      cleanup();
      resolve(ev.data.positions);
    };
    worker.onerror = () => {
      cleanup();
      resolve(computeViewAutoLayout(model, types, algorithm, pinnedIds, currentPositions));
    };

    worker.postMessage({
      requestId: reqId,
      model,
      types,
      algorithm,
      pinnedIds: Array.from(pinnedIds),
      currentPositions,
    });
  });
}
