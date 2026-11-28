import type { ComponentNode, ComponentTypeDef, InfraModel } from '../types/infratwin';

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
