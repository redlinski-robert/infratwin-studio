import { Position } from '@xyflow/react';

type Point = { x: number; y: number };
type GridCell = { col: number; row: number };
type HorizontalSide = Position.Left | Position.Right;
type RouteEnd = 'source' | 'target';
type FlowEdge = { id: string; source: string; target: string };

const TRACK_GAP = 18;
const FIRST_SIDE_TRACK = 34;
const WAYPOINT_DISTANCE = 16;
export const THREAT_BYPASS_GAP = 26;

export interface ThreatPort {
  id: string;
  side: HorizontalSide;
  type: RouteEnd;
  fraction: number;
  waypoint: boolean;
}

export interface ThreatEdgeGeometry {
  sourcePort: ThreatPort;
  targetPort: ThreatPort;
  sourceOffset: number;
  targetOffset: number;
  lane: number;
  bypassY?: number;
}

interface PlannedRoute<T> {
  edge: T;
  geometry: ThreatEdgeGeometry;
  bypass?: { side: 'top' | 'bottom'; index: number };
  compactLabel: boolean;
}

export function layoutThreatRoutes<T extends FlowEdge>(edges: T[], grid: ReadonlyMap<string, GridCell>) {
  const routes: PlannedRoute<T>[] = [];
  const portsByNode = new Map<string, ThreatPort[]>();
  const portsBySide = new Map<string, { nodeId: string; port: ThreatPort; peer: GridCell; edgeId: string }[]>();
  const sideTracks = new Map<string, number>();
  const sameColumnCounts = new Map<number, number>();
  const corridors = new Map<string, PlannedRoute<T>[]>();
  const bypasses: { route: PlannedRoute<T>; row: number }[] = [];
  let widestSideOffset = 0;
  let largestCrossing = 0;

  function addToCorridor(key: string, route: PlannedRoute<T>) {
    const group = corridors.get(key) ?? [];
    group.push(route);
    corridors.set(key, group);
  }

  function bookSideTrack(col: number, side: HorizontalSide) {
    const key = `${col}:${side}`;
    const index = sideTracks.get(key) ?? 0;
    sideTracks.set(key, index + 1);
    const offset = FIRST_SIDE_TRACK + index * TRACK_GAP;
    widestSideOffset = Math.max(widestSideOffset, offset);
    return offset;
  }

  function addPort(edge: T, type: RouteEnd, side: HorizontalSide, peer: GridCell): ThreatPort {
    const nodeId = edge[type];
    const port: ThreatPort = { id: `${type}:${edge.id}`, side, type, fraction: 0.5, waypoint: false };
    const ports = portsByNode.get(nodeId) ?? [];
    ports.push(port);
    portsByNode.set(nodeId, ports);
    const sideKey = `${nodeId}\0${side}`;
    const group = portsBySide.get(sideKey) ?? [];
    group.push({ nodeId, port, peer, edgeId: edge.id });
    portsBySide.set(sideKey, group);
    return port;
  }

  for (const edge of [...edges].sort((a, b) => a.id.localeCompare(b.id))) {
    const from = grid.get(edge.source);
    const to = grid.get(edge.target);
    if (!from || !to) continue;
    const difference = to.col - from.col;
    const sameColumnIndex = sameColumnCounts.get(from.col) ?? 0;
    const goesRight = difference === 0 ? sameColumnIndex % 2 === 1 : difference > 0;
    const sourceSide = goesRight ? Position.Right : Position.Left;
    const targetSide = difference === 0 ? sourceSide : goesRight ? Position.Left : Position.Right;
    const route: PlannedRoute<T> = {
      edge,
      geometry: {
        sourcePort: addPort(edge, 'source', sourceSide, to),
        targetPort: addPort(edge, 'target', targetSide, from),
        sourceOffset: 0,
        targetOffset: 0,
        lane: 0,
      },
      compactLabel: false,
    };
    routes.push(route);

    if (difference === 0) {
      sameColumnCounts.set(from.col, sameColumnIndex + 1);
      route.geometry.sourceOffset = bookSideTrack(from.col, sourceSide);
      addToCorridor(`side:${from.col}:${sourceSide}`, route);
    } else if (Math.abs(difference) > 1) {
      route.geometry.sourceOffset = bookSideTrack(from.col, sourceSide);
      route.geometry.targetOffset = bookSideTrack(to.col, targetSide);
      bypasses.push({ route, row: from.row + to.row });
    } else {
      addToCorridor(`gap:${Math.min(from.col, to.col)}`, route);
    }
  }

  const topCount = Math.ceil(bypasses.length / 2);
  bypasses.sort((a, b) => a.row - b.row).forEach(({ route }, index) => {
    const side = index < topCount ? 'top' : 'bottom';
    route.bypass = { side, index: index < topCount ? index : index - topCount };
    addToCorridor(side, route);
  });

  for (const [key, group] of corridors) {
    group[Math.floor((group.length - 1) / 2)].compactLabel = true;
    if (!key.startsWith('gap:')) continue;
    largestCrossing = Math.max(largestCrossing, group.length);
    group.forEach(({ geometry }, index) => {
      geometry.lane = (index - (group.length - 1) / 2) * TRACK_GAP;
    });
  }

  for (const group of portsBySide.values()) {
    const origin = grid.get(group[0].nodeId)!;
    group.sort((a, b) => {
      const peerOrder = a.peer.row - b.peer.row || a.peer.col - b.peer.col;
      const edgeOrder = a.edgeId.localeCompare(b.edgeId);
      // Nest parallel routes on the same flank by reversing their port order at the upper card.
      const reverse = a.peer.col === origin.col && a.peer.row > origin.row;
      return peerOrder || (reverse ? -edgeOrder : edgeOrder);
    });
    group.forEach(({ port }, index) => {
      port.fraction = (index + 1) / (group.length + 1);
      port.waypoint = group.length >= 3;
    });
  }

  return {
    routes,
    portsByNode,
    columnGap: Math.max(220, 2 * widestSideOffset + largestCrossing * TRACK_GAP + 44),
  };
}

export function threatPortAnchor(box: Point & { width: number; height: number }, port: ThreatPort): Point {
  return {
    x: box.x + (port.side === Position.Right ? box.width : 0),
    y: box.y + box.height * port.fraction,
  };
}

export function threatEdgeRoute(source: Point, target: Point, geometry: ThreatEdgeGeometry) {
  const { sourcePort, targetPort, sourceOffset, targetOffset, lane, bypassY } = geometry;
  const sourceDirection = sourcePort.side === Position.Right ? 1 : -1;
  const targetDirection = targetPort.side === Position.Right ? 1 : -1;
  let bends: Point[];
  let labelX: number;
  const middleY = (source.y + target.y) / 2;

  if (bypassY !== undefined) {
    const startX = source.x + sourceDirection * sourceOffset;
    const endX = target.x + targetDirection * targetOffset;
    bends = [
      { x: startX, y: source.y }, { x: startX, y: bypassY },
      { x: endX, y: bypassY }, { x: endX, y: target.y },
    ];
    labelX = (startX + endX) / 2;
  } else {
    const sharedSide = sourcePort.side === targetPort.side;
    const outerX = sourceDirection > 0 ? Math.max(source.x, target.x) : Math.min(source.x, target.x);
    labelX = sharedSide ? outerX + sourceDirection * sourceOffset : (source.x + target.x) / 2 + lane;
    bends = [{ x: labelX, y: source.y }, { x: labelX, y: target.y }];
  }

  const waypoints: (Point & { end: RouteEnd })[] = [];
  if (sourcePort.waypoint) {
    const dx = bends[0].x - source.x;
    waypoints.push({ x: source.x + Math.sign(dx) * Math.min(WAYPOINT_DISTANCE, Math.abs(dx) / 2), y: source.y, end: 'source' });
  }
  if (targetPort.waypoint) {
    const dx = bends[bends.length - 1].x - target.x;
    waypoints.push({ x: target.x + Math.sign(dx) * Math.min(WAYPOINT_DISTANCE, Math.abs(dx) / 2), y: target.y, end: 'target' });
  }

  const points = [source, ...bends, target].filter((point, index, all) =>
    index === 0 || point.x !== all[index - 1].x || point.y !== all[index - 1].y
  );
  return {
    path: `M ${points.map(({ x, y }) => `${x} ${y}`).join(' L ')}`,
    points,
    waypoints,
    labelX,
    labelY: bypassY ?? middleY,
  };
}
