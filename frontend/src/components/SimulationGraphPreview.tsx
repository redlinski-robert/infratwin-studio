import { useMemo, type ReactNode } from 'react';
import {
  Background,
  BackgroundVariant,
  BaseEdge,
  Controls,
  EdgeLabelRenderer,
  getBezierPath,
  Handle,
  MarkerType,
  Position,
  ReactFlow,
  ReactFlowProvider,
  type Edge as FlowEdge,
  type EdgeProps,
  type Node as FlowNode,
  type NodeProps,
} from '@xyflow/react';
import { Globe } from 'lucide-react';
import type { ComponentTypeDef, InfraModel } from '../types/infratwin';
import { CATEGORY_COLORS } from '../utils/format';
import { getDescendants, getMainGraphComponents, getMainGraphRepresentativeId } from '../utils/hierarchy';
import { CategoryIcon } from './CategoryIcon';

export const ATTACKER_NODE_ID = '__attacker_origin__';

export interface SimNodeOverlay {
  tone: 'entry' | 'crit' | 'warn' | 'breach' | 'ok' | 'info' | 'dim';
  badge?: string;
  subtitle?: string;
  activePulse?: 'breach' | 'blocked';
  exploitTag?: string;
}

export interface AnimatedAttackFlowEdgeSpec {
  id: string;
  source: string;
  target: string;
  outcome: 'breached' | 'blocked';
  active: boolean;
  label?: string;
}

interface SimNodeData {
  [key: string]: unknown;
  name: string;
  typeLabel: string;
  category: string;
  overlay?: SimNodeOverlay;
}

function SimNode({ data }: NodeProps) {
  const d = data as SimNodeData;
  const accent = CATEGORY_COLORS[d.category] ?? '#60a5fa';
  const toneClass = d.overlay ? ` sim-tone-${d.overlay.tone}` : '';
  const pulseClass = d.overlay?.activePulse ? ` sim-pulse-${d.overlay.activePulse}` : '';

  return (
    <div
      className={`sim-node${toneClass}${pulseClass}`}
      style={{ '--node-accent': accent } as React.CSSProperties}
    >
      <Handle type="target" position={Position.Top} className="studio-handle" />
      <Handle type="target" position={Position.Left} id="left-t" className="studio-handle" />
      {d.overlay?.exploitTag && (
        <div
          className={`sim-exploit-float${
            d.overlay.activePulse === 'blocked' ? ' is-blocked' : ''
          }`}
        >
          {d.overlay.exploitTag}
        </div>
      )}
      <div className="sim-node-head">
        <span style={{ color: accent }}>
          <CategoryIcon category={d.category} size={14} />
        </span>
        <div className="sim-node-titles">
          <div className="sim-node-name" title={d.name}>
            {d.name}
          </div>
          <div className="sim-node-type">{d.overlay?.subtitle || d.typeLabel}</div>
        </div>
        {d.overlay?.badge && (
          <span className={`sim-badge sim-badge-${d.overlay.tone}`}>{d.overlay.badge}</span>
        )}
      </div>
      <Handle type="source" position={Position.Bottom} className="studio-handle" />
      <Handle type="source" position={Position.Right} id="right-s" className="studio-handle" />
    </div>
  );
}

function AttackerOriginNode({ data }: NodeProps) {
  const d = data as { label?: string; active?: boolean };
  return (
    <div className={`attacker-origin-node${d.active ? ' is-active' : ''}`}>
      <Globe size={15} />
      <div>
        <strong>{d.label || 'Internet / Atakujący'}</strong>
        <small>Źródło zagrożenia</small>
      </div>
      <Handle type="source" position={Position.Bottom} className="studio-handle" />
      <Handle type="source" position={Position.Right} id="right-s" className="studio-handle" />
    </div>
  );
}

interface PacketEdgeData {
  [key: string]: unknown;
  outcome: 'breached' | 'blocked';
  active: boolean;
  label?: string;
}

function AttackPacketEdge({
  id,
  sourceX,
  sourceY,
  targetX,
  targetY,
  sourcePosition,
  targetPosition,
  data,
  markerEnd,
}: EdgeProps) {
  const d = (data ?? { outcome: 'breached', active: false }) as PacketEdgeData;
  const [edgePath, labelX, labelY] = getBezierPath({
    sourceX,
    sourceY,
    sourcePosition,
    targetX,
    targetY,
    targetPosition,
  });

  const isBlocked = d.outcome === 'blocked';
  const strokeColor = isBlocked ? '#10b981' : d.active ? '#ff2d55' : '#f43f5e';
  const packetColor = isBlocked ? '#34d399' : '#fde047';

  return (
    <>
      <BaseEdge
        id={id}
        path={edgePath}
        markerEnd={markerEnd}
        style={{
          stroke: strokeColor,
          strokeWidth: d.active ? 3.4 : 2.3,
          strokeDasharray: isBlocked ? '6 4' : d.active ? '8 4' : undefined,
          filter: d.active ? `drop-shadow(0 0 6px ${strokeColor})` : undefined,
        }}
      />
      {d.active && (
        <>
          <circle r={5.5} fill={packetColor} style={{ filter: `drop-shadow(0 0 6px ${packetColor})` }}>
            <animateMotion dur={isBlocked ? '1.1s' : '0.85s'} repeatCount="indefinite" path={edgePath} />
          </circle>
          <circle r={3} fill="#ffffff">
            <animateMotion
              dur={isBlocked ? '1.1s' : '0.85s'}
              begin="0.22s"
              repeatCount="indefinite"
              path={edgePath}
            />
          </circle>
        </>
      )}
      {d.label && (
        <EdgeLabelRenderer>
          <div
            className={`sim-edge-pill${isBlocked ? ' is-blocked' : ''}${d.active ? ' is-active' : ''}`}
            style={{
              transform: `translate(-50%, -50%) translate(${labelX}px,${labelY}px)`,
            }}
          >
            {d.label}
          </div>
        </EdgeLabelRenderer>
      )}
    </>
  );
}

const SIM_NODE_TYPES = {
  sim: SimNode,
  attackerOrigin: AttackerOriginNode,
};

const SIM_EDGE_TYPES = {
  attackPacket: AttackPacketEdge,
};

interface SimulationGraphPreviewProps {
  model: InfraModel;
  types: ComponentTypeDef[];
  overlays: Record<string, SimNodeOverlay>;
  highlightEdgeIds: Set<string>;
  blockedEdgeIds?: Set<string>;
  animatedFlows?: AnimatedAttackFlowEdgeSpec[];
  showAttackerOrigin?: boolean;
  attackerOriginActive?: boolean;
  attackerOriginLabel?: string;
  highlightEdgeColor?: string;
  legend: { tone: SimNodeOverlay['tone']; label: string }[];
  toolbarSlot?: ReactNode;
  onNodeClick?: (componentId: string) => void;
}

function SimulationGraphInner({
  model,
  types,
  overlays,
  highlightEdgeIds,
  blockedEdgeIds,
  animatedFlows,
  showAttackerOrigin = false,
  attackerOriginActive = false,
  attackerOriginLabel,
  highlightEdgeColor = '#f43f5e',
  legend,
  toolbarSlot,
  onNodeClick,
}: SimulationGraphPreviewProps) {
  const typeMap = useMemo(
    () => new Map(types.map((t) => [`${t.key}@${t.version}`, t])),
    [types]
  );

  const nodesById = useMemo(
    () => new Map(model.components.map((c) => [c.id, c])),
    [model.components]
  );

  const mainComponents = useMemo(
    () => getMainGraphComponents(model, typeMap),
    [model, typeMap]
  );

  const effectiveOverlays = useMemo(() => {
    const toneRank: Record<SimNodeOverlay['tone'], number> = {
      dim: 0,
      info: 1,
      ok: 2,
      warn: 3,
      breach: 4,
      crit: 5,
      entry: 6,
    };
    const merged: Record<string, SimNodeOverlay> = { ...overlays };
    for (const root of mainComponents) {
      const desc = getDescendants(root.id, model.components);
      if (desc.length === 0) continue;
      let worst: SimNodeOverlay | undefined = merged[root.id];
      let impactedChildCount = 0;
      for (const ch of desc) {
        const ov = overlays[ch.id];
        if (ov && ov.tone !== 'dim' && ov.tone !== 'ok' && getMainGraphRepresentativeId(ch.id, nodesById, typeMap) === root.id) {
          impactedChildCount += 1;
          if (!worst || toneRank[ov.tone] > toneRank[worst.tone]) {
            worst = {
              ...ov,
              badge: ov.badge ? `${ov.badge} (wew.)` : 'ZASÓB WEW.',
              subtitle: `Zasób wew.: ${ch.name}`,
            };
          }
        }
      }
      if (worst && impactedChildCount > 0) {
        merged[root.id] = worst;
      }
    }
    return merged;
  }, [mainComponents, model.components, nodesById, typeMap, overlays]);

  const flowNodes: FlowNode[] = useMemo(() => {
    const baseNodes: FlowNode[] = mainComponents.map((c) => {
      const t = typeMap.get(`${c.type_key}@${c.type_version}`);
      const data: SimNodeData = {
        name: c.name,
        typeLabel: t?.label ?? c.type_key,
        category: t?.category ?? 'Custom',
        overlay: effectiveOverlays[c.id],
      };
      return {
        id: c.id,
        type: 'sim',
        position: c.layout,
        data,
      };
    });

    if (showAttackerOrigin && mainComponents.length > 0) {
      // Place attacker origin cleanly above the topmost entry / component
      const entryNodes = mainComponents.filter((c) => {
        const tone = effectiveOverlays[c.id]?.tone;
        return tone === 'entry' || effectiveOverlays[c.id]?.badge?.startsWith('START');
      });
      const refNodes = entryNodes.length > 0 ? entryNodes : mainComponents;
      const avgX = Math.round(refNodes.reduce((s, n) => s + n.layout.x, 0) / refNodes.length);
      const minY = Math.min(...mainComponents.map((n) => n.layout.y));
      baseNodes.unshift({
        id: ATTACKER_NODE_ID,
        type: 'attackerOrigin',
        position: { x: avgX, y: minY - 120 },
        data: {
          label: attackerOriginLabel || 'Internet / Atakujący',
          active: attackerOriginActive,
        },
      });
    }

    return baseNodes;
  }, [mainComponents, typeMap, effectiveOverlays, showAttackerOrigin, attackerOriginActive, attackerOriginLabel]);

  const flowEdges: FlowEdge[] = useMemo(() => {
    const toRoot = (id: string) => getMainGraphRepresentativeId(id, nodesById, typeMap);
    const projectedFlows = (animatedFlows ?? [])
      .map((f) => ({ ...f, source: toRoot(f.source), target: toRoot(f.target) }))
      .filter((f) => f.source !== f.target);

    const animatedPairSet = new Set(projectedFlows.map((f) => `${f.source}::${f.target}`));
    const animatedReverseSet = new Set(projectedFlows.map((f) => `${f.target}::${f.source}`));

    const seenPair = new Set<string>();
    const baseEdges: FlowEdge[] = [];
    for (const e of model.relationships) {
      const src = toRoot(e.source);
      const tgt = toRoot(e.target);
      if (src === tgt) continue;
      const pairKey = `${src}::${tgt}::${e.type_key}`;
      if (seenPair.has(pairKey)) continue;
      seenPair.add(pairKey);

      const coveredByAnim =
        animatedPairSet.has(`${src}::${tgt}`) || animatedReverseSet.has(`${src}::${tgt}`);
      const isHit = !coveredByAnim && highlightEdgeIds.has(e.id);
      const isBlocked = !coveredByAnim && !isHit && !!blockedEdgeIds?.has(e.id);
      const color = isHit ? highlightEdgeColor : isBlocked ? '#10b981' : '#2c3d54';
      baseEdges.push({
        id: e.id,
        source: src,
        target: tgt,
        label: coveredByAnim ? undefined : isBlocked ? `${e.type_key} (ZABLOKOWANO)` : e.type_key,
        animated: isHit,
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: isHit ? highlightEdgeColor : isBlocked ? '#10b981' : '#3b4e68',
        },
        style: {
          stroke: color,
          strokeWidth: isHit ? 2.6 : isBlocked ? 2.1 : 1.1,
          strokeDasharray: isBlocked ? '6 4' : undefined,
          opacity: coveredByAnim ? 0.18 : isHit || isBlocked ? 1 : 0.4,
        },
      });
    }

    const animEdges: FlowEdge[] = projectedFlows.map((f) => ({
      id: `anim-${f.id}`,
      source: f.source,
      target: f.target,
      type: 'attackPacket',
      zIndex: f.active ? 20 : 10,
      markerEnd: {
        type: MarkerType.ArrowClosed,
        color: f.outcome === 'blocked' ? '#10b981' : f.active ? '#ff2d55' : '#f43f5e',
      },
      data: {
        outcome: f.outcome,
        active: f.active,
        label: f.label,
      } satisfies PacketEdgeData,
    }));

    return [...baseEdges, ...animEdges];
  }, [model.relationships, nodesById, typeMap, highlightEdgeIds, blockedEdgeIds, animatedFlows, highlightEdgeColor]);

  return (
    <div className="sim-graph-box">
      {toolbarSlot}
      <div className="sim-graph-legend">
        {legend.map((item) => (
          <span key={item.label} className="sim-legend-item">
            <span className={`sim-dot sim-dot-${item.tone}`} />
            {item.label}
          </span>
        ))}
        <span className="muted-text" style={{ marginLeft: 'auto', fontSize: 11 }}>
          Kliknij węzeł, aby przejść do jego parametrów w Edytorze
        </span>
      </div>
      <div className="sim-graph-canvas">
        <ReactFlow
          nodes={flowNodes}
          edges={flowEdges}
          nodeTypes={SIM_NODE_TYPES}
          edgeTypes={SIM_EDGE_TYPES}
          onNodeClick={(_, n) => {
            if (n.id !== ATTACKER_NODE_ID) onNodeClick?.(n.id);
          }}
          nodesDraggable={false}
          nodesConnectable={false}
          elementsSelectable={false}
          fitView
          minZoom={0.2}
          maxZoom={1.8}
        >
          <Background variant={BackgroundVariant.Dots} gap={20} size={1} color="#243144" />
          <Controls showInteractive={false} />
        </ReactFlow>
      </div>
    </div>
  );
}

export function SimulationGraphPreview(props: SimulationGraphPreviewProps) {
  return (
    <ReactFlowProvider>
      <SimulationGraphInner {...props} />
    </ReactFlowProvider>
  );
}
