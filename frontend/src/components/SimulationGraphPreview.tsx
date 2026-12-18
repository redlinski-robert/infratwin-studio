import { useMemo, useState, type ReactNode } from 'react';
import {
  Background,
  BackgroundVariant,
  BaseEdge,
  Controls,
  EdgeLabelRenderer,
  Handle,
  MarkerType,
  Position,
  ReactFlow,
  ReactFlowProvider,
  useReactFlow,
  type Edge as FlowEdge,
  type EdgeProps,
  type Node as FlowNode,
  type NodeProps,
} from '@xyflow/react';
import { Globe } from 'lucide-react';
import { useI18n } from '../i18n';
import type { ComponentTypeDef, InfraModel } from '../types/infratwin';
import { useWorkspaceStore } from '../state/workspaceStore';
import { getComponentLayerColor } from '../utils/builtinLayers';
import { getDescendants, getMainGraphComponents, getMainGraphRepresentativeId } from '../utils/hierarchy';
import { autoLayoutModel } from '../utils/layout';
import { CategoryIcon } from './CategoryIcon';
import { ModelHelpPopover } from './ModelHelpPopover';

export const ATTACKER_NODE_ID = '__attacker_origin__';
const HANDLE_DIRECTIONS: Record<Position, [number, number]> = {
  [Position.Top]: [0, -1],
  [Position.Bottom]: [0, 1],
  [Position.Left]: [-1, 0],
  [Position.Right]: [1, 0],
};
const SIDES = Object.values(Position);

export interface SimNodeOverlay {
  tone:
    | 'entry'
    | 'crit'
    | 'warn'
    | 'breach'
    | 'ok'
    | 'info'
    | 'dim'
    | 'unk'
    | 'conditional'
    | 'dos'
    | 'resilience';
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
  typeKey?: string;
  typeLabel: string;
  category: string;
  layerColor?: string;
  overlay?: SimNodeOverlay;
  selected?: boolean;
}

function SimNode({ data }: NodeProps) {
  const d = data as SimNodeData;
  const accent = d.layerColor ?? getComponentLayerColor(d.typeKey, d.category);
  const toneClass = d.overlay ? ` sim-tone-${d.overlay.tone}` : '';
  const pulseClass = d.overlay?.activePulse ? ` sim-pulse-${d.overlay.activePulse}` : '';
  const selectedClass = d.selected ? ' sim-node-selected' : '';

  return (
    <div
      className={`sim-node${toneClass}${pulseClass}${selectedClass}`}
      style={{ '--node-accent': accent } as React.CSSProperties}
    >
      {SIDES.map((side) => <Handle key={side} type="target" position={side} id={`${side}-t`} className="studio-handle" />)}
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
        <span className="sim-node-icon" style={{ '--layer-accent': accent } as React.CSSProperties}>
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
      {SIDES.map((side) => <Handle key={side} type="source" position={side} id={`${side}-s`} className="studio-handle" />)}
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
      {SIDES.map((side) => <Handle key={side} type="source" position={side} id={`${side}-s`} className="studio-handle" />)}
    </div>
  );
}

interface PacketEdgeData {
  [key: string]: unknown;
  outcome?: 'breached' | 'blocked';
  active?: boolean;
  label?: string;
  weight: number;
  lane: number;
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
  style,
}: EdgeProps<FlowEdge<PacketEdgeData>>) {
  if (!data) return null;
  const d = data;
  const dx = targetX - sourceX;
  const dy = targetY - sourceY;
  const distance = Math.max(1, Math.hypot(dx, dy));
  const arm = Math.min(180, Math.max(28, distance * 0.32));
  const [sx, sy] = HANDLE_DIRECTIONS[sourcePosition];
  const [tx, ty] = HANDLE_DIRECTIONS[targetPosition];
  const laneX = -dy / distance * d.lane;
  const laneY = dx / distance * d.lane;
  const a = { x: sourceX + sx * arm + laneX, y: sourceY + sy * arm + laneY };
  const b = { x: targetX + tx * arm + laneX, y: targetY + ty * arm + laneY };
  const edgePath = `M ${sourceX} ${sourceY} C ${a.x} ${a.y}, ${b.x} ${b.y}, ${targetX} ${targetY}`;
  const labelX = (sourceX + 3 * (a.x + b.x) + targetX) / 8;
  const labelY = (sourceY + 3 * (a.y + b.y) + targetY) / 8;

  const isBlocked = d.outcome === 'blocked' || d.weight === 1;
  const strokeColor = isBlocked ? 'var(--ok-strong)' : d.active ? 'var(--crit-strong)' : 'var(--crit)';
  const packetColor = isBlocked ? 'var(--ok)' : 'var(--warn-strong)';

  return (
    <>
      <BaseEdge
        id={id}
        path={edgePath}
        markerEnd={markerEnd}
        style={d.outcome ? {
          stroke: strokeColor,
          strokeWidth: d.active ? 3.4 : 2.3,
          strokeDasharray: isBlocked ? '6 4' : d.active ? '8 4' : undefined,
          filter: d.active ? `drop-shadow(0 0 6px ${strokeColor})` : undefined,
        } : style}
      />
      {d.active && (
        <>
          <circle r={5.5} fill={packetColor} style={{ filter: `drop-shadow(0 0 6px ${packetColor})` }}>
            <animateMotion dur={isBlocked ? '1.1s' : '0.85s'} repeatCount="indefinite" path={edgePath} />
          </circle>
          <circle r={3} fill="var(--bg-node)" stroke={packetColor} strokeWidth={1.2}>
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
  edgeLabelsById?: Record<string, string>;
  selectedNodeId?: string | null;
  animatedFlows?: AnimatedAttackFlowEdgeSpec[];
  showAttackerOrigin?: boolean;
  attackerOriginActive?: boolean;
  attackerOriginLabel?: string;
  highlightEdgeColor?: string;
  legend: { tone: SimNodeOverlay['tone']; label: string }[];
  nodeClickHint?: string;
  toolbarSlot?: ReactNode;
  onNodeClick?: (componentId: string) => void;
}

function SimulationGraphInner({
  model,
  types,
  overlays,
  highlightEdgeIds,
  blockedEdgeIds,
  edgeLabelsById,
  selectedNodeId,
  animatedFlows,
  showAttackerOrigin = false,
  attackerOriginActive = false,
  attackerOriginLabel,
  highlightEdgeColor = 'var(--crit-strong)',
  legend,
  nodeClickHint = 'Kliknij węzeł, aby przejść do jego parametrów w Edytorze',
  toolbarSlot,
  onNodeClick,
}: SimulationGraphPreviewProps) {
  const { locale } = useI18n();
  const isEn = locale === 'en';
  const flow = useReactFlow();
  const layersRegistry = useWorkspaceStore((s) => s.view.builtinLayersRegistry);
  const [useSavedLayout, setUseSavedLayout] = useState(false);
  const [focusOnly, setFocusOnly] = useState(false);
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
  const displayComponents = useMemo(() => {
    if (useSavedLayout) return mainComponents;
    return autoLayoutModel({ ...model, components: mainComponents }, types).components.map((node) => ({
      ...node,
      layout: { x: node.layout.x * 1.25, y: node.layout.y * 1.18 },
    }));
  }, [mainComponents, model, types, useSavedLayout]);

  const effectiveOverlays = useMemo(() => {
    const toneRank: Record<SimNodeOverlay['tone'], number> = {
      dim: 0,
      info: 1,
      resilience: 2,
      ok: 3,
      unk: 4,
      warn: 5,
      dos: 6,
      conditional: 7,
      breach: 8,
      crit: 9,
      entry: 10,
    };
    const merged: Record<string, SimNodeOverlay> = { ...overlays };
    for (const root of mainComponents) {
      const desc = getDescendants(root.id, model.components);
      if (desc.length === 0) continue;
      let worst: SimNodeOverlay | undefined = merged[root.id];
      let impactedChildCount = 0;
      for (const ch of desc) {
        const ov = overlays[ch.id];
        if (ov && ov.tone !== 'dim' && getMainGraphRepresentativeId(ch.id, nodesById, typeMap) === root.id) {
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
    const baseNodes: FlowNode[] = displayComponents.map((c) => {
      const t = typeMap.get(`${c.type_key}@${c.type_version}`);
      const data: SimNodeData = {
        name: c.name,
        typeKey: c.type_key,
        typeLabel: t?.label ?? c.type_key,
        category: t?.category ?? 'Custom',
        layerColor: getComponentLayerColor(c.type_key, t?.category, layersRegistry),
        overlay: effectiveOverlays[c.id],
        selected: selectedNodeId === c.id,
      };
      return {
        id: c.id,
        type: 'sim',
        position: c.layout,
        data,
      };
    });

    if (showAttackerOrigin && displayComponents.length > 0) {
      // Place attacker origin cleanly above the topmost entry / component
      const entryNodes = displayComponents.filter((c) => {
        const tone = effectiveOverlays[c.id]?.tone;
        const badge = effectiveOverlays[c.id]?.badge;
        return tone === 'entry' || badge?.startsWith('START') || badge?.startsWith('ENTRY');
      });
      const refNodes = entryNodes.length > 0 ? entryNodes : displayComponents;
      const avgX = Math.round(refNodes.reduce((s, n) => s + n.layout.x, 0) / refNodes.length);
      const minY = Math.min(...displayComponents.map((n) => n.layout.y));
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
  }, [displayComponents, typeMap, effectiveOverlays, selectedNodeId, showAttackerOrigin, attackerOriginActive, attackerOriginLabel, layersRegistry]);

  const flowEdges = useMemo(() => {
    const toRoot = (id: string) => getMainGraphRepresentativeId(id, nodesById, typeMap);
    const positions = new Map(flowNodes.map((node) => [node.id, node.position]));
    const projectedFlows = (animatedFlows ?? [])
      .map((f) => ({ ...f, source: toRoot(f.source), target: toRoot(f.target) }))
      .filter((f) => f.source !== f.target && positions.has(f.source) && positions.has(f.target));

    const animatedPairSet = new Set(projectedFlows.map((f) => `${f.source}::${f.target}`));
    const animatedReverseSet = new Set(projectedFlows.map((f) => `${f.target}::${f.source}`));

    const baseEdges = new Map<string, FlowEdge<PacketEdgeData>>();
    for (const e of model.relationships) {
      const src = toRoot(e.source);
      const tgt = toRoot(e.target);
      if (src === tgt || !positions.has(src) || !positions.has(tgt)) continue;
      const pairKey = `${src}::${tgt}::${e.type_key}`;

      const coveredByAnim =
        animatedPairSet.has(`${src}::${tgt}`) || animatedReverseSet.has(`${src}::${tgt}`);
      if (coveredByAnim) continue;
      const isHit = highlightEdgeIds.has(e.id);
      const isBlocked = !isHit && !!blockedEdgeIds?.has(e.id);
      const weight = isHit ? 2 : isBlocked ? 1 : 0;
      if ((baseEdges.get(pairKey)?.data?.weight ?? -1) >= weight) continue;
      const color = isHit ? highlightEdgeColor : isBlocked ? 'var(--ok-strong)' : 'var(--border-strong)';
      const customLabel = edgeLabelsById?.[e.id];
      baseEdges.set(pairKey, {
        id: e.id,
        source: src,
        target: tgt,
        type: 'attackPacket',
        data: { weight, lane: 0, label: customLabel ?? (weight ? e.type_key : undefined) },
        zIndex: weight,
        animated: isHit,
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: isHit ? highlightEdgeColor : isBlocked ? 'var(--ok-strong)' : 'var(--border-strong)',
        },
        style: {
          stroke: color,
          strokeWidth: isHit ? 2.6 : isBlocked ? 2.1 : 1.1,
          strokeDasharray: isBlocked ? '6 4' : undefined,
          opacity: weight ? 1 : 0.5,
        },
      });
    }

    const animEdges: FlowEdge<PacketEdgeData>[] = projectedFlows.map((f) => ({
      id: `anim-${f.id}`,
      source: f.source,
      target: f.target,
      type: 'attackPacket',
      zIndex: f.active ? 20 : 10,
      markerEnd: {
        type: MarkerType.ArrowClosed,
        color: f.outcome === 'blocked' ? 'var(--ok-strong)' : f.active ? 'var(--crit-strong)' : 'var(--crit)',
      },
      data: {
        outcome: f.outcome,
        active: f.active,
        label: f.label,
        weight: 3,
        lane: 0,
      } satisfies PacketEdgeData,
    }));

    const corridors = new Map<string, FlowEdge<PacketEdgeData>[]>();
    for (const edge of [...baseEdges.values(), ...animEdges]) {
      const key = JSON.stringify([edge.source, edge.target].sort());
      const group = corridors.get(key) ?? [];
      group.push(edge);
      corridors.set(key, group);
    }
    return Array.from(corridors.values()).flatMap((group) => group.map((edge, index) => {
      const source = positions.get(edge.source)!;
      const target = positions.get(edge.target)!;
      const dx = target.x - source.x;
      const dy = target.y - source.y;
      const sourceSide = Math.abs(dx) > Math.abs(dy)
        ? (dx > 0 ? Position.Right : Position.Left)
        : (dy > 0 ? Position.Bottom : Position.Top);
      const opposite = { top: 'bottom', bottom: 'top', left: 'right', right: 'left' };
      const lane = (index - (group.length - 1) / 2) * 28 * (edge.source < edge.target ? 1 : -1);
      return {
        ...edge,
        sourceHandle: `${sourceSide}-s`,
        targetHandle: `${opposite[sourceSide]}-t`,
        data: { ...edge.data!, lane },
      };
    }));
  }, [model.relationships, nodesById, typeMap, flowNodes, highlightEdgeIds, blockedEdgeIds, edgeLabelsById, animatedFlows, highlightEdgeColor]);

  const focusedEdges = flowEdges.filter((edge) => edge.data.weight > 0);
  const focusedIds = new Set(focusedEdges.flatMap((edge) => [edge.source, edge.target]));
  const rebuildViewport = () => setTimeout(() => void flow.fitView({ padding: 0.18 }), 100);

  return (
    <div className="sim-graph-box">
      {toolbarSlot}
      <div className="sim-graph-legend">
        <label
          className="sec-toggle"
          title={
            isEn
              ? 'By default the graph auto-arranges nodes into a clean simulation flow. Enable to use exact component positions saved on the Architecture Editor canvas.'
              : 'Domyślnie graf układa węzły automatycznie w czytelny przepływ symulacji. Zaznacz, aby wyświetlić komponenty w dokładnych pozycjach zapisanych w Edytorze architektury.'
          }
        >
          <input type="checkbox" checked={useSavedLayout} onChange={(event) => {
            setUseSavedLayout(event.target.checked);
            rebuildViewport();
          }} />
          {isEn ? 'Editor positions' : 'Pozycje z Edytora'}
        </label>
        <label
          className="sec-toggle"
          title={
            isEn
              ? 'Hides unaffected background components and shows only nodes and relationships involved in the active simulation flow or its consequences.'
              : 'Ukrywa nienaruszone komponenty tła i wyświetla wyłącznie węzły oraz relacje objęte przebiegiem symulacji lub jej konsekwencjami.'
          }
        >
          <input type="checkbox" checked={focusOnly} onChange={(event) => {
            setFocusOnly(event.target.checked);
            rebuildViewport();
          }} />
          {isEn ? 'Active flow only' : 'Tylko aktywny przebieg'}
        </label>
        <ModelHelpPopover
          title={isEn ? 'Simulation Graph View Controls' : 'Sterowanie widokiem grafu symulacji'}
          summary={
            isEn
              ? 'These switches change only how nodes are arranged and filtered in this preview — they never modify the infrastructure model or simulation results.'
              : 'Te przełączniki zmieniają wyłącznie układ i filtrowanie podglądu grafu — nie modyfikują modelu infrastruktury ani wyników symulacji.'
          }
          modelMechanics={
            isEn
              ? [
                  'Editor positions (off = auto-layout): By default nodes are laid out automatically by propagation flow for readability. Enabling this option restores the exact (x, y) layout saved in the Architecture Editor.',
                  'Active flow only: Hides unaffected grey nodes so you can focus strictly on source nodes, impacted steps, and downstream consequences.',
                ]
              : [
                  'Pozycje z Edytora (wyłączone = autoukład): Domyślnie graf układa komponenty automatycznie warstwami wzdłuż przepływu symulacji dla czytelności. Zaznaczenie przywraca dokładne pozycje (x, y) ułożone ręcznie w Edytorze architektury.',
                  'Tylko aktywny przebieg: Ukrywa nienaruszone węzły tła i zostawia wyłącznie węzły źródłowe, dotknięte kroki oraz komponenty objęte konsekwencjami.',
                ]
          }
        />
        {legend.map((item) => (
          <span key={item.label} className="sim-legend-item">
            <span className={`sim-dot sim-dot-${item.tone}`} />
            {item.label}
          </span>
        ))}
        <span className="muted-text" style={{ marginLeft: 'auto', fontSize: 11 }}>
          {nodeClickHint ||
            (isEn
              ? 'Click a node to inspect its parameters in the Editor'
              : 'Kliknij węzeł, aby przejść do jego parametrów w Edytorze')}
        </span>
      </div>
      <div className="sim-graph-canvas">
        <ReactFlow
          nodes={focusOnly ? flowNodes.filter((node) =>
            focusedIds.has(node.id) || node.id === ATTACKER_NODE_ID ||
            (effectiveOverlays[node.id] && effectiveOverlays[node.id].tone !== 'dim')
          ) : flowNodes}
          edges={focusOnly ? focusedEdges : flowEdges}
          nodeTypes={SIM_NODE_TYPES}
          edgeTypes={SIM_EDGE_TYPES}
          onNodeClick={(_, n) => {
            if (n.id !== ATTACKER_NODE_ID) onNodeClick?.(n.id);
          }}
          nodesDraggable={false}
          nodesConnectable={false}
          elementsSelectable={false}
          fitView
          minZoom={0.08}
          maxZoom={1.8}
        >
          <Background variant={BackgroundVariant.Dots} gap={20} size={1} color="var(--canvas-dot)" />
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
