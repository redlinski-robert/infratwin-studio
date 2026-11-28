import { memo, useMemo, useState } from 'react';
import {
  Background,
  BaseEdge,
  Controls,
  EdgeLabelRenderer,
  getSmoothStepPath,
  Handle,
  MarkerType,
  MiniMap,
  Position,
  ReactFlow,
  ReactFlowProvider,
  type Edge,
  type EdgeProps,
  type Node,
  type NodeProps,
} from '@xyflow/react';
import {
  ArrowRight,
  Copy,
  Download,
  Eye,
  Flame,
  GitBranch,
  Layers,
  Map as MapIcon,
  Route,
  Shield,
  ShieldCheck,
  X,
} from 'lucide-react';
import type {
  ThreatAttackPath,
  ThreatDiagramEdge,
  ThreatDiagramNode,
  ThreatDiagramPayload,
  ThreatDiagramView,
  ThreatFindingItem,
  TrustBoundaryItem,
} from '../types/infratwin';
import { downloadTextFile } from '../utils/format';

interface ThreatDiagramCanvasProps {
  diagram: ThreatDiagramPayload;
  findings: ThreatFindingItem[];
  includeInternal: boolean;
  onToggleIncludeInternal: (v: boolean) => void;
  onSelectFinding: (findingId: string) => void;
  onFocusComponentInEditor?: (componentId: string) => void;
}

type EdgeLabelMode = 'compact' | 'full' | 'focus_only';

interface BoundaryCardData extends Record<string, unknown> {
  boundary: TrustBoundaryItem;
  showThreats: boolean;
  showControls: boolean;
}

interface ThreatNodeCardData extends Record<string, unknown> {
  dnode: ThreatDiagramNode;
  view: ThreatDiagramView;
  riskMode: 'residual' | 'inherent';
  showThreats: boolean;
  showControls: boolean;
  dimmed: boolean;
  highlighted: boolean;
  isSelected: boolean;
  findingLookup: Record<string, ThreatFindingItem>;
  onSelectFinding: (findingId: string) => void;
}

interface SmartEdgeData extends Record<string, unknown> {
  dedge: ThreatDiagramEdge;
  label: string;
  showLabel: boolean;
  stroke: string;
  dimmed: boolean;
  emphasized: boolean;
  offset: number;
  labelShiftX: number;
  labelShiftY: number;
  bypassY?: number | null;
  dashed: boolean;
  animated: boolean;
}

const VIEW_TABS: { key: ThreatDiagramView; label: string; desc: string }[] = [
  { key: 'threat_map', label: 'Threat Map', desc: 'Komponenty C001, granice zaufania TB01 i zagrożenia T001 (STRIDE)' },
  { key: 'risk_heatmap', label: 'Risk Heatmap', desc: 'Mapa ciepła ryzyka (wrodzone vs rezydualne) dla węzłów' },
  { key: 'dfd', label: 'Data Flow Diagram', desc: 'Przepływy danych, klasyfikacja i przekroczenia granic zaufania' },
  { key: 'attack_path', label: 'Attack Path Diagram', desc: 'Ścieżki ataku od punktów wejścia do krytycznych danych' },
  { key: 'controls_map', label: 'Security Controls Map', desc: 'Pokrycie zabezpieczeniami K001 na komponentach i krawędziach' },
];

function heatColor(score: number): { bg: string; border: string; text: string } {
  if (score >= 16) return { bg: 'rgba(239, 68, 68, 0.24)', border: '#ef4444', text: '#fecaca' };
  if (score >= 10) return { bg: 'rgba(249, 115, 22, 0.22)', border: '#f97316', text: '#fed7aa' };
  if (score >= 5) return { bg: 'rgba(234, 179, 8, 0.20)', border: '#eab308', text: '#fef08a' };
  return { bg: 'rgba(34, 197, 94, 0.14)', border: '#22c55e', text: '#bbf7d0' };
}

function boundaryStyle(btype: string): { border: string; bg: string; badge: string } {
  switch (btype) {
    case 'internet_dmz':
      return { border: '#f97316', bg: 'rgba(249, 115, 22, 0.05)', badge: '#fb923c' };
    case 'data_restricted':
      return { border: '#ef4444', bg: 'rgba(239, 68, 68, 0.05)', badge: '#f87171' };
    case 'management':
      return { border: '#a855f7', bg: 'rgba(168, 85, 247, 0.05)', badge: '#c084fc' };
    default:
      return { border: '#38bdf8', bg: 'rgba(56, 189, 248, 0.045)', badge: '#7dd3fc' };
  }
}

function estimateNodeHeight(
  dnode: ThreatDiagramNode,
  view: ThreatDiagramView,
  showThreats: boolean,
  showControls: boolean
): number {
  let h = 68;
  if (view === 'risk_heatmap' || view === 'dfd') h += 28;
  if (showThreats && (view === 'threat_map' || view === 'attack_path' || view === 'risk_heatmap')) {
    const count = Math.min(6, dnode.finding_codes.length + dnode.child_finding_codes.length);
    const rows = Math.max(1, Math.ceil(count / 3));
    h += rows * 25 + 6;
  }
  if (showControls && (view === 'controls_map' || view === 'threat_map' || view === 'dfd') && dnode.controls.length > 0) {
    const ccount = Math.min(4, dnode.controls.length);
    const crows = Math.max(1, Math.ceil(ccount / 2));
    h += crows * 25 + 6;
  }
  return Math.max(114, h + 16);
}

const BoundaryGroupCard = memo(function BoundaryGroupCard({ data }: NodeProps<Node<BoundaryCardData>>) {
  const { boundary, showThreats, showControls } = data;
  const st = boundaryStyle(boundary.boundary_type);
  const fcodes = boundary.finding_codes ?? [];
  const ctrls = boundary.controls ?? [];
  return (
    <div
      className="sec-boundary-box"
      style={{ borderColor: st.border, background: st.bg }}
    >
      <div className="sec-boundary-header">
        <span className="sec-code-pill" style={{ background: st.border, color: '#09111b' }}>
          {boundary.code}
        </span>
        <strong>{boundary.name}</strong>
        <span className="sec-boundary-type">{boundary.boundary_type}</span>
        {showThreats && fcodes.length > 0 && (
          <span className="sec-chip sec-chip-crit">{fcodes.join(', ')}</span>
        )}
        {showControls && ctrls.length > 0 && (
          <span className="sec-chip sec-chip-ok">{ctrls.length} zab.</span>
        )}
      </div>
    </div>
  );
});

const ThreatNodeCard = memo(function ThreatNodeCard({ data }: NodeProps<Node<ThreatNodeCardData>>) {
  const {
    dnode,
    view,
    riskMode,
    showThreats,
    showControls,
    dimmed,
    highlighted,
    isSelected,
    findingLookup,
    onSelectFinding,
  } = data;
  const riskScore = riskMode === 'residual' ? dnode.residual_risk_max : dnode.inherent_risk_max;
  const heat = heatColor(riskScore);

  const borderColor = isSelected
    ? '#38bdf8'
    : view === 'risk_heatmap'
      ? heat.border
      : view === 'controls_map'
        ? dnode.missing_controls_count > 0
          ? '#f87171'
          : dnode.implemented_controls_count > 0
            ? '#34d399'
            : '#64748b'
        : highlighted
          ? '#f43f5e'
          : dnode.is_internal
            ? '#a78bfa'
            : '#38bdf8';

  const bg =
    view === 'risk_heatmap'
      ? heat.bg
      : highlighted
        ? 'rgba(244, 63, 94, 0.16)'
        : dnode.is_internal
          ? 'rgba(30, 27, 56, 0.96)'
          : 'rgba(17, 25, 38, 0.98)';

  const allCodes = [...dnode.finding_codes, ...dnode.child_finding_codes];
  const visibleCodes = allCodes.slice(0, 6);

  return (
    <div
      className={`sec-diagram-node${dimmed ? ' is-dimmed' : ''}${highlighted ? ' is-highlighted' : ''}${isSelected ? ' is-selected-node' : ''}`}
      style={{ borderColor, background: bg }}
    >
      {/* 4-sided directional handles for clean orthogonal / bypass routing */}
      <Handle id="l-in" type="target" position={Position.Left} className="sec-handle" />
      <Handle id="l-out" type="source" position={Position.Left} className="sec-handle" />
      <Handle id="r-in" type="target" position={Position.Right} className="sec-handle" />
      <Handle id="r-out" type="source" position={Position.Right} className="sec-handle" />
      <Handle id="t-in" type="target" position={Position.Top} className="sec-handle" />
      <Handle id="t-out" type="source" position={Position.Top} className="sec-handle" />
      <Handle id="b-in" type="target" position={Position.Bottom} className="sec-handle" />
      <Handle id="b-out" type="source" position={Position.Bottom} className="sec-handle" />

      <div className="sec-node-top">
        <span className={`sec-code-pill${dnode.is_internal ? ' is-internal' : ''}`}>
          {dnode.code}
        </span>
        <span className="sec-node-name" title={dnode.name}>{dnode.name}</span>
        {dnode.exposed_public && <span className="sec-chip sec-chip-warn">PUBLIC</span>}
      </div>

      <div className="sec-node-sub">
        <span>{dnode.type_label}</span>
        {dnode.is_internal && dnode.parent_code && (
          <span className="sec-blueprint-tag">Blueprint {dnode.parent_code}</span>
        )}
      </div>

      {view === 'risk_heatmap' && (
        <div className="sec-heat-bar" style={{ color: heat.text }}>
          <span>{riskMode === 'residual' ? 'Rezydualne' : 'Wrodzone'}:</span>
          <strong>{riskScore.toFixed(1)} / 25</strong>
          <span>(Σ {(riskMode === 'residual' ? dnode.residual_risk_sum : dnode.inherent_risk_sum).toFixed(1)})</span>
        </div>
      )}

      {view === 'dfd' && (
        <div className="sec-dfd-meta">
          <span>Dane: <b>{dnode.data_classification || 'nieokreślone'}</b></span>
          {dnode.boundary_code && <span>Strefa: <b>{dnode.boundary_code}</b></span>}
        </div>
      )}

      {showThreats && (view === 'threat_map' || view === 'attack_path' || view === 'risk_heatmap') && (
        <div className="sec-threat-chips">
          {visibleCodes.length === 0 ? (
            <span className="sec-chip sec-chip-ok">Brak aktywnych T</span>
          ) : (
            visibleCodes.map((code) => {
              const f = findingLookup[code];
              const stClass =
                f?.status === 'confirmed'
                  ? 'sec-chip-crit'
                  : f?.status === 'needs_verification'
                    ? 'sec-chip-warn'
                    : f?.status === 'mitigated'
                      ? 'sec-chip-ok'
                      : f?.status === 'accepted_risk'
                        ? 'sec-chip-muted'
                        : 'sec-chip-info';
              return (
                <button
                  key={code}
                  type="button"
                  className={`sec-chip ${stClass}`}
                  title={f ? `${f.code} [${f.stride_category}] ${f.title} (${f.status_label})` : code}
                  onClick={(e) => {
                    e.stopPropagation();
                    if (f) onSelectFinding(f.id);
                  }}
                >
                  {code}
                  {f ? `·${f.stride_category}` : ''}
                </button>
              );
            })
          )}
          {allCodes.length > visibleCodes.length && (
            <span className="sec-chip sec-chip-muted">+{allCodes.length - visibleCodes.length}</span>
          )}
        </div>
      )}

      {showControls && (view === 'controls_map' || view === 'threat_map' || view === 'dfd') && dnode.controls.length > 0 && (
        <div className="sec-control-chips">
          {dnode.controls.slice(0, 4).map((c) => (
            <span
              key={c.id}
              className={`sec-chip ${
                c.status === 'implemented'
                  ? 'sec-chip-ok'
                  : c.status === 'missing'
                    ? 'sec-chip-crit'
                    : 'sec-chip-warn'
              }`}
              title={`${c.code}: ${c.control_title} (${c.status})`}
            >
              {c.code}·{c.status === 'implemented' ? 'OK' : c.status === 'missing' ? 'BRAK' : c.status.toUpperCase()}
            </span>
          ))}
          {dnode.controls.length > 4 && (
            <span className="sec-chip sec-chip-muted">+{dnode.controls.length - 4}</span>
          )}
        </div>
      )}
    </div>
  );
});

/** Custom orthogonal / bypass-corridor edge with anti-collision staggered pill labels. */
const SmartThreatEdge = memo(function SmartThreatEdge({
  id,
  sourceX,
  sourceY,
  targetX,
  targetY,
  sourcePosition,
  targetPosition,
  markerEnd,
  data,
}: EdgeProps<Edge<SmartEdgeData>>) {
  const ed = data;
  if (!ed) return null;

  let edgePath = '';
  let labelX = (sourceX + targetX) / 2;
  let labelY = (sourceY + targetY) / 2;

  if (typeof ed.bypassY === 'number') {
    // Clean overhead / underpass corridor for edges jumping over intermediate trust boundaries
    const r = 14;
    const by = ed.bypassY;
    const dirX = targetX >= sourceX ? 1 : -1;
    const goUp = by < sourceY;
    const vDir1 = goUp ? -1 : 1;
    const vDir2 = targetY > by ? 1 : -1;
    const safeR1 = Math.min(r, Math.abs(by - sourceY) / 2, Math.abs(targetX - sourceX) / 3);
    const safeR2 = Math.min(r, Math.abs(targetY - by) / 2, Math.abs(targetX - sourceX) / 3);
    edgePath = [
      `M ${sourceX} ${sourceY}`,
      `L ${sourceX} ${by - vDir1 * safeR1}`,
      `Q ${sourceX} ${by} ${sourceX + dirX * safeR1} ${by}`,
      `L ${targetX - dirX * safeR2} ${by}`,
      `Q ${targetX} ${by} ${targetX} ${by + vDir2 * safeR2}`,
      `L ${targetX} ${targetY}`,
    ].join(' ');
    labelX = (sourceX + targetX) / 2 + ed.labelShiftX;
    labelY = by + ed.labelShiftY;
  } else {
    const [path, lx, ly] = getSmoothStepPath({
      sourceX,
      sourceY,
      sourcePosition,
      targetX,
      targetY,
      targetPosition,
      borderRadius: 12,
      offset: ed.offset,
    });
    edgePath = path;
    labelX = lx + ed.labelShiftX;
    labelY = ly + ed.labelShiftY;
  }

  return (
    <>
      <BaseEdge
        id={id}
        path={edgePath}
        markerEnd={markerEnd}
        interactionWidth={18}
        style={{
          stroke: ed.stroke,
          strokeWidth: ed.emphasized ? 3.2 : 1.9,
          strokeDasharray: ed.dashed ? '6 4' : undefined,
          opacity: ed.dimmed ? 0.14 : 0.94,
          transition: 'opacity 0.16s, stroke-width 0.16s',
        }}
      />
      {ed.showLabel && ed.label && (
        <EdgeLabelRenderer>
          <div
            className={`sec-edge-pill${ed.emphasized ? ' is-emphasized' : ''}${ed.dimmed ? ' is-dimmed' : ''}`}
            style={{
              transform: `translate(-50%, -50%) translate(${labelX}px, ${labelY}px)`,
              borderColor: ed.emphasized ? '#f8fafc' : ed.stroke,
              zIndex: ed.emphasized ? 1000 : 10,
            }}
          >
            {ed.label}
          </div>
        </EdgeLabelRenderer>
      )}
    </>
  );
});

const nodeTypes = {
  threatBoundary: BoundaryGroupCard,
  threatNode: ThreatNodeCard,
};

const edgeTypes = {
  smartThreat: SmartThreatEdge,
};

function buildStandaloneSvg(
  diagram: ThreatDiagramPayload,
  view: ThreatDiagramView,
  riskMode: 'residual' | 'inherent',
  positions: Map<string, { x: number; y: number; h: number }>,
  boundaryRects: { b: TrustBoundaryItem; x: number; y: number; w: number; h: number }[]
): string {
  const esc = (s: string) =>
    String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  const maxX = Math.max(1060, ...boundaryRects.map((r) => r.x + r.w + 50), ...Array.from(positions.values()).map((p) => p.x + 300));
  const maxY = Math.max(600, ...boundaryRects.map((r) => r.y + r.h + 80), ...Array.from(positions.values()).map((p) => p.y + p.h + 80));
  const parts: string[] = [
    `<svg xmlns="http://www.w3.org/2000/svg" width="${maxX}" height="${maxY}" viewBox="0 0 ${maxX} ${maxY}" style="background:#0b1017;font-family:Inter,system-ui,sans-serif">`,
    `<text x="20" y="28" fill="#e2eaf4" font-size="15" font-weight="700">InfraTwin Security Diagram (${esc(view)}) – rew. ${diagram.model_revision} | katalog ${esc(diagram.catalog_version)}</text>`,
  ];
  for (const r of boundaryRects) {
    const st = boundaryStyle(r.b.boundary_type);
    parts.push(
      `<rect x="${r.x}" y="${r.y}" width="${r.w}" height="${r.h}" rx="10" fill="${st.bg}" stroke="${st.border}" stroke-width="2" stroke-dasharray="6 4" />`,
      `<text x="${r.x + 12}" y="${r.y + 22}" fill="${st.badge}" font-size="12" font-weight="700">${esc(r.b.code)}: ${esc(r.b.name)}</text>`
    );
  }
  for (const e of diagram.edges) {
    const p1 = positions.get(e.source);
    const p2 = positions.get(e.target);
    if (!p1 || !p2) continue;
    const x1 = p1.x + 274;
    const y1 = p1.y + p1.h / 2;
    const x2 = p2.x;
    const y2 = p2.y + p2.h / 2;
    const color = e.tls_state === 'plaintext' ? '#ef4444' : e.crosses_boundary ? '#fbbf24' : '#64748b';
    parts.push(
      `<path d="M ${x1} ${y1} L ${(x1 + x2) / 2} ${y1} L ${(x1 + x2) / 2} ${y2} L ${x2} ${y2}" fill="none" stroke="${color}" stroke-width="2" />`,
      `<text x="${(x1 + x2) / 2}" y="${(y1 + y2) / 2 - 5}" fill="#cbd5e1" font-size="10" text-anchor="middle">${esc(e.type_key)}${e.finding_codes.length ? ' [' + esc(e.finding_codes.slice(0, 2).join(',')) + ']' : ''}</text>`
    );
  }
  for (const n of diagram.nodes) {
    const p = positions.get(n.id);
    if (!p) continue;
    const score = riskMode === 'residual' ? n.residual_risk_max : n.inherent_risk_max;
    const h = heatColor(score);
    const stroke = view === 'risk_heatmap' ? h.border : n.is_internal ? '#a78bfa' : '#38bdf8';
    parts.push(
      `<rect x="${p.x}" y="${p.y}" width="274" height="${p.h}" rx="8" fill="#131c2b" stroke="${stroke}" stroke-width="2" />`,
      `<text x="${p.x + 10}" y="${p.y + 22}" fill="#38bdf8" font-size="11" font-weight="700">${esc(n.code)} ${esc(n.name.slice(0, 26))}</text>`,
      `<text x="${p.x + 10}" y="${p.y + 40}" fill="#94a3b8" font-size="10">${esc(n.type_label)}</text>`,
      `<text x="${p.x + 10}" y="${p.y + 62}" fill="#fca5a5" font-size="10">Zagrożenia: ${esc(n.finding_codes.slice(0, 5).join(', ') || 'brak')}</text>`,
      `<text x="${p.x + 10}" y="${p.y + 82}" fill="#86efac" font-size="10">Ryzyko: ${score.toFixed(1)} | Zab.: ${n.implemented_controls_count}</text>`
    );
  }
  parts.push('</svg>');
  return parts.join('\n');
}

function ThreatDiagramInner({
  diagram,
  findings,
  includeInternal,
  onToggleIncludeInternal,
  onSelectFinding,
  onFocusComponentInEditor,
}: ThreatDiagramCanvasProps) {
  const [view, setView] = useState<ThreatDiagramView>('threat_map');
  const [riskMode, setRiskMode] = useState<'residual' | 'inherent'>('residual');
  const [showBoundaries, setShowBoundaries] = useState(true);
  const [showThreats, setShowThreats] = useState(true);
  const [showDataFlows, setShowDataFlows] = useState(true);
  const [showControls, setShowControls] = useState(true);
  const [showMiniMap, setShowMiniMap] = useState(false);
  const [edgeLabelMode, setEdgeLabelMode] = useState<EdgeLabelMode>('compact');
  const [selectedPathId, setSelectedPathId] = useState<string>('');
  const [selectedNodeId, setSelectedNodeId] = useState<string>('');
  const [selectedEdgeId, setSelectedEdgeId] = useState<string>('');
  const [hoveredEdgeId, setHoveredEdgeId] = useState<string>('');
  const [copiedNotice, setCopiedNotice] = useState('');

  const findingByCode = useMemo(() => {
    const map: Record<string, ThreatFindingItem> = {};
    for (const f of findings) {
      map[f.code] = f;
    }
    return map;
  }, [findings]);

  const activeAttackPath: ThreatAttackPath | null = useMemo(() => {
    if (view !== 'attack_path' || diagram.attack_paths.length === 0) return null;
    return diagram.attack_paths.find((p) => p.id === selectedPathId) ?? diagram.attack_paths[0];
  }, [view, diagram.attack_paths, selectedPathId]);

  const { flowNodes, flowEdges, nodePositions, boundaryRects } = useMemo(() => {
    const boundaryOrder = ['internet_dmz', 'app_internal', 'data_restricted', 'management', 'blueprint_isolation', 'custom'];
    const sortedBoundaries = [...diagram.boundaries].sort((a, b) => {
      const ia = boundaryOrder.indexOf(a.boundary_type);
      const ib = boundaryOrder.indexOf(b.boundary_type);
      return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib) || a.code.localeCompare(b.code);
    });

    const nodeById = new Map(diagram.nodes.map((n) => [n.id, n]));
    const assigned = new Set<string>();
    const positions = new Map<string, { x: number; y: number; h: number }>();
    const gridPos = new Map<string, { col: number; row: number }>();
    const bRects: { b: TrustBoundaryItem; x: number; y: number; w: number; h: number; col: number }[] = [];

    const nodeWidth = 274;
    const padX = 28;
    const colWidth = nodeWidth + padX * 2;
    const colGap = 165; // Generous gutter between trust boundaries so edge labels never collide!
    const topStart = 96; // Clear overhead corridor for cross-zone bypass flows
    const padTop = 58;
    const rowGap = 36;
    let cursorX = 36;
    let colIdx = 0;

    for (const b of sortedBoundaries) {
      const members = b.member_component_ids.filter((cid) => nodeById.has(cid));
      if (members.length === 0) continue;
      members.sort((a, bb) => {
        const na = nodeById.get(a)!;
        const nb = nodeById.get(bb)!;
        return na.code.localeCompare(nb.code);
      });
      let curY = topStart + padTop;
      members.forEach((cid, rowIdx) => {
        assigned.add(cid);
        const h = estimateNodeHeight(nodeById.get(cid)!, view, showThreats, showControls);
        positions.set(cid, { x: cursorX + padX, y: curY, h });
        gridPos.set(cid, { col: colIdx, row: rowIdx });
        curY += h + rowGap;
      });
      const bH = Math.max(220, curY - topStart + 10);
      bRects.push({ b, x: cursorX, y: topStart, w: colWidth, h: bH, col: colIdx });
      cursorX += colWidth + colGap;
      colIdx += 1;
    }

    const unassigned = diagram.nodes.filter((n) => !assigned.has(n.id));
    if (unassigned.length > 0) {
      let curY = topStart + padTop;
      unassigned.forEach((n, rowIdx) => {
        const h = estimateNodeHeight(n, view, showThreats, showControls);
        positions.set(n.id, { x: cursorX + padX, y: curY, h });
        gridPos.set(n.id, { col: colIdx, row: rowIdx });
        curY += h + rowGap;
      });
    }

    const maxBoxBottom = Math.max(520, ...bRects.map((r) => r.y + r.h));

    const pathNodeSet = new Set(activeAttackPath?.node_ids ?? []);
    const pathEdgeSet = new Set(activeAttackPath?.edge_ids ?? []);

    // Nodes connected to selected node or selected edge
    const connectedNodeIds = new Set<string>();
    const connectedEdgeIds = new Set<string>();
    if (selectedNodeId) {
      connectedNodeIds.add(selectedNodeId);
      for (const e of diagram.edges) {
        if (e.source === selectedNodeId || e.target === selectedNodeId) {
          connectedEdgeIds.add(e.id);
          connectedNodeIds.add(e.source);
          connectedNodeIds.add(e.target);
        }
      }
    } else if (selectedEdgeId) {
      const selE = diagram.edges.find((e) => e.id === selectedEdgeId);
      if (selE) {
        connectedEdgeIds.add(selE.id);
        connectedNodeIds.add(selE.source);
        connectedNodeIds.add(selE.target);
      }
    }
    const hasFocusFilter = Boolean(selectedNodeId || selectedEdgeId);

    const nodesOut: Node[] = [];
    if (showBoundaries) {
      for (const r of bRects) {
        nodesOut.push({
          id: `tb-${r.b.id}`,
          type: 'threatBoundary',
          position: { x: r.x, y: r.y },
          style: { width: r.w, height: r.h, zIndex: 0 },
          draggable: false,
          selectable: false,
          data: {
            boundary: r.b,
            showThreats,
            showControls,
          } satisfies BoundaryCardData,
        });
      }
    }

    for (const dnode of diagram.nodes) {
      const pos = positions.get(dnode.id) ?? { x: 40, y: 120, h: 120 };
      const inPath = pathNodeSet.has(dnode.id);
      const dimmedByFocus = hasFocusFilter && !connectedNodeIds.has(dnode.id);
      const dimmedByPath = view === 'attack_path' && !!activeAttackPath && !inPath;
      nodesOut.push({
        id: dnode.id,
        type: 'threatNode',
        position: { x: pos.x, y: pos.y },
        style: { width: nodeWidth, zIndex: 2 },
        data: {
          dnode,
          view,
          riskMode,
          showThreats,
          showControls,
          dimmed: dimmedByPath || dimmedByFocus,
          highlighted: view === 'attack_path' && inPath,
          isSelected: selectedNodeId === dnode.id,
          findingLookup: findingByCode,
          onSelectFinding,
        } satisfies ThreatNodeCardData,
      });
    }

    const edgesOut: Edge[] = [];
    if (showDataFlows) {
      // Group edges by routing corridor so we can stagger offsets & label positions cleanly!
      const corridorCounts = new Map<string, number>();
      const corridorIndex = new Map<string, number>();
      let topBypassIdx = 0;
      let bottomBypassIdx = 0;

      const edgeMeta = diagram.edges.map((e) => {
        const gs = gridPos.get(e.source) ?? { col: 0, row: 0 };
        const gt = gridPos.get(e.target) ?? { col: 1, row: 0 };
        const colDiff = gt.col - gs.col;
        let corridorKey = '';
        if (colDiff === 0) {
          corridorKey = `same-${gs.col}-${Math.abs(gt.row - gs.row) === 1 ? 'adj' : 'skip'}`;
        } else if (Math.abs(colDiff) >= 2) {
          corridorKey = gs.row === 0 && gt.row === 0 ? 'bypass-top' : 'bypass-bottom';
        } else {
          corridorKey = `gap-${Math.min(gs.col, gt.col)}-${Math.max(gs.col, gt.col)}`;
        }
        const idx = corridorCounts.get(corridorKey) ?? 0;
        corridorCounts.set(corridorKey, idx + 1);
        corridorIndex.set(e.id, idx);
        return { e, gs, gt, colDiff, corridorKey, idx };
      });

      for (const item of edgeMeta) {
        const { e, gs, gt, colDiff, corridorKey, idx } = item;
        const totalInCorridor = corridorCounts.get(corridorKey) ?? 1;
        const isPathEdge = pathEdgeSet.has(e.id);
        const isEmphasized =
          selectedEdgeId === e.id ||
          hoveredEdgeId === e.id ||
          (selectedNodeId !== '' && connectedEdgeIds.has(e.id)) ||
          (view === 'attack_path' && isPathEdge);

        const dimmed =
          (hasFocusFilter && !connectedEdgeIds.has(e.id) && hoveredEdgeId !== e.id) ||
          (view === 'attack_path' && !!activeAttackPath && !isPathEdge);

        // Pick clean directional handles + corridor geometry
        let sourceHandle = 'r-out';
        let targetHandle = 'l-in';
        let bypassY: number | null = null;
        let offset = 26;
        let labelShiftX = 0;
        let labelShiftY = 0;

        if (colDiff === 0) {
          // Same trust boundary column
          if (gt.row === gs.row + 1) {
            sourceHandle = 'b-out';
            targetHandle = 't-in';
            offset = 10;
          } else if (gt.row === gs.row - 1) {
            sourceHandle = 'l-out';
            targetHandle = 'l-in';
            offset = 24 + idx * 14;
            labelShiftX = -16;
          } else {
            // Skip intermediate node in same column -> clean side detour
            sourceHandle = 'l-out';
            targetHandle = 'l-in';
            offset = 32 + idx * 16;
            labelShiftX = -22;
          }
        } else if (Math.abs(colDiff) >= 2) {
          // Jump over middle trust boundary -> dedicated clear overhead or underpass corridor!
          if (corridorKey === 'bypass-top') {
            sourceHandle = 't-out';
            targetHandle = 't-in';
            bypassY = Math.max(16, topStart - 26 - topBypassIdx * 24);
            labelShiftX = (topBypassIdx % 2 === 0 ? -1 : 1) * Math.min(80, topBypassIdx * 32);
            topBypassIdx += 1;
          } else {
            sourceHandle = 'b-out';
            targetHandle = 'b-in';
            bypassY = maxBoxBottom + 28 + bottomBypassIdx * 26;
            labelShiftX = (bottomBypassIdx % 2 === 0 ? -1 : 1) * Math.min(85, bottomBypassIdx * 36);
            bottomBypassIdx += 1;
          }
        } else {
          // Adjacent columns
          if (colDiff > 0) {
            sourceHandle = 'r-out';
            targetHandle = 'l-in';
          } else {
            sourceHandle = 'l-out';
            targetHandle = 'r-in';
          }
          // Spread parallel edges cleanly across the 165px gutter so neither lines nor labels overlap!
          const spread = totalInCorridor > 1 ? idx - (totalInCorridor - 1) / 2 : 0;
          offset = Math.max(24, 58 + spread * 18);
          labelShiftY = spread * 22;
          labelShiftX = (idx % 2 === 0 ? -1 : 1) * (totalInCorridor > 2 ? 18 : 0);
        }

        let stroke = '#64748b';
        let compactLabel = e.type_key;
        let fullLabel = e.type_key;

        if (view === 'dfd') {
          stroke = e.tls_state === 'plaintext' ? '#ef4444' : e.tls_state === 'encrypted' ? '#34d399' : '#fbbf24';
          const tlsTag = e.tls_state === 'encrypted' ? 'TLS' : e.tls_state === 'plaintext' ? 'NO-TLS!' : 'TLS?';
          compactLabel = `${tlsTag}${e.data_classification !== 'unclassified' ? ` · ${e.data_classification}` : ''}`;
          fullLabel = `${e.type_key} · ${tlsTag} · ${e.data_classification}${e.crosses_boundary ? ` [${e.source_boundary_code}→${e.target_boundary_code}]` : ''}`;
        } else if (view === 'attack_path') {
          stroke = isPathEdge ? '#f43f5e' : '#334155';
          compactLabel = isPathEdge ? `⚡ ${e.type_key}` : '';
          fullLabel = isPathEdge ? `⚡ ${e.type_key}` : e.type_key;
        } else if (view === 'controls_map') {
          stroke = e.controls.some((c) => c.status === 'implemented') ? '#34d399' : '#fbbf24';
          compactLabel = e.controls.length > 0 ? e.controls.map((c) => c.code).join(', ') : e.type_key;
          fullLabel = e.controls.length > 0 ? `${e.type_key} (${e.controls.map((c) => c.code).join(', ')})` : e.type_key;
        } else {
          if (e.active_finding_count > 0) stroke = '#f97316';
          else if (e.crosses_boundary) stroke = '#38bdf8';
          const fTag = showThreats && e.finding_codes.length > 0 ? ` [${e.finding_codes.slice(0, 2).join(',')}]` : '';
          compactLabel = `${e.type_key}${fTag}`;
          fullLabel = `${e.type_key}${fTag}${e.crosses_boundary ? ` (${e.source_boundary_code}→${e.target_boundary_code})` : ''}`;
        }

        const showLabel =
          edgeLabelMode === 'focus_only'
            ? isEmphasized
            : edgeLabelMode === 'full'
              ? !dimmed
              : !dimmed;

        edgesOut.push({
          id: e.id,
          type: 'smartThreat',
          source: e.source,
          target: e.target,
          sourceHandle,
          targetHandle,
          zIndex: isEmphasized ? 1000 : 1,
          markerEnd: { type: MarkerType.ArrowClosed, color: stroke, width: 16, height: 16 },
          data: {
            dedge: e,
            label: edgeLabelMode === 'full' || isEmphasized ? fullLabel : compactLabel,
            showLabel,
            stroke,
            dimmed,
            emphasized: isEmphasized,
            offset,
            labelShiftX,
            labelShiftY,
            bypassY,
            dashed: e.cross_blueprint || e.tls_state === 'plaintext',
            animated: view === 'attack_path' ? isPathEdge : e.crosses_boundary && view === 'dfd',
          } satisfies SmartEdgeData,
        });
      }
    }

    return { flowNodes: nodesOut, flowEdges: edgesOut, nodePositions: positions, boundaryRects: bRects };
  }, [
    diagram,
    view,
    riskMode,
    showBoundaries,
    showThreats,
    showDataFlows,
    showControls,
    edgeLabelMode,
    activeAttackPath,
    selectedNodeId,
    selectedEdgeId,
    hoveredEdgeId,
    findingByCode,
    onSelectFinding,
  ]);

  const selectedNode = useMemo(
    () => diagram.nodes.find((n) => n.id === selectedNodeId) ?? null,
    [diagram.nodes, selectedNodeId]
  );

  const selectedEdge = useMemo(
    () => diagram.edges.find((e) => e.id === selectedEdgeId) ?? null,
    [diagram.edges, selectedEdgeId]
  );

  const nodeByIdMap = useMemo(
    () => new Map(diagram.nodes.map((n) => [n.id, n])),
    [diagram.nodes]
  );

  const topRiskNodes = useMemo(
    () =>
      [...diagram.nodes]
        .sort((a, b) =>
          riskMode === 'residual'
            ? b.residual_risk_sum - a.residual_risk_sum
            : b.inherent_risk_sum - a.inherent_risk_sum
        )
        .slice(0, 6),
    [diagram.nodes, riskMode]
  );

  const handleCopyMermaid = async () => {
    try {
      await navigator.clipboard.writeText(diagram.mermaid);
      setCopiedNotice('Skopiowano diagram Mermaid');
      setTimeout(() => setCopiedNotice(''), 2000);
    } catch {
      downloadTextFile(`threat-diagram-rev${diagram.model_revision}.mmd`, diagram.mermaid, 'text/plain');
    }
  };

  const handleExportSvg = () => {
    const svg = buildStandaloneSvg(diagram, view, riskMode, nodePositions, boundaryRects);
    downloadTextFile(`infratwin-${view}-rev${diagram.model_revision}.svg`, svg, 'image/svg+xml');
  };

  return (
    <div className="sec-diagram-shell">
      <div className="sec-diagram-toolbar">
        <div className="sec-view-pills">
          {VIEW_TABS.map((vt) => (
            <button
              key={vt.key}
              type="button"
              className={`sec-pill-btn${view === vt.key ? ' active' : ''}`}
              onClick={() => setView(vt.key)}
              title={vt.desc}
            >
              {vt.key === 'threat_map' && <MapIcon size={13} />}
              {vt.key === 'risk_heatmap' && <Flame size={13} />}
              {vt.key === 'dfd' && <GitBranch size={13} />}
              {vt.key === 'attack_path' && <Route size={13} />}
              {vt.key === 'controls_map' && <ShieldCheck size={13} />}
              {vt.label}
            </button>
          ))}
        </div>

        <div className="sec-diagram-actions">
          <button type="button" className="btn-xs" onClick={() => void handleCopyMermaid()}>
            <Copy size={12} /> {copiedNotice || 'Kopiuj Mermaid'}
          </button>
          <button
            type="button"
            className="btn-xs"
            onClick={() =>
              downloadTextFile(`threat-diagram-rev${diagram.model_revision}.mmd`, diagram.mermaid, 'text/plain')
            }
          >
            <Download size={12} /> .mmd
          </button>
          <button type="button" className="btn-xs" onClick={handleExportSvg}>
            <Download size={12} /> SVG
          </button>
        </div>
      </div>

      <div className="sec-layer-bar">
        <span className="sec-layer-title"><Layers size={12} /> Warstwy:</span>
        <label className="sec-toggle">
          <input type="checkbox" checked={showBoundaries} onChange={(e) => setShowBoundaries(e.target.checked)} />
          Granice (TB)
        </label>
        <label className="sec-toggle">
          <input type="checkbox" checked={showThreats} onChange={(e) => setShowThreats(e.target.checked)} />
          Zagrożenia (T)
        </label>
        <label className="sec-toggle">
          <input type="checkbox" checked={showDataFlows} onChange={(e) => setShowDataFlows(e.target.checked)} />
          Przepływy
        </label>
        <label className="sec-toggle">
          <input type="checkbox" checked={showControls} onChange={(e) => setShowControls(e.target.checked)} />
          Zabezpieczenia (K)
        </label>
        <label className="sec-toggle">
          <input
            type="checkbox"
            checked={includeInternal}
            onChange={(e) => onToggleIncludeInternal(e.target.checked)}
          />
          Blueprinty (C001.1)
        </label>
        <label className="sec-toggle">
          <input type="checkbox" checked={showMiniMap} onChange={(e) => setShowMiniMap(e.target.checked)} />
          MiniMapa
        </label>

        <div className="sec-risk-switch">
          <span>Etykiety:</span>
          <button
            type="button"
            className={`btn-xs${edgeLabelMode === 'compact' ? ' btn-active' : ''}`}
            onClick={() => setEdgeLabelMode('compact')}
            title="Zwięzłe etykiety na wszystkich połączeniach"
          >
            Kompaktowe
          </button>
          <button
            type="button"
            className={`btn-xs${edgeLabelMode === 'focus_only' ? ' btn-active' : ''}`}
            onClick={() => setEdgeLabelMode('focus_only')}
            title="Pokazuj etykiety tylko po najechaniu lub zaznaczeniu komponentu/krawędzi"
          >
            <Eye size={11} /> Tylko fokus
          </button>
          <button
            type="button"
            className={`btn-xs${edgeLabelMode === 'full' ? ' btn-active' : ''}`}
            onClick={() => setEdgeLabelMode('full')}
            title="Pełne etykiety ze strefami i klasyfikacją"
          >
            Pełne
          </button>

          <span style={{ marginLeft: 6 }}>Ryzyko:</span>
          <button
            type="button"
            className={`btn-xs${riskMode === 'residual' ? ' btn-active' : ''}`}
            onClick={() => setRiskMode('residual')}
          >
            Rezydualne
          </button>
          <button
            type="button"
            className={`btn-xs${riskMode === 'inherent' ? ' btn-active' : ''}`}
            onClick={() => setRiskMode('inherent')}
          >
            Wrodzone
          </button>
        </div>
      </div>

      <div className="sec-diagram-body">
        <div className="sec-diagram-canvas">
          {(selectedNode || selectedEdge) && (
            <div className="sec-focus-pill">
              <span>
                Izolacja przepływów:{' '}
                <b>
                  {selectedNode
                    ? `${selectedNode.code} ${selectedNode.name}`
                    : selectedEdge
                      ? `${selectedEdge.source_code} → ${selectedEdge.target_code} (${selectedEdge.type_key})`
                      : ''}
                </b>
              </span>
              <button
                type="button"
                className="btn-xs"
                onClick={() => {
                  setSelectedNodeId('');
                  setSelectedEdgeId('');
                }}
              >
                <X size={11} /> Pokaż wszystkie
              </button>
            </div>
          )}

          <ReactFlow
            nodes={flowNodes}
            edges={flowEdges}
            nodeTypes={nodeTypes}
            edgeTypes={edgeTypes}
            fitView
            fitViewOptions={{ padding: 0.14 }}
            minZoom={0.2}
            maxZoom={1.8}
            onNodeClick={(_e, n) => {
              if (n.type === 'threatNode') {
                setSelectedEdgeId('');
                setSelectedNodeId((prev) => (prev === n.id ? '' : n.id));
              }
            }}
            onEdgeClick={(_e, ed) => {
              setSelectedNodeId('');
              setSelectedEdgeId((prev) => (prev === ed.id ? '' : ed.id));
            }}
            onEdgeMouseEnter={(_e, ed) => setHoveredEdgeId(ed.id)}
            onEdgeMouseLeave={() => setHoveredEdgeId('')}
            onPaneClick={() => {
              setSelectedNodeId('');
              setSelectedEdgeId('');
            }}
            proOptions={{ hideAttribution: true }}
          >
            <Background color="#1e293b" gap={20} />
            <Controls />
            {showMiniMap && (
              <MiniMap
                nodeColor={(n) => (n.type === 'threatBoundary' ? 'rgba(56,189,248,0.18)' : '#38bdf8')}
                maskColor="rgba(11, 16, 23, 0.75)"
              />
            )}
          </ReactFlow>
        </div>

        <aside className="sec-diagram-side">
          {view === 'attack_path' && (
            <div className="sec-side-block">
              <h4>Ścieżki ataku ({diagram.attack_paths.length})</h4>
              {diagram.attack_paths.length === 0 ? (
                <p className="sec-muted">Brak wyznaczonych ścieżek z publicznych punktów wejścia do krytycznych danych.</p>
              ) : (
                <div className="sec-path-list">
                  {diagram.attack_paths.map((p) => (
                    <button
                      key={p.id}
                      type="button"
                      className={`sec-path-item${activeAttackPath?.id === p.id ? ' active' : ''}`}
                      onClick={() => setSelectedPathId(p.id)}
                    >
                      <div className="sec-path-head">
                        <strong>{p.id}</strong>
                        <span className="sec-chip sec-chip-crit">Ryzyko {p.path_risk_score}</span>
                      </div>
                      <div className="sec-path-chain">{p.node_codes.join(' → ')}</div>
                      <small>{p.target_name} ({p.hop_count} przeskoków)</small>
                    </button>
                  ))}
                </div>
              )}
            </div>
          )}

          {view === 'risk_heatmap' && (
            <div className="sec-side-block">
              <h4>Ranking ryzyka ({riskMode === 'residual' ? 'rezydualne' : 'wrodzone'})</h4>
              <div className="sec-rank-list">
                {topRiskNodes.map((n) => {
                  const s = riskMode === 'residual' ? n.residual_risk_sum : n.inherent_risk_sum;
                  return (
                    <button
                      key={n.id}
                      type="button"
                      className="sec-rank-row"
                      onClick={() => {
                        setSelectedEdgeId('');
                        setSelectedNodeId(n.id);
                      }}
                    >
                      <span className="sec-code-pill">{n.code}</span>
                      <span className="sec-rank-name">{n.name}</span>
                      <strong>{s.toFixed(1)}</strong>
                    </button>
                  );
                })}
              </div>
            </div>
          )}

          {selectedEdge ? (
            <div className="sec-side-block">
              <h4>
                <ArrowRight size={13} /> Przepływ {selectedEdge.source_code} → {selectedEdge.target_code}
              </h4>
              <div className="sec-node-inspector">
                <div className="sec-kv"><span>Źródło</span><b>{nodeByIdMap.get(selectedEdge.source)?.name || selectedEdge.source_code}</b></div>
                <div className="sec-kv"><span>Cel</span><b>{nodeByIdMap.get(selectedEdge.target)?.name || selectedEdge.target_code}</b></div>
                <div className="sec-kv"><span>Relacja</span><code>{selectedEdge.type_key}</code></div>
                <div className="sec-kv">
                  <span>Szyfrowanie TLS</span>
                  <span className={`sec-chip ${selectedEdge.tls_state === 'encrypted' ? 'sec-chip-ok' : selectedEdge.tls_state === 'plaintext' ? 'sec-chip-crit' : 'sec-chip-warn'}`}>
                    {selectedEdge.tls_state}
                  </span>
                </div>
                <div className="sec-kv">
                  <span>Uwierzytelnianie</span>
                  <span className={`sec-chip ${selectedEdge.auth_state === 'authenticated' ? 'sec-chip-ok' : selectedEdge.auth_state === 'unauthenticated' ? 'sec-chip-crit' : 'sec-chip-warn'}`}>
                    {selectedEdge.auth_state}
                  </span>
                </div>
                <div className="sec-kv"><span>Klasyfikacja danych</span><b>{selectedEdge.data_classification}</b></div>
                {selectedEdge.crosses_boundary && (
                  <div className="sec-kv">
                    <span>Przekroczenie stref</span>
                    <b>{selectedEdge.source_boundary_code} → {selectedEdge.target_boundary_code}</b>
                  </div>
                )}
                {selectedEdge.finding_codes.length > 0 && (
                  <>
                    <h5 style={{ marginTop: 8 }}>Zagrożenia przepływu ({selectedEdge.finding_codes.length})</h5>
                    <div className="sec-threat-chips">
                      {selectedEdge.finding_codes.map((code) => {
                        const f = findingByCode[code];
                        return (
                          <button
                            key={code}
                            type="button"
                            className="sec-chip sec-chip-crit"
                            onClick={() => f && onSelectFinding(f.id)}
                          >
                            {code} {f ? `· ${f.stride_category}` : ''}
                          </button>
                        );
                      })}
                    </div>
                  </>
                )}
              </div>
            </div>
          ) : (
            <div className="sec-side-block">
              <h4>
                <Shield size={13} />{' '}
                {selectedNode ? `${selectedNode.code}: ${selectedNode.name}` : 'Inspektor diagramu'}
              </h4>
              {!selectedNode ? (
                <p className="sec-muted">
                  Kliknij komponent (<code>C001</code>), aby wyizolować jego przepływy, lub kliknij dowolną strzałkę, aby sprawdzić szczegóły relacji, szyfrowania TLS i zagrożeń.
                </p>
              ) : (
                <div className="sec-node-inspector">
                  <div className="sec-kv"><span>Typ</span><b>{selectedNode.type_label}</b></div>
                  <div className="sec-kv"><span>Granica</span><b>{selectedNode.boundary_code || '–'}</b></div>
                  <div className="sec-kv"><span>Poziom</span><b>{selectedNode.is_internal ? `Blueprint (${selectedNode.parent_code})` : 'Komponent główny'}</b></div>
                  <div className="sec-kv"><span>Ryzyko (W → R)</span><b>{selectedNode.inherent_risk_max} → {selectedNode.residual_risk_max}</b></div>
                  {onFocusComponentInEditor && (
                    <button
                      type="button"
                      className="btn-xs btn-primary"
                      style={{ width: '100%', marginTop: 6 }}
                      onClick={() => onFocusComponentInEditor(selectedNode.id)}
                    >
                      Przejdź do komponentu w edytorze
                    </button>
                  )}
                  <h5>Zagrożenia ({selectedNode.finding_codes.length + selectedNode.child_finding_codes.length})</h5>
                  <div className="sec-threat-chips">
                    {[...selectedNode.finding_codes, ...selectedNode.child_finding_codes].map((code) => {
                      const f = findingByCode[code];
                      return (
                        <button
                          key={code}
                          type="button"
                          className="sec-chip sec-chip-crit"
                          onClick={() => f && onSelectFinding(f.id)}
                        >
                          {code} {f ? `· ${f.stride_category}` : ''}
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}
            </div>
          )}
        </aside>
      </div>
    </div>
  );
}

export function ThreatDiagramCanvas(props: ThreatDiagramCanvasProps) {
  return (
    <ReactFlowProvider>
      <ThreatDiagramInner {...props} />
    </ReactFlowProvider>
  );
}
