import { memo, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Background,
  BaseEdge,
  ControlButton,
  Controls,
  EdgeLabelRenderer,
  Handle,
  MarkerType,
  MiniMap,
  ReactFlow,
  ReactFlowProvider,
  useReactFlow,
  useUpdateNodeInternals,
  type Edge,
  type EdgeProps,
  type Node,
  type NodeChange,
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
  Maximize,
  Route,
  Shield,
  ShieldCheck,
  X,
} from 'lucide-react';
import type {
  AttackPathAnalysisResult,
  AttackPathItem,
  ThreatAttackPath,
  ThreatDiagramEdge,
  ThreatDiagramNode,
  ThreatDiagramPayload,
  ThreatDiagramView,
  ThreatFindingItem,
  TrustBoundaryItem,
} from '../types/infratwin';
import {
  AttackPathExplorer,
  computePathHeatmapWeights,
  type AttackPathQueryParams,
} from './AttackPathExplorer';
import { downloadTextFile } from '../utils/format';
import {
  THREAT_BYPASS_GAP,
  layoutThreatRoutes,
  threatEdgeRoute,
  threatPortAnchor,
  type ThreatEdgeGeometry,
  type ThreatPort,
} from '../utils/threatRoutes';

interface ThreatDiagramCanvasProps {
  diagram: ThreatDiagramPayload;
  findings: ThreatFindingItem[];
  includeInternal: boolean;
  onToggleIncludeInternal: (v: boolean) => void;
  onSelectFinding: (findingId: string) => void;
  onFocusComponentInEditor?: (componentId: string) => void;
  onReanalyzeAttackPaths?: (params: AttackPathQueryParams) => Promise<AttackPathAnalysisResult | null>;
}

type EdgeLabelMode = 'compact' | 'full' | 'focus_only';

interface BoundaryCardData extends Record<string, unknown> {
  boundary: TrustBoundaryItem;
  showThreats: boolean;
  showControls: boolean;
}

interface ThreatNodeCardData extends Record<string, unknown> {
  dnode: ThreatDiagramNode;
  ports: ThreatPort[];
  view: ThreatDiagramView;
  riskMode: 'residual' | 'inherent';
  showThreats: boolean;
  showControls: boolean;
  dimmed: boolean;
  highlighted: boolean;
  consequenceHighlighted?: boolean;
  heatmapIntensity?: number;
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
  geometry: ThreatEdgeGeometry;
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
  if (score >= 16) return { bg: 'var(--crit-bg)', border: 'var(--crit)', text: 'var(--crit-text)' };
  if (score >= 10) return { bg: 'var(--orange-bg-soft)', border: 'var(--orange)', text: 'var(--orange-text)' };
  if (score >= 5) return { bg: 'var(--warn-bg)', border: 'var(--warn)', text: 'var(--warn-text)' };
  return { bg: 'var(--ok-bg)', border: 'var(--ok)', text: 'var(--ok-text)' };
}

function boundaryStyle(btype: string): { border: string; bg: string; badge: string } {
  switch (btype) {
    case 'internet_dmz':
      return { border: 'var(--orange)', bg: 'var(--orange-bg-soft)', badge: 'var(--orange-text)' };
    case 'data_restricted':
      return { border: 'var(--crit)', bg: 'var(--crit-bg-soft)', badge: 'var(--crit-text)' };
    case 'management':
      return { border: 'var(--purple)', bg: 'var(--purple-bg-soft)', badge: 'var(--purple-text)' };
    default:
      return { border: 'var(--accent)', bg: 'var(--accent-bg)', badge: 'var(--accent-text)' };
  }
}

function resolveSvgExportPalette(): {
  canvasBg: string;
  titleText: string;
  nodeFill: string;
  nodeTitle: string;
  nodeSub: string;
  nodeThreats: string;
  nodeRisk: string;
  pillFill: string;
  pillText: string;
  resolveStroke: (cssVal: string) => string;
  boundaryHex: (btype: string) => { border: string; bg: string; badge: string };
  heatBorderHex: (score: number) => string;
} {
  const cs =
    typeof window !== 'undefined' &&
    typeof document !== 'undefined' &&
    typeof window.getComputedStyle === 'function'
      ? window.getComputedStyle(document.documentElement)
      : null;

  const readToken = (tokenName: string, fallback: string): string => {
    const raw = cs?.getPropertyValue(tokenName).trim();
    return raw || fallback;
  };

  const resolveVar = (cssVal: string, fallback = 'currentColor'): string => {
    const match = cssVal.match(/^var\(\s*(--[a-z0-9-]+)\s*\)$/i);
    if (!match) return cssVal;
    return readToken(match[1], fallback);
  };

  return {
    canvasBg: readToken('--bg-canvas', 'Canvas'),
    titleText: readToken('--text', 'CanvasText'),
    nodeFill: readToken('--bg-node', 'Canvas'),
    nodeTitle: readToken('--accent-text', 'CanvasText'),
    nodeSub: readToken('--text-muted', 'GrayText'),
    nodeThreats: readToken('--crit-text', 'CanvasText'),
    nodeRisk: readToken('--ok-text', 'CanvasText'),
    pillFill: readToken('--bg-panel', 'Canvas'),
    pillText: readToken('--text-strong', 'CanvasText'),
    resolveStroke: (cssVal: string) => resolveVar(cssVal, readToken('--border-strong', 'GrayText')),
    boundaryHex: (btype: string) => {
      const st = boundaryStyle(btype);
      return {
        border: resolveVar(st.border),
        bg: resolveVar(st.bg),
        badge: resolveVar(st.badge),
      };
    },
    heatBorderHex: (score: number) => resolveVar(heatColor(score).border),
  };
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
        <span className="sec-code-pill" style={{ background: st.border, color: 'var(--text-on-accent)', borderColor: st.border }}>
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

const ThreatNodeCard = memo(function ThreatNodeCard({ id, data }: NodeProps<Node<ThreatNodeCardData>>) {
  const {
    dnode,
    ports,
    view,
    riskMode,
    showThreats,
    showControls,
    dimmed,
    highlighted,
    consequenceHighlighted,
    heatmapIntensity,
    isSelected,
    findingLookup,
    onSelectFinding,
  } = data;
  const updateNodeInternals = useUpdateNodeInternals();
  useEffect(() => {
    updateNodeInternals(id);
  }, [id, ports, updateNodeInternals]);
  const riskScore = riskMode === 'residual' ? dnode.residual_risk_max : dnode.inherent_risk_max;
  const heat = heatColor(riskScore);
  const pathHeat = typeof heatmapIntensity === 'number' && heatmapIntensity > 0 ? heatColor(heatmapIntensity * 25) : null;

  const borderColor = isSelected
    ? 'var(--accent)'
    : view === 'risk_heatmap'
      ? heat.border
      : view === 'controls_map'
        ? dnode.missing_controls_count > 0
          ? 'var(--crit)'
          : dnode.implemented_controls_count > 0
            ? 'var(--ok)'
            : 'var(--border-strong)'
        : highlighted
          ? 'var(--crit-strong)'
          : consequenceHighlighted
            ? 'var(--warn-strong)'
            : pathHeat
              ? pathHeat.border
              : dnode.is_internal
                ? 'var(--purple)'
                : 'var(--accent)';

  const bg =
    view === 'risk_heatmap'
      ? heat.bg
      : highlighted
        ? 'var(--crit-bg)'
        : consequenceHighlighted
          ? 'var(--warn-bg)'
          : pathHeat
            ? pathHeat.bg
            : dnode.is_internal
              ? 'var(--bg-node-provider)'
              : 'var(--bg-node)';

  const allCodes = [...dnode.finding_codes, ...dnode.child_finding_codes];
  const visibleCodes = allCodes.slice(0, 6);

  return (
    <div
      className={`sec-diagram-node${dimmed ? ' is-dimmed' : ''}${highlighted ? ' is-highlighted' : ''}${isSelected ? ' is-selected-node' : ''}`}
      style={{ borderColor, background: bg }}
    >
      {ports.map((port) => (
        <Handle
          key={port.id}
          id={port.id}
          type={port.type}
          position={port.side}
          style={{ top: `${port.fraction * 100}%` }}
          className="sec-handle"
          isConnectable={false}
        />
      ))}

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
  markerEnd,
  data,
}: EdgeProps<Edge<SmartEdgeData>>) {
  const ed = data;
  if (!ed) return null;

  const { path, waypoints, labelX, labelY } = threatEdgeRoute(
    { x: sourceX, y: sourceY }, { x: targetX, y: targetY }, ed.geometry
  );

  return (
    <>
      <BaseEdge
        id={id}
        path={path}
        markerEnd={markerEnd}
        interactionWidth={18}
        style={{
          stroke: ed.stroke,
          strokeWidth: ed.emphasized ? 3.2 : 1.9,
          strokeLinejoin: 'round',
          strokeDasharray: ed.dashed ? '6 4' : undefined,
          opacity: ed.dimmed ? 0.14 : 0.94,
          transition: 'opacity 0.16s, stroke-width 0.16s',
        }}
      />
      {waypoints.map(({ x, y, end }) => (
        <circle
          key={end}
          className="sec-route-waypoint"
          cx={x}
          cy={y}
          r={4.5}
          fill="var(--bg-canvas)"
          stroke={ed.stroke}
          strokeWidth={2}
          opacity={ed.dimmed ? 0.14 : 0.94}
          pointerEvents="none"
        />
      ))}
      {ed.showLabel && ed.label && (
        <EdgeLabelRenderer>
          <div
            className={`sec-edge-pill${ed.emphasized ? ' is-emphasized' : ''}${ed.dimmed ? ' is-dimmed' : ''}`}
            style={{
              transform: `translate(-50%, -50%) translate(${labelX}px, ${labelY}px)`,
              borderColor: ed.emphasized ? 'var(--text-strong)' : ed.stroke,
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

const THREAT_NODE_WIDTH = 274;
const NO_PORTS: ThreatPort[] = [];

type ThreatNodePosition = { x: number; y: number; h: number };

function routeFromPositions(source: ThreatNodePosition, target: ThreatNodePosition, geometry: ThreatEdgeGeometry) {
  return threatEdgeRoute(
    threatPortAnchor({ ...source, width: THREAT_NODE_WIDTH, height: source.h }, geometry.sourcePort),
    threatPortAnchor({ ...target, width: THREAT_NODE_WIDTH, height: target.h }, geometry.targetPort),
    geometry,
  );
}

function buildStandaloneSvg(
  diagram: ThreatDiagramPayload,
  view: ThreatDiagramView,
  riskMode: 'residual' | 'inherent',
  positions: Map<string, ThreatNodePosition>,
  boundaryRects: { b: TrustBoundaryItem; x: number; y: number; w: number; h: number }[],
  edges: Edge<SmartEdgeData>[]
): string {
  const esc = (s: string) =>
    String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  const svgPalette = resolveSvgExportPalette();
  const markers = new Map<string, string>();
  const routes = edges.flatMap((edge) => {
    const source = positions.get(edge.source);
    const target = positions.get(edge.target);
    if (!source || !target || !edge.data) return [];
    const data = edge.data;
    const strokeHex = svgPalette.resolveStroke(data.stroke);
    if (!markers.has(strokeHex)) markers.set(strokeHex, `arrow-${markers.size}`);
    return [{
      ...routeFromPositions(source, target, data.geometry),
      data: { ...data, stroke: strokeHex },
      labelWidth: data.showLabel && data.label ? data.label.length * 6.6 + 16 : 0,
    }];
  });
  const bounds = [
    ...boundaryRects.flatMap((r) => [{ x: r.x, y: r.y }, { x: r.x + r.w, y: r.y + r.h }]),
    ...Array.from(positions.values()).flatMap((p) => [
      { x: p.x, y: p.y }, { x: p.x + THREAT_NODE_WIDTH, y: p.y + p.h },
    ]),
    ...routes.flatMap((r) => [
      ...r.points,
      { x: r.labelX - r.labelWidth / 2, y: r.labelY - 10 },
      { x: r.labelX + r.labelWidth / 2, y: r.labelY + 10 },
    ]),
  ];
  let left = 0;
  let top = 0;
  let right = 1060;
  let bottom = 600;
  for (const { x, y } of bounds) {
    left = Math.min(left, x - 24);
    top = Math.min(top, y - 54);
    right = Math.max(right, x + 24);
    bottom = Math.max(bottom, y + 24);
  }
  const width = right - left;
  const height = bottom - top;
  const parts: string[] = [
    `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="${left} ${top} ${width} ${height}" font-family="Inter,system-ui,sans-serif">`,
    '<defs>',
    ...Array.from(markers, ([color, id]) =>
      `<marker id="${id}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M 0 0 L 10 5 L 0 10 Z" fill="${color}"/></marker>`
    ),
    '</defs>',
    `<rect x="${left}" y="${top}" width="${width}" height="${height}" fill="${svgPalette.canvasBg}"/>`,
    `<text x="${left + 20}" y="${top + 28}" fill="${svgPalette.titleText}" font-size="15" font-weight="700">InfraTwin Security Diagram (${esc(view)}) - rew. ${diagram.model_revision} | katalog ${esc(diagram.catalog_version)}</text>`,
  ];
  for (const r of boundaryRects) {
    const st = svgPalette.boundaryHex(r.b.boundary_type);
    parts.push(
      `<rect x="${r.x}" y="${r.y}" width="${r.w}" height="${r.h}" rx="10" fill="${st.bg}" stroke="${st.border}" stroke-width="2" stroke-dasharray="6 4" />`,
      `<text x="${r.x + 12}" y="${r.y + 22}" fill="${st.badge}" font-size="12" font-weight="700">${esc(r.b.code)}: ${esc(r.b.name)}</text>`
    );
  }
  for (const { path, waypoints, data } of routes) {
    parts.push(`<path d="${path}" fill="none" stroke="${data.stroke}" stroke-linejoin="round" stroke-width="${data.emphasized ? 3.2 : 1.9}" opacity="${data.dimmed ? 0.14 : 0.94}" marker-end="url(#${markers.get(data.stroke)})"${data.dashed ? ' stroke-dasharray="6 4"' : ''}><title>${esc(data.label || data.dedge.type_key)}</title></path>`);
    for (const { x, y } of waypoints) {
      parts.push(`<circle class="sec-route-waypoint" cx="${x}" cy="${y}" r="4.5" fill="${svgPalette.canvasBg}" stroke="${data.stroke}" stroke-width="2" opacity="${data.dimmed ? 0.14 : 0.94}"/>`);
    }
  }
  for (const n of diagram.nodes) {
    const p = positions.get(n.id);
    if (!p) continue;
    const score = riskMode === 'residual' ? n.residual_risk_max : n.inherent_risk_max;
    const stroke =
      view === 'risk_heatmap'
        ? svgPalette.heatBorderHex(score)
        : n.is_internal
          ? svgPalette.resolveStroke('var(--purple)')
          : svgPalette.resolveStroke('var(--accent)');
    parts.push(
      `<rect x="${p.x}" y="${p.y}" width="${THREAT_NODE_WIDTH}" height="${p.h}" rx="8" fill="${svgPalette.nodeFill}" stroke="${stroke}" stroke-width="2" />`,
      `<text x="${p.x + 10}" y="${p.y + 22}" fill="${svgPalette.nodeTitle}" font-size="11" font-weight="700">${esc(n.code)} ${esc(n.name.slice(0, 26))}</text>`,
      `<text x="${p.x + 10}" y="${p.y + 40}" fill="${svgPalette.nodeSub}" font-size="10">${esc(n.type_label)}</text>`,
      `<text x="${p.x + 10}" y="${p.y + 62}" fill="${svgPalette.nodeThreats}" font-size="10">Zagrożenia: ${esc(n.finding_codes.slice(0, 5).join(', ') || 'brak')}</text>`,
      `<text x="${p.x + 10}" y="${p.y + 82}" fill="${svgPalette.nodeRisk}" font-size="10">Ryzyko: ${score.toFixed(1)} | Zab.: ${n.implemented_controls_count}</text>`
    );
  }
  for (const { labelX: x, labelY: y, labelWidth: w, data } of routes) {
    if (w === 0) continue;
    parts.push(
      `<rect x="${x - w / 2}" y="${y - 10}" width="${w}" height="20" rx="7" fill="${svgPalette.pillFill}" stroke="${data.stroke}"/>`,
      `<text x="${x}" y="${y + 4}" fill="${svgPalette.pillText}" font-size="11" text-anchor="middle">${esc(data.label)}</text>`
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
  onReanalyzeAttackPaths,
}: ThreatDiagramCanvasProps) {
  const flow = useReactFlow();
  const [view, setView] = useState<ThreatDiagramView>('threat_map');
  const [riskMode, setRiskMode] = useState<'residual' | 'inherent'>('residual');
  const [showBoundaries, setShowBoundaries] = useState(true);
  const [showThreats, setShowThreats] = useState(true);
  const [showDataFlows, setShowDataFlows] = useState(true);
  const [showControls, setShowControls] = useState(true);
  const [showMiniMap, setShowMiniMap] = useState(true);
  const [edgeLabelMode, setEdgeLabelMode] = useState<EdgeLabelMode>('compact');
  const [selectedPathId, setSelectedPathId] = useState<string>('');
  const [customPathAnalysis, setCustomPathAnalysis] = useState<AttackPathAnalysisResult | null>(null);
  const [pathAnalysisLoading, setPathAnalysisLoading] = useState(false);
  const [pathAnalysisError, setPathAnalysisError] = useState('');
  const [pathHeatmapEnabled, setPathHeatmapEnabled] = useState(false);
  const pathQuerySeqRef = useRef(0);
  const [selectedNodeId, setSelectedNodeId] = useState<string>('');
  const [selectedEdgeId, setSelectedEdgeId] = useState<string>('');
  const [hoveredEdgeId, setHoveredEdgeId] = useState<string>('');
  const [copiedNotice, setCopiedNotice] = useState('');
  const [measuredSizes, setMeasuredSizes] = useState(new Map<string, { width: number; height: number }>());

  useEffect(() => {
    pathQuerySeqRef.current += 1;
    setCustomPathAnalysis(null);
    setPathAnalysisError('');
    setSelectedPathId('');
  }, [diagram.assessment_id, diagram.model_revision]);

  const effectivePathAnalysis = customPathAnalysis ?? diagram.attack_path_analysis ?? null;

  const handleReanalyzePaths = async (params: AttackPathQueryParams) => {
    if (!onReanalyzeAttackPaths) return;
    const seq = ++pathQuerySeqRef.current;
    setPathAnalysisLoading(true);
    setPathAnalysisError('');
    try {
      const res = await onReanalyzeAttackPaths(params);
      if (seq !== pathQuerySeqRef.current) return;
      if (res) {
        setCustomPathAnalysis(res);
      }
    } catch (e) {
      if (seq !== pathQuerySeqRef.current) return;
      setPathAnalysisError(e instanceof Error ? e.message : String(e));
    } finally {
      if (seq === pathQuerySeqRef.current) {
        setPathAnalysisLoading(false);
      }
    }
  };

  const handleNodeMeasurements = useCallback((changes: NodeChange[]) => {
    const dimensions = changes.filter((change) => change.type === 'dimensions');
    if (dimensions.length === 0) return;
    setMeasuredSizes((previous) => {
      const next = new Map(previous);
      let changed = false;
      for (const { id, dimensions: size } of dimensions) {
        if (!size || size.width <= 0 || size.height <= 0) continue;
        const current = next.get(id);
        if (current?.width === size.width && current.height === size.height) continue;
        next.set(id, size);
        changed = true;
      }
      return changed ? next : previous;
    });
  }, []);

  const findingByCode = useMemo(() => {
    const map: Record<string, ThreatFindingItem> = {};
    for (const f of findings) {
      map[f.code] = f;
    }
    return map;
  }, [findings]);

  const activeMultiPath: AttackPathItem | null = useMemo(() => {
    if (view !== 'attack_path' || !effectivePathAnalysis) return null;
    if (selectedPathId && effectivePathAnalysis.paths[selectedPathId]) {
      return effectivePathAnalysis.paths[selectedPathId];
    }
    const firstKey = Object.keys(effectivePathAnalysis.paths)[0];
    return firstKey ? effectivePathAnalysis.paths[firstKey] : null;
  }, [view, effectivePathAnalysis, selectedPathId]);

  const activeAttackPath: ThreatAttackPath | null = useMemo(() => {
    if (view !== 'attack_path') return null;
    if (activeMultiPath) {
      return {
        id: activeMultiPath.id,
        entry_component_id: activeMultiPath.entry_component_id,
        entry_code: activeMultiPath.node_codes[0] ?? activeMultiPath.entry_component_id,
        target_component_id: activeMultiPath.target_component_id,
        target_code: activeMultiPath.node_codes[activeMultiPath.node_codes.length - 1] ?? activeMultiPath.target_component_id,
        target_name: activeMultiPath.node_names[activeMultiPath.node_names.length - 1] ?? activeMultiPath.target_component_id,
        node_ids: activeMultiPath.node_ids,
        node_codes: activeMultiPath.node_codes,
        edge_ids: activeMultiPath.edge_ids,
        hop_count: activeMultiPath.hop_count,
        finding_codes: activeMultiPath.finding_references,
        path_risk_score: activeMultiPath.metrics.residual_risk?.value ?? 0,
        validation_status: activeMultiPath.validation_status,
      };
    }
    if (diagram.attack_paths.length === 0) return null;
    return diagram.attack_paths.find((p) => p.id === selectedPathId) ?? diagram.attack_paths[0];
  }, [view, activeMultiPath, diagram.attack_paths, selectedPathId]);

  const pathHeatmapWeights = useMemo(
    () => (view === 'attack_path' && pathHeatmapEnabled ? computePathHeatmapWeights(effectivePathAnalysis) : new Map<string, number>()),
    [view, pathHeatmapEnabled, effectivePathAnalysis]
  );

  const layout = useMemo(() => {
    const boundaryOrder = ['internet_dmz', 'app_internal', 'data_restricted', 'management', 'blueprint_isolation', 'custom'];
    const sortedBoundaries = [...diagram.boundaries].sort((a, b) => {
      const ia = boundaryOrder.indexOf(a.boundary_type);
      const ib = boundaryOrder.indexOf(b.boundary_type);
      return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib) || a.code.localeCompare(b.code);
    });

    const groups = new Map(sortedBoundaries.map((boundary) => [boundary.id, [] as ThreatDiagramNode[]]));
    const unassigned: ThreatDiagramNode[] = [];
    for (const node of diagram.nodes) {
      (groups.get(node.boundary_id ?? '') ?? unassigned).push(node);
    }
    const columns: { boundary: TrustBoundaryItem | null; nodes: ThreatDiagramNode[] }[] = sortedBoundaries.flatMap((boundary) => {
      const nodes = groups.get(boundary.id) ?? [];
      return nodes.length > 0 ? [{ boundary, nodes }] : [];
    });
    if (unassigned.length > 0) columns.push({ boundary: null, nodes: unassigned });

    const positions = new Map<string, ThreatNodePosition>();
    const gridPos = new Map<string, { col: number; row: number }>();
    const heights = new Map<string, number>();
    const rowHeights: number[] = [];
    columns.forEach(({ nodes }, col) => {
      nodes.sort((a, b) => a.code.localeCompare(b.code)).forEach((node, row) => {
        const height = measuredSizes.get(node.id)?.height ?? estimateNodeHeight(node, view, showThreats, showControls);
        gridPos.set(node.id, { col, row });
        heights.set(node.id, height);
        rowHeights[row] = Math.max(rowHeights[row] ?? 0, height);
      });
    });

    const { routes, portsByNode, columnGap } = layoutThreatRoutes(diagram.edges, gridPos);
    const topStart = 96;
    const padX = 28;
    const colWidth = THREAT_NODE_WIDTH + padX * 2;
    let nextRowY = topStart + 58;
    const rowY = rowHeights.map((height) => {
      const y = nextRowY;
      nextRowY += height + 36;
      return y;
    });

    const bRects = columns.flatMap(({ boundary, nodes }, col) => {
      const x = 36 + col * (colWidth + columnGap);
      nodes.forEach((node, row) => {
        const h = heights.get(node.id)!;
        positions.set(node.id, { x: x + padX, y: rowY[row] + (rowHeights[row] - h) / 2, h });
      });
      const lastRow = nodes.length - 1;
      const h = Math.max(220, rowY[lastRow] + rowHeights[lastRow] - topStart + 40);
      return boundary ? [{ b: boundary, x, y: topStart, w: colWidth, h }] : [];
    });

    const maxBoxBottom = Math.max(
      nextRowY, ...bRects.map((r) => r.y + r.h)
    );
    const routedEdges = routes.map(({ bypass, geometry, ...item }) => ({
      ...item,
      geometry: bypass ? {
        ...geometry,
        bypassY: bypass.side === 'top'
          ? topStart - 32 - bypass.index * THREAT_BYPASS_GAP
          : maxBoxBottom + 28 + bypass.index * THREAT_BYPASS_GAP,
      } : geometry,
    }));

    let left = 36;
    let right = 36 + colWidth;
    let top = topStart;
    let bottom = maxBoxBottom;
    for (const { x } of positions.values()) {
      right = Math.max(right, x + THREAT_NODE_WIDTH + padX);
    }
    for (const { edge, geometry } of routedEdges) {
      const route = routeFromPositions(positions.get(edge.source)!, positions.get(edge.target)!, geometry);
      for (const { x, y } of route.points) {
        left = Math.min(left, x);
        right = Math.max(right, x);
        top = Math.min(top, y);
        bottom = Math.max(bottom, y);
      }
    }
    return {
      nodePositions: positions,
      boundaryRects: bRects,
      portsByNode,
      routedEdges,
      bounds: positions.size > 0 ? { x: left, y: top, width: right - left, height: bottom - top } : null,
    };
  }, [diagram, view, showThreats, showControls, measuredSizes]);

  const { nodePositions, boundaryRects, bounds } = layout;
  const fitDiagram = useCallback(() => {
    if (bounds) void flow.fitBounds(bounds, { padding: 0.16 });
  }, [bounds, flow]);

  const { flowNodes, flowEdges } = useMemo(() => {

    const pathNodeSet = new Set(activeAttackPath?.node_ids ?? []);
    const pathEdgeSet = new Set(activeAttackPath?.edge_ids ?? []);
    const consequenceNodeSet = new Set(activeMultiPath?.consequences?.consequence_node_ids ?? []);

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
      for (const r of boundaryRects) {
        nodesOut.push({
          id: `tb-${r.b.id}`,
          type: 'threatBoundary',
          position: { x: r.x, y: r.y },
          width: r.w,
          height: r.h,
          style: { zIndex: 0 },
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
      const pos = nodePositions.get(dnode.id)!;
      const inPath = pathNodeSet.has(dnode.id);
      const inConsequence = !inPath && consequenceNodeSet.has(dnode.id);
      const heatIntensity = pathHeatmapWeights.get(dnode.id) ?? 0;
      const dimmedByFocus = hasFocusFilter && !connectedNodeIds.has(dnode.id);
      const dimmedByPath =
        view === 'attack_path' &&
        !pathHeatmapEnabled &&
        !!activeAttackPath &&
        !inPath &&
        !inConsequence;
      nodesOut.push({
        id: dnode.id,
        type: 'threatNode',
        position: { x: pos.x, y: pos.y },
        width: THREAT_NODE_WIDTH,
        initialHeight: pos.h,
        measured: measuredSizes.get(dnode.id),
        style: { zIndex: 2 },
        data: {
          dnode,
          ports: showDataFlows ? layout.portsByNode.get(dnode.id) ?? NO_PORTS : NO_PORTS,
          view,
          riskMode,
          showThreats,
          showControls,
          dimmed: dimmedByPath || dimmedByFocus,
          highlighted: view === 'attack_path' && !pathHeatmapEnabled && inPath,
          consequenceHighlighted: view === 'attack_path' && !pathHeatmapEnabled && inConsequence,
          heatmapIntensity: view === 'attack_path' && pathHeatmapEnabled ? heatIntensity : 0,
          isSelected: selectedNodeId === dnode.id,
          findingLookup: findingByCode,
          onSelectFinding,
        } satisfies ThreatNodeCardData,
      });
    }

    const edgesOut: Edge<SmartEdgeData>[] = [];
    if (showDataFlows) {
      for (const { edge: e, geometry, compactLabel: showCompactLabel } of layout.routedEdges) {
        const isPathEdge = pathEdgeSet.has(e.id);
        const isEmphasized =
          selectedEdgeId === e.id ||
          hoveredEdgeId === e.id ||
          (selectedNodeId !== '' && connectedEdgeIds.has(e.id)) ||
          (view === 'attack_path' && isPathEdge);

        const dimmed =
          (hasFocusFilter && !connectedEdgeIds.has(e.id) && hoveredEdgeId !== e.id) ||
          (view === 'attack_path' && !!activeAttackPath && !isPathEdge);

        let stroke = 'var(--text-subtle)';
        let compactLabel = e.type_key;
        let fullLabel = e.type_key;

        if (view === 'dfd') {
          stroke = e.tls_state === 'plaintext' ? 'var(--crit)' : e.tls_state === 'encrypted' ? 'var(--ok)' : 'var(--warn)';
          const tlsTag = e.tls_state === 'encrypted' ? 'TLS' : e.tls_state === 'plaintext' ? 'NO-TLS!' : 'TLS?';
          compactLabel = `${tlsTag}${e.data_classification !== 'unclassified' ? ` · ${e.data_classification}` : ''}`;
          fullLabel = `${e.type_key} · ${tlsTag} · ${e.data_classification}${e.crosses_boundary ? ` [${e.source_boundary_code}→${e.target_boundary_code}]` : ''}`;
        } else if (view === 'attack_path') {
          stroke = isPathEdge ? 'var(--crit-strong)' : 'var(--border-strong)';
          compactLabel = isPathEdge ? `⚡ ${e.type_key}` : '';
          fullLabel = isPathEdge ? `⚡ ${e.type_key}` : e.type_key;
        } else if (view === 'controls_map') {
          stroke = e.controls.some((c) => c.status === 'implemented') ? 'var(--ok)' : 'var(--warn)';
          compactLabel = e.controls.length > 0 ? e.controls.map((c) => c.code).join(', ') : e.type_key;
          fullLabel = e.controls.length > 0 ? `${e.type_key} (${e.controls.map((c) => c.code).join(', ')})` : e.type_key;
        } else {
          if (e.active_finding_count > 0) stroke = 'var(--orange)';
          else if (e.crosses_boundary) stroke = 'var(--accent)';
          const fTag = showThreats && e.finding_codes.length > 0 ? ` [${e.finding_codes.slice(0, 2).join(',')}]` : '';
          compactLabel = `${e.type_key}${fTag}`;
          fullLabel = `${e.type_key}${fTag}${e.crosses_boundary ? ` (${e.source_boundary_code}→${e.target_boundary_code})` : ''}`;
        }

        const showLabel = isEmphasized || (!dimmed && (
          edgeLabelMode === 'full' ||
          (edgeLabelMode === 'compact' && showCompactLabel)
        ));

        edgesOut.push({
          id: e.id,
          type: 'smartThreat',
          source: e.source,
          target: e.target,
          sourceHandle: geometry.sourcePort.id,
          targetHandle: geometry.targetPort.id,
          zIndex: isEmphasized ? 1000 : 1,
          markerEnd: { type: MarkerType.ArrowClosed, color: stroke, width: 16, height: 16 },
          data: {
            dedge: e,
            label: edgeLabelMode === 'full' || isEmphasized ? fullLabel : compactLabel,
            showLabel,
            stroke,
            dimmed,
            emphasized: isEmphasized,
            geometry,
            dashed: e.cross_blueprint || e.tls_state === 'plaintext',
            animated: view === 'attack_path' ? isPathEdge : e.crosses_boundary && view === 'dfd',
          } satisfies SmartEdgeData,
        });
      }
    }

    return { flowNodes: nodesOut, flowEdges: edgesOut };
  }, [
    diagram,
    layout,
    nodePositions,
    boundaryRects,
    measuredSizes,
    view,
    riskMode,
    showBoundaries,
    showThreats,
    showDataFlows,
    showControls,
    edgeLabelMode,
    activeAttackPath,
    activeMultiPath,
    pathHeatmapEnabled,
    pathHeatmapWeights,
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
    const positions = new Map(nodePositions);
    for (const [id, fallback] of positions) {
      const node = flow.getInternalNode(id);
      if (node) {
        positions.set(id, { ...node.internals.positionAbsolute, h: Math.max(94, node.measured.height ?? fallback.h) });
      }
    }
    const svg = buildStandaloneSvg(diagram, view, riskMode, positions, showBoundaries ? boundaryRects : [], flowEdges);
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
          Minimapa
        </label>

        <div className="sec-risk-switch">
          <span>Etykiety:</span>
          <button
            type="button"
            className={`btn-xs${edgeLabelMode === 'compact' ? ' btn-active' : ''}`}
            onClick={() => setEdgeLabelMode('compact')}
            title="Ogranicz etykiety w zatłoczonych korytarzach. Najedź na linię, aby zobaczyć jej etykietę."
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
            onNodesChange={handleNodeMeasurements}
            onInit={fitDiagram}
            minZoom={0.08}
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
            <Background color="var(--canvas-dot)" gap={20} />
            <Controls showFitView={false} showInteractive={false}>
              <ControlButton onClick={fitDiagram} title="Dopasuj diagram" aria-label="Dopasuj diagram">
                <Maximize size={14} />
              </ControlButton>
            </Controls>
            {showMiniMap && (
              <MiniMap
                position="top-right"
                style={{ width: 176, height: 108 }}
                nodeClassName={(n) => n.type === 'threatNode' ? 'sec-minimap-component' : 'sec-minimap-boundary'}
                nodeColor={(n) => n.type === 'threatBoundary' ? 'var(--accent-bg)' : 'var(--accent)'}
                nodeStrokeColor={(n) => n.type === 'threatNode' ? 'var(--text-strong)' : 'transparent'}
                nodeStrokeWidth={3}
                maskColor="var(--minimap-mask)"
                maskStrokeColor="var(--accent)"
                maskStrokeWidth={2}
                bgColor="var(--minimap-bg)"
                pannable
                zoomable
                onClick={(_, point) => void flow.setCenter(point.x, point.y, { zoom: flow.getZoom(), duration: 150 })}
                ariaLabel="Minimapa diagramu zagrożeń"
              />
            )}
          </ReactFlow>
        </div>

        <aside className="sec-diagram-side">
          {view === 'attack_path' && (
            effectivePathAnalysis ? (
              <>
                {pathAnalysisError && (
                  <div className="error-banner" role="alert" style={{ marginBottom: 8 }}>
                    {pathAnalysisError}
                  </div>
                )}
                <AttackPathExplorer
                  analysis={effectivePathAnalysis}
                  loading={pathAnalysisLoading}
                  compact={true}
                  selectedPathId={selectedPathId || activeAttackPath?.id || ''}
                  onSelectPath={(pid) => setSelectedPathId(pid)}
                  onRunQuery={onReanalyzeAttackPaths ? handleReanalyzePaths : undefined}
                  onFocusComponent={(cid) => {
                    setSelectedEdgeId('');
                    setSelectedNodeId(cid);
                  }}
                  heatmapEnabled={pathHeatmapEnabled}
                  onToggleHeatmap={setPathHeatmapEnabled}
                />
              </>
            ) : (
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
            )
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
                  <div className="sec-kv"><span>Granica</span><b>{selectedNode.boundary_code || '-'}</b></div>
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
