import { useMemo, useRef, useState } from 'react';
import {
  Background,
  BackgroundVariant,
  Controls,
  MarkerType,
  MiniMap,
  ReactFlow,
  applyNodeChanges,
  useReactFlow,
  type Connection,
  type Edge as FlowEdge,
  type Node as FlowNode,
  type NodeChange,
  type OnConnectStartParams,
} from '@xyflow/react';
import {
  AlertTriangle,
  Eye,
  EyeOff,
  Layers,
  LayoutGrid,
  Link2,
  Map as MapIcon,
  Plus,
  RefreshCw,
  Sparkles,
  X,
} from 'lucide-react';
import type {
  AnalysisReport,
  BlueprintEditorTab,
  ComponentTypeDef,
  ImpactResult,
  InfraModel,
  LogicalBlueprint,
  ModelVulnerabilityMatchResponse,
  RelationshipFunctionItem,
  RelationshipTypeDef,
  RuntimeStackItem,
  Selection,
  TemplateSummary,
  VirtualMainEdge,
} from '../types/infratwin';
import { CATEGORY_COLORS, EDGE_STYLES } from '../utils/format';
import {
  computeLocalParentRollups,
  computeLocalVirtualMainEdges,
  getMainGraphComponents,
} from '../utils/hierarchy';
import { computeHostGroupLayout } from '../utils/layout';
import {
  diagnoseConnectionAttempt,
  extractCustomPorts,
  getComponentPorts,
  pickSemanticHandles,
  type ConnectionDiagnosis,
} from '../utils/ports';
import { HostGroupNode } from './HostGroupNode';
import { InfraNode, type InfraNodeData } from './InfraNode';

const NODE_TYPES = {
  infra: InfraNode,
  hostGroup: HostGroupNode,
};

interface GraphCanvasProps {
  tid: string;
  model: InfraModel;
  types: ComponentTypeDef[];
  rtypes: RelationshipTypeDef[];
  selection: Selection;
  relKind: string;
  groupByHost: boolean;
  hideHostEdges: boolean;
  revision: number;
  dirty: boolean;
  busy: boolean;
  graphState: string;
  liveAnalysis: AnalysisReport | null;
  activeImpact: ImpactResult | null;
  vulnMatch?: ModelVulnerabilityMatchResponse | null;
  templates: TemplateSummary[];
  currentProjectName?: string;
  onRelKindChange: (kind: string) => void;
  autoLayoutActive: boolean;
  onToggleAutoLayout: () => void;
  onToggleGroupByHost: () => void;
  onToggleHideHostEdges: () => void;
  onSelect: (sel: Selection) => void;
  onNodesPositionChange: (positions: Map<string, { x: number; y: number }>) => void;
  onConnectEdge: (connection: Connection, overrideRelKind?: string) => void;
  onQuickAddPort: (nodeId: string, portType: 'source' | 'target') => void;
  onDropComponent: (typeKey: string, typeVersion: number, pos: { x: number; y: number }) => void;
  onCheckGraph: () => void;
  onClearImpact: () => void;
  onQuickStartTemplate: (templateKey: string, templateName: string) => void;
  onQuickStartEmptyEnv: (envName: 'DEV' | 'TEST' | 'PROD') => void;
  onOpenBlueprint: (componentId: string, tab: BlueprintEditorTab) => void;
}

export function GraphCanvas({
  tid,
  model,
  types,
  rtypes,
  selection,
  relKind,
  groupByHost,
  hideHostEdges,
  revision,
  dirty,
  busy,
  graphState,
  liveAnalysis,
  activeImpact,
  vulnMatch,
  templates,
  currentProjectName,
  onRelKindChange,
  autoLayoutActive,
  onToggleAutoLayout,
  onToggleGroupByHost,
  onToggleHideHostEdges,
  onSelect,
  onNodesPositionChange,
  onConnectEdge,
  onQuickAddPort,
  onDropComponent,
  onCheckGraph,
  onClearImpact,
  onQuickStartTemplate,
  onQuickStartEmptyEnv,
  onOpenBlueprint,
}: GraphCanvasProps) {
  const flow = useReactFlow();
  const [showMiniMap, setShowMiniMap] = useState(true);
  const [showVirtualEdges, setShowVirtualEdges] = useState(true);
  const [activeVirtualEdge, setActiveVirtualEdge] = useState<VirtualMainEdge | null>(null);
  const [measuredSizes, setMeasuredSizes] = useState<
    Record<string, { width: number; height: number }>
  >({});
  const [liveDragBanner, setLiveDragBanner] = useState<string | null>(null);
  const [connectFeedback, setConnectFeedback] = useState<{
    diagnosis: ConnectionDiagnosis;
    pendingConnection?: Connection;
  } | null>(null);
  const connectStartRef = useRef<{
    nodeId: string;
    handleId: string | null;
    handleType: 'source' | 'target' | null;
  } | null>(null);
  const connectedThisDragRef = useRef(false);

  const typeMap = useMemo(
    () => new Map(types.map((t) => [`${t.key}@${t.version}`, t])),
    [types]
  );

  // Compute provider utilization & warning sets from liveAnalysis (or lightweight local check)
  const providerUtil = useMemo(() => {
    const map = new Map<string, { cpu?: number | null; ram?: number | null }>();
    if (liveAnalysis) {
      for (const p of liveAnalysis.providers) {
        map.set(p.id, {
          cpu: p.utilization_pct.cpu_cores,
          ram: p.utilization_pct.memory_gb,
        });
      }
    } else {
      // Quick local calculation so utilization bars update live as you edit!
      const hostKids = new Map<string, typeof model.components>();
      for (const rel of model.relationships) {
        if (rel.type_key === 'HOSTED_ON') {
          const child = model.components.find((c) => c.id === rel.source);
          if (child) {
            const list = hostKids.get(rel.target) ?? [];
            list.push(child);
            hostKids.set(rel.target, list);
          }
        }
      }
      for (const node of model.components) {
        const t = typeMap.get(`${node.type_key}@${node.type_version}`);
        if (t?.resource_role !== 'provider') continue;
        const kids = hostKids.get(node.id) ?? [];
        const cpuCap = typeof node.properties.cpu_cores === 'number' ? node.properties.cpu_cores : null;
        const ramCap = typeof node.properties.memory_gb === 'number' ? node.properties.memory_gb : null;
        const cpuSum = kids.reduce(
          (a, k) => a + (typeof k.properties.cpu_cores === 'number' ? k.properties.cpu_cores : 0),
          0
        );
        const ramSum = kids.reduce(
          (a, k) => a + (typeof k.properties.memory_gb === 'number' ? k.properties.memory_gb : 0),
          0
        );
        map.set(node.id, {
          cpu: cpuCap && cpuCap > 0 ? Math.round((cpuSum / cpuCap) * 1000) / 10 : null,
          ram: ramCap && ramCap > 0 ? Math.round((ramSum / ramCap) * 1000) / 10 : null,
        });
      }
    }
    return map;
  }, [liveAnalysis, model, typeMap]);

  const warningNodeIds = useMemo(() => {
    const set = new Set<string>();
    if (liveAnalysis) {
      for (const issue of liveAnalysis.compatibility_issues) {
        if (issue.component_id && (issue.severity === 'error' || issue.severity === 'warning')) {
          set.add(issue.component_id);
        }
      }
    }
    for (const [id, u] of providerUtil.entries()) {
      if ((u.cpu ?? 0) > 100 || (u.ram ?? 0) > 100) set.add(id);
    }
    return set;
  }, [liveAnalysis, providerUtil]);

  const impactLookup = useMemo(() => {
    if (!activeImpact) return null;
    const affected = new Set(activeImpact.affected_components.map((x) => x.id));
    const deps = new Set(activeImpact.dependencies.map((x) => x.id));
    return { root: activeImpact.component_id, affected, deps };
  }, [activeImpact]);

  const cveCountByNode = useMemo(() => {
    const map = new Map<string, number>();
    for (const c of vulnMatch?.components ?? []) {
      if (c.vulnerability_count > 0) map.set(c.component_id, c.vulnerability_count);
    }
    return map;
  }, [vulnMatch]);

  const mainComponents = useMemo(
    () => getMainGraphComponents(model, typeMap),
    [model, typeMap]
  );
  const mainComponentIds = useMemo(
    () => new Set(mainComponents.map((c) => c.id)),
    [mainComponents]
  );
  const internalResourceCount = model.components.length - mainComponents.length;

  const parentRollups = useMemo(
    () => computeLocalParentRollups(model, typeMap, liveAnalysis, vulnMatch),
    [model, typeMap, liveAnalysis, vulnMatch]
  );

  const virtualMainEdges = useMemo(
    () => computeLocalVirtualMainEdges(model, typeMap),
    [model, typeMap]
  );

  const groupLayout = useMemo(
    () =>
      groupByHost
        ? computeHostGroupLayout({
            ...model,
            components: mainComponents,
            relationships: model.relationships.filter(
              (r) => mainComponentIds.has(r.source) && mainComponentIds.has(r.target)
            ),
          })
        : null,
    [groupByHost, model, mainComponents, mainComponentIds]
  );

  const flowNodes: FlowNode[] = useMemo(() => {
    // React Flow requires parent nodes to appear before child nodes
    const ordered = [...mainComponents];
    if (groupLayout) {
      const depthOf = (id: string): number => {
        let d = 0;
        let cur: string | undefined = id;
        while (cur && groupLayout.parentByNode.has(cur) && d < 10) {
          cur = groupLayout.parentByNode.get(cur);
          d++;
        }
        return d;
      };
      ordered.sort((a, b) => depthOf(a.id) - depthOf(b.id));
    }

    return ordered.map((n) => {
      const t = typeMap.get(`${n.type_key}@${n.type_version}`);
      const util = providerUtil.get(n.id);
      const rollup = parentRollups.get(n.id);
      const isGroup = groupLayout ? groupLayout.hostIds.has(n.id) : false;
      const parentId = groupLayout ? groupLayout.parentByNode.get(n.id) : undefined;
      const pos = groupLayout ? groupLayout.nodePositions.get(n.id) ?? n.layout : n.layout;
      const size = groupLayout ? groupLayout.groupSizes.get(n.id) : undefined;

      let impactState: InfraNodeData['impactState'] = null;
      if (impactLookup) {
        if (impactLookup.root === n.id) impactState = 'root';
        else if (impactLookup.affected.has(n.id)) impactState = 'affected';
        else if (impactLookup.deps.has(n.id)) impactState = 'dependency';
        else impactState = 'dimmed';
      }

      const rstack = Array.isArray(n.properties.runtime_stack)
        ? (n.properties.runtime_stack as RuntimeStackItem[])
        : null;
      const lbp =
        n.properties.logical_blueprint &&
        typeof n.properties.logical_blueprint === 'object' &&
        !Array.isArray(n.properties.logical_blueprint)
          ? (n.properties.logical_blueprint as LogicalBlueprint)
          : null;

      const data: InfraNodeData = {
        nodeId: n.id,
        name: n.name,
        typeKey: n.type_key,
        typeLabel: t?.label ?? n.type_key,
        category: t?.category ?? 'Custom',
        role: t?.resource_role ?? 'consumer',
        version: typeof n.properties.version === 'string' ? n.properties.version : undefined,
        cpu: typeof n.properties.cpu_cores === 'number' ? n.properties.cpu_cores : undefined,
        ram: typeof n.properties.memory_gb === 'number' ? n.properties.memory_gb : undefined,
        storage: typeof n.properties.storage_gb === 'number' ? n.properties.storage_gb : undefined,
        costPln:
          typeof n.properties.monthly_cost_pln === 'number'
            ? n.properties.monthly_cost_pln
            : undefined,
        replicas:
          typeof n.properties.replica_count === 'number'
            ? n.properties.replica_count
            : undefined,
        cpuUtilPct: util?.cpu,
        ramUtilPct: util?.ram,
        hasWarning: warningNodeIds.has(n.id),
        cveCount: cveCountByNode.get(n.id),
        propagatedCveCount: rollup?.propagatedCveCount,
        propagatedWarningCount: rollup?.propagatedWarningCount,
        stackCount: rstack ? rstack.filter((s) => s.enabled !== false).length : undefined,
        logicalCount: lbp ? lbp.nodes.length : undefined,
        childCount: rollup?.childCount,
        crossEdgeCount: rollup?.crossEdgeCount,
        blueprintDomain: t?.blueprint_domain ?? null,
        customPorts: extractCustomPorts(n.properties),
        onOpenBlueprint,
        impactState,
      };

      const dim = measuredSizes[n.id];
      const fallbackWidth = isGroup && size ? size.width : 210;
      const fallbackHeight = isGroup && size ? size.height : 126;

      const node: FlowNode = {
        id: n.id,
        type: isGroup ? 'hostGroup' : 'infra',
        position: pos,
        data,
        selected: selection?.kind === 'node' && selection.id === n.id,
        initialWidth: dim?.width ?? fallbackWidth,
        initialHeight: dim?.height ?? fallbackHeight,
        measured: {
          width: dim?.width ?? fallbackWidth,
          height: dim?.height ?? fallbackHeight,
        },
        style: isGroup && size ? { width: size.width, height: size.height } : undefined,
      };
      if (parentId) {
        node.parentId = parentId;
        node.extent = 'parent';
      }
      return node;
    });
  }, [mainComponents, typeMap, providerUtil, parentRollups, warningNodeIds, cveCountByNode, groupLayout, selection, impactLookup, onOpenBlueprint, measuredSizes]);

  const portsByNode = useMemo(() => {
    const map = new Map<string, ReturnType<typeof getComponentPorts>>();
    for (const n of mainComponents) {
      const t = typeMap.get(`${n.type_key}@${n.type_version}`);
      map.set(
        n.id,
        getComponentPorts(
          t?.resource_role ?? 'consumer',
          t?.category ?? 'Custom',
          n.type_key,
          extractCustomPorts(n.properties)
        )
      );
    }
    return map;
  }, [mainComponents, typeMap]);

  const flowEdges: FlowEdge[] = useMemo(() => {
    const directEdges: FlowEdge[] = model.relationships
      .filter((e) => {
        if (!mainComponentIds.has(e.source) || !mainComponentIds.has(e.target)) return false;
        if ((groupByHost || hideHostEdges) && e.type_key === 'HOSTED_ON') return false;
        return true;
      })
      .map((e) => {
        const styleDef = EDGE_STYLES[e.type_key] ?? { color: '#60a5fa' };
        const isSelected = selection?.kind === 'edge' && selection.id === e.id;
        const proto = typeof e.properties.protocol === 'string' && e.properties.protocol ? e.properties.protocol : '';
        const port = e.properties.port ? `:${e.properties.port}` : '';
        const enc = e.properties.encryption_in_transit === 'mtls' ? 'mTLS' : '';
        const activeFnCount = Array.isArray(e.properties.functions)
          ? (e.properties.functions as RelationshipFunctionItem[]).filter((f) => f.enabled !== false).length
          : 0;
        const hasSoftGuard =
          e.properties.dependency_mode === 'soft' ||
          e.properties.dependency_mode === 'async_buffered' ||
          (Array.isArray(e.properties.functions) &&
            (e.properties.functions as RelationshipFunctionItem[]).some(
              (f) => f.enabled !== false && (f.key === 'circuit_breaker' || f.key === 'graceful_degradation')
            ));
        const labelParts = [e.type_key];
        if (proto || port) labelParts.push(`${proto}${proto && port ? ' ' : ''}${port}`);
        if (enc) labelParts.push(enc);
        if (activeFnCount > 0) labelParts.push(`${activeFnCount} fn`);

        const handles = pickSemanticHandles(
          portsByNode.get(e.source) ?? [],
          portsByNode.get(e.target) ?? [],
          e.type_key,
          typeof e.properties.source_handle === 'string' ? e.properties.source_handle : undefined,
          typeof e.properties.target_handle === 'string' ? e.properties.target_handle : undefined
        );
        return {
          id: e.id,
          source: e.source,
          target: e.target,
          sourceHandle: handles.sourceHandle,
          targetHandle: handles.targetHandle,
          label: labelParts.join(' · '),
          selected: isSelected,
          animated: e.type_key === 'REPLICATES_TO' || e.type_key === 'ROUTES_TO',
          markerEnd: {
            type: MarkerType.ArrowClosed,
            color: isSelected ? '#7dd3fc' : styleDef.color,
          },
          style: {
            stroke: isSelected ? '#7dd3fc' : styleDef.color,
            strokeWidth: isSelected ? 2.6 : activeFnCount > 0 ? 2.1 : 1.7,
            strokeDasharray: styleDef.dashed || hasSoftGuard ? '6 4' : undefined,
          },
        };
      });

    if (!showVirtualEdges || virtualMainEdges.length === 0) return directEdges;

    const aggregatedEdges: FlowEdge[] = virtualMainEdges
      .filter((ve) => mainComponentIds.has(ve.source) && mainComponentIds.has(ve.target))
      .map((ve) => {
        const isActive = activeVirtualEdge?.id === ve.id;
        const handles = pickSemanticHandles(
          portsByNode.get(ve.source) ?? [],
          portsByNode.get(ve.target) ?? [],
          ve.primary_type_key
        );
        return {
          id: ve.id,
          source: ve.source,
          target: ve.target,
          sourceHandle: handles.sourceHandle,
          targetHandle: handles.targetHandle,
          label: `⇢ ${ve.primary_type_key} (${ve.underlying_count}× wew.)`,
          animated: true,
          markerEnd: {
            type: MarkerType.ArrowClosed,
            color: isActive ? '#fde047' : '#c084fc',
          },
          style: {
            stroke: isActive ? '#fde047' : '#c084fc',
            strokeWidth: isActive ? 2.8 : 1.9,
            strokeDasharray: '5 4',
          },
        };
      });

    return [...directEdges, ...aggregatedEdges];
  }, [
    model.relationships,
    mainComponentIds,
    portsByNode,
    selection,
    groupByHost,
    hideHostEdges,
    showVirtualEdges,
    virtualMainEdges,
    activeVirtualEdge,
  ]);

  const handleNodesChange = (changes: NodeChange[]) => {
    // Capture real measured DOM sizes so MiniMap renders every node accurately
    const dimChanges = changes.filter((c) => c.type === 'dimensions' && c.dimensions);
    if (dimChanges.length > 0) {
      setMeasuredSizes((prev) => {
        let changed = false;
        const next = { ...prev };
        for (const dc of dimChanges) {
          if (dc.type === 'dimensions' && dc.dimensions && dc.dimensions.width > 0 && dc.dimensions.height > 0) {
            const w = Math.round(dc.dimensions.width);
            const h = Math.round(dc.dimensions.height);
            if (!next[dc.id] || next[dc.id].width !== w || next[dc.id].height !== h) {
              next[dc.id] = { width: w, height: h };
              changed = true;
            }
          }
        }
        return changed ? next : prev;
      });
    }

    if (busy || groupByHost) return;
    const posChanges = changes.filter((c) => c.type === 'position' && c.position);
    if (posChanges.length === 0) return;
    const updated = applyNodeChanges(posChanges, flowNodes);
    const map = new Map<string, { x: number; y: number }>();
    for (const u of updated) {
      map.set(u.id, { x: Math.round(u.position.x), y: Math.round(u.position.y) });
    }
    onNodesPositionChange(map);
  };

  const evaluateConnection = (
    sourceId: string,
    targetId: string,
    sourceHandle?: string | null,
    targetHandle?: string | null
  ) => {
    const srcNode = model.components.find((c) => c.id === sourceId);
    const tgtNode = model.components.find((c) => c.id === targetId);
    if (!srcNode || !tgtNode) return null;
    const srcType = typeMap.get(`${srcNode.type_key}@${srcNode.type_version}`);
    const tgtType = typeMap.get(`${tgtNode.type_key}@${tgtNode.type_version}`);
    return diagnoseConnectionAttempt({
      model,
      sourceNode: srcNode,
      targetNode: tgtNode,
      sourceType: srcType,
      targetType: tgtType,
      sourcePorts: portsByNode.get(srcNode.id) ?? [],
      targetPorts: portsByNode.get(tgtNode.id) ?? [],
      sourceHandleId: sourceHandle,
      targetHandleId: targetHandle,
      relKind,
    });
  };

  const handleConnectStart = (_evt: MouseEvent | TouchEvent, params: OnConnectStartParams) => {
    connectedThisDragRef.current = false;
    setConnectFeedback(null);
    if (!params.nodeId) return;
    connectStartRef.current = {
      nodeId: params.nodeId,
      handleId: params.handleId ?? null,
      handleType: params.handleType ?? null,
    };
    const srcNode = model.components.find((c) => c.id === params.nodeId);
    const port = (portsByNode.get(params.nodeId) ?? []).find((p) => p.id === params.handleId);
    if (srcNode && port) {
      const dir = port.type === 'target' ? 'WE' : 'WY';
      const expect = port.type === 'target' ? 'wyjściowe (WY)' : 'wejściowe (WE)';
      setLiveDragBanner(
        `Łączysz: „${srcNode.name}” · gniazdo „${port.label}” (${dir}) · relacja ${relKind} — upuść na gniazdo ${expect} innego komponentu`
      );
    }
  };

  const handleValidatedConnect = (conn: Connection) => {
    connectedThisDragRef.current = true;
    setLiveDragBanner(null);
    if (!conn.source || !conn.target) return;
    const diag = evaluateConnection(conn.source, conn.target, conn.sourceHandle, conn.targetHandle);
    if (diag && !diag.valid) {
      setConnectFeedback({ diagnosis: diag, pendingConnection: conn });
      return;
    }
    setConnectFeedback(null);
    onConnectEdge(conn);
  };

  const handleConnectEnd = (evt: MouseEvent | TouchEvent) => {
    setLiveDragBanner(null);
    const start = connectStartRef.current;
    connectStartRef.current = null;
    if (connectedThisDragRef.current || !start) return;

    const pt =
      'changedTouches' in evt && evt.changedTouches.length > 0
        ? { x: evt.changedTouches[0].clientX, y: evt.changedTouches[0].clientY }
        : 'clientX' in evt
        ? { x: evt.clientX, y: evt.clientY }
        : null;
    if (!pt) return;

    const els = document.elementsFromPoint(pt.x, pt.y);
    let hitHandleEl: HTMLElement | null = null;
    let hitNodeEl: HTMLElement | null = null;
    for (const el of els) {
      if (!hitHandleEl && el instanceof HTMLElement) {
        const h = el.closest('.react-flow__handle');
        if (h instanceof HTMLElement) hitHandleEl = h;
      }
      if (!hitNodeEl && el instanceof HTMLElement) {
        const n = el.closest('.react-flow__node');
        if (n instanceof HTMLElement) hitNodeEl = n;
      }
    }

    const targetNodeId =
      hitHandleEl?.getAttribute('data-nodeid') || hitNodeEl?.getAttribute('data-id') || null;
    const targetHandleId = hitHandleEl?.getAttribute('data-handleid') || null;
    if (!targetNodeId) return;

    // If user dropped on a node body (not directly on a handle), check whether the node has a compatible port at all
    if (!hitHandleEl && targetNodeId !== start.nodeId) {
      const tgtNode = model.components.find((c) => c.id === targetNodeId);
      const tgtPorts = portsByNode.get(targetNodeId) ?? [];
      const neededType: 'source' | 'target' = start.handleType === 'target' ? 'source' : 'target';
      const matchingPorts = tgtPorts.filter((p) => p.type === neededType);
      if (tgtNode && matchingPorts.length === 0) {
        const tgtType = typeMap.get(`${tgtNode.type_key}@${tgtNode.type_version}`);
        const needLabel = neededType === 'target' ? 'wejściowego (WE)' : 'wyjściowego (WY)';
        setConnectFeedback({
          diagnosis: {
            valid: false,
            reason: `Komponent „${tgtNode.name}” nie ma gniazda ${needLabel}, do którego można podłączyć ten przewód.`,
            hint:
              tgtType?.category !== 'Business'
                ? `Dodaj gniazdo ${needLabel} w panelu „Gniazda / Porty” po prawej lub kliknij przycisk poniżej.`
                : 'Procesy biznesowe mają stały układ gniazd logicznych.',
            canFixByAddingPortOn:
              tgtType?.category !== 'Business'
                ? { nodeId: tgtNode.id, nodeName: tgtNode.name, portType: neededType }
                : undefined,
          },
        });
        return;
      }
      if (tgtNode && matchingPorts.length > 0) {
        setConnectFeedback({
          diagnosis: {
            valid: false,
            reason: `Upuszczono przewód na kartę „${tgtNode.name}” zamiast na konkretne gniazdo.`,
            hint: `Celuj w kolorowy punkt gniazda ${
              neededType === 'target' ? 'wejściowego (WE)' : 'wyjściowego (WY)'
            } na krawędzi komponentu „${tgtNode.name}” (np. ${matchingPorts
              .map((p) => `„${p.label}”`)
              .join(', ')}).`,
          },
        });
        return;
      }
    }

    const diag = evaluateConnection(start.nodeId, targetNodeId, start.handleId, targetHandleId);
    if (diag && !diag.valid) {
      const connCandidate: Connection | undefined =
        start.handleType === 'source' && targetHandleId
          ? {
              source: start.nodeId,
              target: targetNodeId,
              sourceHandle: start.handleId,
              targetHandle: targetHandleId,
            }
          : start.handleType === 'target' && targetHandleId
          ? {
              source: targetNodeId,
              target: start.nodeId,
              sourceHandle: targetHandleId,
              targetHandle: start.handleId,
            }
          : undefined;
      setConnectFeedback({ diagnosis: diag, pendingConnection: connCandidate });
    }
  };

  return (
    <section className="canvas-pane">
      <div className="canvas-toolbar">
        <label
          className={`rel-picker${!tid ? ' is-disabled' : ''}`}
          title={!tid ? 'Otwórz lub utwórz model, aby wybierać typ nowych relacji' : 'Typ tworzonych połączeń między komponentami'}
        >
          <span>Nowa relacja:</span>
          <select value={relKind} disabled={!tid} onChange={(e) => onRelKindChange(e.target.value)}>
            {rtypes.map((r) => (
              <option key={r.key} value={r.key}>
                {r.key}
              </option>
            ))}
          </select>
        </label>

        <button
          type="button"
          className={`btn-xs${autoLayoutActive ? ' btn-active' : ''}`}
          disabled={!tid || busy}
          aria-pressed={autoLayoutActive}
          onClick={onToggleAutoLayout}
          title={autoLayoutActive ? 'Przywróć poprzednie rozmieszczenie' : 'Automatycznie rozmieść warstwy architektury'}
        >
          <LayoutGrid size={12} /> {autoLayoutActive ? 'Auto-layout: Wł' : 'Auto-layout'}
        </button>

        <button
          className={`btn-xs${groupByHost ? ' btn-active' : ''}`}
          disabled={!tid || busy}
          onClick={onToggleGroupByHost}
          title="Przełącz zagnieżdżanie wizualne komponentów wewnątrz hostów (HOSTED_ON)"
        >
          <Layers size={12} /> {groupByHost ? 'Grupy hostów: WŁ' : 'Grupy hostów'}
        </button>

        <button
          className={`btn-xs${hideHostEdges ? ' btn-active' : ''}`}
          disabled={!tid || groupByHost}
          onClick={onToggleHideHostEdges}
          title="Ukryj/pokaż linie HOSTED_ON dla większej czytelności"
        >
          {hideHostEdges || groupByHost ? <EyeOff size={12} /> : <Eye size={12} />}{' '}
          {groupByHost ? 'HOSTED_ON = grupy' : hideHostEdges ? 'HOSTED_ON ukryte' : 'Pokaż HOSTED_ON'}
        </button>

        <button
          className={`btn-xs${showMiniMap ? ' btn-active' : ''}`}
          disabled={!tid}
          onClick={() => setShowMiniMap((v) => !v)}
          title="Włącz lub wyłącz minimapę podglądu grafu"
        >
          <MapIcon size={12} /> {showMiniMap ? 'Minimapa: WŁ' : 'Minimapa: WYŁ'}
        </button>

        {virtualMainEdges.length > 0 && (
          <button
            className={`btn-xs${showVirtualEdges ? ' btn-active' : ''}`}
            disabled={!tid}
            onClick={() => {
              setShowVirtualEdges((v) => !v);
              setActiveVirtualEdge(null);
            }}
            title="Pokaż lub ukryj zagregowane połączenia wynikające z relacji zasobów wewnętrznych (Cross-Blueprint)"
          >
            <Link2 size={12} /> Powiązania wew. ({virtualMainEdges.length})
          </button>
        )}

        {activeImpact && (
          <div className="impact-legend-pill">
            <span>
              Blast Radius: <strong className="text-crit">{activeImpact.affected_components.length}</strong> wpływ ·{' '}
              <strong className="text-info">{activeImpact.dependencies.length}</strong> zależności
            </span>
            <button onClick={onClearImpact} title="Wyczyść podświetlenie">
              <X size={12} />
            </button>
          </div>
        )}

        <span className="canvas-hint">
          {groupByHost
            ? 'Tryb zagnieżdżania hostów (wyłącz, aby swobodnie przeciągać węzły)'
            : 'Przeciągnij komponent z katalogu i połącz uchwyty węzłów'}
        </span>
      </div>

      {!tid ? (
        <div className="welcome-stage">
          <div className="welcome-card welcome-card-wide">
            <div className="welcome-badge">InfraTwin Studio · Digital Twin &amp; Risk Simulation</div>
            <h1>Rozpocznij od czystego środowiska lub gotowego szablonu.</h1>

            {/* Separated quick empty environments with Baseline */}
            <div className="welcome-empty-section">
              <div className="welcome-section-head">
                <strong>Szybkie puste środowisko (z wariantem Baseline)</strong>
                <small className="muted-text">
                  {currentProjectName
                    ? `Utworzy środowisko i pusty Baseline w projekcie „${currentProjectName}”`
                    : 'Utworzy nowy projekt, wybrane środowisko oraz pusty wariant Baseline'}
                </small>
              </div>
              <div className="welcome-empty-grid">
                <button
                  type="button"
                  className="welcome-empty-btn welcome-empty-dev"
                  disabled={busy}
                  onClick={() => onQuickStartEmptyEnv('DEV')}
                >
                  <span className="env-pill env-pill-dev">DEV</span>
                  <strong>Pusty DEV</strong>
                  <small>Środowisko deweloperskie + Baseline</small>
                </button>
                <button
                  type="button"
                  className="welcome-empty-btn welcome-empty-test"
                  disabled={busy}
                  onClick={() => onQuickStartEmptyEnv('TEST')}
                >
                  <span className="env-pill env-pill-test">TEST</span>
                  <strong>Pusty TEST</strong>
                  <small>Środowisko testowe / QA + Baseline</small>
                </button>
                <button
                  type="button"
                  className="welcome-empty-btn welcome-empty-prod"
                  disabled={busy}
                  onClick={() => onQuickStartEmptyEnv('PROD')}
                >
                  <span className="env-pill env-pill-prod">PROD</span>
                  <strong>Pusty PROD</strong>
                  <small>Środowisko produkcyjne + Baseline</small>
                </button>
              </div>
            </div>

            <div className="welcome-divider">
              <span>lub wybierz gotowy szablon architektury (ponad {types.length} typów komponentów)</span>
            </div>

            <div className="welcome-template-grid">
              {templates.map((tpl) => (
                <button
                  key={tpl.key}
                  className="welcome-tpl-card"
                  disabled={busy}
                  onClick={() => onQuickStartTemplate(tpl.key, tpl.name)}
                >
                  <div className="welcome-tpl-top">
                    <span className="template-badge">{tpl.category}</span>
                    <small className="muted-text">
                      {tpl.component_count} komp. · {tpl.relationship_count} rel.
                    </small>
                  </div>
                  <strong>{tpl.name}</strong>
                  <p>{tpl.description}</p>
                  <span className="welcome-tpl-cta">
                    <Sparkles size={12} /> Utwórz z tego szablonu
                  </span>
                </button>
              ))}
            </div>
            <small className="muted-text">
              Możesz też użyć przycisków <Plus size={11} style={{ verticalAlign: 'middle' }} /> na pasku
              powyżej, aby utworzyć pusty projekt i składać infrastrukturę z modułów.
            </small>
          </div>
        </div>
      ) : (
        <div
          className="flow-container"
          onDragOver={(e) => {
            e.preventDefault();
            e.dataTransfer.dropEffect = 'copy';
          }}
          onDrop={(e) => {
            e.preventDefault();
            try {
              const [key, version] = JSON.parse(
                e.dataTransfer.getData('application/infratwin')
              ) as [string, number];
              const pos = flow.screenToFlowPosition({ x: e.clientX, y: e.clientY });
              onDropComponent(key, version, { x: Math.round(pos.x), y: Math.round(pos.y) });
            } catch {
              // ignore invalid drop payload
            }
          }}
        >
          <ReactFlow
            nodes={flowNodes}
            edges={flowEdges}
            nodeTypes={NODE_TYPES}
            onNodesChange={handleNodesChange}
            onConnectStart={handleConnectStart}
            onConnect={handleValidatedConnect}
            onConnectEnd={handleConnectEnd}
            onNodeClick={(_, n) => onSelect({ kind: 'node', id: n.id })}
            onNodeDoubleClick={(_, n) => {
              const d = n.data as InfraNodeData;
              if (d?.category !== 'Business') onOpenBlueprint(n.id, 'logical');
            }}
            onEdgeClick={(_, e) => {
              const virt = virtualMainEdges.find((v) => v.id === e.id);
              if (virt) {
                setActiveVirtualEdge(virt);
                onSelect(null);
                return;
              }
              setActiveVirtualEdge(null);
              onSelect({ kind: 'edge', id: e.id });
            }}
            onPaneClick={() => {
              setActiveVirtualEdge(null);
              onSelect(null);
            }}
            nodesDraggable={!busy && !groupByHost}
            nodesConnectable={!busy}
            deleteKeyCode={null}
            fitView
            minZoom={0.2}
            maxZoom={2}
          >
            <Background variant={BackgroundVariant.Dots} gap={22} size={1.2} color="#283546" />
            <Controls />
            {showMiniMap && (
              <MiniMap
                pannable
                zoomable
                bgColor="#0d1522"
                maskColor="rgba(6, 10, 17, 0.72)"
                maskStrokeColor="#38bdf8"
                maskStrokeWidth={1.5}
                nodeBorderRadius={6}
                nodeStrokeWidth={2}
                nodeStrokeColor={(n) => (n.selected ? '#ffffff' : '#0f172a')}
                nodeColor={(n) => {
                  const d = n.data as InfraNodeData;
                  if (n.selected) return '#7dd3fc';
                  if (n.type === 'hostGroup') return 'rgba(167, 139, 250, 0.35)';
                  return CATEGORY_COLORS[d?.category] ?? '#60a5fa';
                }}
              />
            )}
          </ReactFlow>
          {activeVirtualEdge && (
            <div className="connect-live-banner" style={{ flexDirection: 'column', alignItems: 'flex-start', gap: 6, maxWidth: 460 }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', width: '100%', gap: 8 }}>
                <strong>
                  ⇢ Zagregowane połączenia wewnętrzne ({activeVirtualEdge.underlying_count}):{' '}
                  {activeVirtualEdge.source_name} → {activeVirtualEdge.target_name}
                </strong>
                <button
                  type="button"
                  className="icon-btn"
                  style={{ width: 20, height: 20, minWidth: 20, minHeight: 20 }}
                  onClick={() => setActiveVirtualEdge(null)}
                >
                  <X size={12} />
                </button>
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 3, width: '100%', fontSize: 11.5 }}>
                {activeVirtualEdge.underlying_edges.slice(0, 5).map((ue) => (
                  <div key={ue.id}>
                    <code>{ue.source_name}</code> —[{ue.type_key}]→ <code>{ue.target_name}</code>
                  </div>
                ))}
              </div>
              <div style={{ display: 'flex', gap: 6 }}>
                <button
                  type="button"
                  className="btn-xs btn-primary"
                  onClick={() => onOpenBlueprint(activeVirtualEdge.source, 'logical')}
                >
                  Otwórz blueprint: {activeVirtualEdge.source_name}
                </button>
                <button
                  type="button"
                  className="btn-xs"
                  onClick={() => onOpenBlueprint(activeVirtualEdge.target, 'logical')}
                >
                  Otwórz blueprint: {activeVirtualEdge.target_name}
                </button>
              </div>
            </div>
          )}

          {liveDragBanner && (
            <div className="connect-live-banner">
              <Link2 size={13} />
              <span>{liveDragBanner}</span>
            </div>
          )}

          {connectFeedback && (
            <div className="connect-feedback-banner" role="alert">
              <AlertTriangle size={15} className="connect-feedback-icon" />
              <div className="connect-feedback-body">
                <strong>Nie można połączyć gniazd: {connectFeedback.diagnosis.reason}</strong>
                {connectFeedback.diagnosis.hint && <p>{connectFeedback.diagnosis.hint}</p>}
                {(connectFeedback.diagnosis.suggestedRelType ||
                  connectFeedback.diagnosis.canFixByAddingPortOn) && (
                  <div className="connect-feedback-actions">
                    {connectFeedback.diagnosis.suggestedRelType && (
                      <button
                        type="button"
                        className="btn-xs btn-primary"
                        onClick={() => {
                          const nextRel = connectFeedback.diagnosis.suggestedRelType!;
                          onRelKindChange(nextRel);
                          if (connectFeedback.pendingConnection) {
                            onConnectEdge(connectFeedback.pendingConnection, nextRel);
                          }
                          setConnectFeedback(null);
                        }}
                      >
                        {connectFeedback.pendingConnection
                          ? `Zmień na ${connectFeedback.diagnosis.suggestedRelType} i połącz`
                          : `Ustaw relację: ${connectFeedback.diagnosis.suggestedRelType}`}
                      </button>
                    )}
                    {connectFeedback.diagnosis.canFixByAddingPortOn && (
                      <button
                        type="button"
                        className="btn-xs btn-primary"
                        onClick={() => {
                          const fix = connectFeedback.diagnosis.canFixByAddingPortOn!;
                          onQuickAddPort(fix.nodeId, fix.portType);
                          setConnectFeedback(null);
                        }}
                      >
                        <Plus size={12} /> Dodaj gniazdo{' '}
                        {connectFeedback.diagnosis.canFixByAddingPortOn.portType === 'target' ? 'WE' : 'WY'} do „
                        {connectFeedback.diagnosis.canFixByAddingPortOn.nodeName}”
                      </button>
                    )}
                  </div>
                )}
              </div>
              <button
                type="button"
                className="icon-btn"
                style={{ width: 22, height: 22, minWidth: 22, minHeight: 22 }}
                onClick={() => setConnectFeedback(null)}
                title="Zamknij komunikat"
              >
                <X size={13} />
              </button>
            </div>
          )}

          <button
            type="button"
            className="minimap-corner-toggle"
            onClick={() => setShowMiniMap((v) => !v)}
            title={showMiniMap ? 'Ukryj minimapę' : 'Pokaż minimapę'}
          >
            <MapIcon size={12} /> {showMiniMap ? 'Ukryj minimapę' : 'Minimapa'}
          </button>
        </div>
      )}

      <div className="status-bar">
        <span>
          <strong>{mainComponents.length}</strong> komponentów głównych
          {internalResourceCount > 0 && (
            <>
              {' '}· <strong>{internalResourceCount}</strong> zasobów wew.
            </>
          )}{' '}
          · <strong>{model.relationships.length}</strong> relacji · rewizja <strong>{revision}</strong>
          {dirty && <em className="text-warn"> · niezapisane zmiany</em>}
        </span>
        <div className="status-right">
          <span className="sync-status">{graphState || 'Brak aktywnego modelu'}</span>
          <button
            className="btn-xs"
            disabled={!tid || busy || dirty}
            onClick={onCheckGraph}
            title="Sprawdź, czy graf zależności odpowiada zapisanej rewizji modelu"
          >
            <RefreshCw size={11} /> Sprawdź aktualność grafu
          </button>
        </div>
      </div>
    </section>
  );
}
