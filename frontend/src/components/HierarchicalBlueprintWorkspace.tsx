import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Background,
  BackgroundVariant,
  Controls,
  Handle,
  MarkerType,
  Position,
  ReactFlow,
  ReactFlowProvider,
  applyNodeChanges,
  type Connection,
  type Edge as FlowEdge,
  type Node as FlowNode,
  type NodeChange,
  type NodeProps,
} from '@xyflow/react';
import {
  AlertTriangle,
  ArrowRightCircle,
  ExternalLink,
  GitBranch,
  Link2,
  Plus,
  RefreshCw,
  ShieldAlert,
  Trash2,
} from 'lucide-react';
import type {
  ComponentNode,
  ComponentTypeDef,
  InfraModel,
  ModelVulnerabilityMatchResponse,
  PropValue,
  RelationshipEdge,
  RelationshipTypeDef,
  RabbitMQRoute,
  RuntimeStackItem,
} from '../types/infratwin';
import { ENUM_LABELS } from '../utils/format';
import {
  getAllowedChildTypes,
  getDescendants,
  getExternalRelationshipsForSubtree,
  getRootAncestorId,
} from '../utils/hierarchy';

interface HierarchicalBlueprintWorkspaceProps {
  parentNode: ComponentNode;
  initialChildId?: string;
  initialFieldKey?: string;
  parentType: ComponentTypeDef;
  enabledRoles?: string[];
  allTypes: ComponentTypeDef[];
  relationshipTypes: RelationshipTypeDef[];
  draftModel: InfraModel;
  vulnMatch: ModelVulnerabilityMatchResponse | null;
  hasLegacyBlueprintToMigrate: boolean;
  onMigrateLegacy?: () => void;
  onChangeDraftModel: (updater: (m: InfraModel) => InfraModel) => void;
  onJumpToBlueprint?: (targetComponentId: string) => void;
}

interface ChildFlowData {
  [key: string]: unknown;
  label: string;
  typeLabel: string;
  color: string;
  parentTag?: string;
  summary: string;
  cveCount: number;
  misconfigCount: number;
}

function HierarchicalChildNode({ data, selected }: NodeProps) {
  const d = data as ChildFlowData;
  return (
    <div
      className={`bp-flow-node${selected ? ' bp-node-selected' : ''}${d.cveCount > 0 || d.misconfigCount > 0 ? ' bp-node-warn' : ''}`}
      style={{ '--bp-accent': d.color } as React.CSSProperties}
    >
      <Handle
        id="in"
        type="target"
        position={Position.Left}
        className="bp-pin bp-pin-in"
        style={{ background: d.color }}
        title="Wejście zależności"
      />
      <div className="bp-flow-head">
        <span className="bp-kind-tag">{d.typeLabel}</span>
        {(d.cveCount > 0 || d.misconfigCount > 0) && (
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 3 }}>
            {d.cveCount > 0 && <span className="chip chip-crit">{d.cveCount} CVE</span>}
            {d.misconfigCount > 0 && <AlertTriangle size={12} className="text-warn" />}
          </span>
        )}
      </div>
      <div className="bp-flow-body">
        <div className="bp-flow-title" title={d.label}>
          {d.label}
        </div>
        {d.parentTag && <div className="bp-flow-sub" style={{ color: 'var(--accent-text)' }}>↳ {d.parentTag}</div>}
        {d.summary && <div className="bp-flow-sub">{d.summary}</div>}
      </div>
      <Handle
        id="out"
        type="source"
        position={Position.Right}
        className="bp-pin bp-pin-out"
        style={{ background: d.color }}
        title="Wyjście zależności (przeciągnij, aby połączyć)"
      />
    </div>
  );
}

interface ExternalPortalData {
  [key: string]: unknown;
  direction: 'in' | 'out';
  label: string;
  sublabel: string;
  isCrossBlueprint: boolean;
  remoteRootId: string;
  onJump?: (id: string) => void;
}

function ExternalPortalNode({ data }: NodeProps) {
  const d = data as ExternalPortalData;
  const isIn = d.direction === 'in';
  return (
    <div className={`bp-tunnel-node bp-tunnel-${d.direction}`}>
      <div className="bp-tunnel-tag">
        <ArrowRightCircle size={11} />{' '}
        {d.isCrossBlueprint
          ? isIn
            ? 'CROSS-BLUEPRINT (WE)'
            : 'CROSS-BLUEPRINT (WY)'
          : isIn
            ? 'GŁÓWNY GRAF (WE)'
            : 'GŁÓWNY GRAF (WY)'}
      </div>
      <div className="bp-tunnel-name">{d.label}</div>
      <div className="bp-tunnel-rel">{d.sublabel}</div>
      {d.onJump && (
        <button
          type="button"
          className="btn-xs nodrag nopan"
          style={{ marginTop: 4, width: '100%' }}
          onClick={(e) => {
            e.stopPropagation();
            d.onJump?.(d.remoteRootId);
          }}
        >
          <ExternalLink size={10} /> Otwórz blueprint
        </button>
      )}
      {isIn ? (
        <Handle
          id="portal-out"
          type="source"
          position={Position.Right}
          className="bp-pin bp-pin-tunnel"
          style={{ background: 'var(--ok)' }}
        />
      ) : (
        <Handle
          id="portal-in"
          type="target"
          position={Position.Left}
          className="bp-pin bp-pin-tunnel"
          style={{ background: 'var(--warn-strong)' }}
        />
      )}
    </div>
  );
}

const H_NODE_TYPES = {
  childNode: HierarchicalChildNode,
  portalNode: ExternalPortalNode,
};

function makeId(prefix: string): string {
  return `${prefix}-${Math.random().toString(36).slice(2, 8)}`;
}

const CROSS_REL_TYPES = [
  'READS_WRITES',
  'ROUTES_TO',
  'CALLS_API',
  'REQUIRES',
  'WRITES_TO',
  'READS_FROM',
  'CONNECTS_TO',
  'AUTHENTICATES_VIA',
  'REPLICATES_TO',
  'PUBLISHES_TO',
  'CONSUMES_FROM',
  'USES',
  'BASED_ON',
  'PROVIDES',
];

export function HierarchicalBlueprintWorkspace({
  parentNode,
  initialChildId,
  initialFieldKey,
  parentType,
  enabledRoles,
  allTypes,
  relationshipTypes,
  draftModel,
  vulnMatch,
  hasLegacyBlueprintToMigrate,
  onMigrateLegacy,
  onChangeDraftModel,
  onJumpToBlueprint,
}: HierarchicalBlueprintWorkspaceProps) {
  const [selectedChildId, setSelectedChildId] = useState<string | null>(initialChildId ?? null);
  const [selectedEdgeId, setSelectedEdgeId] = useState<string | null>(null);
  const [groupFilter, setGroupFilter] = useState<string>('ALL');
  const targetFieldRef = useRef<HTMLLabelElement>(null);

  // Cross-blueprint / main↔internal link creator state
  const [extLocalId, setExtLocalId] = useState<string>('');
  const [extDirection, setExtDirection] = useState<'outgoing' | 'incoming'>('outgoing');
  const [extRelType, setExtRelType] = useState<string>('READS_WRITES');
  const [extRemoteId, setExtRemoteId] = useState<string>('');

  const typeMap = useMemo(
    () => new Map(allTypes.map((t) => [`${t.key}@${t.version}`, t])),
    [allTypes]
  );
  const nodesById = useMemo(
    () => new Map(draftModel.components.map((c) => [c.id, c])),
    [draftModel.components]
  );

  const allowedChildTypes = useMemo(
    () => getAllowedChildTypes(parentType, allTypes, enabledRoles),
    [parentType, allTypes, enabledRoles]
  );

  const descendants = useMemo(
    () => getDescendants(parentNode.id, draftModel.components),
    [parentNode.id, draftModel.components]
  );

  const subtreeIds = useMemo(
    () => new Set<string>([parentNode.id, ...descendants.map((d) => d.id)]),
    [parentNode.id, descendants]
  );

  const { internalEdges, externalEdges } = useMemo(
    () => getExternalRelationshipsForSubtree(parentNode.id, draftModel),
    [parentNode.id, draftModel]
  );

  const groupField = parentType.hierarchy_rules?.group_field;
  const groups = useMemo(() => {
    if (!groupField) return [];
    const set = new Set<string>();
    for (const ch of descendants) {
      const gv = ch.properties[groupField];
      if (typeof gv === 'string' && gv.trim()) set.add(gv.trim());
    }
    return [...set].sort();
  }, [descendants, groupField]);

  const visibleChildren = useMemo(() => {
    if (groupFilter === 'ALL' || !groupField) return descendants;
    return descendants.filter((ch) => String(ch.properties[groupField] ?? '') === groupFilter);
  }, [descendants, groupFilter, groupField]);

  const cveCountMap = useMemo(() => {
    const map = new Map<string, number>();
    for (const cm of vulnMatch?.components ?? []) {
      map.set(cm.component_id, cm.vulnerability_count);
    }
    return map;
  }, [vulnMatch]);

  const misconfigCountMap = useMemo(() => {
    const map = new Map<string, number>();
    for (const m of vulnMatch?.misconfigurations ?? []) {
      map.set(m.component_id, (map.get(m.component_id) ?? 0) + 1);
    }
    return map;
  }, [vulnMatch]);

  // Targets outside this subtree for cross-blueprint & main-graph linking
  const externalTargets = useMemo(() => {
    const mainNodes: ComponentNode[] = [];
    const otherBlueprintGroups = new Map<string, { rootName: string; items: ComponentNode[] }>();

    for (const c of draftModel.components) {
      if (subtreeIds.has(c.id)) continue;
      if (!c.parent_id) {
        mainNodes.push(c);
      } else {
        const rootId = getRootAncestorId(c.id, nodesById);
        const rootName = nodesById.get(rootId)?.name ?? rootId;
        const bucket = otherBlueprintGroups.get(rootId) ?? { rootName, items: [] };
        bucket.items.push(c);
        otherBlueprintGroups.set(rootId, bucket);
      }
    }
    return {
      mainNodes: mainNodes.sort((a, b) => a.name.localeCompare(b.name)),
      otherBlueprintGroups: [...otherBlueprintGroups.values()].sort((a, b) =>
        a.rootName.localeCompare(b.rootName)
      ),
    };
  }, [draftModel.components, subtreeIds, nodesById]);

  const flowNodes: FlowNode[] = useMemo(() => {
    const nodes: FlowNode[] = [];
    const seenInPortals = new Map<string, number>();
    const seenOutPortals = new Map<string, number>();

    // Incoming external portals on left
    for (const ext of externalEdges) {
      if (ext.direction !== 'incoming' || ext.localNode.id === parentNode.id) continue;
      if (seenInPortals.has(ext.remoteNode.id)) continue;
      const idx = seenInPortals.size;
      seenInPortals.set(ext.remoteNode.id, idx);
      nodes.push({
        id: `portal-in-${ext.remoteNode.id}`,
        type: 'portalNode',
        position: { x: 16, y: 40 + idx * 125 },
        draggable: false,
        data: {
          direction: 'in',
          label: ext.remoteNode.name,
          sublabel: ext.isCrossBlueprint
            ? `z blueprintu: ${ext.remoteRoot.name}`
            : ext.remoteNode.type_key,
          isCrossBlueprint: ext.isCrossBlueprint,
          remoteRootId: ext.remoteRoot.id,
          onJump: onJumpToBlueprint,
        } satisfies ExternalPortalData,
      });
    }

    // Count unpositioned backend-default (0,0) children so batch imports still auto-spread cleanly,
    // while any dragged child (including y <= 0 or x <= 0) moves freely with zero boundary snap-back.
    let zeroOriginCount = 0;
    for (const ch of visibleChildren) {
      if (ch.layout && ch.layout.x === 0 && ch.layout.y === 0) {
        zeroOriginCount += 1;
      }
    }

    // Internal first-class child nodes
    visibleChildren.forEach((ch, idx) => {
      const ct = typeMap.get(`${ch.type_key}@${ch.type_version}`);
      const color = ct?.hierarchy_rules?.color ?? 'var(--accent)';
      const par = ch.parent_id && ch.parent_id !== parentNode.id ? nodesById.get(ch.parent_id) : undefined;
      const summaryParts: string[] = [];
      for (const [k, v] of Object.entries(ch.properties)) {
        if (k === 'description' || v === undefined || v === '' || typeof v === 'object') continue;
        summaryParts.push(`${k}=${typeof v === 'boolean' ? (v ? 'tak' : 'nie') : v}`);
        if (summaryParts.length >= 2) break;
      }
      const isBatchDefaultOrigin =
        zeroOriginCount > 1 && ch.layout?.x === 0 && ch.layout?.y === 0;
      const hasValidX =
        !isBatchDefaultOrigin && typeof ch.layout?.x === 'number' && Number.isFinite(ch.layout.x);
      const hasValidY =
        !isBatchDefaultOrigin && typeof ch.layout?.y === 'number' && Number.isFinite(ch.layout.y);
      const x = hasValidX ? ch.layout!.x : 260 + (idx % 3) * 230;
      const y = hasValidY ? ch.layout!.y : 40 + Math.floor(idx / 3) * 125;

      nodes.push({
        id: ch.id,
        type: 'childNode',
        position: { x, y },
        selected: selectedChildId === ch.id,
        data: {
          label: ch.name,
          typeLabel: ct?.label ?? ch.type_key,
          color,
          parentTag: par ? par.name : undefined,
          summary: summaryParts.join(' · '),
          cveCount: cveCountMap.get(ch.id) ?? 0,
          misconfigCount: misconfigCountMap.get(ch.id) ?? 0,
        } satisfies ChildFlowData,
      });
    });

    // Outgoing external portals on right
    const maxX = Math.max(760, ...visibleChildren.map((c) => (c.layout?.x ?? 260) + 270));
    for (const ext of externalEdges) {
      if (ext.direction !== 'outgoing' || ext.localNode.id === parentNode.id) continue;
      if (seenOutPortals.has(ext.remoteNode.id)) continue;
      const idx = seenOutPortals.size;
      seenOutPortals.set(ext.remoteNode.id, idx);
      nodes.push({
        id: `portal-out-${ext.remoteNode.id}`,
        type: 'portalNode',
        position: { x: maxX, y: 40 + idx * 125 },
        draggable: false,
        data: {
          direction: 'out',
          label: ext.remoteNode.name,
          sublabel: ext.isCrossBlueprint
            ? `w blueprincie: ${ext.remoteRoot.name}`
            : ext.remoteNode.type_key,
          isCrossBlueprint: ext.isCrossBlueprint,
          remoteRootId: ext.remoteRoot.id,
          onJump: onJumpToBlueprint,
        } satisfies ExternalPortalData,
      });
    }

    return nodes;
  }, [
    visibleChildren,
    externalEdges,
    parentNode.id,
    typeMap,
    nodesById,
    selectedChildId,
    cveCountMap,
    misconfigCountMap,
    onJumpToBlueprint,
  ]);

  const flowEdges: FlowEdge[] = useMemo(() => {
    const visibleIdSet = new Set(visibleChildren.map((c) => c.id));
    const edges: FlowEdge[] = [];

    // Internal relationships between visible child nodes
    for (const e of internalEdges) {
      if (!visibleIdSet.has(e.source) || !visibleIdSet.has(e.target)) continue;
      const isSel = selectedEdgeId === e.id;
      edges.push({
        id: e.id,
        source: e.source,
        target: e.target,
        label: e.properties.rabbitmq_routes ? 'Routing' : e.type_key,
        selected: isSel,
        animated: e.type_key === 'ROUTES_TO',
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: isSel ? 'var(--accent-soft)' : 'var(--accent)',
        },
        style: {
          stroke: isSel ? 'var(--accent-soft)' : 'var(--accent)',
          strokeWidth: isSel ? 2.6 : 1.8,
        },
      });
    }

    // External cross-blueprint & main↔internal edges touching visible child nodes
    for (const ext of externalEdges) {
      if (ext.localNode.id === parentNode.id || !visibleIdSet.has(ext.localNode.id)) continue;
      const isSel = selectedEdgeId === ext.edge.id;
      const src =
        ext.direction === 'incoming' ? `portal-in-${ext.remoteNode.id}` : ext.localNode.id;
      const tgt =
        ext.direction === 'incoming' ? ext.localNode.id : `portal-out-${ext.remoteNode.id}`;
      const col = ext.isCrossBlueprint ? 'var(--purple)' : 'var(--ok)';
      edges.push({
        id: ext.edge.id,
        source: src,
        target: tgt,
        label: `${ext.edge.type_key}${ext.isCrossBlueprint ? ' (cross-BP)' : ''}`,
        selected: isSel,
        animated: true,
        markerEnd: { type: MarkerType.ArrowClosed, color: isSel ? 'var(--warn)' : col },
        style: {
          stroke: isSel ? 'var(--warn)' : col,
          strokeWidth: isSel ? 2.6 : 2,
          strokeDasharray: '6 4',
        },
      });
    }

    return edges;
  }, [internalEdges, externalEdges, visibleChildren, parentNode.id, selectedEdgeId]);

  const selectedChild = selectedChildId
    ? descendants.find((c) => c.id === selectedChildId) ?? null
    : null;
  const selectedChildType = selectedChild
    ? typeMap.get(`${selectedChild.type_key}@${selectedChild.type_version}`)
    : undefined;
  const targetFieldKey = selectedChild?.id === initialChildId ? initialFieldKey : undefined;
  useEffect(() => {
    const field = targetFieldRef.current;
    if (field) {
      field.scrollIntoView({ block: 'nearest' });
      field.querySelector<HTMLElement>('input, select')?.focus({ preventScroll: true });
    }
  }, [targetFieldKey, selectedChildType]);

  const selectedEdge = selectedEdgeId
    ? draftModel.relationships.find((e) => e.id === selectedEdgeId) ?? null
    : null;
  const selectedRoutes = selectedEdge?.properties.rabbitmq_routes as RabbitMQRoute[] | undefined;

  const handleAddChild = (childType: ComponentTypeDef) => {
    // Pick sensible default parent inside this subtree if child allows nesting in a selected or existing sub-container
    const allowedParents = childType.hierarchy_rules?.allowed_parent_types ?? [];
    let targetParentId = parentNode.id;
    if (allowedParents.length > 0 && !allowedParents.includes(parentNode.type_key)) {
      const container = descendants.find((d) => allowedParents.includes(d.type_key));
      if (container) targetParentId = container.id;
    } else if (
      selectedChild &&
      allowedParents.includes(selectedChild.type_key) &&
      selectedChild.id !== parentNode.id
    ) {
      targetParentId = selectedChild.id;
    }

    const baseName = `${childType.key.replace(/^(rabbitmq|pg|k8s|artifactory)_/, '')}-${descendants.length + 1}`;
    const existingNames = new Set(
      draftModel.components
        .filter((c) => (c.parent_id ?? null) === targetParentId)
        .map((c) => c.name)
    );
    let name = baseName;
    let idx = 2;
    while (existingNames.has(name)) name = `${baseName}-${idx++}`;

    const defaultProps: Record<string, PropValue> = {};
    for (const [k, field] of Object.entries(childType.schema.properties)) {
      if (field.default !== undefined) defaultProps[k] = field.default;
    }
    if (groupField && childType.schema.properties[groupField]) {
      const parentGroup = nodesById.get(targetParentId)?.properties[groupField];
      if (targetParentId !== parentNode.id && typeof parentGroup === 'string') {
        defaultProps[groupField] = parentGroup;
      } else if (groupFilter !== 'ALL') {
        defaultProps[groupField] = groupFilter;
      }
    }

    const created: ComponentNode = {
      id: makeId(childType.key.slice(0, 14)),
      name,
      type_key: childType.key,
      type_version: childType.version,
      parent_id: targetParentId,
      properties: defaultProps,
      layout: {
        x: 260 + (descendants.length % 3) * 230,
        y: 45 + Math.floor(descendants.length / 3) * 125,
      },
    };
    onChangeDraftModel((m) => ({
      ...m,
      components: [...m.components, created],
    }));
    setSelectedChildId(created.id);
    setSelectedEdgeId(null);
  };

  const handleUpdateChild = (
    childId: string,
    patch: Partial<Pick<ComponentNode, 'name' | 'parent_id'>> & {
      propKey?: string;
      propVal?: PropValue | undefined;
    }
  ) => {
    onChangeDraftModel((m) => ({
      ...m,
      components: m.components.map((c) => {
        if (c.id !== childId) return c;
        const nextProps = { ...c.properties };
        if (patch.propKey !== undefined) {
          if (patch.propVal === undefined || patch.propVal === '') {
            delete nextProps[patch.propKey];
          } else {
            nextProps[patch.propKey] = patch.propVal;
          }
        }
        return {
          ...c,
          ...(patch.name !== undefined ? { name: patch.name } : {}),
          ...(patch.parent_id !== undefined ? { parent_id: patch.parent_id } : {}),
          properties: nextProps,
        };
      }),
    }));
  };

  const handleDeleteChild = (childId: string) => {
    const nested = getDescendants(childId, draftModel.components);
    const removeIds = new Set<string>([childId, ...nested.map((d) => d.id)]);
    onChangeDraftModel((m) => {
      const removeRefs = new Set<string>(removeIds);
      for (const comp of m.components) {
        if (removeIds.has(comp.id) && comp.component_uid) {
          removeRefs.add(comp.component_uid);
        }
      }
      return {
        ...m,
        components: m.components
          .filter((c) => !removeIds.has(c.id))
          .map((c) => {
            const rawStack = c.properties.runtime_stack;
            if (!Array.isArray(rawStack)) return c;
            const rstack = rawStack as RuntimeStackItem[];
            const cleaned: RuntimeStackItem[] = rstack.filter(
              (item) =>
                !(
                  item &&
                  typeof item === 'object' &&
                  item.representation === 'reference' &&
                  typeof item.component_ref === 'string' &&
                  removeRefs.has(item.component_ref)
                )
            );
            if (cleaned.length === rstack.length) return c;
            return { ...c, properties: { ...c.properties, runtime_stack: cleaned } };
          }),
        relationships: m.relationships.filter(
          (e) => !removeIds.has(e.source) && !removeIds.has(e.target)
        ),
      };
    });
    setSelectedChildId(null);
  };

  const handleNodesChange = (changes: NodeChange[]) => {
    const posChanges = changes.filter((c) => c.type === 'position' && c.position);
    if (posChanges.length === 0) return;
    const updated = applyNodeChanges(posChanges, flowNodes);
    const posMap = new Map(
      updated.map((u) => [u.id, { x: Math.round(u.position.x), y: Math.round(u.position.y) }])
    );
    onChangeDraftModel((m) => ({
      ...m,
      components: m.components.map((c) => {
        const pos = posMap.get(c.id);
        return pos ? { ...c, layout: pos } : c;
      }),
    }));
  };

  const handleConnect = (conn: Connection) => {
    if (!conn.source || !conn.target || conn.source === conn.target) return;
    if (conn.source.startsWith('portal-') || conn.target.startsWith('portal-')) return;
    const srcNode = nodesById.get(conn.source);
    const srcType = srcNode ? typeMap.get(`${srcNode.type_key}@${srcNode.type_version}`) : undefined;
    const relType = srcType?.hierarchy_rules?.default_rel_type ?? 'ROUTES_TO';
    const exists = draftModel.relationships.some(
      (e) => e.source === conn.source && e.target === conn.target && e.type_key === relType
    );
    if (exists) return;
    const created: RelationshipEdge = {
      id: makeId('rel'),
      source: conn.source,
      target: conn.target,
      type_key: relType,
      properties: {},
    };
    onChangeDraftModel((m) => ({
      ...m,
      relationships: [...m.relationships, created],
    }));
    setSelectedEdgeId(created.id);
    setSelectedChildId(null);
  };

  const handleCreateExternalEdge = () => {
    const localId = extLocalId || selectedChildId || descendants[0]?.id;
    if (!localId || !extRemoteId) return;
    const source = extDirection === 'outgoing' ? localId : extRemoteId;
    const target = extDirection === 'outgoing' ? extRemoteId : localId;
    if (source === target) return;
    const exists = draftModel.relationships.some(
      (e) => e.source === source && e.target === target && e.type_key === extRelType
    );
    if (exists) return;
    const created: RelationshipEdge = {
      id: makeId('rel-xbp'),
      source,
      target,
      type_key: extRelType,
      properties: {
        description: `Relacja hierarchiczna (${nodesById.get(source)?.name ?? source} → ${nodesById.get(target)?.name ?? target})`,
      },
    };
    onChangeDraftModel((m) => ({
      ...m,
      relationships: [...m.relationships, created],
    }));
    setSelectedEdgeId(created.id);
  };

  const handleDeleteEdge = (edgeId: string) => {
    onChangeDraftModel((m) => ({
      ...m,
      relationships: m.relationships.filter((e) => e.id !== edgeId),
    }));
    setSelectedEdgeId(null);
  };

  // Allowed nested parents for the currently selected child inside this subtree
  const validParentsForSelected = useMemo(() => {
    if (!selectedChild || !selectedChildType) return [];
    const allowed = selectedChildType.hierarchy_rules?.allowed_parent_types ?? [];
    const ownDesc = new Set(getDescendants(selectedChild.id, draftModel.components).map((d) => d.id));
    ownDesc.add(selectedChild.id);
    return [parentNode, ...descendants].filter(
      (cand) =>
        !ownDesc.has(cand.id) &&
        (allowed.length === 0 || allowed.includes(cand.type_key))
    );
  }, [selectedChild, selectedChildType, parentNode, descendants, draftModel.components]);

  const totalChildCves = descendants.reduce((acc, ch) => acc + (cveCountMap.get(ch.id) ?? 0), 0);
  const totalChildMis = descendants.reduce(
    (acc, ch) => acc + (misconfigCountMap.get(ch.id) ?? 0),
    0
  );
  const crossBpCount = externalEdges.filter((e) => e.localNode.id !== parentNode.id).length;

  return (
    <div className="bp-logical-layout">
      {/* Left Palette: Declarative Allowed Child Types + Cross-Blueprint Linker */}
      <aside className="bp-side-panel bp-palette-panel">
        <div className="bp-panel-head">
          <strong>
            <GitBranch size={13} /> Zasoby blueprintu
          </strong>
          <span className="unit-tag">{descendants.length}</span>
        </div>

        <small className="field-hint">
          Pełnoprawne zasoby wewnętrzne domeny{' '}
          <strong>{parentType.blueprint_domain ?? parentType.key}</strong> - widoczne w analizach,
          symulacjach, analizie zależności i porównywaniu modeli.
        </small>

        {hasLegacyBlueprintToMigrate && onMigrateLegacy && (
          <div className="bp-cve-preview" style={{ borderColor: 'var(--warn-border)' }}>
            <strong style={{ fontSize: 11, color: 'var(--warn-text)' }}>
              Wykryto starszy format blueprintu
            </strong>
            <small className="muted-text">
              Przekonwertuj obiekty z legacy <code>logical_blueprint</code> na pełnoprawne zasoby
              hierarchiczne.
            </small>
            <button
              type="button"
              className="btn-xs btn-primary"
              style={{ marginTop: 4 }}
              onClick={onMigrateLegacy}
            >
              <RefreshCw size={11} /> Zmigruj do hierarchii
            </button>
          </div>
        )}

        <div className="bp-sec-label">Dodaj zasób wewnętrzny</div>
        <div className="bp-palette-list">
          {allowedChildTypes.map((ct) => (
            <button
              key={ct.key}
              type="button"
              className="bp-palette-btn"
              onClick={() => handleAddChild(ct)}
              title={`Dodaj pełnoprawny zasób typu ${ct.label}`}
            >
              <span
                className="rel-dot"
                style={{ background: ct.hierarchy_rules?.color ?? 'var(--accent)' }}
              />
              <span>{ct.label}</span>
              <Plus size={12} style={{ marginLeft: 'auto', opacity: 0.7 }} />
            </button>
          ))}
        </div>

        {/* Cross-Blueprint & Main↔Internal Relationship Creator */}
        <div className="bp-sec-label" style={{ marginTop: 10 }}>
          <Link2 size={11} style={{ marginRight: 4 }} />
          Relacja zewnętrzna / Cross-Blueprint
        </div>
        <div className="bp-cross-form">
          <select
            value={extLocalId || selectedChildId || descendants[0]?.id || ''}
            onChange={(e) => setExtLocalId(e.target.value)}
            disabled={descendants.length === 0}
            title="Zasób w tym blueprincie"
          >
            {descendants.length === 0 && <option value="">Dodaj najpierw zasób...</option>}
            {descendants.map((ch) => (
              <option key={ch.id} value={ch.id}>
                {ch.name} ({ch.type_key})
              </option>
            ))}
          </select>

          <div className="bp-cross-row">
            <select
              value={extDirection}
              onChange={(e) => setExtDirection(e.target.value as 'outgoing' | 'incoming')}
            >
              <option value="outgoing">wychodząca →</option>
              <option value="incoming">← przychodząca</option>
            </select>
            <select value={extRelType} onChange={(e) => setExtRelType(e.target.value)}>
              {CROSS_REL_TYPES.filter((rk) =>
                relationshipTypes.length === 0 ? true : relationshipTypes.some((rt) => rt.key === rk)
              ).map((rk) => (
                <option key={rk} value={rk}>
                  {rk}
                </option>
              ))}
            </select>
          </div>

          <select
            value={extRemoteId}
            onChange={(e) => setExtRemoteId(e.target.value)}
            title="Komponent główny lub zasób innego blueprintu"
          >
            <option value="">Wybierz cel (graf główny / inny blueprint)...</option>
            {externalTargets.mainNodes.length > 0 && (
              <optgroup label="Komponenty na głównym grafie">
                {externalTargets.mainNodes.map((mn) => (
                  <option key={mn.id} value={mn.id}>
                    {mn.name} ({mn.type_key})
                  </option>
                ))}
              </optgroup>
            )}
            {externalTargets.otherBlueprintGroups.map((grp) => (
              <optgroup key={grp.rootName} label={`Blueprint: ${grp.rootName}`}>
                {grp.items.map((it) => (
                  <option key={it.id} value={it.id}>
                    ↳ {it.name} ({it.type_key})
                  </option>
                ))}
              </optgroup>
            ))}
          </select>

          <button
            type="button"
            className="btn-xs btn-primary"
            style={{ width: '100%' }}
            disabled={descendants.length === 0 || !extRemoteId}
            onClick={handleCreateExternalEdge}
          >
            <Plus size={12} /> Utwórz zależność
          </button>
        </div>

        {/* Rollup metrics */}
        <div className="bp-cve-preview" style={{ marginTop: 'auto' }}>
          <strong style={{ fontSize: 11 }}>Propagacja do {parentNode.name}</strong>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4, marginTop: 4 }}>
            <span className="chip">{descendants.length} zasobów</span>
            <span className="chip chip-accent">{crossBpCount} pow. zew.</span>
            {totalChildCves > 0 && <span className="chip chip-crit">{totalChildCves} CVE</span>}
            {totalChildMis > 0 && <span className="chip chip-warn">{totalChildMis} błędów</span>}
          </div>
        </div>
      </aside>

      {/* Center: Group filter bar + Interactive ReactFlow Canvas */}
      <section className="bp-flow-center">
        <div className="bp-vhost-bar">
          <span className="bp-sec-label" style={{ margin: 0 }}>
            {groupField ? `Filtr (${groupField}):` : 'Widok zasobów:'}
          </span>
          <button
            type="button"
            className={`bp-vhost-pill${groupFilter === 'ALL' ? ' active' : ''}`}
            onClick={() => setGroupFilter('ALL')}
          >
            Wszystkie ({descendants.length})
          </button>
          {groups.map((g) => (
            <button
              key={g}
              type="button"
              className={`bp-vhost-pill${groupFilter === g ? ' active' : ''}`}
              onClick={() => setGroupFilter(g)}
            >
              {g}
            </button>
          ))}
        </div>

        <div className="bp-flow-canvas">
          <ReactFlowProvider>
            <ReactFlow
              nodes={flowNodes}
              edges={flowEdges}
              nodeTypes={H_NODE_TYPES}
              onNodesChange={handleNodesChange}
              onConnect={handleConnect}
              onNodeClick={(_, n) => {
                if (n.id.startsWith('portal-')) return;
                setSelectedChildId(n.id);
                setSelectedEdgeId(null);
              }}
              onEdgeClick={(_, e) => {
                setSelectedEdgeId(e.id);
                setSelectedChildId(null);
              }}
              onPaneClick={() => {
                setSelectedChildId(null);
                setSelectedEdgeId(null);
              }}
              fitView
              minZoom={0.2}
              maxZoom={1.8}
            >
              <Background variant={BackgroundVariant.Dots} gap={18} size={1.1} color="var(--canvas-dot)" />
              <Controls showInteractive={false} />
            </ReactFlow>
          </ReactFlowProvider>
        </div>
      </section>

      {/* Right Inspector: Selected Child Resource or Relationship */}
      <aside className="bp-side-panel bp-inspector-panel">
        {selectedChild && selectedChildType ? (
          <div className="bp-details-form">
            <div className="bp-panel-head">
              <strong>{selectedChildType.label}</strong>
              <div style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                {onJumpToBlueprint &&
                  selectedChildType.presentation_scope !== 'blueprint_only' && (
                    <button
                      type="button"
                      className="btn-xs"
                      title="Otwórz Stos technologiczny i Blueprint tego komponentu"
                      onClick={() => onJumpToBlueprint(selectedChild.id)}
                    >
                      <ExternalLink size={12} /> Otwórz Blueprint
                    </button>
                  )}
                <button
                  type="button"
                  className="icon-btn icon-btn-danger"
                  title="Usuń zasób wewnętrzny"
                  onClick={() => handleDeleteChild(selectedChild.id)}
                >
                  <Trash2 size={13} />
                </button>
              </div>
            </div>

            <label className="prop-field">
              <span>Nazwa zasobu</span>
              <input
                value={selectedChild.name}
                onChange={(e) => handleUpdateChild(selectedChild.id, { name: e.target.value })}
              />
            </label>

            {validParentsForSelected.length > 1 && (
              <label className="prop-field">
                <span>Kontener nadrzędny (parent_id)</span>
                <select
                  value={selectedChild.parent_id ?? parentNode.id}
                  onChange={(e) =>
                    handleUpdateChild(selectedChild.id, { parent_id: e.target.value })
                  }
                >
                  {validParentsForSelected.map((vp) => (
                    <option key={vp.id} value={vp.id}>
                      {vp.id === parentNode.id ? `${vp.name} (główny)` : `↳ ${vp.name} (${vp.type_key})`}
                    </option>
                  ))}
                </select>
              </label>
            )}

            <div className="bp-sec-label" style={{ marginTop: 6 }}>
              Parametry i konfiguracja
            </div>
            {Object.entries(selectedChildType.schema.properties).map(([key, field]) => {
              const val = selectedChild.properties[key];
              const isTargetField = key === targetFieldKey;
              return (
                <label
                  className={`prop-field${isTargetField ? ' prop-field-highlight' : ''}`}
                  key={key}
                  ref={isTargetField ? targetFieldRef : undefined}
                >
                  <div className="prop-field-label">
                    <span>{field.title ?? key}</span>
                    {field['x-unit'] && <span className="unit-tag">{field['x-unit']}</span>}
                  </div>
                  {field.enum ? (
                    <select
                      value={val === undefined ? '' : String(val)}
                      onChange={(e) =>
                        handleUpdateChild(selectedChild.id, {
                          propKey: key,
                          propVal: e.target.value || undefined,
                        })
                      }
                    >
                      <option value="">Nieznane</option>
                      {field.enum.map((opt) => (
                        <option key={String(opt)} value={String(opt)}>
                          {ENUM_LABELS[String(opt)] ?? String(opt)}
                        </option>
                      ))}
                    </select>
                  ) : field.type === 'boolean' ? (
                    <select
                      value={val === undefined ? '' : String(val)}
                      onChange={(e) =>
                        handleUpdateChild(selectedChild.id, {
                          propKey: key,
                          propVal: e.target.value === '' ? undefined : e.target.value === 'true',
                        })
                      }
                    >
                      <option value="">Nieznane</option>
                      <option value="true">Tak</option>
                      <option value="false">Nie</option>
                    </select>
                  ) : (
                    <input
                      type={field.type === 'integer' || field.type === 'number' ? 'number' : 'text'}
                      step={field.type === 'integer' ? 1 : 'any'}
                      min={field.minimum}
                      max={field.maximum}
                      value={val === undefined ? '' : String(val)}
                      placeholder="Nieznane"
                      onChange={(e) => {
                        const raw = e.target.value;
                        if (raw === '') {
                          handleUpdateChild(selectedChild.id, { propKey: key, propVal: undefined });
                        } else if (field.type === 'integer' || field.type === 'number') {
                          const num = Number(raw);
                          if (!Number.isNaN(num)) {
                            handleUpdateChild(selectedChild.id, { propKey: key, propVal: num });
                          }
                        } else {
                          handleUpdateChild(selectedChild.id, { propKey: key, propVal: raw });
                        }
                      }}
                    />
                  )}
                </label>
              );
            })}
          </div>
        ) : selectedEdge ? (
          <div className="bp-details-form">
            <div className="bp-panel-head">
              <strong>Relacja ({selectedEdge.type_key})</strong>
              <button
                type="button"
                className="icon-btn icon-btn-danger"
                title="Usuń relację"
                onClick={() => handleDeleteEdge(selectedEdge.id)}
              >
                <Trash2 size={13} />
              </button>
            </div>
            <div className="bp-cve-preview">
              <div style={{ fontSize: 12 }}>
                <strong>{nodesById.get(selectedEdge.source)?.name ?? selectedEdge.source}</strong>
                <br />
                <span className="muted-text">──[{selectedEdge.type_key}]──▶</span>
                <br />
                <strong>{nodesById.get(selectedEdge.target)?.name ?? selectedEdge.target}</strong>
              </div>
            </div>
            {Array.isArray(selectedRoutes) && selectedRoutes.length > 0 && (
              <div className="bp-cve-preview">
                <strong>Klucze routingu</strong>
                <ul>
                  {selectedRoutes.map(({ kind, routing_key }) => (
                    <li key={JSON.stringify([kind, routing_key])}>
                      {kind === 'dead_letter' ? 'DLX · ' : ''}
                      {routing_key ?? 'Klucz oryginalny'}{routing_key === '' ? 'Pusty klucz' : ''}
                    </li>
                  ))}
                </ul>
              </div>
            )}
            <label className="prop-field">
              <span>Opis połączenia</span>
              <input
                value={String(selectedEdge.properties.description ?? '')}
                onChange={(e) => {
                  const v = e.target.value;
                  onChangeDraftModel((m) => ({
                    ...m,
                    relationships: m.relationships.map((r) =>
                      r.id === selectedEdge.id
                        ? { ...r, properties: { ...r.properties, description: v } }
                        : r
                    ),
                  }));
                }}
              />
            </label>
          </div>
        ) : (
          <div className="bp-details-form">
            <div className="bp-panel-head">
              <strong>
                <ShieldAlert size={13} /> Przegląd hierarchii
              </strong>
            </div>
            <small className="field-hint">
              Kliknij zasób na płótnie, aby edytować jego konfigurację, lub przeciągnij gniazdo WY →
              WE, aby utworzyć relację. Użyj sekcji po lewej, aby połączyć zasób z komponentem na
              głównym grafie lub w innym blueprincie.
            </small>
            {externalEdges.filter((e) => e.localNode.id !== parentNode.id).length > 0 && (
              <>
                <div className="bp-sec-label" style={{ marginTop: 8 }}>
                  Aktywne połączenia zewnętrzne
                </div>
                <div className="bp-tree-list">
                  {externalEdges
                    .filter((e) => e.localNode.id !== parentNode.id)
                    .map((ext) => (
                      <div
                        key={ext.edge.id}
                        className="bp-tree-item"
                        onClick={() => setSelectedEdgeId(ext.edge.id)}
                      >
                        <div className="bp-tree-text">
                          <strong>
                            {ext.direction === 'outgoing'
                              ? `${ext.localNode.name} → ${ext.remoteNode.name}`
                              : `${ext.remoteNode.name} → ${ext.localNode.name}`}
                          </strong>
                          <small>
                            {ext.edge.type_key} ·{' '}
                            {ext.isCrossBlueprint
                              ? `Blueprint: ${ext.remoteRoot.name}`
                              : 'Główny graf'}
                          </small>
                        </div>
                        <button
                          type="button"
                          className="icon-btn icon-btn-danger"
                          title="Usuń powiązanie"
                          onClick={(e) => {
                            e.stopPropagation();
                            handleDeleteEdge(ext.edge.id);
                          }}
                        >
                          <Trash2 size={11} />
                        </button>
                      </div>
                    ))}
                </div>
              </>
            )}
          </div>
        )}
      </aside>
    </div>
  );
}
