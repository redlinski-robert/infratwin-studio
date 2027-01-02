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
  Bot,
  Check,
  CheckCircle2,
  Code2,
  Copy,
  Cpu,
  Download,
  ExternalLink,
  FileUp,
  GitBranch,
  Layers,
  Link2,
  Play,
  Plus,
  RefreshCw,
  RotateCcw,
  Save,
  ShieldAlert,
  Trash2,
  Upload,
  Workflow,
  X,
  XCircle,
} from 'lucide-react';
import { api } from '../api/client';
import { useI18n } from '../i18n';
import { workspaceStore } from '../state/workspaceStore';
import type {
  BehaviorFlowBlockMeta,
  BehaviorFlowItem,
  BlueprintEditorTab,
  BlueprintNode,
  BlueprintPinType,
  BlueprintWire,
  ComponentNode,
  ComponentPropValue,
  ComponentTypeDef,
  DiscoveryChangeItem,
  DiscoveryInput,
  DiscoveryInventoryChange,
  DiscoveryInventoryRelationshipChange,
  DiscoveryConnector,
  DiscoveryProbeResult,
  IacExportFormat,
  IacExportResult,
  IacImportFormat,
  InfraModel,
  LogicalBlueprint,
  MisconfigCatalogItem,
  ModelVulnerabilityMatchResponse,
  ProxmoxInventoryLink,
  PropValue,
  RelationshipEdge,
  RelationshipTypeDef,
  RuntimeStackItem,
  RuntimeSubRole,
  SignalDefinitionItem,
  StackRelationKind,
  TechnologyCatalogItem,
  TechnologyCatalogResponse,
  TechnologyStackSpec,
} from '../types/infratwin';
import {
  UnrealFlowGraphEditor,
  normalizeFlowNodesForApi,
  resolveEntryNodeId,
  type FlowGraphEdgeSpec,
  type FlowGraphNodeSpec,
} from './UnrealFlowGraphEditor';
import { downloadTextFile, formatCvss } from '../utils/format';
import { getAllowedChildTypes, getDescendants } from '../utils/hierarchy';
import {
  getComponentIacProfile,
  isIacImportFormatAllowed,
} from '../utils/componentIacProfile';
import { getInventoryImportSource, type InventoryImportSource } from '../utils/inventoryImport';
import { DiscoveryChecklistModal, getConnectorSample } from './DiscoveryChecklistModal';
import { HierarchicalBlueprintWorkspace } from './HierarchicalBlueprintWorkspace';
import { ManualLinkControl } from './ManualLinkControl';
import {
  BLUEPRINT_PALETTES,
  PIN_STYLES,
  RUNTIME_ROLE_COLORS,
  RUNTIME_ROLE_LABELS,
  STACK_ORIGIN_LABELS,
  STACK_PATCH_LABELS,
  STACK_RELATION_LABELS,
  buildDefaultLogicalBlueprint,
  buildDefaultRuntimeStackFromProfile,
  compileComponentBlueprint,
  findStackRefTarget,
  getConditionalStackNotes,
  inferBlueprintPreset,
  readLogicalBlueprint,
  readRuntimeStack,
  stackSpecToItem,
} from '../utils/blueprints';

let cachedTechnologyCatalog: TechnologyCatalogResponse | null = null;
let technologyCatalogPromise: Promise<TechnologyCatalogResponse | null> | null = null;

function loadTechnologyCatalogOnce(): Promise<TechnologyCatalogResponse | null> {
  if (cachedTechnologyCatalog) return Promise.resolve(cachedTechnologyCatalog);
  if (!technologyCatalogPromise) {
    technologyCatalogPromise = api
      .getTechnologyCatalog()
      .then((res) => {
        cachedTechnologyCatalog = res;
        return res;
      })
      .catch(() => {
        technologyCatalogPromise = null;
        return null;
      });
  }
  return technologyCatalogPromise;
}

function inferRoleAndRelationForTarget(
  target: ComponentNode,
  targetType: ComponentTypeDef | undefined
): { role: RuntimeSubRole; relation_kind: StackRelationKind } {
  const tk = target.type_key;
  const cat = targetType?.category ?? '';
  if (cat === 'Operating system' || ['windows_server', 'ubuntu', 'debian', 'almalinux'].includes(tk)) {
    return { role: 'operating_system', relation_kind: 'runs_on' };
  }
  if (['proxmox', 'vmware_esxi', 'vmware_workstation', 'hyperv'].includes(tk)) {
    return { role: 'hypervisor', relation_kind: 'runs_on' };
  }
  if (['docker', 'podman'].includes(tk)) {
    return { role: 'container_runtime', relation_kind: 'runs_on' };
  }
  if (['kubernetes', 'managed_k8s'].includes(tk)) {
    return { role: 'cluster_manager', relation_kind: 'runs_on' };
  }
  if (cat === 'Database') {
    return { role: 'metadata_db', relation_kind: 'uses' };
  }
  if (cat === 'Identity & IAM' || tk === 'active_directory') {
    return { role: 'management_service', relation_kind: 'uses' };
  }
  return { role: 'system_service', relation_kind: 'uses' };
}

interface ComponentBlueprintModalProps {
  open: boolean;
  projectId?: string;
  initialTab: BlueprintEditorTab;
  importOnly?: boolean;
  importSource?: InventoryImportSource;
  observationTwinId?: string;
  focusChildId?: string;
  focusChildField?: string;
  node: ComponentNode | null;
  nodeType: ComponentTypeDef | undefined;
  allTypes?: ComponentTypeDef[];
  relationshipTypes?: RelationshipTypeDef[];
  model: InfraModel;
  vulnMatch: ModelVulnerabilityMatchResponse | null;
  externalSyncVersion?: number;
  onTabChange?: (tab: BlueprintEditorTab) => void;
  onGroupChange?: (group: string) => void;
  onBlueprintSnapshot?: (componentId: string, bp: LogicalBlueprint) => void;
  onOpenAi?: () => void;
  onSwitchBlueprint?: (componentId: string) => void;
  onClose: () => void;
  onApplyInventory: (model: InfraModel, count: number) => void;
  onObservationSaved?: (scopeId: string) => void;
  onSave: (
    componentId: string,
    nextStack: RuntimeStackItem[],
    nextBlueprint: LogicalBlueprint,
    extraProps?: Record<string, ComponentPropValue>,
    nextHierarchicalModel?: InfraModel
  ) => void;
}

interface BpNodeRenderData {
  [key: string]: unknown;
  label: string;
  kindLabel: string;
  color: string;
  pinType: BlueprintPinType;
  summary: string;
  hasDlxPin?: boolean;
  hasWarning?: boolean;
}

function BlueprintInnerNode({ data, selected }: NodeProps) {
  const d = data as BpNodeRenderData;
  const pinColor = PIN_STYLES[d.pinType]?.color ?? 'var(--accent)';
  return (
    <div
      className={`bp-flow-node${selected ? ' bp-node-selected' : ''}${d.hasWarning ? ' bp-node-warn' : ''}`}
      style={{ '--bp-accent': d.color } as React.CSSProperties}
    >
      <Handle
        id="in-main"
        type="target"
        position={Position.Left}
        className="bp-pin bp-pin-in"
        style={{ background: pinColor }}
        title={`Wejście (${PIN_STYLES[d.pinType]?.label ?? d.pinType})`}
      />
      <div className="bp-flow-head">
        <span className="bp-kind-tag">{d.kindLabel}</span>
        {d.hasWarning && <AlertTriangle size={12} className="text-warn" />}
      </div>
      <div className="bp-flow-body">
        <div className="bp-flow-title" title={d.label}>
          {d.label}
        </div>
        {d.summary && <div className="bp-flow-sub">{d.summary}</div>}
      </div>
      <Handle
        id="out-main"
        type="source"
        position={Position.Right}
        className="bp-pin bp-pin-out"
        style={{ background: pinColor, top: d.hasDlxPin ? '40%' : '50%' }}
        title={`Wyjście (${PIN_STYLES[d.pinType]?.label ?? d.pinType})`}
      />
      {d.hasDlxPin && (
        <Handle
          id="out-dlx"
          type="source"
          position={Position.Right}
          className="bp-pin bp-pin-dlx"
          style={{ background: PIN_STYLES.dlx.color, top: '76%' }}
          title="Wyjście Dead-Letter (DLX)"
        />
      )}
    </div>
  );
}

interface TunnelNodeData {
  [key: string]: unknown;
  direction: 'in' | 'out';
  label: string;
  relType: string;
}

function BlueprintTunnelNode({ data }: NodeProps) {
  const d = data as TunnelNodeData;
  const isIn = d.direction === 'in';
  return (
    <div className={`bp-tunnel-node bp-tunnel-${d.direction}`}>
      <div className="bp-tunnel-tag">
        <ArrowRightCircle size={11} /> {isIn ? 'TUNEL WEJŚCIA (GŁÓWNY GRAF)' : 'TUNEL WYJŚCIA (GŁÓWNY GRAF)'}
      </div>
      <div className="bp-tunnel-name">{d.label}</div>
      <div className="bp-tunnel-rel">{d.relType}</div>
      {isIn ? (
        <Handle
          id="tunnel-out"
          type="source"
          position={Position.Right}
          className="bp-pin bp-pin-tunnel"
          style={{ background: 'var(--ok)' }}
          title="Połącz z obiektem wewnątrz Blueprintu"
        />
      ) : (
        <Handle
          id="tunnel-in"
          type="target"
          position={Position.Left}
          className="bp-pin bp-pin-tunnel"
          style={{ background: 'var(--warn-strong)' }}
          title="Wyprowadź przepływ do komponentu na głównym grafie"
        />
      )}
    </div>
  );
}

const BP_NODE_TYPES = {
  bpNode: BlueprintInnerNode,
  bpTunnel: BlueprintTunnelNode,
};

function uid(prefix: string): string {
  return `${prefix}-${Math.random().toString(36).slice(2, 8)}`;
}

export function ComponentBlueprintModal({
  open,
  projectId,
  initialTab,
  importOnly = false,
  importSource,
  observationTwinId,
  focusChildId,
  focusChildField,
  node,
  nodeType,
  allTypes = [],
  relationshipTypes = [],
  model,
  vulnMatch,
  externalSyncVersion = 0,
  onTabChange,
  onGroupChange,
  onBlueprintSnapshot,
  onOpenAi,
  onSwitchBlueprint,
  onClose,
  onApplyInventory,
  onObservationSaved,
  onSave,
}: ComponentBlueprintModalProps) {
  const { locale, t } = useI18n();
  const isBusinessComponent = (nodeType?.category ?? '').toLowerCase() === 'business';
  const [tab, setTab] = useState<BlueprintEditorTab>(isBusinessComponent ? 'business_flow' : initialTab);
  // Business Process Unreal Flow state (persisted to Behavior Flows without mutating Twin.revision)
  const [bizFlowRecord, setBizFlowRecord] = useState<BehaviorFlowItem | null>(null);
  const [bizAvailableFlows, setBizAvailableFlows] = useState<BehaviorFlowItem[]>([]);
  const [bizFlowLoading, setBizFlowLoading] = useState(false);
  const [bizFlowSaving, setBizFlowSaving] = useState(false);
  const [bizFlowError, setBizFlowError] = useState('');
  const [bizFlowSavedMsg, setBizFlowSavedMsg] = useState('');
  const [bizFlowName, setBizFlowName] = useState('');
  const [bizFlowSla, setBizFlowSla] = useState('2500');
  const [bizFlowNodes, setBizFlowNodes] = useState<FlowGraphNodeSpec[]>([]);
  const [bizFlowEdges, setBizFlowEdges] = useState<FlowGraphEdgeSpec[]>([]);
  const [bizBlockCatalog, setBizBlockCatalog] = useState<BehaviorFlowBlockMeta[]>([]);
  const [bizSignals, setBizSignals] = useState<SignalDefinitionItem[]>([]);
  const [stack, setStack] = useState<RuntimeStackItem[]>([]);
  const [stackTouched, setStackTouched] = useState(false);
  const [enabledRoles, setEnabledRoles] = useState<string[]>([]);
  const [techCatalog, setTechCatalog] = useState<TechnologyCatalogResponse | null>(cachedTechnologyCatalog);
  const [bp, setBp] = useState<LogicalBlueprint | null>(null);
  const [draftModel, setDraftModel] = useState<InfraModel>(model);
  const latestModel = useRef(model);
  latestModel.current = model;
  const [draftModelTouched, setDraftModelTouched] = useState(false);
  const [selectedStackId, setSelectedStackId] = useState<string | null>(null);
  const [activeGroup, setActiveGroup] = useState<string>('/prod');
  const [newGroupName, setNewGroupName] = useState('');
  const [selectedBpNodeId, setSelectedBpNodeId] = useState<string | null>(null);
  const [selectedWireId, setSelectedWireId] = useState<string | null>(null);
  const [showCompileDrawer, setShowCompileDrawer] = useState(false);

  // Context-aware IaC profile per component type/category (backend `iac_profile` is single source of truth)
  const iacProfile = useMemo(
    () => getComponentIacProfile(node?.type_key ?? '', nodeType?.category, nodeType?.iac_profile),
    [node?.type_key, nodeType?.category, nodeType?.iac_profile]
  );

  // Per-component IaC export/import state
  const [iacExportFormat, setIacExportFormat] = useState<IacExportFormat>(iacProfile.defaultExportFormat);
  const [iacExportRes, setIacExportRes] = useState<IacExportResult | null>(null);
  const [iacExportErr, setIacExportErr] = useState('');
  const [iacCopied, setIacCopied] = useState(false);
  const [iacImportFmt, setIacImportFmt] = useState<IacImportFormat>(iacProfile.defaultImportFormat);
  const [iacImportText, setIacImportText] = useState('');
  const [iacImportMsg, setIacImportMsg] = useState('');
  const [iacImportErr, setIacImportErr] = useState('');
  const [iacImportedProps, setIacImportedProps] = useState<Record<string, ComponentPropValue> | undefined>(undefined);

  // System Discovery / Sync state (Ansible, RabbitMQ/K8s/Proxmox/Docker/REST API)
  const [manualDiscConnector, setDiscConnector] = useState<DiscoveryConnector>('ansible_facts');
  const inventorySource = importOnly && node ? importSource ?? getInventoryImportSource(node.type_key) : undefined;
  const discConnector = inventorySource?.connector ?? manualDiscConnector;
  const [discMode, setDiscMode] = useState<'payload' | 'live_api'>('payload');
  const [discUrl, setDiscUrl] = useState('');
  const [discAuthType, setDiscAuthType] = useState<'none' | 'basic' | 'bearer' | 'api_key'>('none');
  const [discUser, setDiscUser] = useState('');
  const [discPass, setDiscPass] = useState('');
  const [discToken, setDiscToken] = useState('');
  const [discVerifyTls, setDiscVerifyTls] = useState(true);
  const [discPayload, setDiscPayload] = useState('');
  const [discBusy, setDiscBusy] = useState(false);
  const [discErr, setDiscErr] = useState('');
  const [discStatusMsg, setDiscStatusMsg] = useState('');
  const [discResult, setDiscResult] = useState<DiscoveryProbeResult | null>(null);
  const [checklistOpen, setChecklistOpen] = useState(false);

  // Documented Misconfigurations (Hardening / CIS) state
  const [misconfigCatalog, setMisconfigCatalog] = useState<MisconfigCatalogItem[]>([]);
  const [activeMisconfigs, setActiveMisconfigs] = useState<string[]>([]);
  const [misconfigDocUrls, setMisconfigDocUrls] = useState<Record<string, string>>({});
  const [misSearch, setMisSearch] = useState('');
  const [misSevFilter, setMisSevFilter] = useState<'ALL' | 'CRITICAL' | 'HIGH' | 'MEDIUM'>('ALL');

  // External neighbors on the main graph -> Unreal-style Tunnel IN / Tunnel OUT nodes
  const { incomingNeighbors, outgoingNeighbors } = useMemo(() => {
    if (!node) return { incomingNeighbors: [], outgoingNeighbors: [] };
    const nodeMap = new Map(model.components.map((c) => [c.id, c]));
    const inc: { id: string; name: string; relType: string }[] = [];
    const out: { id: string; name: string; relType: string }[] = [];
    const seenInc = new Set<string>();
    const seenOut = new Set<string>();
    for (const rel of model.relationships) {
      if (rel.type_key === 'HOSTED_ON' || rel.type_key === 'PROTECTED_BY' || rel.type_key === 'MONITORED_BY') {
        continue;
      }
      if (rel.target === node.id && !seenInc.has(rel.source)) {
        const src = nodeMap.get(rel.source);
        if (src) {
          seenInc.add(src.id);
          inc.push({ id: src.id, name: src.name, relType: rel.type_key });
        }
      }
      if (rel.source === node.id && !seenOut.has(rel.target)) {
        const tgt = nodeMap.get(rel.target);
        if (tgt) {
          seenOut.add(tgt.id);
          out.push({ id: tgt.id, name: tgt.name, relType: rel.type_key });
        }
      }
    }
    return { incomingNeighbors: inc, outgoingNeighbors: out };
  }, [node, model]);

  useEffect(() => {
    if (!open || !node) return;
    const profile = getComponentIacProfile(node.type_key, nodeType?.category, nodeType?.iac_profile);
    if ((nodeType?.category ?? '').toLowerCase() === 'business') {
      setTab('business_flow');
    } else {
      setTab(initialTab === 'iac' && !profile.tabVisible ? 'stack' : initialTab);
    }
    setIacExportFormat(profile.defaultExportFormat);
    setIacExportRes(null);
    setIacImportFmt(profile.defaultImportFormat);
    setDraftModel({
      ...model,
      components: model.components.map((c) => ({
        ...c,
        properties: { ...c.properties },
        layout: { ...c.layout },
      })),
      relationships: model.relationships.map((r) => ({ ...r, properties: { ...r.properties } })),
    });
    setDraftModelTouched(false);
    setStackTouched(false);
    const cat = nodeType?.category ?? 'Custom';
    const loadedRoles = Array.isArray(node.properties.enabled_roles)
      ? (node.properties.enabled_roles as string[]).filter((r) => typeof r === 'string')
      : [];
    setEnabledRoles(loadedRoles);
    const loadedStack = importOnly
      ? Array.isArray(node.properties.runtime_stack) ? node.properties.runtime_stack as RuntimeStackItem[] : []
      : readRuntimeStack(node, nodeType);
    const loadedBp = readLogicalBlueprint(
      node,
      cat,
      incomingNeighbors.map((x) => x.id),
      outgoingNeighbors.map((x) => x.id)
    );
    setStack(loadedStack.map((i) => ({ ...i })));
    setBp({
      ...loadedBp,
      groups: [...loadedBp.groups],
      nodes: loadedBp.nodes.map((n) => ({ ...n, config: { ...n.config } })),
      wires: loadedBp.wires.map((w) => ({ ...w })),
      variables: loadedBp.variables.map((v) => ({ ...v })),
    });
    setSelectedStackId(loadedStack[0]?.id ?? null);
    setActiveGroup(loadedBp.groups[0] ?? 'default');
    setSelectedBpNodeId(loadedBp.nodes[0]?.id ?? null);
    setSelectedWireId(null);
    setShowCompileDrawer(false);
    setIacImportText('');
    setIacImportMsg('');
    setIacImportErr('');
    setIacImportedProps(undefined);
    // Pick best matching default connector for this component type
    const suggestedConnector: DiscoveryConnector =
      node.type_key === 'rabbitmq' || node.type_key === 'queue_basic'
        ? 'rabbitmq_api'
        : node.type_key === 'postgresql'
        ? 'postgresql_metadata'
        : node.type_key === 'artifactory' || node.type_key === 'nexus_artifactory'
        ? 'artifactory_api'
        : node.type_key === 'proxmox'
        ? 'proxmox_api'
        : node.type_key === 'kubernetes'
        ? 'kubernetes_api'
        : node.type_key === 'docker'
        ? 'docker_api'
        : ['elasticsearch', 'prometheus', 'grafana', 'gitlab', 'hashicorp_vault'].includes(node.type_key)
        ? 'rest_json'
        : 'ansible_facts';
    const defaultConn = inventorySource?.connector ?? suggestedConnector;
    setDiscConnector(defaultConn);
    setDiscMode(importOnly && defaultConn !== 'ansible_facts' ? 'live_api' : 'payload');
    setDiscAuthType(defaultConn === 'proxmox_api' ? 'api_key' : defaultConn === 'rabbitmq_api' ? 'basic' : 'none');
    setDiscUrl('');
    setDiscUser('');
    setDiscPass('');
    setDiscToken('');
    setDiscVerifyTls(true);
    setDiscPayload('');
    setDiscErr('');
    setDiscStatusMsg('');
    setDiscResult(null);
    setChecklistOpen(false);
    const existingMis = Array.isArray(node.properties.active_misconfigs)
      ? (node.properties.active_misconfigs as string[])
      : [];
    setActiveMisconfigs([...existingMis]);
    const existingMisUrls =
      node.properties.misconfig_doc_urls &&
      typeof node.properties.misconfig_doc_urls === 'object' &&
      !Array.isArray(node.properties.misconfig_doc_urls)
        ? (node.properties.misconfig_doc_urls as Record<string, string>)
        : {};
    setMisconfigDocUrls({ ...existingMisUrls });
    setMisSearch('');
    setMisSevFilter('ALL');
  }, [open, node?.id, initialTab, importOnly, inventorySource?.connector, observationTwinId]);

  // Keep IaC tab/format selections valid if type metadata resolves asynchronously without resetting form drafts
  useEffect(() => {
    if (!open || !node) return;
    const profile = getComponentIacProfile(node.type_key, nodeType?.category, nodeType?.iac_profile);
    setIacExportFormat((prev) =>
      profile.exportFormats.some((opt) => opt.value === prev) ? prev : profile.defaultExportFormat
    );
    setIacImportFmt((prev) =>
      (prev === 'auto' && profile.allowAutoDetect) ||
      profile.importFormats.some((opt) => opt.value === prev)
        ? prev
        : profile.defaultImportFormat
    );
    if (!profile.tabVisible) {
      setTab((prev) => (prev === 'iac' ? 'stack' : prev));
    }
  }, [open, node?.id, node?.type_key, nodeType?.category, nodeType?.iac_profile]);

  // Re-hydrate default Technology Stack if nodeType resolves asynchronously while stack is untouched & empty
  useEffect(() => {
    if (!open || !node || importOnly || stackTouched) return;
    if (Array.isArray(node.properties.runtime_stack)) return;
    if (stack.length > 0 || !nodeType?.technology_profile) return;
    const loadedStack = readRuntimeStack(node, nodeType);
    if (loadedStack.length > 0) {
      setStack(loadedStack.map((i) => ({ ...i })));
      setSelectedStackId(loadedStack[0]?.id ?? null);
    }
  }, [open, node?.id, importOnly, stackTouched, stack.length, nodeType?.technology_profile]);

  // Live sync when AI Assistant mutates the currently open component's internals
  useEffect(() => {
    if (!open || !node || externalSyncVersion === 0) return;
    const cat = nodeType?.category ?? 'Custom';
    const loadedStack = readRuntimeStack(node, nodeType);
    const loadedRoles = Array.isArray(node.properties.enabled_roles)
      ? (node.properties.enabled_roles as string[]).filter((r) => typeof r === 'string')
      : [];
    setEnabledRoles(loadedRoles);
    const loadedBp = readLogicalBlueprint(
      node,
      cat,
      incomingNeighbors.map((x) => x.id),
      outgoingNeighbors.map((x) => x.id)
    );
    setStack(loadedStack.map((i) => ({ ...i })));
    setBp((prev) => {
      const prevGroups = new Set(prev?.groups ?? []);
      const newlyAddedGroup = loadedBp.groups.find((g) => !prevGroups.has(g));
      if (newlyAddedGroup) {
        setActiveGroup(newlyAddedGroup);
      } else if (loadedBp.groups.length > 0 && !loadedBp.groups.includes(activeGroup)) {
        setActiveGroup(loadedBp.groups[0]);
      }
      return {
        ...loadedBp,
        groups: [...loadedBp.groups],
        nodes: loadedBp.nodes.map((n) => ({ ...n, config: { ...n.config } })),
        wires: loadedBp.wires.map((w) => ({ ...w })),
        variables: loadedBp.variables.map((v) => ({ ...v })),
      };
    });
    const existingMis = Array.isArray(node.properties.active_misconfigs)
      ? (node.properties.active_misconfigs as string[])
      : [];
    setActiveMisconfigs([...existingMis]);
  }, [externalSyncVersion]);

  useEffect(() => {
    if (open) onTabChange?.(tab);
  }, [open, tab, onTabChange]);

  useEffect(() => {
    if (open && activeGroup) onGroupChange?.(activeGroup);
  }, [open, activeGroup, onGroupChange]);

  useEffect(() => {
    if (open && node && bp) onBlueprintSnapshot?.(node.id, bp);
  }, [open, node?.id, bp, onBlueprintSnapshot]);

  // Fetch authoritative backend technology catalog once per session (skipped for Business components)
  useEffect(() => {
    if (!open || isBusinessComponent || techCatalog) return;
    let cancelled = false;
    loadTechnologyCatalogOnce().then((cat) => {
      if (!cancelled && cat) setTechCatalog(cat);
    });
    return () => {
      cancelled = true;
    };
  }, [open, isBusinessComponent, techCatalog]);

  // Fetch authoritative documented misconfigurations catalog for this component type (skipped for Business components)
  useEffect(() => {
    if (!open || !node || isBusinessComponent) return;
    let cancelled = false;
    api
      .listTypeMisconfigs(node.type_key)
      .then((items) => {
        if (!cancelled) setMisconfigCatalog(items);
      })
      .catch(() => {
        if (!cancelled) setMisconfigCatalog([]);
      });
    return () => {
      cancelled = true;
    };
  }, [open, node?.type_key, isBusinessComponent]);

  // Connected infrastructure components for Business Process flow scaffolding & selector grouping
  const connectedInfraComponents = useMemo(() => {
    if (!node || !isBusinessComponent) return [] as ComponentNode[];
    const neighborIds = new Set<string>();
    for (const rel of model.relationships) {
      if (rel.source === node.id) neighborIds.add(rel.target);
      if (rel.target === node.id) neighborIds.add(rel.source);
    }
    return model.components.filter((c) => {
      if (!neighborIds.has(c.id)) return false;
      const ct = allTypes.find((ty) => ty.key === c.type_key && ty.version === c.type_version);
      return (ct?.category ?? '').toLowerCase() !== 'business';
    });
  }, [node, isBusinessComponent, model.relationships, model.components, allTypes]);

  const connectedInfraIds = useMemo(
    () => connectedInfraComponents.flatMap((c) => (c.component_uid ? [c.id, c.component_uid] : [c.id])),
    [connectedInfraComponents]
  );

  const buildStarterBusinessGraph = useMemo(() => {
    return (): { nodes: FlowGraphNodeSpec[]; edges: FlowGraphEdgeSpec[] } => {
      const scaffoldNodes: FlowGraphNodeSpec[] = [
        {
          id: 'start_1',
          block_type: 'business_trigger',
          label: 'Process Start',
          label_pl: 'Start procesu',
          params: {},
          x: 40,
          y: 120,
        },
      ];
      const scaffoldEdges: FlowGraphEdgeSpec[] = [];
      let prevId = 'start_1';
      let prevPort = 'exec_out';
      let curX = 320;

      if (connectedInfraComponents.length > 0) {
        connectedInfraComponents.slice(0, 6).forEach((comp, idx) => {
          const nid = `call_${idx + 1}`;
          scaffoldNodes.push({
            id: nid,
            block_type: 'component_call',
            label: `Call ${comp.name}`,
            label_pl: `Wywołaj ${comp.name}`,
            component_uid: comp.component_uid || comp.id,
            params: { expected_latency_ms: 150 },
            x: curX,
            y: 120,
          });
          scaffoldEdges.push({
            id: `e_${idx + 1}`,
            source: prevId,
            target: nid,
            source_port: prevPort,
            target_port: 'exec_in',
            edge_kind: 'exec',
            condition: prevPort === 'exec_out' ? 'always' : prevPort,
          });
          prevId = nid;
          prevPort = 'ok';
          curX += 285;
        });
      } else {
        scaffoldNodes.push({
          id: 'step_1',
          block_type: 'business_step',
          label: 'Core Business Step',
          label_pl: 'Główny krok biznesowy',
          params: { expected_latency_ms: 140 },
          x: curX,
          y: 120,
        });
        scaffoldEdges.push({
          id: 'e_step_1',
          source: prevId,
          target: 'step_1',
          source_port: prevPort,
          target_port: 'exec_in',
          edge_kind: 'exec',
          condition: 'always',
        });
        prevId = 'step_1';
        prevPort = 'exec_out';
        curX += 285;
      }

      scaffoldNodes.push(
        {
          id: 'sla_1',
          block_type: 'sla_timer',
          label: 'SLA Check',
          label_pl: 'Kontrola SLA',
          params: { sla_limit_ms: 2500 },
          x: curX,
          y: 120,
        },
        {
          id: 'done_1',
          block_type: 'business_complete',
          label: 'Process Complete',
          label_pl: 'Zakończenie procesu',
          params: {},
          x: curX + 285,
          y: 80,
        },
        {
          id: 'comp_1',
          block_type: 'business_compensate',
          label: 'Compensate / Rollback',
          label_pl: 'Kompensacja / Rollback',
          params: {},
          x: curX + 285,
          y: 230,
        }
      );
      scaffoldEdges.push(
        {
          id: 'e_sla',
          source: prevId,
          target: 'sla_1',
          source_port: prevPort,
          target_port: 'exec_in',
          edge_kind: 'exec',
          condition: prevPort === 'exec_out' ? 'always' : prevPort,
        },
        {
          id: 'e_done',
          source: 'sla_1',
          target: 'done_1',
          source_port: 'within_sla',
          target_port: 'exec_in',
          edge_kind: 'exec',
          condition: 'within_sla',
        },
        {
          id: 'e_comp',
          source: 'sla_1',
          target: 'comp_1',
          source_port: 'breached',
          target_port: 'exec_in',
          edge_kind: 'exec',
          condition: 'breached',
        }
      );
      return { nodes: scaffoldNodes, edges: scaffoldEdges };
    };
  }, [connectedInfraComponents]);

  // Keep Business components pinned to the dedicated Business Process tab even if nodeType resolves asynchronously
  useEffect(() => {
    if (open && isBusinessComponent && tab !== 'business_flow') {
      setTab('business_flow');
    }
  }, [open, isBusinessComponent, tab]);

  // Load or auto-scaffold Business Process Unreal Flow when editing a Business component
  useEffect(() => {
    if (!open || !node || !isBusinessComponent || tab !== 'business_flow') return;
    const ownerRef = node.component_uid || node.id;
    const defaultSlug = `bp_comp_${ownerRef.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_|_$/g, '').slice(0, 48) || 'flow'}`;

    if (!projectId) {
      const starter = buildStarterBusinessGraph();
      setBizFlowRecord(null);
      setBizAvailableFlows([]);
      setBizFlowName(node.name);
      setBizFlowSla('2500');
      setBizFlowNodes(starter.nodes);
      setBizFlowEdges(starter.edges);
      setBizFlowError('');
      setBizFlowSavedMsg('');
      return;
    }

    let cancelled = false;
    setBizFlowLoading(true);
    setBizFlowError('');
    setBizFlowSavedMsg('');
    void Promise.all([
      api.listBehaviorFlows(projectId, { flow_kind: 'business_process', include_builtin: true }),
      api.listSignals(projectId, { include_builtin: true }).catch(() => [] as SignalDefinitionItem[]),
      api.getBehavioralCatalog(projectId).catch(() => null),
    ])
      .then(([flows, sigs, cat]) => {
        if (cancelled) return;
        setBizAvailableFlows(flows);
        setBizSignals(sigs);
        setBizBlockCatalog(cat?.flow_blocks ?? []);
        const matched = flows.find((f) => {
          const g = (f.graph || {}) as { owner_component_uid?: string | null };
          return (
            g.owner_component_uid === ownerRef ||
            g.owner_component_uid === node.id ||
            (!g.owner_component_uid && f.key === defaultSlug)
          );
        });
        if (matched) {
          const g = (matched.graph || {}) as {
            nodes?: FlowGraphNodeSpec[];
            edges?: FlowGraphEdgeSpec[];
            sla_target_ms?: number | null;
          };
          setBizFlowRecord(matched);
          setBizFlowName(locale === 'pl' ? matched.name_pl || matched.name : matched.name);
          setBizFlowSla(g.sla_target_ms != null ? String(g.sla_target_ms) : '2500');
          setBizFlowNodes(Array.isArray(g.nodes) ? g.nodes.map((n) => ({ ...n, params: { ...(n.params ?? {}) } })) : []);
          setBizFlowEdges(Array.isArray(g.edges) ? g.edges.map((e) => ({ ...e })) : []);
        } else {
          const starter = buildStarterBusinessGraph();
          setBizFlowRecord(null);
          setBizFlowName(node.name);
          setBizFlowSla('2500');
          setBizFlowNodes(starter.nodes);
          setBizFlowEdges(starter.edges);
        }
      })
      .catch((e) => {
        if (!cancelled) setBizFlowError(e instanceof Error ? e.message : String(e));
      })
      .finally(() => {
        if (!cancelled) setBizFlowLoading(false);
      });

    return () => {
      cancelled = true;
    };
  }, [open, node?.id, isBusinessComponent, tab, projectId]);

  const handleLoadBusinessTemplate = (flowId: string) => {
    const src = bizAvailableFlows.find((f) => f.id === flowId);
    if (!src) return;
    const g = (src.graph || {}) as {
      nodes?: FlowGraphNodeSpec[];
      edges?: FlowGraphEdgeSpec[];
      sla_target_ms?: number | null;
    };
    setBizFlowNodes(Array.isArray(g.nodes) ? g.nodes.map((n) => ({ ...n, params: { ...(n.params ?? {}) } })) : []);
    setBizFlowEdges(Array.isArray(g.edges) ? g.edges.map((e) => ({ ...e })) : []);
    if (g.sla_target_ms != null) setBizFlowSla(String(g.sla_target_ms));
    setBizFlowSavedMsg('');
  };

  const unlinkedBusinessCallsCount = useMemo(() => {
    if (!isBusinessComponent) return 0;
    const connSet = new Set(connectedInfraIds);
    const called = new Set(
      bizFlowNodes.map((n) => n.component_uid).filter((v): v is string => Boolean(v))
    );
    let unlinked = 0;
    for (const cref of called) {
      if (!connSet.has(cref)) unlinked += 1;
    }
    return unlinked;
  }, [isBusinessComponent, connectedInfraIds, bizFlowNodes]);

  const handleSaveBusinessFlow = async () => {
    if (!projectId || !node || bizFlowSaving) return;
    setBizFlowSaving(true);
    setBizFlowError('');
    setBizFlowSavedMsg('');
    try {
      const ownerRef = node.component_uid || node.id;
      const parsedSla = bizFlowSla.trim() ? Number(bizFlowSla) : null;
      const boundCompUids = Array.from(
        new Set(bizFlowNodes.map((n) => n.component_uid).filter((v): v is string => Boolean(v)))
      );
      const roleTags = Array.from(
        new Set(bizFlowNodes.map((n) => n.actor_role_tag).filter((v): v is string => Boolean(v)))
      );
      const normalizedBizNodes = normalizeFlowNodesForApi(bizFlowNodes);
      const graphPayload = {
        schema_version: 'block_flow_v1',
        entry_node_id: resolveEntryNodeId(normalizedBizNodes),
        owner_component_uid: ownerRef,
        nodes: normalizedBizNodes,
        edges: bizFlowEdges,
        target_component_uids: boundCompUids,
        actor_role_tags: roleTags,
        sla_target_ms: parsedSla && Number.isFinite(parsedSla) && parsedSla > 0 ? parsedSla : null,
      };
      let saved: BehaviorFlowItem;
      const trimmedBizName = bizFlowName.trim() || node.name;
      if (bizFlowRecord && !bizFlowRecord.is_builtin) {
        const namePatch =
          locale === 'pl' ? { name_pl: trimmedBizName } : { name: trimmedBizName };
        saved = await api.updateBehaviorFlow(projectId, bizFlowRecord.id, {
          ...namePatch,
          graph: graphPayload,
        });
      } else {
        const keyBase = `bp_comp_${ownerRef.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_|_$/g, '').slice(0, 48) || 'flow'}`;
        saved = await api.createBehaviorFlow(projectId, {
          key: keyBase,
          name: trimmedBizName,
          name_pl: trimmedBizName,
          description: `Business Process flow for ${node.name}`,
          flow_kind: 'business_process',
          scope: 'project',
          graph: graphPayload,
        });
      }
      setBizFlowRecord(saved);
      setBizAvailableFlows((prev) => {
        const exists = prev.some((f) => f.id === saved.id);
        return exists ? prev.map((f) => (f.id === saved.id ? saved : f)) : [...prev, saved];
      });
      workspaceStore.bumpBehavioralLibrariesVersion();
      setBizFlowSavedMsg(t('behavioral.flowEditor.businessFlowSaved'));
    } catch (e) {
      setBizFlowError(e instanceof Error ? e.message : String(e));
    } finally {
      setBizFlowSaving(false);
    }
  };

  // Live IaC generation for this component when on the IaC tab
  useEffect(() => {
    if (!open || tab !== 'iac' || !node || !bp || !iacProfile.tabVisible) return;
    if (!iacProfile.exportFormats.some((f) => f.value === iacExportFormat)) return;
    let cancelled = false;
    setIacExportErr('');
    const base = draftModelTouched ? draftModel : model;
    const previewModel: InfraModel = {
      ...base,
      components: base.components.map((c) =>
        c.id === node.id
          ? {
              ...c,
              properties: {
                ...c.properties,
                ...(iacImportedProps ?? {}),
                runtime_stack: stack,
                logical_blueprint: bp,
                ...(enabledRoles.length > 0 || Array.isArray(node.properties.enabled_roles)
                  ? { enabled_roles: enabledRoles }
                  : {}),
              },
            }
          : c
      ),
    };
    const isHostScope =
      iacExportFormat === 'docker_compose' &&
      (node.type_key === 'docker' || node.type_key === 'podman' || node.type_key === 'virtual_machine');
    api
      .exportIac(
        isHostScope
          ? {
              model: previewModel,
              format: iacExportFormat,
              scope_type: node.type_key === 'virtual_machine' ? 'vm' : 'host',
              scope_id: node.id,
            }
          : { model: previewModel, format: iacExportFormat, component_id: node.id }
      )
      .then((res) => {
        if (!cancelled) setIacExportRes(res);
      })
      .catch((e) => {
        if (!cancelled) setIacExportErr(e instanceof Error ? e.message : String(e));
      });
    return () => {
      cancelled = true;
    };
  }, [open, tab, iacExportFormat, iacProfile, node, model, draftModel, draftModelTouched, stack, bp, iacImportedProps]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !checklistOpen) onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose, checklistOpen]);

  const compileReport = useMemo(() => {
    if (!node || !bp) return { status: 'ok' as const, diagnostics: [] };
    return compileComponentBlueprint(node, stack, bp, draftModelTouched ? draftModel : model, nodeType);
  }, [node, stack, bp, draftModel, draftModelTouched, model, nodeType]);

  const nodeVulns = useMemo(() => {
    if (!node || !vulnMatch) return [];
    return vulnMatch.components.find((c) => c.component_id === node.id)?.vulnerabilities ?? [];
  }, [node, vulnMatch]);

  const palette = useMemo(() => {
    const preset = bp?.preset ?? inferBlueprintPreset(node?.type_key ?? '', nodeType?.category ?? 'Custom');
    return BLUEPRINT_PALETTES[preset] ?? BLUEPRINT_PALETTES.generic;
  }, [bp?.preset, node?.type_key, nodeType?.category]);

  const warnTargetIds = useMemo(
    () => new Set(compileReport.diagnostics.map((d) => d.targetId).filter(Boolean) as string[]),
    [compileReport]
  );

  // Build ReactFlow nodes & edges for the active Logical Blueprint group (e.g. Vhost)
  const { flowNodes, flowEdges } = useMemo(() => {
    if (!bp) return { flowNodes: [] as FlowNode[], flowEdges: [] as FlowEdge[] };
    const groupNodes = bp.nodes.filter((n) => n.group === activeGroup);
    const visibleIds = new Set(groupNodes.map((n) => n.id));
    const fNodes: FlowNode[] = [];

    // Left Tunnel IN nodes (from main graph incoming edges)
    incomingNeighbors.forEach((nb, idx) => {
      const tid = `in:${nb.id}`;
      visibleIds.add(tid);
      fNodes.push({
        id: tid,
        type: 'bpTunnel',
        position: { x: 16, y: 48 + idx * 105 },
        draggable: false,
        data: { direction: 'in', label: nb.name, relType: nb.relType } satisfies TunnelNodeData,
      });
    });

    // Blueprint internal nodes for active group
    for (const bn of groupNodes) {
      const def = palette.find((p) => p.kind === bn.kind) ?? palette[0];
      const summaryParts = Object.entries(bn.config)
        .slice(0, 3)
        .map(([k, v]) => (typeof v === 'boolean' ? (v ? k : `!${k}`) : `${k}: ${v}`));
      fNodes.push({
        id: bn.id,
        type: 'bpNode',
        position: { x: bn.x, y: bn.y },
        selected: selectedBpNodeId === bn.id,
        data: {
          label: bn.label,
          kindLabel: def?.label ?? bn.kind,
          color: def?.color ?? 'var(--accent)',
          pinType: def?.pinType ?? 'message',
          summary: summaryParts.join(' · '),
          hasDlxPin: bn.kind === 'queue' || bn.kind === 'consumer_group',
          hasWarning: warnTargetIds.has(bn.id),
        } satisfies BpNodeRenderData,
      });
    }

    // Right Tunnel OUT nodes (to main graph outgoing edges)
    const maxX = Math.max(760, ...groupNodes.map((n) => n.x + 250));
    outgoingNeighbors.forEach((nb, idx) => {
      const tid = `out:${nb.id}`;
      visibleIds.add(tid);
      fNodes.push({
        id: tid,
        type: 'bpTunnel',
        position: { x: maxX, y: 48 + idx * 105 },
        draggable: false,
        data: { direction: 'out', label: nb.name, relType: nb.relType } satisfies TunnelNodeData,
      });
    });

    const fEdges: FlowEdge[] = bp.wires
      .filter((w) => visibleIds.has(w.source) && visibleIds.has(w.target))
      .map((w) => {
        const pinMeta = PIN_STYLES[w.pinType] ?? PIN_STYLES.message;
        const isSel = selectedWireId === w.id;
        return {
          id: w.id,
          source: w.source,
          target: w.target,
          sourceHandle: w.source.startsWith('in:') ? 'tunnel-out' : w.pinType === 'dlx' ? 'out-dlx' : 'out-main',
          targetHandle: w.target.startsWith('out:') ? 'tunnel-in' : 'in-main',
          label: w.label || pinMeta.label,
          selected: isSel,
          animated: w.pinType === 'message' || w.pinType === 'route',
          markerEnd: { type: MarkerType.ArrowClosed, color: isSel ? 'var(--text-strong)' : pinMeta.color },
          style: {
            stroke: isSel ? 'var(--text-strong)' : pinMeta.color,
            strokeWidth: isSel ? 2.6 : 2,
            strokeDasharray: w.pinType === 'dlx' || w.pinType === 'policy' ? '5 4' : undefined,
          },
        };
      });

    return { flowNodes: fNodes, flowEdges: fEdges };
  }, [bp, activeGroup, incomingNeighbors, outgoingNeighbors, palette, selectedBpNodeId, selectedWireId, warnTargetIds]);

  const allowedChildTypes = useMemo(
    () => getAllowedChildTypes(nodeType, allTypes, enabledRoles),
    [nodeType, allTypes, enabledRoles]
  );
  const currentDescendants = useMemo(
    () => (node ? getDescendants(node.id, draftModel.components) : []),
    [node, draftModel.components]
  );
  const activeModelForRefs = useMemo(
    () => (draftModelTouched ? draftModel : model),
    [draftModel, draftModelTouched, model]
  );
  const referenceableComponents = useMemo(() => {
    if (!node) return [];
    return activeModelForRefs.components.filter((c) => c.id !== node.id);
  }, [node, activeModelForRefs]);
  const componentById = useMemo(() => {
    const m = new Map<string, ComponentNode>();
    for (const c of activeModelForRefs.components) {
      m.set(c.id, c);
      if (c.component_uid) m.set(c.component_uid, c);
    }
    return m;
  }, [activeModelForRefs]);
  const conditionalStackNotes = useMemo(() => {
    if (!node) return [];
    const ver = typeof node.properties.version === 'string' ? node.properties.version : undefined;
    return getConditionalStackNotes(nodeType, ver);
  }, [node, nodeType]);
  const typeByKeyMap = useMemo(
    () => new Map(allTypes.map((t) => [t.key, t])),
    [allTypes]
  );
  const catalogByProductKey = useMemo(() => {
    const m = new Map<string, TechnologyCatalogItem>();
    for (const item of techCatalog?.technologies ?? []) {
      m.set(item.product_key, item);
    }
    return m;
  }, [techCatalog]);

  if (!open || !node || !bp) return null;

  const selectedStackItem = stack.find((s) => s.id === selectedStackId) ?? null;
  const selectedBpNode = bp.nodes.find((n) => n.id === selectedBpNodeId) ?? null;
  const selectedWire = bp.wires.find((w) => w.id === selectedWireId) ?? null;

  const updateStackItem = (id: string, patch: Partial<RuntimeStackItem>) => {
    setStackTouched(true);
    setStack((prev) => prev.map((item) => (item.id === id ? { ...item, ...patch } : item)));
  };

  const addTechnologyFromCatalog = (productKey: string) => {
    const tpl = catalogByProductKey.get(productKey);
    if (!tpl) return;
    const created: RuntimeStackItem = {
      id: uid('stack'),
      key: tpl.product_key,
      product_key: tpl.product_key,
      name: tpl.name,
      role: tpl.default_role,
      version: null,
      product_version: null,
      catalog_version: techCatalog?.catalog_version ?? 1,
      representation: 'embedded',
      component_ref: null,
      relation_kind: tpl.installable && tpl.default_role !== 'protocol' ? 'installed' : 'uses',
      origin: 'manual',
      required: false,
      enabled: true,
      patch_level: 'unknown',
      cve_product: tpl.cve_product ?? undefined,
      port: tpl.default_port ?? undefined,
      failure_note: tpl.failure_note ?? undefined,
    };
    setStackTouched(true);
    setStack((prev) => [...prev, created]);
    setSelectedStackId(created.id);
  };

  const addOptionalSpecToStack = (spec: TechnologyStackSpec) => {
    const existing = stack.find((s) => (s.product_key || s.key) === spec.product_key);
    if (existing) {
      updateStackItem(existing.id, { enabled: true });
      setSelectedStackId(existing.id);
      return;
    }
    const created: RuntimeStackItem = {
      ...stackSpecToItem(spec, nodeType?.technology_profile?.catalog_version ?? 1, 'manual'),
      id: uid('stack'),
      enabled: true,
    };
    setStackTouched(true);
    setStack((prev) => [...prev, created]);
    setSelectedStackId(created.id);
  };

  const addReferenceToComponent = (targetId: string) => {
    const target = componentById.get(targetId);
    if (!target) return;
    const targetType = typeByKeyMap.get(target.type_key);
    const { role, relation_kind } = inferRoleAndRelationForTarget(target, targetType);
    const targetVer =
      typeof target.properties.version === 'string' && target.properties.version.trim()
        ? target.properties.version.trim()
        : null;
    const created: RuntimeStackItem = {
      id: uid('ref'),
      key: target.type_key,
      product_key: target.type_key,
      name: target.name,
      role,
      version: targetVer,
      product_version: targetVer,
      representation: 'reference',
      component_ref: target.id,
      component_ref_uid: target.component_uid ?? null,
      relation_kind,
      origin: 'manual',
      required: relation_kind === 'runs_on' || relation_kind === 'requires',
      enabled: true,
      patch_level: 'unknown',
    };
    setStackTouched(true);
    setStack((prev) => [...prev, created]);
    setSelectedStackId(created.id);
  };

  const addCustomRuntimeItem = () => {
    const created: RuntimeStackItem = {
      id: uid('stack'),
      key: 'custom_lib',
      product_key: 'custom_lib',
      name: 'Nowa technologia / biblioteka',
      role: 'library',
      version: null,
      product_version: null,
      representation: 'embedded',
      component_ref: null,
      relation_kind: 'installed',
      origin: 'manual',
      required: false,
      enabled: true,
      patch_level: 'unknown',
    };
    setStackTouched(true);
    setStack((prev) => [...prev, created]);
    setSelectedStackId(created.id);
  };

  const toggleProductRole = (roleKey: string) => {
    const roleDef = nodeType?.technology_profile?.optional_roles?.find((r) => r.key === roleKey);
    const isActive = enabledRoles.includes(roleKey);
    const nextRoles = isActive ? enabledRoles.filter((r) => r !== roleKey) : [...enabledRoles, roleKey];
    setEnabledRoles(nextRoles);
    setStackTouched(true);
    if (roleDef && roleDef.additional_stack_items.length > 0) {
      const catVer = nodeType?.technology_profile?.catalog_version ?? 1;
      setStack((prev) => {
        if (isActive) {
          const rolePkeys = new Set(roleDef.additional_stack_items.map((s) => s.product_key));
          return prev.map((item) =>
            rolePkeys.has(item.product_key || item.key) && item.representation !== 'reference'
              ? { ...item, enabled: false }
              : item
          );
        }
        const next = [...prev];
        for (const spec of roleDef.additional_stack_items) {
          const idx = next.findIndex((x) => (x.product_key || x.key) === spec.product_key);
          if (idx >= 0) {
            next[idx] = { ...next[idx], enabled: true };
          } else {
            next.push({ ...stackSpecToItem(spec, catVer, 'template'), enabled: true });
          }
        }
        return next;
      });
    }
  };

  const swapMnesiaToKhepri = (id: string) => {
    updateStackItem(id, {
      key: 'khepri',
      product_key: 'khepri',
      name: 'Khepri (Raft Metadata Store)',
      version: null,
      product_version: null,
      patch_level: 'unknown',
      origin: 'manual',
      failure_note: 'Konsensus Raft - odporny na split-brain przy zachowaniu kworum.',
    });
  };

  const addBpNode = (kind: string, connectFromId?: string, wirePin?: BlueprintPinType) => {
    const def = palette.find((p) => p.kind === kind) ?? palette[0];
    const groupCount = bp.nodes.filter((n) => n.group === activeGroup).length;
    const fromNode = connectFromId ? bp.nodes.find((n) => n.id === connectFromId) : null;
    const created: BlueprintNode = {
      id: uid(kind.slice(0, 3)),
      kind: def.kind,
      label: `${def.defaultLabel}_${groupCount + 1}`,
      group: activeGroup,
      x: fromNode ? fromNode.x + 250 : 250 + (groupCount % 3) * 230,
      y: fromNode ? fromNode.y + (wirePin === 'dlx' ? 120 : 0) : 60 + Math.floor(groupCount / 3) * 140,
      config: { ...def.defaultConfig },
    };
    const nextWires = [...bp.wires];
    if (connectFromId) {
      nextWires.push({
        id: uid('w'),
        source: connectFromId,
        target: created.id,
        pinType: wirePin ?? def.pinType,
        label: wirePin === 'dlx' ? 'x-dead-letter' : def.kind === 'queue' ? 'routing.key' : '',
      });
    }
    setBp({ ...bp, nodes: [...bp.nodes, created], wires: nextWires });
    setSelectedBpNodeId(created.id);
    setSelectedWireId(null);
  };

  const handleBpNodesChange = (changes: NodeChange[]) => {
    const posChanges = changes.filter((c) => c.type === 'position' && c.position);
    if (posChanges.length === 0) return;
    const updated = applyNodeChanges(posChanges, flowNodes);
    const posMap = new Map(updated.map((u) => [u.id, { x: Math.round(u.position.x), y: Math.round(u.position.y) }]));
    setBp((prev) =>
      prev
        ? {
            ...prev,
            nodes: prev.nodes.map((n) => {
              const p = posMap.get(n.id);
              return p ? { ...n, x: p.x, y: p.y } : n;
            }),
          }
        : prev
    );
  };

  const handleBpConnect = (conn: Connection) => {
    if (!conn.source || !conn.target || conn.source === conn.target) return;
    const exists = bp.wires.some((w) => w.source === conn.source && w.target === conn.target);
    if (exists) return;
    let pinType: BlueprintPinType = 'message';
    if (conn.sourceHandle === 'out-dlx') {
      pinType = 'dlx';
    } else {
      const srcNode = bp.nodes.find((n) => n.id === conn.source);
      const srcDef = srcNode ? palette.find((p) => p.kind === srcNode.kind) : undefined;
      if (srcDef) pinType = srcDef.pinType;
    }
    const created: BlueprintWire = {
      id: uid('w'),
      source: conn.source,
      target: conn.target,
      pinType,
      label: pinType === 'dlx' ? 'x-dead-letter' : pinType === 'message' ? 'binding.key' : '',
    };
    setBp({ ...bp, wires: [...bp.wires, created] });
    setSelectedWireId(created.id);
    setSelectedBpNodeId(null);
  };

  const handleAddGroup = () => {
    const clean = newGroupName.trim();
    if (!clean || bp.groups.includes(clean)) return;
    setBp({ ...bp, groups: [...bp.groups, clean] });
    setActiveGroup(clean);
    setNewGroupName('');
  };

  const handleResetDefaults = () => {
    const cat = nodeType?.category ?? 'Custom';
    const ver = typeof node.properties.version === 'string' ? node.properties.version : undefined;
    if (tab === 'stack') {
      const defStack = buildDefaultRuntimeStackFromProfile(nodeType, ver, enabledRoles);
      setStackTouched(true);
      setStack(defStack);
      setSelectedStackId(defStack[0]?.id ?? null);
    } else {
      const defBp = buildDefaultLogicalBlueprint(
        node.type_key,
        cat,
        incomingNeighbors.map((x) => x.id),
        outgoingNeighbors.map((x) => x.id)
      );
      setBp(defBp);
      setActiveGroup(defBp.groups[0] ?? 'default');
      setSelectedBpNodeId(defBp.nodes[0]?.id ?? null);
      setSelectedWireId(null);
    }
  };

  const activeStackCount = stack.filter((s) => s.enabled).length;
  const selectedBpDef = selectedBpNode ? palette.find((p) => p.kind === selectedBpNode.kind) : undefined;
  const usesHierarchicalWorkspace =
    Boolean(nodeType) && (allowedChildTypes.length > 0 || currentDescendants.length > 0);
  const hasLegacyBlueprintToMigrate =
    usesHierarchicalWorkspace &&
    currentDescendants.length === 0 &&
    Array.isArray((node.properties.logical_blueprint as LogicalBlueprint | undefined)?.nodes) &&
    ((node.properties.logical_blueprint as LogicalBlueprint).nodes?.length ?? 0) > 0;

  const handleMigrateLegacyToDraft = () => {
    if (!node || !bp) return;
    const domain = nodeType?.blueprint_domain ?? bp.preset;
    const kindToType: Record<string, string> = {
      'rabbitmq:exchange': 'rabbitmq_exchange',
      'rabbitmq:dlx': 'rabbitmq_exchange',
      'rabbitmq:queue': 'rabbitmq_queue',
      'rabbitmq:policy': 'rabbitmq_policy',
      'postgresql:database': 'pg_database',
      'postgresql:schema': 'pg_schema',
      'postgresql:table': 'pg_table',
      'postgresql:role': 'pg_role',
      'database:database': 'pg_database',
      'database:schema': 'pg_schema',
      'database:table': 'pg_table',
      'database:role': 'pg_role',
      'kubernetes:namespace': 'k8s_namespace',
      'kubernetes:deployment': 'k8s_deployment',
      'kubernetes:workload': 'k8s_deployment',
      'kubernetes:policy': 'k8s_deployment',
      'kubernetes:pod': 'k8s_pod',
      'kubernetes:service': 'k8s_service',
      'platform:policy': 'k8s_deployment',
      'artifactory:registry': 'artifactory_repo_local',
      'devops:registry': 'artifactory_repo_local',
    };
    const typeByKey = new Map(allTypes.map((t) => [t.key, t]));
    const idMap = new Map<string, string>();
    const createdNodes: ComponentNode[] = [];
    const existingNames = new Set(
      draftModel.components.filter((c) => c.parent_id === node.id).map((c) => c.name)
    );

    bp.nodes.forEach((bn, idx) => {
      const tk = kindToType[`${domain}:${bn.kind}`] ?? kindToType[`${bp.preset}:${bn.kind}`];
      const ct = tk ? typeByKey.get(tk) : undefined;
      if (!ct) return;
      const cid = `${node.id.slice(0, 28)}--${bn.id.replace(/[^a-zA-Z0-9_.:-]/g, '-')}`.slice(0, 80);
      idMap.set(bn.id, cid);
      let cname = bn.label || `${ct.key}-${idx + 1}`;
      let suffix = 2;
      while (existingNames.has(cname)) cname = `${bn.label}-${suffix++}`;
      existingNames.add(cname);
      const cleanProps: Record<string, ComponentPropValue> = {};
      const allowedProps = ct.schema.properties;
      for (const [pk, pv] of Object.entries(bn.config ?? {})) {
        if (pk in allowedProps) cleanProps[pk] = pv;
      }
      const gfield = ct.hierarchy_rules?.group_field;
      if (gfield && bn.group && gfield in allowedProps && !(gfield in cleanProps)) {
        cleanProps[gfield] = bn.group;
      }
      createdNodes.push({
        id: cid,
        name: cname,
        type_key: ct.key,
        type_version: ct.version,
        parent_id: node.id,
        properties: cleanProps,
        layout: {
          x: typeof bn.x === 'number' && Number.isFinite(bn.x) ? bn.x : 240 + (idx % 3) * 230,
          y: typeof bn.y === 'number' && Number.isFinite(bn.y) ? bn.y : 60 + Math.floor(idx / 3) * 120,
        },
      });
    });

    const createdEdges: RelationshipEdge[] = [];
    const seenEdge = new Set<string>();
    for (const w of bp.wires) {
      const src = idMap.get(w.source);
      const tgt = idMap.get(w.target);
      if (!src || !tgt || src === tgt) continue;
      const rtype = w.pinType === 'auth' ? 'AUTHENTICATES_VIA' : w.pinType === 'data' ? 'READS_WRITES' : 'ROUTES_TO';
      const sig = `${src}:${tgt}:${rtype}`;
      if (seenEdge.has(sig)) continue;
      seenEdge.add(sig);
      createdEdges.push({
        id: uid('rel-bp'),
        source: src,
        target: tgt,
        type_key: rtype,
        properties: w.label ? { description: `Routing: ${w.label}` } : {},
      });
    }

    if (createdNodes.length > 0) {
      setDraftModel((m) => ({
        ...m,
        components: [...m.components, ...createdNodes],
        relationships: [...m.relationships, ...createdEdges],
      }));
      setDraftModelTouched(true);
    }
  };

  return (
    <div
      className="modal-backdrop"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className={`modal-card bp-modal${importOnly ? ' inventory-import-modal' : ''}`} onMouseDown={(e) => e.stopPropagation()}>
        {/* Top Bar */}
        <div className="bp-topbar">
          <div className="bp-topbar-title">
            <div>
              <h3>
                {observationTwinId ? 'Odczytaj Proxmox VE' : importOnly ? 'Importuj zasoby' : node.name}{' '}
                <small className="muted-text">
                  ({importOnly ? node.name : nodeType?.label ?? node.type_key}
                  {typeof node.properties.version === 'string' && node.properties.version
                    ? ` · v${node.properties.version}`
                    : ''}
                  )
                </small>
              </h3>
            </div>
          </div>

          {!importOnly && <div className="bp-mode-tabs">
            {isBusinessComponent ? (
              <button
                type="button"
                className="bp-mode-btn bp-mode-active"
                data-testid="bp-tab-business-flow"
                onClick={() => setTab('business_flow')}
              >
                <Workflow size={14} /> {t('behavioral.flowEditor.businessFlowTab')} ({bizFlowNodes.length})
              </button>
            ) : (
              <>
                <button
                  type="button"
                  className={`bp-mode-btn${tab === 'stack' ? ' bp-mode-active' : ''}`}
                  onClick={() => setTab('stack')}
                >
                  <Cpu size={14} /> Stos technologiczny ({activeStackCount}/{stack.length})
                </button>
                <button
                  type="button"
                  className={`bp-mode-btn${tab === 'logical' ? ' bp-mode-active' : ''}`}
                  onClick={() => setTab('logical')}
                >
                  <GitBranch size={14} />{' '}
                  {usesHierarchicalWorkspace
                    ? `Topologia (${currentDescendants.length})`
                    : `Obiekty logiczne (${bp.nodes.length})`}
                </button>
                <button
                  type="button"
                  className={`bp-mode-btn${tab === 'misconfigs' ? ' bp-mode-active' : ''}`}
                  onClick={() => setTab('misconfigs')}
                >
                  <AlertTriangle size={14} /> Błędy konfig. ({activeMisconfigs.length})
                </button>
                {iacProfile.tabVisible && (
                  <button
                    type="button"
                    className={`bp-mode-btn${tab === 'iac' ? ' bp-mode-active' : ''}`}
                    data-testid="bp-tab-iac"
                    onClick={() => setTab('iac')}
                  >
                    <Code2 size={14} /> IaC (Kod)
                  </button>
                )}
                <button
                  type="button"
                  className={`bp-mode-btn${tab === 'sync' ? ' bp-mode-active' : ''}`}
                  onClick={() => setTab('sync')}
                >
                  <RefreshCw size={14} /> Synchronizacja
                </button>
              </>
            )}
          </div>}

          <div className="bp-topbar-actions">
            {!importOnly && onOpenAi && (
              <button
                type="button"
                className="btn-xs btn-ai-accent"
                onClick={onOpenAi}
                title="Otwórz Asystenta AI (tworzenie obiektów logicznych i podpowiedzi)"
              >
                <Bot size={13} /> Asystent AI
              </button>
            )}
            {!importOnly && !isBusinessComponent && <button
              type="button"
              className={`btn-xs bp-compile-btn bp-compile-${compileReport.status}`}
              onClick={() => setShowCompileDrawer((v) => !v)}
              title="Sprawdź poprawność stosu wykonawczego i obiektów logicznych"
            >
              {compileReport.status === 'ok' ? (
                <CheckCircle2 size={13} />
              ) : compileReport.status === 'warning' ? (
                <AlertTriangle size={13} />
              ) : (
                <XCircle size={13} />
              )}
              Sprawdź:{' '}
              {compileReport.status === 'ok'
                ? 'OK'
                : `${compileReport.diagnostics.length} uwag`}
            </button>}
            {!importOnly && tab !== 'iac' && tab !== 'sync' && tab !== 'misconfigs' && tab !== 'business_flow' && (
              <button
                type="button"
                className="btn-xs"
                onClick={handleResetDefaults}
                title="Przywróć domyślną konfigurację dla tego typu komponentu"
              >
                <RotateCcw size={12} /> Domyślne
              </button>
            )}
            {(!importOnly || discStatusMsg) && tab !== 'business_flow' && <button
              type="button"
              className="btn-primary btn-xs"
              onClick={() => {
                const extra: Record<string, ComponentPropValue> = {
                  ...(iacImportedProps ?? {}),
                  active_misconfigs: activeMisconfigs,
                };
                if (enabledRoles.length > 0 || Array.isArray(node.properties.enabled_roles)) {
                  extra.enabled_roles = enabledRoles;
                }
                if (Object.keys(misconfigDocUrls).length > 0) {
                  extra.misconfig_doc_urls = misconfigDocUrls;
                }
                onSave(
                  node.id,
                  stack,
                  bp,
                  extra,
                  draftModelTouched ? draftModel : undefined
                );
                onClose();
              }}
            >
              <Save size={13} /> {importOnly ? 'Przenieś do modelu' : 'Zastosuj'}
            </button>}
            <button type="button" className="icon-btn" onClick={onClose} title="Zamknij">
              <X size={15} />
            </button>
          </div>
        </div>

        {/* TAB 0: BUSINESS PROCESS UNREAL FLOW GRAPH (for Business components) */}
        {tab === 'business_flow' && isBusinessComponent && (
          <div className="bp-business-flow-pane" data-testid="bp-business-flow-pane">
            <div className="bp-business-flow-bar">
              <div className="bp-business-flow-fields">
                <label>
                  <span>{t('behavioral.fieldName')}</span>
                  <input
                    type="text"
                    value={bizFlowName}
                    onChange={(e) => setBizFlowName(e.target.value)}
                    data-testid="bp-business-flow-name"
                  />
                </label>
                <label>
                  <span>{t('behavioral.flowEditor.slaTargetMs')}</span>
                  <input
                    type="number"
                    min={1}
                    max={86400000}
                    value={bizFlowSla}
                    onChange={(e) => setBizFlowSla(e.target.value)}
                    data-testid="bp-business-flow-sla"
                  />
                </label>
                {bizAvailableFlows.length > 0 && (
                  <label>
                    <span>{t('behavioral.flowEditor.loadTemplate')}</span>
                    <select
                      value=""
                      disabled={bizFlowLoading}
                      data-testid="bp-business-flow-template-select"
                      onChange={(e) => {
                        if (e.target.value) handleLoadBusinessTemplate(e.target.value);
                      }}
                    >
                      <option value="">{t('behavioral.flowEditor.templatePlaceholder')}</option>
                      {bizAvailableFlows.map((f) => (
                        <option key={f.id} value={f.id}>
                          {locale === 'pl' ? f.name_pl || f.name : f.name} ({f.scope})
                        </option>
                      ))}
                    </select>
                  </label>
                )}
                {bizFlowRecord && (
                  <span className="behavioral-dock-badge scope-project">
                    {bizFlowRecord.key} · v{bizFlowRecord.version}
                  </span>
                )}
                {unlinkedBusinessCallsCount > 0 && (
                  <span className="bp-business-flow-warn-chip" data-testid="bp-business-flow-unlinked-hint">
                    <AlertTriangle size={11} />
                    {t('behavioral.flowEditor.unlinkedCallsHint')}: {unlinkedBusinessCallsCount}
                  </span>
                )}
              </div>
              <div className="bp-business-flow-actions">
                <button
                  type="button"
                  className="btn-xs"
                  disabled={bizFlowLoading}
                  data-testid="bp-business-flow-scaffold-btn"
                  onClick={() => {
                    const starter = buildStarterBusinessGraph();
                    setBizFlowNodes(starter.nodes);
                    setBizFlowEdges(starter.edges);
                    setBizFlowSavedMsg('');
                  }}
                >
                  <RotateCcw size={12} /> {t('behavioral.flowEditor.scaffoldFromDiagram')}
                </button>
                <button
                  type="button"
                  className="btn-primary btn-xs"
                  disabled={!projectId || bizFlowSaving || bizFlowLoading}
                  data-testid="bp-save-business-flow-btn"
                  onClick={() => void handleSaveBusinessFlow()}
                >
                  <Save size={13} /> {t('behavioral.flowEditor.saveBusinessFlow')}
                </button>
              </div>
            </div>

            {!projectId && (
              <div className="bp-business-flow-banner">
                {t('behavioral.flowEditor.businessFlowNoProject')}
              </div>
            )}
            {projectId && !bizFlowLoading && !bizFlowRecord && !bizFlowSavedMsg && (
              <div className="bp-business-flow-banner" data-testid="bp-business-flow-new-banner">
                {t('behavioral.flowEditor.businessFlowNewBanner')}
              </div>
            )}
            {bizFlowSavedMsg && (
              <div className="bp-business-flow-saved" data-testid="bp-business-flow-saved">
                {bizFlowSavedMsg}
              </div>
            )}
            {bizFlowError && (
              <div className="behavioral-dock-error" role="alert">
                {bizFlowError}
              </div>
            )}

            <UnrealFlowGraphEditor
              projectId={projectId}
              flowKind="business_process"
              nodes={bizFlowNodes}
              edges={bizFlowEdges}
              blockCatalog={bizBlockCatalog}
              components={model.components.filter((c) => {
                if (c.id === node.id) return false;
                const ct = allTypes.find((ty) => ty.key === c.type_key && ty.version === c.type_version);
                return (ct?.category ?? '').toLowerCase() !== 'business';
              })}
              connectedComponentIds={connectedInfraIds}
              signals={bizSignals}
              readOnly={Boolean(bizFlowRecord?.is_builtin)}
              onChangeNodes={setBizFlowNodes}
              onChangeEdges={setBizFlowEdges}
            />
          </div>
        )}

        {/* TAB 1: TECHNOLOGY STACK (Embedded Technologies, Component References & Product Roles) */}
        {tab === 'stack' && (
          <div className="bp-stack-layout">
            <aside className="bp-side-panel">
              <div className="bp-panel-head">
                <strong>
                  <Layers size={13} /> Stos technologiczny
                </strong>
                <span className="unit-tag">{activeStackCount} aktywnych</span>
              </div>
              <small className="field-hint">
                Technologie osadzone, referencje do istniejących komponentów oraz role i funkcje produktu.
              </small>

              {nodeType?.technology_profile?.profile_status === 'incomplete' && (
                <div className="empty-card" style={{ padding: '8px 10px', marginBottom: 8, fontSize: 12 }}>
                  <strong>Profil niekompletny:</strong>{' '}
                  {nodeType.technology_profile.incomplete_reason ||
                    'Brak zweryfikowanego profilu technologicznego w katalogu backendu — dodaj elementy ręcznie lub wskaż referencję.'}
                </div>
              )}

              {conditionalStackNotes.length > 0 && (
                <div className="empty-card" style={{ padding: '8px 10px', marginBottom: 8, fontSize: 12 }}>
                  <strong>Elementy warunkowe:</strong> {conditionalStackNotes.join(' ')}
                </div>
              )}

              {(nodeType?.technology_profile?.optional_roles?.length ?? 0) > 0 && (
                <div className="bp-add-block" style={{ marginBottom: 8 }}>
                  <span className="bp-sec-label">Role i funkcje produktu</span>
                  <div className="bp-group-tabs" style={{ flexWrap: 'wrap', gap: 4 }}>
                    {nodeType!.technology_profile!.optional_roles.map((rdef) => {
                      const active = enabledRoles.includes(rdef.key);
                      const roleLabel =
                        locale === 'en'
                          ? rdef.label_en || rdef.label_pl || rdef.key
                          : rdef.label_pl || rdef.label_en || rdef.key;
                      return (
                        <button
                          key={rdef.key}
                          type="button"
                          className={`bp-group-chip${active ? ' is-active' : ''}`}
                          title={roleLabel}
                          onClick={() => toggleProductRole(rdef.key)}
                        >
                          {active ? '✓ ' : '+ '}
                          {roleLabel}
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}

              <div className="bp-tree-list">
                {stack.length === 0 && (
                  <div className="empty-card" style={{ padding: '10px', fontSize: 12 }}>
                    Brak elementów w stosie technologicznym. Wybierz technologię z katalogu lub wskaż referencję do istniejącego komponentu poniżej.
                  </div>
                )}
                {stack.map((item) => {
                  const isRef = item.representation === 'reference';
                  const refTarget = isRef
                    ? findStackRefTarget(item.component_ref, activeModelForRefs.components)
                    : undefined;
                  const isBrokenRef = isRef && (!item.component_ref || !refTarget);
                  const subCves = isRef
                    ? []
                    : nodeVulns.filter(
                        (v) => v.matched_product_key === (item.cve_product || item.product_key || item.key)
                      );
                  const isSel = selectedStackId === item.id;
                  const roleCol = RUNTIME_ROLE_COLORS[item.role] ?? 'var(--text-muted)';
                  const verDisplay = isRef
                    ? refTarget
                      ? `→ ${refTarget.name}`
                      : 'brak celu!'
                    : item.version
                      ? `v${item.version}`
                      : 'wersja nieznana';
                  return (
                    <div
                      key={item.id}
                      className={`bp-tree-item${isSel ? ' is-selected' : ''}${!item.enabled ? ' is-disabled' : ''}`}
                      onClick={() => setSelectedStackId(item.id)}
                    >
                      <input
                        type="checkbox"
                        checked={item.enabled}
                        title={item.enabled ? 'Element aktywny' : 'Element wyłączony'}
                        onClick={(e) => e.stopPropagation()}
                        onChange={(e) => updateStackItem(item.id, { enabled: e.target.checked })}
                      />
                      <span className="rel-dot" style={{ background: roleCol }} />
                      <div className="bp-tree-text">
                        <strong>
                          {isRef && <Link2 size={11} style={{ marginRight: 4, verticalAlign: 'middle' }} />}
                          {item.name}
                        </strong>
                        <small>
                          {RUNTIME_ROLE_LABELS[item.role] ?? item.role} · {verDisplay}
                          {!isRef && item.port ? ` · :${item.port}` : ''}
                        </small>
                      </div>
                      {isRef && !isBrokenRef && <span className="unit-tag">REF</span>}
                      {isBrokenRef && <span className="sev-pill sev-critical">BRAK REF</span>}
                      {subCves.length > 0 && item.enabled && (
                        <span className="chip chip-crit">{subCves.length} CVE</span>
                      )}
                      {!isRef && item.patch_level === 'eol' && item.enabled && (
                        <span className="sev-pill sev-critical">EOL</span>
                      )}
                    </div>
                  );
                })}
              </div>

              {(nodeType?.technology_profile?.optional_stack?.length ?? 0) > 0 && (
                <div className="bp-add-block">
                  <span className="bp-sec-label">+ Opcjonalne dla produktu</span>
                  <div className="bp-group-tabs" style={{ flexWrap: 'wrap', gap: 4 }}>
                    {nodeType!.technology_profile!.optional_stack.map((opt) => (
                      <button
                        key={opt.product_key}
                        type="button"
                        className="btn-xs"
                        title={opt.notes || opt.name}
                        onClick={() => addOptionalSpecToStack(opt)}
                      >
                        <Plus size={11} /> {opt.name}
                      </button>
                    ))}
                  </div>
                </div>
              )}

              <div className="bp-add-block">
                <span className="bp-sec-label">+ Dodaj technologię osadzoną (katalog)</span>
                <select
                  aria-label="Dodaj technologię osadzoną z katalogu"
                  value=""
                  onChange={(e) => {
                    if (e.target.value) addTechnologyFromCatalog(e.target.value);
                  }}
                >
                  <option value="">Wybierz technologię z katalogu backendu...</option>
                  {(techCatalog?.technologies ?? []).map((tpl) => (
                    <option key={tpl.product_key} value={tpl.product_key}>
                      {tpl.name} ({RUNTIME_ROLE_LABELS[tpl.default_role] ?? tpl.default_role})
                    </option>
                  ))}
                </select>
                {referenceableComponents.length > 0 && (
                  <>
                    <span className="bp-sec-label" style={{ marginTop: 6 }}>
                      + Referencja do istniejącego komponentu
                    </span>
                    <select
                      aria-label="Dodaj referencję do istniejącego komponentu"
                      value=""
                      onChange={(e) => {
                        if (e.target.value) addReferenceToComponent(e.target.value);
                      }}
                    >
                      <option value="">Wskaż istniejący komponent z modelu...</option>
                      {referenceableComponents.map((comp) => (
                        <option key={comp.id} value={comp.id}>
                          {comp.name} ({comp.type_key}
                          {typeof comp.properties.version === 'string' && comp.properties.version
                            ? ` · v${comp.properties.version}`
                            : ''}
                          )
                        </option>
                      ))}
                    </select>
                  </>
                )}
                <button type="button" className="btn-xs" onClick={addCustomRuntimeItem}>
                  <Plus size={12} /> Dodaj własną technologię / bibliotekę
                </button>
              </div>
            </aside>

            <section className="bp-details-main">
              {!selectedStackItem ? (
                <div className="empty-card">Wybierz element ze stosu technologicznego po lewej, aby edytować jego szczegóły.</div>
              ) : (() => {
                const isRef = selectedStackItem.representation === 'reference';
                const refTarget = isRef
                  ? findStackRefTarget(selectedStackItem.component_ref, activeModelForRefs.components)
                  : undefined;
                const pkey = selectedStackItem.product_key || selectedStackItem.key;
                const tpl = catalogByProductKey.get(pkey);
                return (
                  <div className="bp-details-form">
                    <div className="bp-details-head">
                      <div>
                        <h4>{selectedStackItem.name}</h4>
                        <small className="muted-text">
                          Klucz: <code>{pkey}</code> · Rola:{' '}
                          {RUNTIME_ROLE_LABELS[selectedStackItem.role] ?? selectedStackItem.role} ·{' '}
                          {isRef ? 'Referencja komponentu' : 'Technologia osadzona'}
                          {selectedStackItem.origin
                            ? ` · Źródło: ${STACK_ORIGIN_LABELS[selectedStackItem.origin] ?? selectedStackItem.origin}`
                            : ''}
                        </small>
                      </div>
                      <div className="bp-topbar-actions">
                        {isRef && refTarget && onSwitchBlueprint && (
                          <button
                            type="button"
                            className="btn-xs btn-primary"
                            onClick={() => {
                              if (stackTouched || draftModelTouched) {
                                const extra: Record<string, ComponentPropValue> = {
                                  ...(iacImportedProps ?? {}),
                                  active_misconfigs: activeMisconfigs,
                                };
                                if (enabledRoles.length > 0 || Array.isArray(node.properties.enabled_roles)) {
                                  extra.enabled_roles = enabledRoles;
                                }
                                if (Object.keys(misconfigDocUrls).length > 0) {
                                  extra.misconfig_doc_urls = misconfigDocUrls;
                                }
                                onSave(
                                  node.id,
                                  stack,
                                  bp,
                                  extra,
                                  draftModelTouched ? draftModel : undefined
                                );
                              }
                              onSwitchBlueprint(refTarget.id);
                            }}
                            title={`Przejdź do komponentu ${refTarget.name}`}
                          >
                            <ExternalLink size={11} /> Przejdź do komponentu
                          </button>
                        )}
                        {!isRef && pkey === 'mnesia' && (
                          <button
                            type="button"
                            className="btn-xs btn-primary"
                            onClick={() => swapMnesiaToKhepri(selectedStackItem.id)}
                            title="Przełącz bazę metadanych RabbitMQ z Mnesii na Khepri (Raft)"
                          >
                            <Play size={11} /> Migruj Mnesia → Khepri (Raft)
                          </button>
                        )}
                        <button
                          type="button"
                          className="btn-xs btn-danger-outline"
                          onClick={() => {
                            setStackTouched(true);
                            setStack((prev) => prev.filter((x) => x.id !== selectedStackItem.id));
                            setSelectedStackId(null);
                          }}
                        >
                          <Trash2 size={12} /> Usuń
                        </button>
                      </div>
                    </div>

                    <div className="two-col-grid">
                      <label className="prop-field">
                        <span>Nazwa elementu stosu</span>
                        <input
                          value={selectedStackItem.name}
                          onChange={(e) => updateStackItem(selectedStackItem.id, { name: e.target.value })}
                        />
                      </label>
                      <label className="prop-field">
                        <span>Rola technologiczna</span>
                        <select
                          value={selectedStackItem.role}
                          onChange={(e) => {
                            const nextRole = e.target.value as RuntimeSubRole;
                            const patch: Partial<RuntimeStackItem> = { role: nextRole };
                            if (nextRole === 'protocol' && selectedStackItem.relation_kind === 'installed') {
                              patch.relation_kind = 'uses';
                            }
                            updateStackItem(selectedStackItem.id, patch);
                          }}
                        >
                          {Object.entries(RUNTIME_ROLE_LABELS).map(([k, lbl]) => (
                            <option key={k} value={k}>
                              {lbl}
                            </option>
                          ))}
                        </select>
                      </label>
                    </div>

                    <div className="two-col-grid">
                      <label className="prop-field">
                        <span>Typ relacji w stosie (relation_kind)</span>
                        <select
                          value={selectedStackItem.relation_kind ?? (isRef ? 'uses' : 'bundled')}
                          onChange={(e) =>
                            updateStackItem(selectedStackItem.id, {
                              relation_kind: e.target.value as StackRelationKind,
                            })
                          }
                        >
                          {Object.entries(STACK_RELATION_LABELS).map(([k, lbl]) => (
                            <option
                              key={k}
                              value={k}
                              disabled={selectedStackItem.role === 'protocol' && k === 'installed'}
                            >
                              {lbl}
                            </option>
                          ))}
                        </select>
                      </label>
                      <label className="prop-field" style={{ justifyContent: 'center' }}>
                        <span>Wymagany do działania</span>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8, paddingTop: 4 }}>
                          <input
                            type="checkbox"
                            checked={selectedStackItem.required !== false}
                            onChange={(e) =>
                              updateStackItem(selectedStackItem.id, { required: e.target.checked })
                            }
                          />
                          <small className="muted-text">
                            {selectedStackItem.required !== false
                              ? 'Wymagany (awaria może wpływać na komponent)'
                              : 'Opcjonalny (nie powoduje pełnej niedostępności)'}
                          </small>
                        </div>
                      </label>
                    </div>

                    {isRef ? (
                      <div className="bp-cve-preview">
                        <label className="prop-field">
                          <span>Referencjonowany komponent w modelu (component_ref)</span>
                          <select
                            value={refTarget?.id ?? selectedStackItem.component_ref ?? ''}
                            onChange={(e) => {
                              const tgt = componentById.get(e.target.value);
                              const tgtVer =
                                tgt && typeof tgt.properties.version === 'string' && tgt.properties.version.trim()
                                  ? tgt.properties.version.trim()
                                  : null;
                              updateStackItem(selectedStackItem.id, {
                                component_ref: e.target.value || null,
                                component_ref_uid: tgt?.component_uid ?? null,
                                name: tgt ? tgt.name : selectedStackItem.name,
                                key: tgt ? tgt.type_key : selectedStackItem.key,
                                product_key: tgt ? tgt.type_key : selectedStackItem.product_key,
                                version: tgtVer,
                                product_version: tgtVer,
                              });
                            }}
                          >
                            <option value="">-- wybierz komponent --</option>
                            {referenceableComponents.map((comp) => (
                              <option key={comp.id} value={comp.id}>
                                {comp.name} ({comp.type_key})
                              </option>
                            ))}
                          </select>
                        </label>
                        <p className="muted-text" style={{ margin: '6px 0 0', fontSize: 12 }}>
                          {refTarget
                            ? `Wskazuje istniejącą instancję „${refTarget.name}” (${refTarget.type_key}). Zasoby, koszty oraz podatności CVE są liczone wyłącznie raz na komponencie docelowym (brak duplikacji).`
                            : 'Uwaga: wskazany komponent nie istnieje w modelu — wybierz poprawny cel lub usuń tę referencję.'}
                        </p>
                      </div>
                    ) : (
                      <>
                        <div className="two-col-grid">
                          <label className="prop-field">
                            <span>Wersja technologii (puste = nieznana)</span>
                            {tpl && tpl.known_versions.length > 0 ? (
                              <select
                                aria-label="Znana wersja z katalogu"
                                value={
                                  !selectedStackItem.version
                                    ? '__unknown__'
                                    : tpl.known_versions.some((kv) => kv.version === selectedStackItem.version)
                                      ? selectedStackItem.version
                                      : '__custom__'
                                }
                                onChange={(e) => {
                                  if (e.target.value === '__unknown__') {
                                    updateStackItem(selectedStackItem.id, {
                                      version: null,
                                      product_version: null,
                                      patch_level: 'unknown',
                                    });
                                    return;
                                  }
                                  const kv = tpl.known_versions.find((x) => x.version === e.target.value);
                                  if (kv) {
                                    updateStackItem(selectedStackItem.id, {
                                      version: kv.version,
                                      product_version: kv.version,
                                      patch_level: kv.patch_level,
                                    });
                                  }
                                }}
                              >
                                <option value="__unknown__">Nieznana wersja (brak weryfikacji)</option>
                                {tpl.known_versions.map((kv) => (
                                  <option key={kv.version} value={kv.version}>
                                    {kv.version} ({kv.patch_level}){kv.note ? ` - ${kv.note}` : ''}
                                  </option>
                                ))}
                                <option value="__custom__">
                                  Własna wersja ({selectedStackItem.version || 'nieznana'})
                                </option>
                              </select>
                            ) : null}
                            <input
                              value={selectedStackItem.version ?? ''}
                              placeholder="nieznana (wpisz po weryfikacji, np. 26.2.5)"
                              onChange={(e) => {
                                const nextVer = e.target.value.trim() ? e.target.value : null;
                                updateStackItem(selectedStackItem.id, {
                                  version: nextVer,
                                  product_version: nextVer,
                                });
                              }}
                            />
                          </label>
                          <label className="prop-field">
                            <span>Poziom aktualizacji (patch_level)</span>
                            <select
                              value={selectedStackItem.patch_level ?? 'unknown'}
                              onChange={(e) =>
                                updateStackItem(selectedStackItem.id, {
                                  patch_level: e.target.value as RuntimeStackItem['patch_level'],
                                })
                              }
                            >
                              {Object.entries(STACK_PATCH_LABELS).map(([k, lbl]) => (
                                <option key={k} value={k}>
                                  {lbl}
                                </option>
                              ))}
                            </select>
                          </label>
                        </div>

                        <div className="two-col-grid">
                          <label className="prop-field">
                            <span>Klucz produktu CVE (do dopasowania NVD/KEV)</span>
                            <input
                              value={selectedStackItem.cve_product ?? ''}
                              placeholder="np. erlang_otp, openssl, openjdk"
                              onChange={(e) =>
                                updateStackItem(selectedStackItem.id, {
                                  cve_product: e.target.value.trim() || undefined,
                                })
                              }
                            />
                          </label>
                          <label className="prop-field">
                            <span>Port wewnętrzny / wystawiony</span>
                            <input
                              type="number"
                              min={1}
                              max={65535}
                              value={selectedStackItem.port ?? ''}
                              placeholder="Opcjonalnie (np. 15672)"
                              onChange={(e) =>
                                updateStackItem(selectedStackItem.id, {
                                  port: e.target.value ? Number(e.target.value) : undefined,
                                })
                              }
                            />
                          </label>
                        </div>

                        <label className="prop-field">
                          <span>Wpływ na awarie i ciągłość działania</span>
                          <input
                            value={selectedStackItem.failure_note ?? ''}
                            placeholder="np. split-brain przy partycji sieciowej"
                            onChange={(e) =>
                              updateStackItem(selectedStackItem.id, { failure_note: e.target.value })
                            }
                          />
                        </label>

                        {/* Live CVE preview for this embedded technology */}
                        <div className="bp-cve-preview">
                          <div className="bp-panel-head">
                            <strong>
                              <ShieldAlert size={13} /> Dopasowane CVE dla tej technologii osadzonej
                            </strong>
                            <small className="muted-text">Aktualizowane po kliknięciu „Zastosuj”</small>
                          </div>
                          {(() => {
                            const matched = nodeVulns.filter(
                              (v) => v.matched_product_key === (selectedStackItem.cve_product || pkey)
                            );
                            if (matched.length === 0) {
                              return (
                                <p className="muted-text" style={{ margin: 0 }}>
                                  Brak potwierdzonych dopasowań CVE dla bieżącej zapisanej wersji. Jeśli wersja jest nieznana, skaner oznaczy wynik jako niezweryfikowany (INDETERMINATE) zamiast zakładać brak luk.
                                </p>
                              );
                            }
                            return (
                              <div className="cve-mini-list">
                                {matched.map((v) => (
                                  <div key={v.cve_id} className="cve-mini-row">
                                    <span className="chip chip-crit">{v.cve_id}</span>
                                    <span>{v.title}</span>
                                    <span className="sev-pill sev-critical">CVSS {formatCvss(v.cvss_score)}</span>
                                  </div>
                                ))}
                              </div>
                            );
                          })()}
                        </div>
                      </>
                    )}
                  </div>
                );
              })()}
            </section>
          </div>
        )}

        {/* TAB 2: HIERARCHICAL BLUEPRINT WORKSPACE OR LEGACY LOGICAL OBJECTS */}
        {tab === 'logical' && usesHierarchicalWorkspace && nodeType && (
          <HierarchicalBlueprintWorkspace
            key={`${node.id}-${focusChildId ?? ''}`}
            parentNode={node}
            initialChildId={focusChildId}
            initialFieldKey={focusChildField}
            parentType={nodeType}
            enabledRoles={enabledRoles}
            allTypes={allTypes}
            relationshipTypes={relationshipTypes}
            draftModel={draftModel}
            vulnMatch={vulnMatch}
            hasLegacyBlueprintToMigrate={hasLegacyBlueprintToMigrate}
            onMigrateLegacy={handleMigrateLegacyToDraft}
            onChangeDraftModel={(updater) => {
              setDraftModel((prev) => updater(prev));
              setDraftModelTouched(true);
            }}
            onJumpToBlueprint={
              onSwitchBlueprint
                ? (targetId) => {
                    if (draftModelTouched || stackTouched) {
                      const extra: Record<string, ComponentPropValue> = {
                        ...(iacImportedProps ?? {}),
                        active_misconfigs: activeMisconfigs,
                      };
                      if (enabledRoles.length > 0 || Array.isArray(node.properties.enabled_roles)) {
                        extra.enabled_roles = enabledRoles;
                      }
                      onSave(node.id, stack, bp, extra, draftModelTouched ? draftModel : undefined);
                    }
                    onSwitchBlueprint(targetId);
                  }
                : undefined
            }
          />
        )}

        {tab === 'logical' && !usesHierarchicalWorkspace && (
          <div className="bp-logical-layout">
            {/* Left Column: My Blueprint (Groups/Vhosts + Palette + Variables) */}
            <aside className="bp-side-panel">
              <div className="bp-sec-label">
                {bp.preset === 'rabbitmq'
                  ? 'Vhosty (zakładki grafów)'
                  : bp.preset === 'database'
                  ? 'Bazy / Przestrzenie'
                  : 'Grupy / Przestrzenie (Graphs)'}
              </div>
              <div className="bp-group-tabs">
                {bp.groups.map((g) => (
                  <button
                    key={g}
                    type="button"
                    className={`bp-group-chip${activeGroup === g ? ' is-active' : ''}`}
                    onClick={() => {
                      setActiveGroup(g);
                      setSelectedBpNodeId(null);
                      setSelectedWireId(null);
                    }}
                  >
                    {g}
                  </button>
                ))}
              </div>
              <div className="bp-inline-add">
                <input
                  value={newGroupName}
                  placeholder={bp.preset === 'rabbitmq' ? 'np. /analytics' : 'Nowa grupa...'}
                  onChange={(e) => setNewGroupName(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') handleAddGroup();
                  }}
                />
                <button type="button" className="btn-xs" onClick={handleAddGroup} title="Dodaj grupę / vhost">
                  <Plus size={12} />
                </button>
              </div>

              <div className="bp-sec-label" style={{ marginTop: 8 }}>
                Paleta obiektów (+ dodaj na graf)
              </div>
              <div className="bp-palette-list">
                {palette.map((def) => (
                  <button
                    key={def.kind}
                    type="button"
                    className="bp-palette-btn"
                    onClick={() => addBpNode(def.kind)}
                  >
                    <span className="rel-dot" style={{ background: def.color }} />
                    <span>+ {def.label}</span>
                  </button>
                ))}
              </div>

              <div className="bp-sec-label" style={{ marginTop: 10 }}>
                Zmienne i Polityki (My Blueprint)
              </div>
              <div className="bp-vars-list">
                {bp.variables.map((v) => (
                  <div key={v.id} className="bp-var-row" title={v.hint}>
                    <span className="bp-var-name">{v.name}</span>
                    {typeof v.value === 'boolean' ? (
                      <input
                        type="checkbox"
                        checked={v.value}
                        onChange={(e) =>
                          setBp({
                            ...bp,
                            variables: bp.variables.map((x) =>
                              x.id === v.id ? { ...x, value: e.target.checked } : x
                            ),
                          })
                        }
                      />
                    ) : typeof v.value === 'number' ? (
                      <input
                        type="number"
                        className="bp-var-input"
                        value={v.value}
                        onChange={(e) =>
                          setBp({
                            ...bp,
                            variables: bp.variables.map((x) =>
                              x.id === v.id ? { ...x, value: Number(e.target.value) || 0 } : x
                            ),
                          })
                        }
                      />
                    ) : (
                      <input
                        className="bp-var-input"
                        value={String(v.value)}
                        onChange={(e) =>
                          setBp({
                            ...bp,
                            variables: bp.variables.map((x) =>
                              x.id === v.id ? { ...x, value: e.target.value } : x
                            ),
                          })
                        }
                      />
                    )}
                  </div>
                ))}
              </div>
            </aside>

            {/* Center: Unreal Blueprint Graph Canvas */}
            <div className="bp-canvas-wrap">
              <div className="bp-canvas-legend">
                <span>
                  Aktywna przestrzeń: <strong>{activeGroup}</strong> · Przeciągnij pin wyjściowy na wejściowy, aby utworzyć binding/regułę
                </span>
                <div className="bp-pin-legend">
                  {(['message', 'dlx', 'policy'] as BlueprintPinType[]).map((pt) => (
                    <span key={pt}>
                      <span className="rel-dot" style={{ background: PIN_STYLES[pt].color }} />
                      {PIN_STYLES[pt].label}
                    </span>
                  ))}
                </div>
              </div>
              <div className="bp-canvas-inner">
                <ReactFlowProvider>
                  <ReactFlow
                    nodes={flowNodes}
                    edges={flowEdges}
                    nodeTypes={BP_NODE_TYPES}
                    onNodesChange={handleBpNodesChange}
                    onConnect={handleBpConnect}
                    onNodeClick={(_, n) => {
                      if (n.type === 'bpNode') {
                        setSelectedBpNodeId(n.id);
                        setSelectedWireId(null);
                      }
                    }}
                    onEdgeClick={(_, e) => {
                      setSelectedWireId(e.id);
                      setSelectedBpNodeId(null);
                    }}
                    onPaneClick={() => {
                      setSelectedBpNodeId(null);
                      setSelectedWireId(null);
                    }}
                    fitView
                    minZoom={0.35}
                    maxZoom={1.6}
                  >
                    <Background variant={BackgroundVariant.Lines} gap={24} color="var(--canvas-dot)" />
                    <Controls showInteractive={false} />
                  </ReactFlow>
                </ReactFlowProvider>
              </div>
            </div>

            {/* Right Column: Context Details Panel */}
            <aside className="bp-side-panel bp-side-right">
              <div className="bp-panel-head">
                <strong>Details (Inspektor)</strong>
              </div>

              {selectedBpNode && selectedBpDef ? (
                <div className="bp-details-form">
                  <label className="prop-field">
                    <span>Nazwa obiektu</span>
                    <input
                      value={selectedBpNode.label}
                      onChange={(e) =>
                        setBp({
                          ...bp,
                          nodes: bp.nodes.map((n) =>
                            n.id === selectedBpNode.id ? { ...n, label: e.target.value } : n
                          ),
                        })
                      }
                    />
                  </label>

                  <label className="prop-field">
                    <span>Przestrzeń / Vhost</span>
                    <select
                      value={selectedBpNode.group}
                      onChange={(e) =>
                        setBp({
                          ...bp,
                          nodes: bp.nodes.map((n) =>
                            n.id === selectedBpNode.id ? { ...n, group: e.target.value } : n
                          ),
                        })
                      }
                    >
                      {bp.groups.map((g) => (
                        <option key={g} value={g}>
                          {g}
                        </option>
                      ))}
                    </select>
                  </label>

                  {selectedBpDef.configFields.map((field) => {
                    const curVal = selectedBpNode.config[field.key];
                    const setField = (val: PropValue) =>
                      setBp({
                        ...bp,
                        nodes: bp.nodes.map((n) =>
                          n.id === selectedBpNode.id
                            ? { ...n, config: { ...n.config, [field.key]: val } }
                            : n
                        ),
                      });
                    return (
                      <label className="prop-field" key={field.key}>
                        <span>{field.label}</span>
                        {field.type === 'select' && field.options ? (
                          <select value={String(curVal ?? '')} onChange={(e) => setField(e.target.value)}>
                            {field.options.map((opt) => (
                              <option key={opt} value={opt}>
                                {opt}
                              </option>
                            ))}
                          </select>
                        ) : field.type === 'boolean' ? (
                          <select
                            value={String(Boolean(curVal))}
                            onChange={(e) => setField(e.target.value === 'true')}
                          >
                            <option value="true">Tak</option>
                            <option value="false">Nie</option>
                          </select>
                        ) : field.type === 'number' ? (
                          <input
                            type="number"
                            value={typeof curVal === 'number' ? curVal : 0}
                            onChange={(e) => setField(Number(e.target.value) || 0)}
                          />
                        ) : (
                          <input
                            value={String(curVal ?? '')}
                            onChange={(e) => setField(e.target.value)}
                          />
                        )}
                      </label>
                    );
                  })}

                  <div className="bp-sec-label" style={{ marginTop: 6 }}>
                    Szybkie łączenie (Context Create)
                  </div>
                  <div className="bp-palette-list bp-chain-actions">
                    {palette.map((def) => (
                      <button
                        key={`chain-${def.kind}`}
                        type="button"
                        className="bp-palette-btn"
                        onClick={() =>
                          addBpNode(def.kind, selectedBpNode.id, def.kind === 'dlx' ? 'dlx' : def.pinType)
                        }
                      >
                        <Plus size={11} /> Dodaj i podepnij: {def.label}
                      </button>
                    ))}
                  </div>

                  <button
                    type="button"
                    className="btn-xs btn-danger-outline"
                    style={{ marginTop: 8 }}
                    onClick={() => {
                      setBp({
                        ...bp,
                        nodes: bp.nodes.filter((n) => n.id !== selectedBpNode.id),
                        wires: bp.wires.filter(
                          (w) => w.source !== selectedBpNode.id && w.target !== selectedBpNode.id
                        ),
                      });
                      setSelectedBpNodeId(null);
                    }}
                  >
                    <Trash2 size={12} /> Usuń obiekt
                  </button>
                </div>
              ) : selectedWire ? (
                <div className="bp-details-form">
                  <label className="prop-field">
                    <span>Etykieta / Routing Key / Uprawnienie</span>
                    <input
                      value={selectedWire.label ?? ''}
                      placeholder="np. order.# lub SELECT, INSERT"
                      onChange={(e) =>
                        setBp({
                          ...bp,
                          wires: bp.wires.map((w) =>
                            w.id === selectedWire.id ? { ...w, label: e.target.value } : w
                          ),
                        })
                      }
                    />
                  </label>
                  <label className="prop-field">
                    <span>Typ pinu / połączenia</span>
                    <select
                      value={selectedWire.pinType}
                      onChange={(e) =>
                        setBp({
                          ...bp,
                          wires: bp.wires.map((w) =>
                            w.id === selectedWire.id
                              ? { ...w, pinType: e.target.value as BlueprintPinType }
                              : w
                          ),
                        })
                      }
                    >
                      {Object.entries(PIN_STYLES).map(([k, meta]) => (
                        <option key={k} value={k}>
                          {meta.label}
                        </option>
                      ))}
                    </select>
                  </label>
                  <button
                    type="button"
                    className="btn-xs btn-danger-outline"
                    onClick={() => {
                      setBp({ ...bp, wires: bp.wires.filter((w) => w.id !== selectedWire.id) });
                      setSelectedWireId(null);
                    }}
                  >
                    <Trash2 size={12} /> Usuń połączenie
                  </button>
                </div>
              ) : (
                <p className="muted-text">
                  Kliknij obiekt lub linię (binding) na grafie Blueprintu, aby edytować jego parametry, albo przeciągnij kabel między pinami.
                </p>
              )}
            </aside>
          </div>
        )}

        {/* TAB 2B: DOCUMENTED MISCONFIGURATIONS & HARDENING CHECKLIST */}
        {tab === 'misconfigs' && (() => {
          const q = misSearch.trim().toLowerCase();
          const filtered = misconfigCatalog.filter((item) => {
            if (misSevFilter !== 'ALL' && item.severity !== misSevFilter) return false;
            if (!q) return true;
            return (
              item.title.toLowerCase().includes(q) ||
              item.code.toLowerCase().includes(q) ||
              item.detail.toLowerCase().includes(q) ||
              item.area.toLowerCase().includes(q) ||
              item.source_ref.toLowerCase().includes(q)
            );
          });
          const toggleMis = (code: string) => {
            setActiveMisconfigs((prev) =>
              prev.includes(code) ? prev.filter((c) => c !== code) : [...prev, code]
            );
          };
          const guestVarOn = bp.variables.some(
            (v) => v.name === 'guest_user_enabled' && v.value === true
          );

          return (
            <div className="bp-misconfigs-layout">
              <div className="disc-summary-strip">
                <div className="disc-stat-pills">
                  <span className="sev-pill sev-critical">
                    Aktywnych błędów: {activeMisconfigs.length} / {misconfigCatalog.length}
                  </span>
                  <span className="muted-text" style={{ fontSize: 11.5 }}>
                    Zaznaczone błędy trafiają do Bazy podatności (Security Posture) oraz Symulatora ataków.
                  </span>
                </div>
                <div className="disc-bulk-actions">
                  <input
                    style={{ width: 200, padding: '4px 8px', fontSize: 11.5 }}
                    placeholder="Szukaj błędu / CIS / hasła..."
                    value={misSearch}
                    onChange={(e) => setMisSearch(e.target.value)}
                  />
                  <select
                    style={{ width: 'auto', padding: '4px 8px', fontSize: 11.5 }}
                    value={misSevFilter}
                    onChange={(e) =>
                      setMisSevFilter(e.target.value as 'ALL' | 'CRITICAL' | 'HIGH' | 'MEDIUM')
                    }
                  >
                    <option value="ALL">Wszystkie poziomy</option>
                    <option value="CRITICAL">Tylko CRITICAL</option>
                    <option value="HIGH">Tylko HIGH</option>
                    <option value="MEDIUM">Tylko MEDIUM</option>
                  </select>
                  <button
                    type="button"
                    className="btn-xs"
                    onClick={() =>
                      setActiveMisconfigs(
                        misconfigCatalog
                          .filter((m) => m.severity === 'CRITICAL')
                          .map((m) => m.code)
                      )
                    }
                    title="Zaznacz krytyczne błędy, aby zasymulować podatny scenariusz"
                  >
                    Zaznacz krytyczne
                  </button>
                  <button
                    type="button"
                    className="btn-xs"
                    onClick={() => setActiveMisconfigs([])}
                    title="Wyczyść wszystkie błędy (utwardzenie / hardening)"
                  >
                    Wyczyść (Hardening)
                  </button>
                </div>
              </div>

              <div className="disc-list-scroll">
                {filtered.length === 0 ? (
                  <div className="empty-card">
                    Brak pozycji spełniających kryteria filtra.
                  </div>
                ) : (
                  filtered.map((item) => {
                    const isActive = activeMisconfigs.includes(item.code);
                    const isAutoTriggered =
                      item.auto_hint === 'guest_user_enabled' && guestVarOn;
                    const sevCls =
                      item.severity === 'CRITICAL'
                        ? 'sev-critical'
                        : item.severity === 'HIGH'
                        ? 'sev-high'
                        : 'sev-medium';
                    return (
                      <label
                        key={item.code}
                        className={`misconfig-card${isActive || isAutoTriggered ? ' misconfig-card-active' : ''}`}
                      >
                        <input
                          type="checkbox"
                          checked={isActive}
                          onChange={() => toggleMis(item.code)}
                        />
                        <div className="misconfig-card-body">
                          <div className="disc-row-head">
                            <span className={`sev-pill ${sevCls}`}>{item.severity}</span>
                            <span className="role-tag">{item.area}</span>
                            <strong>{item.title}</strong>
                            <code className="muted-text" style={{ fontSize: 10.5 }}>
                              {item.code}
                            </code>
                            {isAutoTriggered && (
                              <span className="sev-pill sev-medium">AUTO-WYKRYTO Z BLUEPRINTU</span>
                            )}
                          </div>
                          <p className="misconfig-detail">{item.detail}</p>
                          <div className="misconfig-remediation">
                            <strong>Rekomendacja naprawy:</strong> {item.remediation}
                          </div>
                          <div className="misconfig-meta-row">
                            <span className="misconfig-source-tag">
                              Źródło: {item.source_ref}
                            </span>
                            <span className="chip chip-warn">
                              +{Math.round(item.exploit_bonus * 100)}% ryzyka przełamania
                            </span>
                            {item.impact_types.map((imp) => (
                              <span key={imp} className="role-tag">
                                {imp}
                              </span>
                            ))}
                          </div>
                          <ManualLinkControl
                            compact
                            targetKind="misconfig"
                            typeKey={node.type_key}
                            label={nodeType?.label ?? node.name}
                            category={nodeType?.category}
                            version={
                              typeof node.properties.version === 'string'
                                ? node.properties.version
                                : undefined
                            }
                            misconfigCode={item.code}
                            misconfigTitle={item.title}
                            sourceRef={item.source_ref}
                            defaultUrl={item.doc_url}
                            customUrl={misconfigDocUrls[item.code]}
                            onChangeUrl={(nextUrl) =>
                              setMisconfigDocUrls((prev) => {
                                const copy = { ...prev };
                                if (nextUrl) copy[item.code] = nextUrl;
                                else delete copy[item.code];
                                return copy;
                              })
                            }
                          />
                        </div>
                      </label>
                    );
                  })
                )}
              </div>
            </div>
          );
        })()}

        {/* TAB 3: PER-COMPONENT IaC EXPORT & IMPORT */}
        {tab === 'iac' && iacProfile.tabVisible && (
          <div className="bp-iac-layout">
            <section className="bp-iac-col">
              <div className="bp-panel-head">
                <strong>
                  <Download size={13} /> Eksport IaC dla {node.name}
                </strong>
                <div className="bp-topbar-actions">
                  <button
                    type="button"
                    className="btn-xs"
                    disabled={!iacExportRes}
                    onClick={() => {
                      if (!iacExportRes) return;
                      void navigator.clipboard.writeText(iacExportRes.code).then(() => {
                        setIacCopied(true);
                        window.setTimeout(() => setIacCopied(false), 1800);
                      });
                    }}
                  >
                    {iacCopied ? <Check size={12} /> : <Copy size={12} />}{' '}
                    {iacCopied ? 'Skopiowano' : 'Kopiuj'}
                  </button>
                  <button
                    type="button"
                    className="btn-xs btn-primary"
                    disabled={!iacExportRes}
                    onClick={() => {
                      if (iacExportRes) {
                        downloadTextFile(iacExportRes.filename, iacExportRes.code, 'text/plain');
                      }
                    }}
                  >
                    <Download size={12} /> {iacExportRes?.filename ?? 'Pobierz'}
                  </button>
                </div>
              </div>

              <div className="bp-mode-tabs" style={{ alignSelf: 'flex-start' }}>
                {iacProfile.exportFormats.map((fmtOpt) => (
                  <button
                    key={fmtOpt.value}
                    type="button"
                    className={`bp-mode-btn${iacExportFormat === fmtOpt.value ? ' bp-mode-active' : ''}`}
                    onClick={() => setIacExportFormat(fmtOpt.value)}
                  >
                    {fmtOpt.label}
                  </button>
                ))}
              </div>

              {iacExportErr && <div className="inline-error">{iacExportErr}</div>}
              {iacExportRes?.report && (iacExportRes.status === 'no_compatible_components' || iacExportRes.status === 'blocked' || iacExportRes.report.requires_configuration.length > 0 || iacExportRes.report.warnings.length > 0) && (
                <div className={`iac-compat-notice ${iacExportRes.status === 'no_compatible_components' || iacExportRes.status === 'blocked' ? 'iac-compat-notice-warn' : ''}`}>
                  <strong>{iacExportRes.report.validation.readiness_note}</strong>
                  {iacExportRes.report.skipped_components.map((sk) => (
                    <div key={sk.id} className="iac-compat-notice-row">
                      <span className={`iac-status-pill iac-status-${sk.compatibility_status.toLowerCase()}`}>
                        {sk.compatibility_status}
                      </span>{' '}
                      <span>{sk.reasons.join(' ')}</span>
                      {sk.recommended_formats.length > 0 && (
                        <span className="muted-text"> · Zalecane: {sk.recommended_formats.join(', ')}</span>
                      )}
                    </div>
                  ))}
                  {iacExportRes.report.warnings.slice(0, 3).map((w, idx) => (
                    <div key={idx} className="muted-text">
                      ⚠ {w.message}
                    </div>
                  ))}
                </div>
              )}
              <pre className="iac-code-preview">
                {iacExportRes
                  ? iacExportRes.code ||
                    `# ${iacExportRes.report?.validation.readiness_note ?? 'Brak wygenerowanego artefaktu dla bieżących parametrów.'}`
                  : 'Generowanie IaC...'}
              </pre>
            </section>

            <section className="bp-iac-col bp-iac-col-import">
              <div className="bp-panel-head">
                <strong>
                  <Upload size={13} /> Importuj ustawienia IaC do tego komponentu
                </strong>
                <label className="btn-xs iac-file-btn">
                  <FileUp size={12} /> Plik...
                  <input
                    type="file"
                    accept={iacProfile.accept}
                    style={{ display: 'none' }}
                    onChange={(e) => {
                      const f = e.target.files?.[0];
                      if (!f) return;
                      const reader = new FileReader();
                      reader.onload = () => setIacImportText(String(reader.result || ''));
                      reader.readAsText(f);
                    }}
                  />
                </label>
              </div>
              <small className="field-hint" data-testid="bp-iac-import-hint">
                {iacProfile.importHint} Dotyczy komponentu <strong>{node.name}</strong>.
              </small>

              <label className="prop-field">
                <span>Format źródłowy</span>
                <select
                  data-testid="bp-iac-format-select"
                  value={iacImportFmt}
                  onChange={(e) => setIacImportFmt(e.target.value as IacImportFormat)}
                >
                  {iacProfile.allowAutoDetect && <option value="auto">Auto-detekcja</option>}
                  {iacProfile.importFormats.map((opt) => (
                    <option key={opt.value} value={opt.value}>
                      {opt.label}
                    </option>
                  ))}
                </select>
              </label>

              <textarea
                className="iac-code-area"
                data-testid="bp-iac-import-textarea"
                placeholder={iacProfile.importPlaceholder}
                value={iacImportText}
                onChange={(e) => setIacImportText(e.target.value)}
              />

              {iacImportErr && <div className="inline-error" data-testid="bp-iac-import-error">{iacImportErr}</div>}
              {iacImportMsg && <div className="bp-diag-ok">{iacImportMsg}</div>}

              <button
                type="button"
                className="btn-primary"
                data-testid="bp-iac-import-submit"
                disabled={!iacImportText.trim()}
                onClick={async () => {
                  setIacImportErr('');
                  setIacImportMsg('');
                  try {
                    const res = await api.importIac({
                      format: iacImportFmt,
                      content: iacImportText,
                      include_networks: false,
                    });
                    if (!isIacImportFormatAllowed(iacProfile, res.format)) {
                      const supportedLabels = iacProfile.importFormats.map((f) => f.label).join(', ');
                      setIacImportErr(
                        `Format „${res.format}” nie jest obsługiwany dla komponentu „${nodeType?.label ?? node.type_key}”. Użyj jednego z formatów: ${supportedLabels}.`
                      );
                      return;
                    }
                    if (res.format === 'rabbitmq_definitions' && node.type_key === 'rabbitmq') {
                      setDiscConnector('rabbitmq_api');
                      setDiscMode('payload');
                      setDiscPayload(iacImportText);
                      setDiscResult(null);
                      setDiscErr('');
                      setTab('sync');
                      return;
                    }
                    // Pick matching component by type_key or first service in parsed IaC
                    const matched =
                      res.model.components.find((c) => c.type_key === node.type_key) ??
                      res.model.components.find((c) => c.type_key !== 'subnet') ??
                      res.model.components[0];
                    if (res.logical_blueprint && res.format === 'rabbitmq_definitions') {
                      setBp(res.logical_blueprint);
                      setActiveGroup(res.logical_blueprint.groups[0] ?? 'default');
                      setIacImportMsg(
                        `Zaimportowano ${res.logical_blueprint.nodes.length} obiektów i ${res.logical_blueprint.wires.length} bindingów (kliknij „Zastosuj”).`
                      );
                      return;
                    }
                    if (!matched) {
                      setIacImportErr('Nie znaleziono pasującej usługi w przesłanym kodzie IaC.');
                      return;
                    }
                    const nextProps: Record<string, ComponentPropValue> = {};
                    const allowed = new Set(Object.keys(nodeType?.schema.properties ?? {}));
                    for (const [k, v] of Object.entries(matched.properties)) {
                      if (k === 'runtime_stack' && Array.isArray(v)) {
                        setStack(v as RuntimeStackItem[]);
                      } else if (k === 'logical_blueprint' && v && typeof v === 'object' && !Array.isArray(v)) {
                        const lbp = v as LogicalBlueprint;
                        setBp(lbp);
                        setActiveGroup(lbp.groups[0] ?? 'default');
                      } else if (allowed.has(k)) {
                        nextProps[k] = v;
                      }
                    }
                    setIacImportedProps(nextProps);
                    setIacImportMsg(
                      `Wyciągnięto ustawienia z „${matched.name}” (${res.format}: ${Object.keys(nextProps).join(', ') || 'stos/obiekty'}). Kliknij „Zastosuj”, aby zapisać w komponencie.`
                    );
                  } catch (e) {
                    setIacImportErr(e instanceof Error ? e.message : String(e));
                  }
                }}
              >
                <Upload size={13} /> Wyciągnij ustawienia z IaC
              </button>
            </section>
          </div>
        )}

        {/* TAB 4: SYSTEM DISCOVERY & NON-DESTRUCTIVE SYNC (Ansible / APIs + Diff Checklist) */}
        {tab === 'sync' && (() => {
          const sample = getConnectorSample(discConnector);
          const nestedInventory = discConnector === 'rabbitmq_api' || discConnector === 'proxmox_api';
          const missingCredentials = importOnly && (
            (discAuthType === 'api_key' && !discToken.trim()) ||
            (discAuthType === 'basic' && (!discUser.trim() || !discPass))
          );
          const runDiscovery = async () => {
            setDiscBusy(true);
            setDiscErr('');
            setDiscStatusMsg('');
            try {
              const input: DiscoveryInput = {
                mode: discMode,
                endpoint_url: discMode === 'live_api' ? discUrl : null,
                auth_type: discMode === 'live_api' ? discAuthType : 'none',
                username: discMode === 'live_api' && discAuthType === 'basic' ? discUser : null,
                password: discMode === 'live_api' && discAuthType === 'basic' ? discPass : null,
                bearer_token: discMode === 'live_api' && ['bearer', 'api_key'].includes(discAuthType) ? discToken : null,
                verify_tls: discVerifyTls,
                payload: discMode === 'payload' ? discPayload : null,
              };
              if (observationTwinId) {
                await api.captureProxmoxObservation(observationTwinId, node.id, input);
                onObservationSaved?.(node.id);
                return;
              }
              const mergedProps: Record<string, unknown> = {
                ...node.properties,
                ...(iacImportedProps ?? {}),
              };
              delete mergedProps.runtime_stack;
              delete mergedProps.logical_blueprint;
              const subIdSet = new Set([node.id, ...currentDescendants.map((d) => d.id)]);
              const curChildRels = draftModel.relationships.filter(
                (r) => subIdSet.has(r.source) && subIdSet.has(r.target)
              );
              const res = await api.probeDiscovery({
                ...input,
                component_id: node.id,
                component_layout: node.layout,
                component_type_key: node.type_key,
                component_type_version: node.type_version,
                connector: discConnector,
                current_properties: mergedProps,
                current_runtime_stack: stack,
                current_logical_blueprint: bp,
                current_children: currentDescendants,
                current_child_relationships: curChildRels,
                current_components: discConnector === 'ansible_facts' || nestedInventory
                  ? draftModel.components : undefined,
              });
              setDiscResult(res);
              setChecklistOpen(true);
            } catch (e) {
              setDiscErr(e instanceof Error ? e.message : String(e));
            } finally {
              setDiscBusy(false);
            }
          };

          const applySelectedChanges = async (selected: DiscoveryChangeItem[], proxmoxLinks: ProxmoxInventoryLink[]) => {
            const inventoryChanges = selected
              .filter((change) => change.scope === 'inventory_resource')
              .map((change) => change.payload as unknown as DiscoveryInventoryChange);
            const routeChanges = selected
              .filter((change) => change.scope === 'inventory_relationship')
              .map((change) => change.payload as unknown as DiscoveryInventoryRelationshipChange);
            const importedDraft = inventoryChanges.length || routeChanges.length || proxmoxLinks.length
              ? await api.applyDiscoveryInventory(node.id, importOnly ? model : draftModel, inventoryChanges, routeChanges, proxmoxLinks)
              : null;

            const nextExtra: Record<string, ComponentPropValue> = { ...(iacImportedProps ?? {}) };
            let nextStack = [...stack];
            let nextGroups = [...bp.groups];
            let nextNodes = [...bp.nodes];
            let nextWires = [...bp.wires];
            let nextVars = [...bp.variables];

            for (const ch of selected) {
              if (ch.scope === 'property') {
                for (const [k, v] of Object.entries(ch.payload)) {
                  nextExtra[k] = v as PropValue;
                }
              } else if (ch.scope === 'runtime_stack') {
                const sub = ch.payload as unknown as RuntimeStackItem;
                const existsIdx = nextStack.findIndex((s) => s.key === sub.key);
                if (existsIdx >= 0) {
                  nextStack[existsIdx] = { ...nextStack[existsIdx], ...sub };
                } else {
                  nextStack.push({ ...sub, id: sub.id || uid('rt') });
                }
              } else if (ch.scope === 'logical_group') {
                const g = String(ch.payload.group || '');
                if (g && !nextGroups.includes(g)) nextGroups.push(g);
              } else if (ch.scope === 'logical_node') {
                const bn = ch.payload as unknown as BlueprintNode;
                if (bn.group && !nextGroups.includes(bn.group)) nextGroups.push(bn.group);
                const existsIdx = nextNodes.findIndex(
                  (n) => n.kind === bn.kind && n.group === bn.group && n.label === bn.label
                );
                if (existsIdx >= 0) {
                  nextNodes[existsIdx] = { ...nextNodes[existsIdx], config: { ...bn.config } };
                } else {
                  nextNodes.push({ ...bn, id: uid(bn.kind.slice(0, 3)) });
                }
              } else if (ch.scope === 'logical_variable') {
                const bv = ch.payload as { id?: string; name: string; category?: 'vhost' | 'channel' | 'policy' | 'user' | 'security'; value: PropValue; hint?: string };
                const existsIdx = nextVars.findIndex((v) => v.name === bv.name);
                if (existsIdx >= 0) {
                  nextVars[existsIdx] = { ...nextVars[existsIdx], value: bv.value };
                } else {
                  nextVars.push({
                    id: bv.id || uid('v'),
                    name: bv.name,
                    category: bv.category || 'policy',
                    value: bv.value,
                    hint: bv.hint,
                  });
                }
              }
            }

            if (importOnly) {
              if (latestModel.current !== model) {
                throw new Error('Model zmienił się podczas zatwierdzania. Otwórz podgląd ponownie.');
              }
              const base = importedDraft ?? model;
              const updates = {
                ...nextExtra,
                ...(selected.some((change) => change.scope === 'runtime_stack') ? { runtime_stack: nextStack } : {}),
              };
              onApplyInventory({
                ...base,
                components: base.components.map((component) => component.id === node.id
                  ? { ...component, properties: { ...component.properties, ...updates } }
                  : component),
              }, selected.length + proxmoxLinks.length);
              onClose();
              return;
            }
            if (importedDraft) {
              setDraftModel(importedDraft);
              setDraftModelTouched(true);
            }

            // Apply wires after nodes so we can resolve node IDs by label
            for (const ch of selected) {
              if (ch.scope !== 'logical_wire') continue;
              const srcLbl = String(ch.payload._source_label || '');
              const tgtLbl = String(ch.payload._target_label || '');
              const srcNode = nextNodes.find((n) => n.label === srcLbl);
              const tgtNode = nextNodes.find((n) => n.label === tgtLbl);
              if (srcNode && tgtNode) {
                const exists = nextWires.some(
                  (w) => w.source === srcNode.id && w.target === tgtNode.id
                );
                if (!exists) {
                  nextWires.push({
                    id: uid('w'),
                    source: srcNode.id,
                    target: tgtNode.id,
                    pinType: (ch.payload.pinType as BlueprintPinType) || 'message',
                    label: String(ch.payload.label || ''),
                  });
                }
              }
            }

            // Apply first-class hierarchical child_component & child_relationship changes to draftModel
            const childChanges = selected.filter((c) => c.scope === 'child_component');
            const childRelChanges = selected.filter((c) => c.scope === 'child_relationship');
            if (childChanges.length > 0 || childRelChanges.length > 0) {
              setDraftModel((prev) => {
                const comps = [...prev.components];
                const rels = [...prev.relationships];
                const idRemap = new Map<string, string>();
                const existingIds = new Set(comps.map((c) => c.id));

                for (const ch of childChanges) {
                  const raw = ch.payload as unknown as ComponentNode;
                  const origId = String(raw.id || uid('ch'));
                  const targetParent = raw.parent_id ? idRemap.get(raw.parent_id) ?? raw.parent_id : node.id;
                  const existingIdx = comps.findIndex(
                    (c) => c.type_key === raw.type_key && c.name === raw.name && c.parent_id === targetParent
                  );
                  if (existingIdx >= 0) {
                    const ex = comps[existingIdx];
                    idRemap.set(origId, ex.id);
                    comps[existingIdx] = {
                      ...ex,
                      properties: { ...ex.properties, ...(raw.properties ?? {}) },
                    };
                  } else {
                    let finalId = origId;
                    while (existingIds.has(finalId)) finalId = uid(raw.type_key.slice(0, 12));
                    existingIds.add(finalId);
                    idRemap.set(origId, finalId);
                    comps.push({
                      id: finalId,
                      name: raw.name,
                      type_key: raw.type_key,
                      type_version: raw.type_version ?? 1,
                      parent_id: targetParent,
                      properties: { ...(raw.properties ?? {}) },
                      layout: raw.layout ?? { x: 260, y: 80 },
                    });
                  }
                }

                for (const ch of childRelChanges) {
                  const raw = ch.payload as unknown as RelationshipEdge;
                  const src = idRemap.get(raw.source) ?? raw.source;
                  const tgt = idRemap.get(raw.target) ?? raw.target;
                  const hasSrc = comps.some((c) => c.id === src);
                  const hasTgt = comps.some((c) => c.id === tgt);
                  if (hasSrc && hasTgt && src !== tgt) {
                    const exists = rels.some(
                      (r) => r.source === src && r.target === tgt && r.type_key === raw.type_key
                    );
                    if (!exists) {
                      rels.push({
                        id: uid('rel-disc'),
                        source: src,
                        target: tgt,
                        type_key: raw.type_key,
                        properties: { ...(raw.properties ?? {}) },
                      });
                    }
                  }
                }

                return { ...prev, components: comps, relationships: rels };
              });
              setDraftModelTouched(true);
            }

            setIacImportedProps(nextExtra);
            setStack(nextStack);
            setBp({
              ...bp,
              groups: nextGroups,
              nodes: nextNodes,
              wires: nextWires,
              variables: nextVars,
            });
            setDiscResult(null);
            setDiscStatusMsg(
              `Zastosowano ${selected.length + proxmoxLinks.length} zmian w szkicu. Kliknij „Zastosuj” u góry, aby przenieść je do modelu.`
            );
          };

          const chooseConnector = (connector: DiscoveryConnector) => {
            setDiscConnector(connector);
            setDiscMode('payload');
            setDiscAuthType(connector === 'proxmox_api' ? 'api_key' : connector === 'rabbitmq_api' ? 'basic' : 'none');
            setDiscUrl('');
            setDiscUser('');
            setDiscPass('');
            setDiscToken('');
            setDiscPayload('');
            setDiscErr('');
            setDiscResult(null);
          };

          return (
            <div className="bp-sync-layout">
              {!importOnly && <aside className="bp-side-panel">
                <div className="bp-sec-label">Źródło danych (Konektor)</div>
                <div className="bp-palette-list">
                  {(
                    [
                      ['ansible_facts', 'Ansible (setup / inventory)'],
                      ['rabbitmq_api', 'RabbitMQ Management API'],
                      ['postgresql_metadata', 'PostgreSQL Catalog / Metadata'],
                      ['kubernetes_api', 'Kubernetes API / kubectl'],
                      ['artifactory_api', 'JFrog Artifactory API'],
                      ['proxmox_api', 'Proxmox VE API / pvesh'],
                      ['docker_api', 'Docker API / docker inspect'],
                      ['rest_json', 'REST / JSON API (Elastic, Grafana, Vault...)'],
                    ] as [DiscoveryConnector, string][]
                  ).map(([key, lbl]) => (
                    <button
                      key={key}
                      type="button"
                      className={`bp-palette-btn${discConnector === key ? ' bp-conn-active' : ''}`}
                      onClick={() => chooseConnector(key)}
                    >
                      <RefreshCw size={12} />
                      <span>{lbl}</span>
                    </button>
                  ))}
                </div>

                <div className="bp-cve-preview" style={{ marginTop: 'auto' }}>
                  <strong style={{ fontSize: 11.5 }}>Zasada nieniszczącego importu</strong>
                  <small className="muted-text">
                    Elementy już istniejące w komponencie zostają domyślnie nietknięte. Po odczycie otworzy się okno z checklistą wszystkich wykrytych różnic - sam wybierzesz, które zmiany wprowadzić.
                  </small>
                </div>
              </aside>}

              <section className="bp-details-main">
                <div className="bp-details-form">
                  <div className="bp-panel-head">
                    {!observationTwinId && (inventorySource ? (
                      <div className="prop-field">
                        <span>Źródło danych</span>
                        <strong>{inventorySource.label}</strong>
                      </div>
                    ) : <strong>Import do {node.name}</strong>)}
                    <div className="bp-mode-tabs">
                      <button
                        type="button"
                        className={`bp-mode-btn${discMode === 'payload' ? ' bp-mode-active' : ''}`}
                        disabled={discBusy}
                        onClick={() => setDiscMode('payload')}
                      >
                        Z pliku
                      </button>
                      {discConnector !== 'ansible_facts' && (
                        <button
                          type="button"
                          className={`bp-mode-btn${discMode === 'live_api' ? ' bp-mode-active' : ''}`}
                          disabled={discBusy}
                          onClick={() => setDiscMode('live_api')}
                        >
                          Z API
                        </button>
                      )}
                    </div>
                  </div>
                  {observationTwinId && <small className="muted-text">Dane trafią do historii odczytów tego klastra.</small>}

                  {discMode === 'live_api' ? (
                    <>
                      <div className="two-col-grid">
                        <label className="prop-field">
                          <span>{discConnector === 'proxmox_api' ? 'Adres serwera Proxmox VE'
                            : discConnector === 'rabbitmq_api' ? 'Adres panelu RabbitMQ' : 'Adres API'}</span>
                          <input
                            value={discUrl}
                            placeholder={sample.endpointHint || 'https://host/api/...'}
                            onChange={(e) => setDiscUrl(e.target.value)}
                          />
                        </label>
                        {!importOnly && <label className="prop-field">
                          <span>Autoryzacja (nie jest zapisywana w modelu)</span>
                          <select
                            value={discAuthType}
                            onChange={(e) =>
                              setDiscAuthType(e.target.value as 'none' | 'basic' | 'bearer' | 'api_key')
                            }
                          >
                            <option value="none">Brak</option>
                            <option value="basic">Basic Auth (login + hasło)</option>
                            <option value="bearer">Bearer Token</option>
                            <option value="api_key">API Key / PVEAPIToken</option>
                          </select>
                        </label>}
                      </div>

                      {discAuthType === 'basic' && (
                        <div className="two-col-grid">
                          <label className="prop-field">
                            <span>Użytkownik</span>
                            <input value={discUser} onChange={(e) => setDiscUser(e.target.value)} />
                          </label>
                          <label className="prop-field">
                            <span>Hasło</span>
                            <input
                              type="password"
                              value={discPass}
                              onChange={(e) => setDiscPass(e.target.value)}
                            />
                          </label>
                        </div>
                      )}

                      {(discAuthType === 'bearer' || discAuthType === 'api_key') && (
                        <label className="prop-field">
                          <span>{discConnector === 'proxmox_api' ? 'Token API z uprawnieniami odczytu' : 'Token / klucz API'}</span>
                          <input
                            type="password"
                            value={discToken}
                            placeholder={
                              discConnector === 'proxmox_api'
                                ? 'user@pam!tokenid=secret-uuid'
                                : 'eyJhbGciOi...'
                            }
                            onChange={(e) => setDiscToken(e.target.value)}
                          />
                        </label>
                      )}

                      <details>
                        <summary>Ustawienia połączenia</summary>
                        <label className="check-box-row">
                          <input
                            type="checkbox"
                            checked={discVerifyTls}
                            onChange={(e) => setDiscVerifyTls(e.target.checked)}
                          />
                          <span>Weryfikuj certyfikat TLS</span>
                        </label>
                      </details>
                    </>
                  ) : (
                    <>
                      <label className="prop-field">
                        <span>{discConnector === 'ansible_facts' ? 'Plik Ansible (JSON, YAML, INI)'
                          : discConnector === 'rabbitmq_api' ? 'Plik definicji RabbitMQ (JSON)'
                          : discConnector === 'proxmox_api' ? 'Plik Proxmox VE (JSON)' : 'Plik z danymi'}</span>
                        <input
                          type="file"
                          accept={nestedInventory ? '.json,.txt' : '.json,.yml,.yaml,.ini,.txt'}
                          disabled={discBusy}
                          onChange={async (event) => {
                            const file = event.target.files?.[0];
                            setDiscPayload('');
                            setDiscErr('');
                            if (!file) return;
                            if (file.size > 5_000_000) {
                              setDiscErr('Plik przekracza limit 5 MB. Wybierz mniejszy eksport.');
                              return;
                            }
                            setDiscBusy(true);
                            try {
                              setDiscPayload(await file.text());
                            } catch {
                              setDiscErr('Nie udało się odczytać pliku. Wybierz go ponownie.');
                            } finally {
                              setDiscBusy(false);
                            }
                          }}
                        />
                      </label>
                      <details>
                        <summary>Wklej dane lub sprawdź format pliku</summary>
                        <div className="disc-cli-hint">
                          <code>{sample.cliHint}</code>
                        </div>
                        {!importOnly && (
                          <button type="button" className="btn-xs" onClick={() => setDiscPayload(sample.samplePayload)}>
                            Wczytaj przykładowe dane
                          </button>
                        )}
                        <textarea
                          className="iac-code-area"
                          aria-label={observationTwinId ? 'Dane odczytu' : 'Dane do importu'}
                          placeholder="Wklej dane z pliku lub odpowiedź API"
                          value={discPayload}
                          onChange={(e) => setDiscPayload(e.target.value)}
                        />
                      </details>
                    </>
                  )}

                  {discErr && <div className="inline-error" role="alert">{discErr}</div>}
                  {discStatusMsg && <div className="bp-diag-ok">{discStatusMsg}</div>}

                  <div className="iac-footer-actions">
                    {discResult && (
                      <button
                        type="button"
                        className="btn-xs"
                        onClick={() => setChecklistOpen(true)}
                      >
                        Pokaż ostatni podgląd ({discResult.stats.added} nowych / {discResult.stats.conflicts} zmian)
                      </button>
                    )}
                    <button
                      type="button"
                      className="btn-primary"
                      disabled={
                        discBusy ||
                        (discMode === 'payload' ? !discPayload.trim() : !discUrl.trim() || missingCredentials)
                      }
                      onClick={() => void runDiscovery()}
                    >
                      <RefreshCw size={13} />{' '}
                      {discBusy ? 'Odczytuję dane…' : observationTwinId ? 'Zapisz odczyt' : 'Pokaż podgląd importu'}
                    </button>
                  </div>
                </div>
              </section>

              <DiscoveryChecklistModal
                open={checklistOpen}
                componentName={node.name}
                probeResult={discResult}
                onClose={() => setChecklistOpen(false)}
                onApplySelected={applySelectedChanges}
              />
            </div>
          );
        })()}

        {/* Compile Results Drawer */}
        {showCompileDrawer && (
          <div className="bp-compile-drawer">
            <div className="bp-panel-head">
              <strong>
                Wyniki kompilacji Blueprintu ({compileReport.diagnostics.length} zgłoszeń)
              </strong>
              <button type="button" className="link-btn" onClick={() => setShowCompileDrawer(false)}>
                Ukryj
              </button>
            </div>
            {compileReport.diagnostics.length === 0 ? (
              <div className="bp-diag-ok">
                <CheckCircle2 size={14} /> Kompilacja pomyślna - brak błędów stosu i obiektów logicznych.
              </div>
            ) : (
              <div className="bp-diag-list">
                {compileReport.diagnostics.map((d, idx) => (
                  <button
                    key={idx}
                    type="button"
                    className={`bp-diag-row bp-diag-${d.severity}`}
                    onClick={() => {
                      setTab(d.targetTab);
                      if (d.targetTab === 'stack' && d.targetId) setSelectedStackId(d.targetId);
                      if (d.targetTab === 'logical' && d.targetId) setSelectedBpNodeId(d.targetId);
                    }}
                  >
                    <span className="issue-code">{d.code}</span>
                    <span>{d.message}</span>
                  </button>
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
