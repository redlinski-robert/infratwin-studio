import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import {
  Background,
  BackgroundVariant,
  Controls,
  MarkerType,
  MiniMap,
  ReactFlow,
  useReactFlow,
  type Connection,
  type Edge as FlowEdge,
  type Node as FlowNode,
  type NodeChange,
  type OnConnectStartParams,
} from '@xyflow/react';
import {
  AlertTriangle,
  ChevronDown,
  Eye,
  EyeOff,
  Layers,
  LayoutGrid,
  Link2,
  Lock,
  Map as MapIcon,
  Pin,
  PinOff,
  Plus,
  Redo2,
  RefreshCw,
  RotateCcw,
  SlidersHorizontal,
  Sparkles,
  Undo2,
  Unlock,
  X,
} from 'lucide-react';
import type {
  AnalysisReport,
  BlueprintEditorTab,
  BuiltinLayerDef,
  BuiltinOverlayDef,
  BuiltinPresetDef,
  ComponentTypeDef,
  ImpactResult,
  InfraModel,
  LayerVisMode,
  LayoutAlgorithm,
  LogicalBlueprint,
  ModelVulnerabilityMatchResponse,
  RelationshipFunctionItem,
  RelationshipTypeDef,
  RuntimeStackItem,
  Selection,
  SimulationBoundaryPolicy,
  TemplateSummary,
  ViewDefinitionItem,
  VirtualMainEdge,
} from '../types/infratwin';
import {
  buildSimulationCacheKey,
  computeVisualTopologySignature,
  useWorkspaceStore,
  workspaceStore,
} from '../state/workspaceStore';
import { computeLayerCounts } from '../utils/builtinLayers';
import { computeNeighborhoodHighlight, resolveCrossLayerEdges } from '../utils/crossLayerEdges';
import { evaluateBuiltinOverlay } from '../utils/overlayEngine';
import {
  adaptAttackResultToContract,
  adaptFailureResultToContract,
  checkSimulationFreshness,
  computeOffViewImpactClient,
  projectSimulationDimensionToOverlay,
} from '../utils/simulationContract';
import { PresetSwitcher } from './PresetSwitcher';
import { SavedViewsMenu, type SavedViewCreateInput } from './SavedViewsMenu';
import { SimulationContextBar } from './SimulationContextBar';
import { SimulationTimelineBar } from './SimulationTimelineBar';
import { buildSimulationTimelineIndex, projectTimelineToOverlay } from '../utils/simulationTimeline';
import { CATEGORY_COLORS, EDGE_STYLES } from '../utils/format';
import {
  computeLocalParentRollups,
  computeLocalVirtualMainEdges,
  getMainGraphComponents,
  getMainGraphRepresentativeId,
} from '../utils/hierarchy';
import {
  AUTO_LAYOUT_MODES,
  computeHostGroupLayout,
  resolveGroupNodePosition,
} from '../utils/layout';
import {
  diagnoseConnectionAttempt,
  extractCustomPorts,
  getComponentPorts,
  pickSemanticHandles,
  type ConnectionDiagnosis,
} from '../utils/ports';
import { resolveGraphVisibility } from '../utils/visibilityEngine';
import { mapOverlayEvaluationForPalette } from '../utils/themeTokens';
import { GRAPH_FIT_MAX_ZOOM } from '../utils/semanticZoom';
import { GraphContextMenu, type GraphContextMenuState } from './GraphContextMenu';
import { GraphDetailSelect, useGraphDetail } from './GraphDetailSelect';
import { useI18n } from '../i18n';
import { HostGroupNode } from './HostGroupNode';
import { InfraNode, type InfraNodeData } from './InfraNode';
import { LayerPanel, type LayerPanelProps } from './LayerPanel';
import { OverlayPanel } from './OverlayPanel';
import { StudioEdge, type StudioEdgeData } from './StudioEdge';

const NODE_TYPES = {
  infra: InfraNode,
  hostGroup: HostGroupNode,
};

const EDGE_TYPES = {
  studio: StudioEdge,
};

const EMPTY_STRING_SET = new Set<string>();
const GRAPH_FIT_OPTIONS = { maxZoom: GRAPH_FIT_MAX_ZOOM };

interface GraphCanvasProps {
  tid: string;
  projectId?: string;
  model: InfraModel;
  types: ComponentTypeDef[];
  rtypes: RelationshipTypeDef[];
  selection: Selection;
  relKind: string;
  groupByHost: boolean;
  hideHostEdges: boolean;
  revision: number;
  activeSnapshotId?: string | null;
  dirty: boolean;
  busy: boolean;
  dockHost?: HTMLElement | null;
  graphFocus?: boolean;
  onExitGraphFocus?: () => void;
  layerManagement?: Pick<LayerPanelProps, 'customLayers' | 'canCreateCustomLayer' | 'canEditCustomLayer' | 'onSaveCustomLayer' | 'onSetCustomLayerMembership' | 'onInspectLayer' | 'customLayerRefreshError' | 'reloadCustomLayers'>;
  onInspectOverlay?: (overlay: BuiltinOverlayDef) => void;
  graphState: string;
  liveAnalysis: AnalysisReport | null;
  activeImpact: ImpactResult | null;
  vulnMatch?: ModelVulnerabilityMatchResponse | null;
  templates: TemplateSummary[];
  currentProjectName?: string;
  onRelKindChange: (kind: string) => void;
  autoLayoutActive: boolean;
  onToggleAutoLayout: () => void;
  onApplyAutoLayout?: (algorithm: Exclude<LayoutAlgorithm, 'manual'>) => Promise<void> | void;
  onCancelAutoLayout?: () => void;
  autoLayoutRunning?: boolean;
  onResetViewLayout?: () => Promise<void> | void;
  onCommitNodePositions?: (positions: Map<string, { x: number; y: number }>) => void;
  onTogglePinNode?: (nodeId: string) => void;
  onUndoView?: () => void;
  onRedoView?: () => void;
  onCameraCommit?: (camera: { x: number; y: number; zoom: number }) => void;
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
  onQuickStartEmptyVariant: (preset: 'baseline' | 'scenario' | 'new_project') => void;
  onOpenBlueprint: (componentId: string, tab: BlueprintEditorTab) => void;
  onCloneBuiltinLayer?: (layer: BuiltinLayerDef) => Promise<void> | void;
  onCloneBuiltinOverlay?: (overlay: BuiltinOverlayDef) => Promise<void> | void;
  onCloneBuiltinPreset?: (preset: BuiltinPresetDef) => Promise<void> | void;
  onApplyBuiltinPreset?: (preset: BuiltinPresetDef) => void;
  onOverlayQuickAction?: (action: 'analysis' | 'attack' | 'failure' | 'security_center') => void;
  onRunScopedSimulation?: (params: {
    simulationKind: 'attack' | 'failure';
    boundaryPolicy: SimulationBoundaryPolicy;
    visibleComponentIds: string[];
    visibilityByComponentId: Record<string, LayerVisMode>;
    failedComponentIds?: string[];
  }) => Promise<void> | void;
  savedViews?: ViewDefinitionItem[];
  defaultViewId?: string | null;
  currentUserId?: string | null;
  canWriteSharedViews?: boolean;
  isProjectAdminViews?: boolean;
  onSelectSavedView?: (view: ViewDefinitionItem) => void;
  onCreateSavedView?: (input: SavedViewCreateInput) => Promise<void> | void;
  onUpdateActiveSavedView?: (view: ViewDefinitionItem) => Promise<void> | void;
  onRenameSavedView?: (view: ViewDefinitionItem, newName: string) => Promise<void> | void;
  onDuplicateSavedView?: (view: ViewDefinitionItem) => Promise<void> | void;
  onShareSavedView?: (view: ViewDefinitionItem, targetScope: 'private' | 'project') => Promise<void> | void;
  onSetDefaultSavedView?: (view: ViewDefinitionItem) => Promise<void> | void;
  onExportSavedView?: (view: ViewDefinitionItem) => Promise<void> | void;
  onImportSavedViewJson?: (rawJson: string) => Promise<void> | void;
  onDeleteSavedView?: (view: ViewDefinitionItem) => Promise<void> | void;
  // INFRA-181 / INFRA-17: Context menu & Focus/Explorer hooks
  onFocusNode?: (nodeId: string) => void;
  onIsolateNode?: (nodeId: string) => void;
  onShowDependencies?: (nodeId: string) => void;
  onShowDependents?: (nodeId: string) => void;
  onRevealInExplorer?: (nodeId: string) => void;
}

export function GraphCanvas({
  tid,
  projectId,
  model,
  types,
  rtypes,
  selection,
  relKind,
  groupByHost,
  hideHostEdges,
  revision,
  activeSnapshotId,
  dirty,
  busy,
  dockHost,
  graphFocus = false,
  onExitGraphFocus,
  layerManagement,
  onInspectOverlay,
  graphState,
  liveAnalysis,
  activeImpact,
  vulnMatch,
  templates,
  currentProjectName,
  onRelKindChange,
  autoLayoutActive,
  onToggleAutoLayout,
  onApplyAutoLayout,
  onCancelAutoLayout,
  autoLayoutRunning = false,
  onResetViewLayout,
  onCommitNodePositions,
  onTogglePinNode,
  onUndoView,
  onRedoView,
  onCameraCommit,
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
  onQuickStartEmptyVariant,
  onOpenBlueprint,
  onCloneBuiltinLayer,
  onCloneBuiltinOverlay,
  onCloneBuiltinPreset,
  onApplyBuiltinPreset,
  onOverlayQuickAction,
  onRunScopedSimulation,
  savedViews = [],
  defaultViewId = null,
  currentUserId = null,
  canWriteSharedViews = false,
  isProjectAdminViews = false,
  onSelectSavedView,
  onCreateSavedView,
  onUpdateActiveSavedView,
  onRenameSavedView,
  onDuplicateSavedView,
  onShareSavedView,
  onSetDefaultSavedView,
  onExportSavedView,
  onImportSavedViewJson,
  onDeleteSavedView,
  onFocusNode,
  onIsolateNode,
  onShowDependencies,
  onShowDependents,
  onRevealInExplorer,
}: GraphCanvasProps) {
  const flow = useReactFlow();
  const { locale, t } = useI18n();
  const viewState = useWorkspaceStore((s) => s.view);
  const graphDetail = useGraphDetail(viewState.semanticZoomMode, !!tid);
  const docked = dockHost !== undefined;
  const [legendExpanded, setLegendExpanded] = useState(false);
  useEffect(() => setLegendExpanded(false), [viewState.activeOverlayKey]);
  const domainSignature = useWorkspaceStore((s) => s.domain.domainSignature);
  const [showVirtualEdges, setShowVirtualEdges] = useState(true);
  const [activeVirtualEdge, setActiveVirtualEdge] = useState<VirtualMainEdge | null>(null);
  const [activeHiddenDepsNodeId, setActiveHiddenDepsNodeId] = useState<string | null>(null);
  const [layoutMenuOpen, setLayoutMenuOpen] = useState(false);
  const [contextMenu, setContextMenu] = useState<GraphContextMenuState | null>(null);
  const [canvasLocked, setCanvasLocked] = useState(false);
  const [liveA11yAnnouncement, setLiveA11yAnnouncement] = useState('');
  const layoutMenuRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!layoutMenuOpen) return;
    const onDocClick = (ev: MouseEvent) => {
      if (layoutMenuRef.current && !layoutMenuRef.current.contains(ev.target as Node)) {
        setLayoutMenuOpen(false);
      }
    };
    document.addEventListener('mousedown', onDocClick);
    return () => document.removeEventListener('mousedown', onDocClick);
  }, [layoutMenuOpen]);

  // VIEW-PRESET-21 (INFRA-177): Global Ctrl+Z / Ctrl+Shift+Z / Ctrl+Y for View Undo/Redo
  useEffect(() => {
    if (!tid || (!onUndoView && !onRedoView)) return;
    const onKeyDown = (ev: KeyboardEvent) => {
      if (!(ev.ctrlKey || ev.metaKey)) return;
      const target = ev.target as HTMLElement | null;
      if (
        target &&
        (target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          target.tagName === 'SELECT' ||
          target.isContentEditable)
      ) {
        return;
      }
      const key = ev.key.toLowerCase();
      if (key === 'z' && !ev.shiftKey && onUndoView) {
        ev.preventDefault();
        onUndoView();
      } else if (((key === 'z' && ev.shiftKey) || key === 'y') && onRedoView) {
        ev.preventDefault();
        onRedoView();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [tid, onUndoView, onRedoView]);

  const pinnedIdsSet = useMemo(
    () => new Set(viewState.pinnedComponentIds),
    [viewState.pinnedComponentIds]
  );

  // INFRA-200 / INFRA-239: Stabilize model reference against pure layout x/y drag ticks while ALWAYS refreshing
  // on twinId switches, domain changes, custom_ports edits, or edge source_handle/target_handle edits.
  const stableDomainRef = useRef<{ sig: string; model: InfraModel }>({ sig: '', model });
  const effectiveDomainSig = domainSignature || `${model.components.length}:${model.relationships.length}`;
  const visualTopologySig = useMemo(
    () => computeVisualTopologySignature(tid, effectiveDomainSig, model),
    [tid, effectiveDomainSig, model]
  );
  if (stableDomainRef.current.sig !== visualTopologySig) {
    stableDomainRef.current = { sig: visualTopologySig, model };
  }
  const domainModel = stableDomainRef.current.model;
  // INFRA-183: O(1) lookup map across all model components (eliminates linear model.components.find scans)
  const allComponentsById = useMemo(
    () => new Map(model.components.map((c) => [c.id, c])),
    [model.components]
  );
  const simCacheKey = tid ? buildSimulationCacheKey(tid, revision, effectiveDomainSig) : '';
  const simCacheBucket = useWorkspaceStore((s) =>
    simCacheKey ? s.simulationCache[simCacheKey] ?? null : null
  );
  const latestSimRecord = useWorkspaceStore((s) =>
    tid ? s.latestSimByTwin[tid] ?? null : null
  );
  // VIEW-PRESET-17 (INFRA-177): Live canvas coordinates come from workspaceStore.view.layoutPositions
  // with fallback to model component layout, keeping drag 100% decoupled from domain model mutations.
  const liveLayoutById = useMemo(() => {
    const map = new Map<string, { x: number; y: number }>();
    for (const c of model.components) {
      map.set(c.id, viewState.layoutPositions[c.id] ?? c.layout);
    }
    return map;
  }, [model.components, viewState.layoutPositions]);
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
      // Quick local O(V + E) calculation so utilization bars update live without quadratic lookups
      const compById = new Map(domainModel.components.map((c) => [c.id, c]));
      const hostKids = new Map<string, typeof domainModel.components>();
      for (const rel of domainModel.relationships) {
        if (rel.type_key === 'HOSTED_ON') {
          const child = compById.get(rel.source);
          if (child) {
            const list = hostKids.get(rel.target) ?? [];
            list.push(child);
            hostKids.set(rel.target, list);
          }
        }
      }
      for (const node of domainModel.components) {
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
  }, [liveAnalysis, domainModel, typeMap]);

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

  const { cveCountByNode, misconfigurationCountByNode, criticalSecurityNodeIds } = useMemo(() => {
    const cveCountByNode = new Map<string, number>();
    const misconfigurationCountByNode = new Map<string, number>();
    const criticalSecurityNodeIds = new Set<string>();
    const markCritical = (nodeId: string) => {
      criticalSecurityNodeIds.add(getMainGraphRepresentativeId(nodeId, allComponentsById, typeMap));
    };
    for (const c of vulnMatch?.components ?? []) {
      if (c.vulnerability_count > 0) cveCountByNode.set(c.component_id, c.vulnerability_count);
      if ((c.max_cvss ?? 0) >= 9 || c.vulnerabilities?.some((v) => v.severity === 'CRITICAL')) {
        markCritical(c.component_id);
      }
    }
    for (const issue of vulnMatch?.misconfigurations ?? []) {
      const { component_id: id, severity } = issue;
      misconfigurationCountByNode.set(id, (misconfigurationCountByNode.get(id) ?? 0) + 1);
      if (severity === 'CRITICAL') markCritical(id);
    }
    for (const rollup of Object.values(vulnMatch?.parent_rollups ?? {})) {
      if (rollup.propagated_cve_max_severity === 'CRITICAL') markCritical(rollup.component_id);
    }
    return { cveCountByNode, misconfigurationCountByNode, criticalSecurityNodeIds };
  }, [allComponentsById, typeMap, vulnMatch]);

  const mainComponents = useMemo(
    () => getMainGraphComponents(domainModel, typeMap),
    [domainModel, typeMap]
  );
  const mainComponentsById = useMemo(
    () => new Map(mainComponents.map((c) => [c.id, c])),
    [mainComponents]
  );
  const mainComponentIds = useMemo(
    () => new Set(mainComponents.map((c) => c.id)),
    [mainComponents]
  );
  const internalResourceCount = domainModel.components.length - mainComponents.length;

  const parentRollups = useMemo(
    () => computeLocalParentRollups(domainModel, typeMap, liveAnalysis, vulnMatch),
    [domainModel, typeMap, liveAnalysis, vulnMatch]
  );

  const virtualMainEdges = useMemo(
    () => computeLocalVirtualMainEdges(domainModel, typeMap),
    [domainModel, typeMap]
  );

  // VIEW-MS-B: Deterministic built-in layer counts, visibility, opacity, locks, cross-layer edges & neighborhood
  const layerCounts = useMemo(
    () => computeLayerCounts(mainComponents, typeMap, viewState.builtinLayersRegistry, viewState.customMembershipsByUid),
    [mainComponents, typeMap, viewState.builtinLayersRegistry, viewState.customMembershipsByUid],
  );

  // VIEW-MS-C2 (INFRA-169): Active multidimensional SimulationVisualizationOutput & freshness check
  const activeSimOutput = useMemo(() => {
    const key = viewState.activeOverlayKey;
    if (!key || !key.startsWith('sim_')) return null;
    if (key === 'sim_failure_propagation') {
      if (latestSimRecord?.failure) return latestSimRecord.failure;
      if (simCacheBucket?.failureResult) {
        return adaptFailureResultToContract(
          domainModel,
          tid,
          revision,
          effectiveDomainSig,
          simCacheBucket.failureResult
        );
      }
      return null;
    }
    if (key === 'sim_blast_radius') {
      if (latestSimRecord?.attack) return latestSimRecord.attack;
      if (latestSimRecord?.failure) return latestSimRecord.failure;
      if (simCacheBucket?.attackResult) {
        return adaptAttackResultToContract(
          domainModel,
          tid,
          revision,
          effectiveDomainSig,
          simCacheBucket.attackResult
        );
      }
      if (simCacheBucket?.failureResult) {
        return adaptFailureResultToContract(
          domainModel,
          tid,
          revision,
          effectiveDomainSig,
          simCacheBucket.failureResult
        );
      }
      return null;
    }
    if (latestSimRecord?.attack) return latestSimRecord.attack;
    if (simCacheBucket?.attackResult) {
      return adaptAttackResultToContract(
        domainModel,
        tid,
        revision,
        effectiveDomainSig,
        simCacheBucket.attackResult
      );
    }
    return null;
  }, [
    viewState.activeOverlayKey,
    latestSimRecord,
    simCacheBucket,
    domainModel,
    tid,
    revision,
    effectiveDomainSig,
  ]);

  const simFreshness = useMemo(
    () =>
      checkSimulationFreshness(
        activeSimOutput,
        revision,
        domainSignature || null,
        activeSnapshotId ?? null
      ),
    [activeSimOutput, revision, domainSignature, activeSnapshotId]
  );

  // VIEW-SIM-11..13 (INFRA-171): Checkpointed discrete timeline index independent of animation/playback
  const timelineIndex = useMemo(
    () =>
      activeSimOutput && activeSimOutput.trace.length > 0
        ? buildSimulationTimelineIndex(activeSimOutput, 25)
        : null,
    [activeSimOutput]
  );

  // VIEW-MS-C1 & C2 & D1 + INFRA-182: Pure analytical & simulation overlay evaluation with live WCAG/Okabe-Ito remapping
  const activeOverlayEval = useMemo(() => {
    if (!viewState.activeOverlayKey) return null;
    const baseEval = evaluateBuiltinOverlay(viewState.activeOverlayKey, {
      components: mainComponents,
      allComponents: domainModel.components,
      relationships: domainModel.relationships,
      typeMap,
      registry: viewState.builtinOverlaysRegistry,
      analysisReport: liveAnalysis ?? simCacheBucket?.analysisReport ?? null,
      vulnMatch: vulnMatch ?? simCacheBucket?.vulnMatch ?? null,
      securityAssessment: simCacheBucket?.securityAssessment ?? null,
      attackResult: simCacheBucket?.attackResult ?? null,
      failureResult: simCacheBucket?.failureResult ?? null,
      baselineAttackResult: simCacheBucket?.baselineAttackResult ?? null,
      baselineFailureResult: simCacheBucket?.baselineFailureResult ?? null,
      activeImpact: activeImpact ?? simCacheBucket?.activeImpact ?? null,
      providerUtil,
      reducedMotion: viewState.overlayReducedMotion,
    });
    if (!baseEval) return null;
    let resolvedEval = baseEval;
    if (
      timelineIndex &&
      activeSimOutput &&
      (viewState.simTimeline.currentStep !== null || viewState.simTimeline.compareStep !== null)
    ) {
      const effectiveStep =
        viewState.simTimeline.currentStep === null
          ? timelineIndex.maxStep
          : Math.max(0, Math.min(timelineIndex.maxStep, viewState.simTimeline.currentStep));
      const activeDim =
        viewState.activeSimDimension ??
        (activeSimOutput.simulation_kind === 'failure' ? 'availability' : 'security');
      resolvedEval = projectTimelineToOverlay(
        timelineIndex,
        effectiveStep,
        baseEval.overlay,
        activeDim,
        viewState.overlayReducedMotion,
        viewState.simTimeline.compareStep
      );
    } else if (activeSimOutput && viewState.activeSimDimension) {
      resolvedEval = projectSimulationDimensionToOverlay(
        activeSimOutput,
        viewState.activeSimDimension,
        baseEval.overlay,
        viewState.overlayReducedMotion
      );
    } else if (baseEval.status === 'missing_data' && activeSimOutput && simFreshness?.stale_result) {
      const defaultDim =
        activeSimOutput.simulation_kind === 'failure' ? 'availability' : 'security';
      resolvedEval = projectSimulationDimensionToOverlay(
        activeSimOutput,
        defaultDim,
        baseEval.overlay,
        viewState.overlayReducedMotion
      );
    }
    return mapOverlayEvaluationForPalette(resolvedEval, viewState.colorblindPalette);
  }, [
    viewState.activeOverlayKey,
    viewState.builtinOverlaysRegistry,
    viewState.overlayReducedMotion,
    viewState.colorblindPalette,
    viewState.activeSimDimension,
    viewState.simTimeline.currentStep,
    viewState.simTimeline.compareStep,
    timelineIndex,
    activeSimOutput,
    simFreshness,
    mainComponents,
    domainModel.relationships,
    typeMap,
    liveAnalysis,
    vulnMatch,
    activeImpact,
    simCacheBucket,
    providerUtil,
  ]);

  const selectedNodeIdsSet = useMemo(() => {
    if (selection?.kind !== 'node') return EMPTY_STRING_SET;
    return new Set<string>([selection.id]);
  }, [selection]);

  // INFRA-183: Only invalidate visibility/edges on node click when dimUnselected or selected_only edge mode is enabled
  const effectiveSelectedForVisibility = useMemo(
    () => (viewState.dimUnselected ? selectedNodeIdsSet : EMPTY_STRING_SET),
    [viewState.dimUnselected, selectedNodeIdsSet]
  );

  const effectiveSelectedForEdges = useMemo(
    () => (viewState.edgeVisibilityMode === 'selected_components' ? selectedNodeIdsSet : EMPTY_STRING_SET),
    [viewState.edgeVisibilityMode, selectedNodeIdsSet]
  );

  const cveNodeIdsSet = useMemo(() => new Set(cveCountByNode.keys()), [cveCountByNode]);

  const causalHighlightIdsSet = useMemo(
    () =>
      viewState.causalReveal?.active
        ? new Set(viewState.causalReveal.revealedComponentIds)
        : undefined,
    [viewState.causalReveal]
  );

  const visibilityByNode = useMemo(
    () =>
      resolveGraphVisibility(mainComponents, typeMap, {
        layerVisibility: viewState.layerVisibility,
        layerOpacity: viewState.layerOpacity,
        strictExcludeLayers: viewState.strictExcludeLayers,
        layerLocks: viewState.layerLocks,
        soloLayerKeys: viewState.soloLayerKeys,
        soloOthersMode: viewState.soloOthersMode,
        multiLayerPolicy: viewState.multiLayerPolicy,
        multiLayerLockPolicy: viewState.multiLayerLockPolicy,
        globalGhostOpacity: viewState.globalGhostOpacity,
        elementOpacity: viewState.elementOpacity,
        dimUnselected: viewState.dimUnselected,
        selectedComponentIds: effectiveSelectedForVisibility,
        causalHighlightIds: causalHighlightIdsSet,
        causalDimUnrelated: Boolean(
          viewState.causalReveal?.active && viewState.causalReveal.dimUnrelated
        ),
        overrideHiddenComponentIds: new Set(viewState.overrideHiddenComponentIds),
        tempRevealedComponentIds: new Set(viewState.tempRevealedComponentIds),
        tempRevealedLayerKeys: new Set(viewState.tempRevealedLayerKeys),
        masterFilter: viewState.masterFilter,
        warningNodeIds,
        cveNodeIds: cveNodeIdsSet,
        registry: viewState.builtinLayersRegistry,
        customMembershipsByUid: viewState.customMembershipsByUid,
      }),
    [
      mainComponents,
      typeMap,
      viewState.layerVisibility,
      viewState.layerOpacity,
      viewState.strictExcludeLayers,
      viewState.layerLocks,
      viewState.soloLayerKeys,
      viewState.soloOthersMode,
      viewState.multiLayerPolicy,
      viewState.multiLayerLockPolicy,
      viewState.globalGhostOpacity,
      viewState.elementOpacity,
      viewState.dimUnselected,
      effectiveSelectedForVisibility,
      causalHighlightIdsSet,
      viewState.causalReveal,
      viewState.overrideHiddenComponentIds,
      viewState.tempRevealedComponentIds,
      viewState.tempRevealedLayerKeys,
      viewState.masterFilter,
      warningNodeIds,
      cveNodeIdsSet,
      viewState.builtinLayersRegistry,
      viewState.customMembershipsByUid,
    ]
  );

  // VIEW-MS-C2 (INFRA-170): Off-view simulation impact summary & hidden root-cause layer discovery
  const { visibleComponentIds, visibilityByComponentId, offViewImpact, hiddenCauseLayerKeys } =
    useMemo(() => {
      const visMap: Record<string, LayerVisMode> = {};
      const visIds: string[] = [];
      for (const comp of mainComponents) {
        const res = visibilityByNode.get(comp.id);
        const eff: LayerVisMode = res?.effective_visibility ?? 'visible';
        visMap[comp.id] = eff;
        if (eff !== 'hidden') visIds.push(comp.id);
      }
      if (!activeSimOutput) {
        return {
          visibleComponentIds: visIds,
          visibilityByComponentId: visMap,
          offViewImpact: null,
          hiddenCauseLayerKeys: [] as string[],
        };
      }
      const impact = computeOffViewImpactClient(activeSimOutput, visMap);
      const causeLayers = new Set<string>();
      for (const rootId of impact.hidden_root_cause_ids) {
        const res = visibilityByNode.get(rootId);
        if (!res) continue;
        for (const ml of res.member_layers) {
          if (ml.configured_mode === 'hidden') causeLayers.add(ml.layer_key);
        }
      }
      return {
        visibleComponentIds: visIds,
        visibilityByComponentId: visMap,
        offViewImpact: impact,
        hiddenCauseLayerKeys: Array.from(causeLayers).sort(),
      };
    }, [mainComponents, visibilityByNode, activeSimOutput]);

  const { mainRelationships, suppressedHostRelationships } = useMemo(() => {
    const active: typeof domainModel.relationships = [];
    const suppressed: typeof domainModel.relationships = [];
    for (const e of domainModel.relationships) {
      if (!mainComponentIds.has(e.source) || !mainComponentIds.has(e.target)) continue;
      if ((groupByHost || hideHostEdges) && e.type_key === 'HOSTED_ON') {
        suppressed.push(e);
        continue;
      }
      active.push(e);
    }
    return { mainRelationships: active, suppressedHostRelationships: suppressed };
  }, [domainModel.relationships, mainComponentIds, groupByHost, hideHostEdges]);

  const crossLayerEdgesResult = useMemo(
    () =>
      resolveCrossLayerEdges({
        relationships: mainRelationships,
        hiddenOnlyRelationships: suppressedHostRelationships,
        virtualMainEdges: showVirtualEdges ? virtualMainEdges : [],
        componentsById: mainComponentsById,
        visibilityByNode,
        edgeMode: viewState.edgeVisibilityMode,
        selectedEdgeTypes: new Set(viewState.selectedEdgeTypes),
        selectedComponentIds: effectiveSelectedForEdges,
        edgeOpacity: viewState.elementOpacity.edges,
        labelOpacity: viewState.elementOpacity.labels,
        ghostOpacity: viewState.globalGhostOpacity,
      }),
    [
      mainRelationships,
      suppressedHostRelationships,
      showVirtualEdges,
      virtualMainEdges,
      mainComponentsById,
      visibilityByNode,
      viewState.edgeVisibilityMode,
      viewState.selectedEdgeTypes,
      effectiveSelectedForEdges,
      viewState.elementOpacity.edges,
      viewState.elementOpacity.labels,
      viewState.globalGhostOpacity,
    ]
  );

  const neighborhoodHighlight = useMemo(
    () =>
      viewState.neighborhoodHighlight
        ? computeNeighborhoodHighlight(
            mainRelationships,
            viewState.neighborhoodHighlight.rootId,
            viewState.neighborhoodHighlight.hops
          )
        : null,
    [mainRelationships, viewState.neighborhoodHighlight]
  );

  // INFRA-17 / INFRA-181: True presentation-only Focus/Isolate/Dependencies/Dependents scope filtering & directional highlight
  const isolatedAllowedIds = useMemo(() => {
    const fs = viewState.focusScope;
    if (!fs || fs.kind !== 'isolate') return null;
    return new Set<string>([...(fs.includedIds ?? []), ...(fs.contextualIds ?? [])]);
  }, [viewState.focusScope]);

  const effectiveHighlight = useMemo(() => {
    const fs = viewState.focusScope;
    if (fs && fs.componentId) {
      const includedSet = new Set(fs.includedIds ?? []);
      const contextualSet = new Set(fs.contextualIds ?? []);
      const nodeIds = new Set<string>([...includedSet, ...contextualSet]);
      const edgeIds = new Set<string>();
      for (const rel of mainRelationships) {
        if (fs.kind === 'dependencies') {
          if (includedSet.has(rel.source) && contextualSet.has(rel.target)) edgeIds.add(rel.id);
        } else if (fs.kind === 'dependents') {
          if (contextualSet.has(rel.source) && includedSet.has(rel.target)) edgeIds.add(rel.id);
        } else {
          if (nodeIds.has(rel.source) && nodeIds.has(rel.target)) edgeIds.add(rel.id);
        }
      }
      return { rootId: fs.componentId, nodeIds, edgeIds };
    }
    return neighborhoodHighlight;
  }, [viewState.focusScope, mainRelationships, neighborhoodHighlight]);

  const hiddenCount = useMemo(() => {
    let count = 0;
    for (const v of visibilityByNode.values()) {
      if (v.effective_visibility === 'hidden') count += 1;
    }
    return count;
  }, [visibilityByNode]);

  const activeLayerBadgeCount = useMemo(() => {
    let n = viewState.soloLayerKeys.length;
    for (const m of Object.values(viewState.layerVisibility)) {
      if (m !== 'visible') n += 1;
    }
    if (viewState.edgeVisibilityMode !== 'all') n += 1;
    return n;
  }, [viewState.soloLayerKeys, viewState.layerVisibility, viewState.edgeVisibilityMode]);

  const groupLayout = useMemo(
    () =>
      groupByHost
        ? computeHostGroupLayout({
            ...domainModel,
            components: mainComponents,
            relationships: domainModel.relationships.filter(
              (r) => mainComponentIds.has(r.source) && mainComponentIds.has(r.target)
            ),
          })
        : null,
    [groupByHost, domainModel, mainComponents, mainComponentIds]
  );

  const handleToggleHiddenDepsForNode = useCallback((nid: string) => {
    setActiveHiddenDepsNodeId((prev) => (prev === nid ? null : nid));
  }, []);

  // INFRA-183: Decouple heavy InfraNodeData computation from measuredSizes & liveLayoutById so
  // 60fps drag ticks and DOM dimension measurements NEVER rebuild node data for unchanged nodes.
  const visibleOrderedMain = useMemo(() => {
    const visibleMain = mainComponents.filter(
      (n) =>
        visibilityByNode.get(n.id)?.effective_visibility !== 'hidden' &&
        (!isolatedAllowedIds || isolatedAllowedIds.has(n.id))
    );
    const renderedIds = new Set(visibleMain.map((n) => n.id));
    const ordered = [...visibleMain];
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
    return { ordered, renderedIds };
  }, [mainComponents, visibilityByNode, isolatedAllowedIds, groupLayout]);

  const nodeDataById = useMemo(() => {
    const map = new Map<string, InfraNodeData>();
    for (const n of visibleOrderedMain.ordered) {
      const t = typeMap.get(`${n.type_key}@${n.type_version}`);
      const util = providerUtil.get(n.id);
      const rollup = parentRollups.get(n.id);
      const vis = visibilityByNode.get(n.id);
      const hiddenDeps = viewState.showHiddenDepStubs
        ? crossLayerEdgesResult.hiddenDepsByNode.get(n.id)
        : undefined;

      let impactState: InfraNodeData['impactState'] = null;
      if (impactLookup) {
        if (impactLookup.root === n.id) impactState = 'root';
        else if (impactLookup.affected.has(n.id)) impactState = 'affected';
        else if (impactLookup.deps.has(n.id)) impactState = 'dependency';
        else impactState = 'dimmed';
      }

      let neighborhoodState: InfraNodeData['neighborhoodState'] = null;
      if (effectiveHighlight) {
        if (effectiveHighlight.rootId === n.id) neighborhoodState = 'root';
        else if (effectiveHighlight.nodeIds.has(n.id)) neighborhoodState = 'neighbor';
        else neighborhoodState = 'dimmed';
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

      map.set(n.id, {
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
        securityFindingCount: (cveCountByNode.get(n.id) ?? 0) + (rollup?.propagatedCveCount ?? 0) +
          (misconfigurationCountByNode.get(n.id) ?? 0) + (rollup?.propagatedMisconfigCount ?? 0),
        criticalSecurity: criticalSecurityNodeIds.has(n.id),
        propagatedWarningCount: rollup?.propagatedWarningCount,
        stackCount: rstack ? rstack.filter((s) => s.enabled !== false).length : undefined,
        logicalCount: lbp ? lbp.nodes.length : undefined,
        childCount: rollup?.childCount,
        crossEdgeCount: rollup?.crossEdgeCount,
        blueprintDomain: t?.blueprint_domain ?? null,
        customPorts: extractCustomPorts(n.properties),
        onOpenBlueprint,
        impactState,
        visibilityMode: vis?.effective_visibility === 'ghost' ? 'ghost' : 'visible',
        nodeOpacity: vis?.node_opacity ?? 1,
        labelOpacity: vis?.label_opacity ?? 1,
        layoutLocked: Boolean(vis?.locks.layout_locked) || pinnedIdsSet.has(n.id),
        editLocked: Boolean(vis?.locks.edit_locked),
        tempRevealed: Boolean(vis?.temp_revealed),
        neighborhoodState,
        hiddenDepCount: hiddenDeps?.totalCount ?? 0,
        hiddenDepInCount: hiddenDeps?.incomingCount ?? 0,
        hiddenDepOutCount: hiddenDeps?.outgoingCount ?? 0,
        onOpenHiddenDeps: handleToggleHiddenDepsForNode,
        overlay: activeOverlayEval?.nodes.get(n.id) ?? null,
      });
    }
    return map;
  }, [
    visibleOrderedMain.ordered,
    visibilityByNode,
    viewState.showHiddenDepStubs,
    crossLayerEdgesResult.hiddenDepsByNode,
    effectiveHighlight,
    typeMap,
    providerUtil,
    parentRollups,
    warningNodeIds,
    cveCountByNode,
    misconfigurationCountByNode,
    criticalSecurityNodeIds,
    impactLookup,
    onOpenBlueprint,
    handleToggleHiddenDepsForNode,
    activeOverlayEval,
    pinnedIdsSet,
  ]);

  // Preserve exact FlowNode object identity for unchanged nodes so React.memo skips re-rendering them
  const prevFlowNodesByIdRef = useRef<Map<string, FlowNode>>(new Map());

  const flowNodes: FlowNode[] = useMemo(() => {
    const prevMap = prevFlowNodesByIdRef.current;
    const nextMap = new Map<string, FlowNode>();
    const { ordered, renderedIds } = visibleOrderedMain;

    const nodes = ordered.map((n) => {
      const vis = visibilityByNode.get(n.id);
      const isGroup = groupLayout ? groupLayout.hostIds.has(n.id) : false;
      const liveLayout = liveLayoutById.get(n.id) ?? n.layout;
      const { pos, parentId } = resolveGroupNodePosition(n.id, liveLayout, groupLayout, renderedIds);
      const size = groupLayout ? groupLayout.groupSizes.get(n.id) : undefined;
      const data = nodeDataById.get(n.id)!;

      const dim = measuredSizes[n.id];
      const fallbackWidth = isGroup && size ? size.width : 210;
      const fallbackHeight = isGroup && size ? size.height : 126;
      const width = dim?.width ?? fallbackWidth;
      const height = dim?.height ?? fallbackHeight;
      const nodeDraggable =
        !busy && !groupByHost && !canvasLocked && !vis?.locks.layout_locked && !vis?.solo_readonly && !pinnedIdsSet.has(n.id);
      const nodeType = isGroup ? 'hostGroup' : 'infra';
      const isSelected = selection?.kind === 'node' && selection.id === n.id;

      const prev = prevMap.get(n.id);
      if (
        prev &&
        prev.type === nodeType &&
        prev.data === data &&
        prev.position.x === pos.x &&
        prev.position.y === pos.y &&
        prev.draggable === nodeDraggable &&
        prev.selected === isSelected &&
        prev.initialWidth === width &&
        prev.initialHeight === height &&
        prev.parentId === parentId &&
        prev.style?.width === (isGroup && size ? size.width : undefined) &&
        prev.style?.height === (isGroup && size ? size.height : undefined)
      ) {
        nextMap.set(n.id, prev);
        return prev;
      }

      const node: FlowNode = {
        id: n.id,
        type: nodeType,
        position: pos,
        data,
        ariaLabel: n.name,
        draggable: nodeDraggable,
        selected: isSelected,
        initialWidth: width,
        initialHeight: height,
        measured: { width, height },
        style: isGroup && size ? { width: size.width, height: size.height } : undefined,
      };
      if (parentId) {
        node.parentId = parentId;
        node.extent = 'parent';
      }
      nextMap.set(n.id, node);
      return node;
    });

    prevFlowNodesByIdRef.current = nextMap;
    return nodes;
  }, [
    visibleOrderedMain,
    nodeDataById,
    liveLayoutById,
    visibilityByNode,
    groupLayout,
    groupByHost,
    canvasLocked,
    busy,
    selection,
    measuredSizes,
    pinnedIdsSet,
  ]);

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
    const causalRevealActive = Boolean(viewState.causalReveal?.active);
    const causalEdgeIds = new Set(viewState.causalReveal?.revealedEdgeIds ?? []);
    const causalDimOthers = Boolean(
      causalRevealActive && viewState.causalReveal?.dimUnrelated && causalEdgeIds.size > 0
    );

    // Combine resolved edges with force-shown causal reveal edges (overrides edge_mode='none'/'internal' & suppressed HOSTED_ON)
    const combinedResolved = [...crossLayerEdgesResult.edges];
    if (causalRevealActive && causalEdgeIds.size > 0) {
      const presentIds = new Set(combinedResolved.map((r) => r.edge.id));
      for (const rel of domainModel.relationships) {
        if (!causalEdgeIds.has(rel.id) || presentIds.has(rel.id)) continue;
        if (!mainComponentIds.has(rel.source) || !mainComponentIds.has(rel.target)) continue;
        combinedResolved.push({
          edge: rel,
          isCrossLayer: true,
          isGhost: false,
          opacity: 1,
          labelOpacity: 1,
          sourcePrimaryLayer: null,
          targetPrimaryLayer: null,
        });
      }
    }

    const visibleCombined = isolatedAllowedIds
      ? combinedResolved.filter(
          (r) => isolatedAllowedIds.has(r.edge.source) && isolatedAllowedIds.has(r.edge.target)
        )
      : combinedResolved;

    const directEdges: FlowEdge[] = visibleCombined.map((resolved) => {
      const e = resolved.edge;
      const styleDef = EDGE_STYLES[e.type_key] ?? { color: '#60a5fa' };
      const isSelected = selection?.kind === 'edge' && selection.id === e.id;
      const isCausalHit = causalRevealActive && causalEdgeIds.has(e.id);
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

      const isNeighborHit = effectiveHighlight ? effectiveHighlight.edgeIds.has(e.id) : false;
      const isNeighborDimmed = effectiveHighlight ? !isNeighborHit : false;
      const isDimmed = causalDimOthers ? !isCausalHit : isNeighborDimmed;
      const ovEdge = activeOverlayEval?.edges.get(e.id);
      const effectiveStroke = isCausalHit
        ? '#f97316'
        : isSelected
          ? '#7dd3fc'
          : ovEdge?.stroke ?? styleDef.color;
      const effectiveWidth = isCausalHit
        ? 3.2
        : isSelected
          ? 2.6
          : ovEdge?.strokeWidth ?? (activeFnCount > 0 ? 2.1 : 1.7);
      const effectiveDash =
        isCausalHit
          ? undefined
          : ovEdge !== undefined
            ? ovEdge.strokeDasharray
            : styleDef.dashed || hasSoftGuard
              ? '6 4'
              : undefined;
      const edgeData: StudioEdgeData = {
        label: ovEdge?.label ?? labelParts.join(' · '),
        isCrossLayer: resolved.isCrossLayer,
        isGhost: isCausalHit ? false : resolved.isGhost,
        edgeOpacity: isCausalHit ? 1 : isDimmed ? Math.min(resolved.opacity, 0.2) : resolved.opacity,
        labelOpacity: isCausalHit ? 1 : isDimmed ? 0.2 : resolved.labelOpacity,
        highlighted: isCausalHit || isNeighborHit,
        dimmed: isDimmed,
        strokeColor: effectiveStroke,
        strokeWidth: effectiveWidth,
        strokeDasharray: effectiveDash,
      };

      return {
        id: e.id,
        type: 'studio',
        source: e.source,
        target: e.target,
        sourceHandle: handles.sourceHandle,
        targetHandle: handles.targetHandle,
        data: edgeData,
        selected: isSelected,
        animated: isCausalHit
          ? !viewState.overlayReducedMotion
          : ovEdge !== undefined
            ? ovEdge.animated
            : !viewState.overlayReducedMotion &&
              (e.type_key === 'REPLICATES_TO' || e.type_key === 'ROUTES_TO'),
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: isCausalHit ? '#f97316' : isNeighborHit ? '#38bdf8' : effectiveStroke,
        },
        style: {
          stroke: effectiveStroke,
          strokeWidth: effectiveWidth,
          strokeDasharray: effectiveDash,
        },
      };
    });

    const visibleVirtual = isolatedAllowedIds
      ? crossLayerEdgesResult.visibleVirtualEdges.filter(
          (ve) => isolatedAllowedIds.has(ve.source) && isolatedAllowedIds.has(ve.target)
        )
      : crossLayerEdgesResult.visibleVirtualEdges;

    if (!showVirtualEdges || visibleVirtual.length === 0) {
      return directEdges;
    }

    const aggregatedEdges: FlowEdge[] = visibleVirtual.map((ve) => {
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
          animated: !viewState.overlayReducedMotion,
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
    crossLayerEdgesResult.edges,
    crossLayerEdgesResult.visibleVirtualEdges,
    effectiveHighlight,
    isolatedAllowedIds,
    portsByNode,
    selection,
    showVirtualEdges,
    activeVirtualEdge,
    activeOverlayEval,
    viewState.overlayReducedMotion,
    viewState.causalReveal,
    domainModel.relationships,
    mainComponentIds,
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

    if (busy || groupByHost || canvasLocked) return;
    // INFRA-200: Send ONLY nodes whose position actually changed (not all rendered nodes),
    // while respecting per-view Lock Layer & Solo Read-Only guard.
    const map = new Map<string, { x: number; y: number }>();
    for (const c of changes) {
      if (c.type !== 'position' || !c.position) continue;
      const vis = visibilityByNode.get(c.id);
      if (vis?.locks.layout_locked || vis?.solo_readonly || pinnedIdsSet.has(c.id)) continue;
      map.set(c.id, { x: Math.round(c.position.x), y: Math.round(c.position.y) });
    }
    if (map.size > 0) onNodesPositionChange(map);
  };

  const evaluateConnection = (
    sourceId: string,
    targetId: string,
    sourceHandle?: string | null,
    targetHandle?: string | null
  ) => {
    const srcNode = allComponentsById.get(sourceId);
    const tgtNode = allComponentsById.get(targetId);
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
    if (canvasLocked) return;
    connectedThisDragRef.current = false;
    setConnectFeedback(null);
    if (!params.nodeId) return;
    connectStartRef.current = {
      nodeId: params.nodeId,
      handleId: params.handleId ?? null,
      handleType: params.handleType ?? null,
    };
    const srcNode = allComponentsById.get(params.nodeId);
    const port = (portsByNode.get(params.nodeId) ?? []).find((p) => p.id === params.handleId);
    if (srcNode && port) {
      const dir = port.type === 'target' ? 'WE' : 'WY';
      const expect = port.type === 'target' ? 'wyjściowe (WY)' : 'wejściowe (WE)';
      setLiveDragBanner(
        `Łączysz: „${srcNode.name}” · gniazdo „${port.label}” (${dir}) · relacja ${relKind} - upuść na gniazdo ${expect} innego komponentu`
      );
    }
  };

  const handleValidatedConnect = (conn: Connection) => {
    connectedThisDragRef.current = true;
    setLiveDragBanner(null);
    if (canvasLocked) {
      setConnectFeedback({
        diagnosis: {
          valid: false,
          reason: 'Płótno jest zablokowane.',
          hint: 'Odblokuj płótno przyciskiem kłódki na pasku narzędzi lub w lewym dolnym rogu, aby dodawać połączenia.',
        },
      });
      return;
    }
    if (!conn.source || !conn.target) return;
    // INFRA-197: Enforce view-level Lock Edit / Solo Read-Only before creating connections
    const srcVis = visibilityByNode.get(conn.source);
    const tgtVis = visibilityByNode.get(conn.target);
    if (srcVis?.locks.edit_locked || srcVis?.solo_readonly || tgtVis?.locks.edit_locked || tgtVis?.solo_readonly) {
      const lockedBy = Array.from(
        new Set([
          ...(srcVis?.locks.locked_edit_by_layers ?? []),
          ...(tgtVis?.locks.locked_edit_by_layers ?? []),
        ])
      );
      setConnectFeedback({
        diagnosis: {
          valid: false,
          reason: 'Co najmniej jeden z komponentow ma zablokowana edycje w tym widoku (Lock Edit / Solo Read-Only).',
          hint:
            lockedBy.length > 0
              ? `Odblokuj warstwe (${lockedBy.join(', ')}) w panelu Warstwy, aby dodac polaczenie.`
              : 'Zmien tryb Solo z "Ghost (tylko do odczytu)" na "Ghost", aby edytowac polaczenia.',
        },
      });
      return;
    }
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
      const tgtNode = allComponentsById.get(targetNodeId);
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
    <section className="canvas-pane" data-docked={docked}>
      <div className="canvas-toolbar">
        {tid && !graphFocus && (
        <details className="canvas-tool-menu" open={docked ? undefined : true}>
          <summary className="btn-xs"><SlidersHorizontal size={13} /> {t('docks.graphTools')} <ChevronDown size={11} /></summary>
          <div className="canvas-tool-options">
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

        <div className="auto-layout-wrap" ref={layoutMenuRef}>
          <button
            type="button"
            className={`btn-xs${autoLayoutActive || viewState.layoutAlgorithm !== 'manual' ? ' btn-active' : ''}`}
            disabled={!tid || busy}
            data-testid="auto-layout-menu-btn"
            aria-expanded={layoutMenuOpen}
            onClick={() => {
              if (onApplyAutoLayout) {
                setLayoutMenuOpen((v) => !v);
              } else {
                onToggleAutoLayout();
              }
            }}
            title="Jawne automatyczne uklady grafu (nie zmieniaja topologii ani zablokowanych wezlow)"
          >
            <LayoutGrid size={12} />{' '}
            {autoLayoutRunning
              ? 'Ukladanie...'
              : viewState.layoutAlgorithm !== 'manual'
                ? `Uklad: ${viewState.layoutAlgorithm}`
                : 'Auto-layout'}
            {onApplyAutoLayout && <ChevronDown size={11} />}
          </button>

          {layoutMenuOpen && onApplyAutoLayout && (
            <div className="auto-layout-menu" data-testid="auto-layout-menu" role="menu">
              <div className="auto-layout-menu-title">Wybierz algorytm ukladu (jawny)</div>
              {AUTO_LAYOUT_MODES.map((m) => (
                <button
                  key={m.key}
                  type="button"
                  className={`auto-layout-item${viewState.layoutAlgorithm === m.key ? ' is-active' : ''}`}
                  data-testid={`auto-layout-opt-${m.key}`}
                  disabled={autoLayoutRunning}
                  onClick={() => {
                    setLayoutMenuOpen(false);
                    void onApplyAutoLayout(m.key);
                  }}
                >
                  <strong>{m.label}</strong>
                  <span>{m.description}</span>
                </button>
              ))}
              {autoLayoutRunning && onCancelAutoLayout && (
                <button
                  type="button"
                  className="btn-xs btn-danger"
                  data-testid="auto-layout-cancel-btn"
                  onClick={() => onCancelAutoLayout()}
                >
                  <X size={11} /> Anuluj ukladanie
                </button>
              )}
              {onResetViewLayout && (
                <button
                  type="button"
                  className="auto-layout-reset-btn"
                  data-testid="reset-view-layout-btn"
                  onClick={() => {
                    setLayoutMenuOpen(false);
                    void onResetViewLayout();
                  }}
                >
                  <RotateCcw size={11} /> Resetuj uklad widoku do bazowego
                </button>
              )}
            </div>
          )}
        </div>

        {onTogglePinNode && (
          <button
            type="button"
            className={`btn-xs${selection?.kind === 'node' && pinnedIdsSet.has(selection.id) ? ' btn-active' : ''}`}
            disabled={!tid || selection?.kind !== 'node'}
            data-testid="pin-node-btn"
            title={
              selection?.kind === 'node'
                ? pinnedIdsSet.has(selection.id)
                  ? 'Odepnij zaznaczony wezel (zezwol na przesuwanie i auto-layout)'
                  : 'Przypnij zaznaczony wezel (chroni przed przesunieciem i auto-layoutem)'
                : 'Zaznacz komponent, aby zablokowac lub odblokowac jego pozycje'
            }
            onClick={() => {
              if (selection?.kind === 'node') onTogglePinNode(selection.id);
            }}
          >
            {selection?.kind === 'node' && pinnedIdsSet.has(selection.id) ? (
              <>
                <PinOff size={12} /> Odepnij
              </>
            ) : (
              <>
                <Pin size={12} /> Przypnij
              </>
            )}
          </button>
        )}

        <button
          type="button"
          className={`btn-xs${canvasLocked ? ' btn-lock-active' : ''}`}
          disabled={!tid}
          aria-pressed={canvasLocked}
          data-testid="canvas-lock-btn"
          title={
            canvasLocked
              ? 'Odblokuj płótno (zezwól na przesuwanie i łączenie komponentów)'
              : 'Zablokuj płótno (blokuje przesuwanie i łączenie komponentów)'
          }
          onClick={() => {
            setCanvasLocked((prev) => {
              const next = !prev;
              setLiveA11yAnnouncement(
                next
                  ? 'Zablokowano płótno - przesuwanie i łączenie komponentów jest wstrzymane.'
                  : 'Odblokowano płótno - można przesuwać i łączyć komponenty.'
              );
              return next;
            });
          }}
        >
          {canvasLocked ? (
            <>
              <Lock size={12} /> Zablokowano
            </>
          ) : (
            <>
              <Unlock size={12} /> Zablokuj
            </>
          )}
        </button>

        {onUndoView && onRedoView && (
          <div className="view-history-btns">
            <button
              type="button"
              className="icon-btn"
              data-testid="view-undo-btn"
              disabled={!tid || viewState.viewHistory.past.length === 0}
              title={
                viewState.viewHistory.past.length > 0
                  ? `Cofnij zmiane widoku (${viewState.viewHistory.past[viewState.viewHistory.past.length - 1].label}) [Ctrl+Z]`
                  : 'Cofnij zmiane ukladu lub widocznosci [Ctrl+Z]'
              }
              onClick={onUndoView}
            >
              <Undo2 size={13} />
            </button>
            <button
              type="button"
              className="icon-btn"
              data-testid="view-redo-btn"
              disabled={!tid || viewState.viewHistory.future.length === 0}
              title={
                viewState.viewHistory.future.length > 0
                  ? `Ponow zmiane widoku (${viewState.viewHistory.future[0].label}) [Ctrl+Shift+Z]`
                  : 'Ponow zmiane ukladu lub widocznosci [Ctrl+Shift+Z]'
              }
              onClick={onRedoView}
            >
              <Redo2 size={13} />
            </button>
          </div>
        )}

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
          {virtualMainEdges.length > 0 && (
            <button
              className={`btn-xs${showVirtualEdges ? ' btn-active' : ''}`}
              onClick={() => {
                setShowVirtualEdges((v) => !v);
                setActiveVirtualEdge(null);
              }}
              title="Pokaż lub ukryj zagregowane połączenia wynikające z relacji zasobów wewnętrznych (Cross-Blueprint)"
            >
              <Link2 size={12} /> Powiązania wew. ({virtualMainEdges.length})
            </button>
          )}
          <button
            className="btn-xs"
            disabled={busy || dirty}
            onClick={onCheckGraph}
            title="Sprawdź, czy graf zależności odpowiada zapisanej rewizji modelu"
          >
            <RefreshCw size={11} /> Sprawdź aktualność grafu
          </button>
          </div>
        </details>
        )}

        {!graphFocus && <PresetSwitcher
          projectId={projectId ?? ''}
          disabled={!tid}
          onApplyPreset={(preset) => {
            onApplyBuiltinPreset?.(preset);
            if (preset.layout_preference === 'group_by_host' && !groupByHost) {
              onToggleGroupByHost();
            } else if (preset.layout_preference !== 'group_by_host' && groupByHost) {
              onToggleGroupByHost();
            }
          }}
          onCloneBuiltinPreset={onCloneBuiltinPreset}
        />}

        {!graphFocus && projectId &&
          onSelectSavedView &&
          onCreateSavedView &&
          onUpdateActiveSavedView &&
          onRenameSavedView &&
          onDuplicateSavedView &&
          onShareSavedView &&
          onSetDefaultSavedView &&
          onExportSavedView &&
          onImportSavedViewJson &&
          onDeleteSavedView && (
            <SavedViewsMenu
              views={savedViews}
              activeViewId={viewState.activeViewId}
              defaultViewId={defaultViewId}
              currentUserId={currentUserId}
              canWriteShared={canWriteSharedViews}
              isProjectAdmin={isProjectAdminViews}
              busy={busy}
              onSelectView={onSelectSavedView}
              onCreateView={onCreateSavedView}
              onUpdateActiveView={onUpdateActiveSavedView}
              onRenameView={onRenameSavedView}
              onDuplicateView={onDuplicateSavedView}
              onShareView={onShareSavedView}
              onSetDefaultView={onSetDefaultSavedView}
              onExportView={onExportSavedView}
              onImportViewJson={onImportSavedViewJson}
              onDeleteView={onDeleteSavedView}
            />
          )}

        {!docked && <button
          type="button"
          className={`btn-xs${viewState.layerPanelOpen || activeLayerBadgeCount > 0 ? ' btn-active' : ''}`}
          disabled={!tid}
          aria-pressed={viewState.layerPanelOpen}
          onClick={() => workspaceStore.toggleLayerPanel()}
          title="Otworz panel 11 wbudowanych warstw infrastruktury, trybow Ghost/Hidden/Solo i polaczen"
          data-testid="toggle-layer-panel-btn"
        >
          <Layers size={12} /> Warstwy{activeLayerBadgeCount > 0 ? ` (${activeLayerBadgeCount})` : ''}
        </button>}

        {!docked && <button
          type="button"
          className={`btn-xs${viewState.overlayPanelOpen || activeOverlayEval ? ' btn-active' : ''}`}
          disabled={!tid}
          aria-pressed={viewState.overlayPanelOpen}
          onClick={() => workspaceStore.toggleOverlayPanel()}
          title="Otworz panel 21 wbudowanych nakladek analitycznych i symulacyjnych (oddzielony od warstw)"
          data-testid="toggle-overlay-panel-btn"
        >
          <Sparkles size={12} /> Nakladki{activeOverlayEval ? `: ${activeOverlayEval.overlay.name_pl}` : ''}
        </button>}

        {tid && <GraphDetailSelect mode={viewState.semanticZoomMode} onChange={(mode) => workspaceStore.setSemanticZoomMode(mode)} />}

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

        {canvasLocked && <span className="canvas-hint"><Lock size={12} /> {t('docks.canvasLocked')}</span>}
      </div>

      {!tid ? (
        <div className="welcome-stage">
          <div className="welcome-card welcome-card-wide">
            <div className="welcome-badge">InfraTwin Studio · Digital Twin &amp; Risk Simulation</div>
            <h1>Rozpocznij od czystego modelu infrastruktury lub gotowego szablonu.</h1>

            {/* Quick start variants directly under Project (DOM-01) */}
            <div className="welcome-empty-section">
              <div className="welcome-section-head">
                <strong>Szybki start (czysty wariant modelu)</strong>
                <small className="muted-text">
                  {currentProjectName
                    ? `Utworzy nowy wariant bezpośrednio w projekcie „${currentProjectName}”`
                    : 'Utworzy nowy projekt oraz pusty wariant modelu infrastruktury'}
                </small>
              </div>
              <div className="welcome-empty-grid">
                <button
                  type="button"
                  className="welcome-empty-btn welcome-empty-dev"
                  disabled={busy}
                  onClick={() => onQuickStartEmptyVariant('baseline')}
                >
                  <span className="env-pill env-pill-dev">BASE</span>
                  <strong>Model bazowy</strong>
                  <small>Pusty wariant Baseline dla infrastruktury</small>
                </button>
                <button
                  type="button"
                  className="welcome-empty-btn welcome-empty-test"
                  disabled={busy}
                  onClick={() => onQuickStartEmptyVariant('scenario')}
                >
                  <span className="env-pill env-pill-test">WHAT-IF</span>
                  <strong>Wariant scenariusza</strong>
                  <small>Alternatywny wariant do porównań i symulacji</small>
                </button>
                <button
                  type="button"
                  className="welcome-empty-btn welcome-empty-prod"
                  disabled={busy}
                  onClick={() => onQuickStartEmptyVariant('new_project')}
                >
                  <span className="env-pill env-pill-prod">NOWY</span>
                  <strong>Nowy projekt</strong>
                  <small>Czysty projekt z wariantem Baseline</small>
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
          className={`flow-container studio-canvas${canvasLocked ? ' is-canvas-locked' : ''}`}
          data-graph-detail={graphDetail}
          onDragOver={(e) => {
            e.preventDefault();
            e.dataTransfer.dropEffect = canvasLocked ? 'none' : 'copy';
          }}
          onDrop={(e) => {
            e.preventDefault();
            if (canvasLocked) {
              setConnectFeedback({
                diagnosis: {
                  valid: false,
                  reason: 'Płótno jest zablokowane.',
                  hint: 'Odblokuj płótno przyciskiem kłódki na pasku narzędzi lub w lewym dolnym rogu, aby dodać komponent.',
                },
              });
              return;
            }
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
            edgeTypes={EDGE_TYPES}
            onNodesChange={handleNodesChange}
            onNodeDragStart={(_, node) => {
              if (canvasLocked) return;
              const vis = visibilityByNode.get(node.id);
              if (vis?.locks.layout_locked || vis?.solo_readonly || pinnedIdsSet.has(node.id)) return;
              workspaceStore.pushViewHistory('Przesuniecie wezla');
            }}
            onNodeDragStop={(_, node, nodes) => {
              if (canvasLocked || !onCommitNodePositions) return;
              const moved = new Map<string, { x: number; y: number }>();
              const list = nodes && nodes.length > 0 ? nodes : [node];
              for (const item of list) {
                const vis = visibilityByNode.get(item.id);
                if (vis?.locks.layout_locked || vis?.solo_readonly || pinnedIdsSet.has(item.id)) continue;
                moved.set(item.id, {
                  x: Math.round(item.position.x),
                  y: Math.round(item.position.y),
                });
              }
              if (moved.size > 0) onCommitNodePositions(moved);
            }}
            onConnectStart={handleConnectStart}
            onConnect={handleValidatedConnect}
            onConnectEnd={handleConnectEnd}
            onNodeClick={(_, n) => {
              setContextMenu(null);
              onSelect({ kind: 'node', id: n.id });
            }}
            onNodeContextMenu={(ev, n) => {
              ev.preventDefault();
              onSelect({ kind: 'node', id: n.id });
              const d = n.data as InfraNodeData;
              const vis = visibilityByNode.get(n.id);
              const primaryLayerKey =
                vis?.member_layers.find((m) => m.role === 'primary')?.layer_key ??
                vis?.member_layers[0]?.layer_key ??
                null;
              setContextMenu({
                x: ev.clientX,
                y: ev.clientY,
                target: {
                  kind: 'node',
                  nodeId: n.id,
                  nodeName: d?.name ?? n.id,
                  primaryLayerKey,
                  pinned: pinnedIdsSet.has(n.id),
                  canBlueprint: d?.category !== 'Business',
                },
              });
            }}
            onEdgeContextMenu={(ev, e) => {
              ev.preventDefault();
              onSelect({ kind: 'edge', id: e.id });
              setContextMenu({
                x: ev.clientX,
                y: ev.clientY,
                target: {
                  kind: 'edge',
                  edgeId: e.id,
                  edgeLabel: String(e.label ?? e.id),
                },
              });
            }}
            onSelectionContextMenu={(ev, nodes) => {
              ev.preventDefault();
              const ids = nodes.map((item) => item.id);
              if (ids.length > 0) {
                setContextMenu({
                  x: ev.clientX,
                  y: ev.clientY,
                  target: { kind: 'selection', nodeIds: ids },
                });
              }
            }}
            onPaneContextMenu={(ev) => {
              ev.preventDefault();
              setContextMenu({
                x: ev.clientX,
                y: ev.clientY,
                target: { kind: 'pane' },
              });
            }}
            onNodeDoubleClick={(_, n) => {
              const vis = visibilityByNode.get(n.id);
              if (vis?.locks.edit_locked || vis?.solo_readonly) {
                setConnectFeedback({
                  diagnosis: {
                    valid: false,
                    reason: 'Edycja komponentu jest zablokowana w tym widoku (Lock Edit / Solo Read-Only).',
                    hint: 'Odblokuj warstwe w panelu Warstwy lub inspektorze po prawej, aby otworzyc edytor blueprintu.',
                  },
                });
                return;
              }
              const d = n.data as InfraNodeData;
              if (d?.category !== 'Business') onOpenBlueprint(n.id, 'logical');
            }}
            onEdgeClick={(_, e) => {
              setContextMenu(null);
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
              setContextMenu(null);
              setActiveVirtualEdge(null);
              setActiveHiddenDepsNodeId(null);
              onSelect(null);
            }}
            onMoveEnd={(_, vp) => {
              const nextCam = {
                x: Math.round(vp.x * 10) / 10,
                y: Math.round(vp.y * 10) / 10,
                zoom: Math.round(vp.zoom * 100) / 100,
              };
              workspaceStore.setCamera(nextCam);
              onCameraCommit?.(nextCam);
            }}
            nodesDraggable={!busy && !groupByHost && !canvasLocked}
            nodesConnectable={!busy && !canvasLocked}
            elementsSelectable={!canvasLocked}
            onlyRenderVisibleElements={flowNodes.length > 80}
            deleteKeyCode={null}
            fitView
            fitViewOptions={GRAPH_FIT_OPTIONS}
            minZoom={0.2}
            maxZoom={2}
          >
            <Background
              variant={BackgroundVariant.Dots}
              gap={22}
              size={1.2}
              color="var(--canvas-dot)"
            />
            <Controls
              fitViewOptions={GRAPH_FIT_OPTIONS}
              onInteractiveChange={(interactive) => {
                setCanvasLocked(!interactive);
                setLiveA11yAnnouncement(
                  interactive
                    ? 'Odblokowano płótno - można przesuwać i łączyć komponenty.'
                    : 'Zablokowano płótno - przesuwanie i łączenie komponentów jest wstrzymane.'
                );
              }}
            />
            {viewState.showMiniMap && (
              <MiniMap
                pannable
                zoomable
                bgColor="var(--minimap-bg)"
                maskColor="var(--minimap-mask)"
                maskStrokeColor="var(--accent)"
                maskStrokeWidth={1.5}
                nodeBorderRadius={6}
                nodeStrokeWidth={2}
                nodeStrokeColor={(n) => (n.selected ? 'var(--accent-strong)' : 'var(--border-strong)')}
                nodeColor={(n) => {
                  const d = n.data as InfraNodeData;
                  if (n.selected) return 'var(--accent)';
                  if (n.type === 'hostGroup') return 'var(--purple-bg-soft)';
                  return CATEGORY_COLORS[d?.category] ?? '#60a5fa';
                }}
              />
            )}
          </ReactFlow>
          <GraphContextMenu
            menu={contextMenu}
            canUndoView={viewState.viewHistory.past.length > 0}
            onClose={() => setContextMenu(null)}
            onFocusNode={(nid) => {
              onSelect({ kind: 'node', id: nid });
              if (onFocusNode) onFocusNode(nid);
              else workspaceStore.setNeighborhoodHighlight(nid, 1);
              setLiveA11yAnnouncement(`Skupiono widok na komponencie ${nid}.`);
            }}
            onIsolateNode={(nid) => {
              onSelect({ kind: 'node', id: nid });
              if (onIsolateNode) onIsolateNode(nid);
              else workspaceStore.setNeighborhoodHighlight(nid, 1);
              setLiveA11yAnnouncement(`Izolowano sasiedztwo komponentu ${nid}.`);
            }}
            onShowDependencies={(nid) => {
              onSelect({ kind: 'node', id: nid });
              if (onShowDependencies) onShowDependencies(nid);
              else workspaceStore.setNeighborhoodHighlight(nid, 2);
              setLiveA11yAnnouncement(`Wyswietlono zaleznosci komponentu ${nid}.`);
            }}
            onShowDependents={(nid) => {
              onSelect({ kind: 'node', id: nid });
              if (onShowDependents) onShowDependents(nid);
              else workspaceStore.setNeighborhoodHighlight(nid, 2);
              setLiveA11yAnnouncement(`Wyswietlono komponenty zalezne od ${nid}.`);
            }}
            onOpenBlueprint={(nid) => onOpenBlueprint(nid, 'logical')}
            onRevealInExplorer={(nid) => {
              onExitGraphFocus?.();
              if (onRevealInExplorer) onRevealInExplorer(nid);
              else {
                onSelect({ kind: 'node', id: nid });
                workspaceStore.setLeftSidebarMode('explorer');
              }
            }}
            onHideNodesTemporarily={(nids) => {
              workspaceStore.pushViewHistory('Ukrycie w widoku');
              for (const nid of nids) {
                workspaceStore.toggleOverrideHideComponent(nid);
              }
              setLiveA11yAnnouncement(`Tymczasowo ukryto ${nids.length} elementow w widoku.`);
            }}
            onTogglePinNode={(nid) => {
              if (onTogglePinNode) onTogglePinNode(nid);
              else workspaceStore.togglePinComponent(nid);
            }}
            onExplainVisibility={(nid) => {
              onExitGraphFocus?.();
              onSelect({ kind: 'node', id: nid });
              workspaceStore.setLayerPanelOpen(true);
            }}
            onSoloLayer={(layerKey) => {
              workspaceStore.toggleSoloLayer(layerKey);
            }}
            onResetView={() => {
              workspaceStore.resetLayerView();
              workspaceStore.clearFocusScope();
              setLiveA11yAnnouncement('Przywrocono pelny widok.');
            }}
            onUndoView={onUndoView}
            onFitView={() => {
              void flow.fitView({ padding: 0.16, maxZoom: GRAPH_FIT_MAX_ZOOM });
            }}
            onOpenSavedViews={() => {
              workspaceStore.setUiMode('advanced');
              setLiveA11yAnnouncement('Otwarto tryb zaawansowany do zapisu widoku.');
            }}
          />
          <div className="sr-only" role="status" aria-live="polite" data-testid="canvas-a11y-live">
            {liveA11yAnnouncement}
          </div>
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
                    <code>{ue.source_name}</code> -[{ue.type_key}]→ <code>{ue.target_name}</code>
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

          <SimulationContextBar
            simOutput={activeSimOutput}
            freshness={simFreshness}
            offViewImpact={offViewImpact}
            visibleComponentIds={visibleComponentIds}
            allComponents={mainComponents}
            hiddenCauseLayerKeys={hiddenCauseLayerKeys}
            dirty={dirty}
            busy={busy}
            onRerunSimulation={(kind) => onOverlayQuickAction?.(kind)}
            onRunScopedSimulation={
              onRunScopedSimulation
                ? (params) =>
                    onRunScopedSimulation({
                      ...params,
                      visibleComponentIds,
                      visibilityByComponentId,
                    })
                : undefined
            }
          />

          <SimulationTimelineBar timelineIndex={timelineIndex} />

          {viewState.layerPanelOpen && renderViewDock(
            <LayerPanel
              key={projectId ?? ''}
              {...layerManagement}
              projectId={projectId}
              layerCounts={layerCounts}
              rtypes={rtypes}
              selectedNode={
                selection?.kind === 'node' ? mainComponentsById.get(selection.id) ?? null : null
              }
              selectedNodeVisibility={
                selection?.kind === 'node' ? visibilityByNode.get(selection.id) ?? null : null
              }
              onCloneBuiltinLayer={onCloneBuiltinLayer}
              onClose={() => workspaceStore.setLayerPanelOpen(false)}
            />, dockHost
          )}

          {viewState.overlayPanelOpen && renderViewDock(
            <OverlayPanel
              projectId={projectId ?? ''}
              activeOverlayEval={activeOverlayEval}
              hasAttackResult={Boolean(simCacheBucket?.attackResult)}
              hasFailureResult={Boolean(simCacheBucket?.failureResult)}
              hasBaselineAttack={Boolean(simCacheBucket?.baselineAttackResult)}
              hasBaselineFailure={Boolean(simCacheBucket?.baselineFailureResult)}
              onPinAttackBaseline={simCacheKey ? () => workspaceStore.pinAttackBaseline(simCacheKey) : undefined}
              onPinFailureBaseline={simCacheKey ? () => workspaceStore.pinFailureBaseline(simCacheKey) : undefined}
              onCloneBuiltinOverlay={onCloneBuiltinOverlay}
              onTriggerQuickAction={onOverlayQuickAction}
              onInspectOverlay={onInspectOverlay}
              onClose={() => workspaceStore.setOverlayPanelOpen(false)}
            />, dockHost
          )}

          {activeOverlayEval && (!viewState.overlayPanelOpen || graphFocus) && (
            <div className="canvas-overlay-legend-bar" data-testid="canvas-overlay-legend-bar">
              <div className="canvas-overlay-legend-head">
                <span className="overlay-dot" style={{ background: activeOverlayEval.overlay.color }} />
                <strong>{locale === 'pl' ? activeOverlayEval.overlay.name_pl : activeOverlayEval.overlay.name}</strong>
                <button type="button" className="btn-xs" aria-expanded={legendExpanded} onClick={() => setLegendExpanded((open) => !open)}>
                  {t('docks.legend')} <ChevronDown size={11} />
                </button>
                <button
                  type="button"
                  className="icon-btn"
                  onClick={() => workspaceStore.setActiveOverlayKey(null)}
                  aria-label={t('docks.disableOverlay')}
                  title={t('docks.disableOverlay')}
                >
                  <X size={12} />
                </button>
              </div>
              {legendExpanded && <div className="canvas-overlay-legend-tags">
                {activeOverlayEval.summaryMetrics.slice(0, 3).map((m) => (
                  <span key={m.label} className={`overlay-metric-chip tone-${m.tone ?? 'muted'}`}>
                    {m.label}: <strong>{m.value}</strong>
                  </span>
                ))}
                {activeOverlayEval.overlay.legend.map((item) => (
                  <span key={item.key} className="overlay-legend-mini">
                    <span className="overlay-legend-tag" style={{ borderColor: item.color, color: item.color }}>
                      {item.icon_tag}
                    </span>
                    {item.label}
                  </span>
                ))}
              </div>}
            </div>
          )}

          {activeHiddenDepsNodeId &&
            (() => {
              const summary = crossLayerEdgesResult.hiddenDepsByNode.get(activeHiddenDepsNodeId);
              const hostNode = mainComponentsById.get(activeHiddenDepsNodeId);
              if (!summary || !hostNode) return null;
              return (
                <div
                  className="hidden-deps-popover"
                  data-testid="hidden-deps-popover"
                  role="dialog"
                  aria-label="Ukryte zaleznosci komponentu"
                >
                  <div className="hidden-deps-head">
                    <strong>
                      <Link2 size={12} /> Ukryte zaleznosci ({summary.totalCount}) - {hostNode.name}
                    </strong>
                    <button
                      type="button"
                      className="icon-btn"
                      onClick={() => setActiveHiddenDepsNodeId(null)}
                      title="Zamknij"
                    >
                      <X size={12} />
                    </button>
                  </div>
                  <div className="hidden-deps-list">
                    {summary.items.map((item) => (
                      <div key={item.relationship_id} className="hidden-deps-item">
                        <div className="hidden-deps-info">
                          <span className="hidden-deps-dir">
                            {item.direction === 'outgoing' ? 'WY ->' : '<- WE'}
                          </span>
                          <code>{item.type_key}</code>
                          <strong>{item.hidden_component_name}</strong>
                          {item.hidden_layer_keys.length > 0 && (
                            <span className="muted-text">({item.hidden_layer_keys.join(', ')})</span>
                          )}
                        </div>
                        <div className="hidden-deps-actions">
                          <button
                            type="button"
                            className="btn-xs btn-primary"
                            onClick={() =>
                              workspaceStore.revealComponentTemporarily(item.hidden_component_id)
                            }
                          >
                            Ujawnij komp.
                          </button>
                          {item.hidden_layer_keys[0] && (
                            <button
                              type="button"
                              className="btn-xs"
                              onClick={() =>
                                workspaceStore.revealLayerTemporarily(item.hidden_layer_keys[0])
                              }
                            >
                              Ujawnij warstwe
                            </button>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              );
            })()}

          <button
            type="button"
            className="minimap-corner-toggle"
            aria-pressed={viewState.showMiniMap}
            onClick={() => workspaceStore.setShowMiniMap(!viewState.showMiniMap)}
            title={viewState.showMiniMap ? 'Ukryj minimapę' : 'Pokaż minimapę'}
          >
            <MapIcon size={12} /> {viewState.showMiniMap ? 'Ukryj minimapę' : 'Minimapa'}
          </button>
        </div>
      )}

      <div className="status-bar">
        <span>
          <strong>{mainComponents.length}</strong> komponentów głównych
          {hiddenCount > 0 && (
            <>
              {' '}· <em className="text-info">{hiddenCount} ukrytych w widoku</em>
            </>
          )}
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
        </div>
      </div>
    </section>
  );
}

function renderViewDock(panel: React.ReactElement, host: HTMLElement | null | undefined) {
  if (host === undefined) return panel;
  return host ? createPortal(panel, host) : null;
}
