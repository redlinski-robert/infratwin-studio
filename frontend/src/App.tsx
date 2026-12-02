import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useReactFlow, type Connection } from '@xyflow/react';
import { Activity, BookOpen, Layers, List, Network, ShieldAlert, ShieldCheck, SlidersHorizontal, Swords, Terminal, X, Zap } from 'lucide-react';
import { api } from './api/client';
import {
  buildSimulationCacheKey,
  computeDomainSignature,
  LayoutSaveBatcher,
  useWorkspaceStore,
  workspaceStore,
} from './state/workspaceStore';
import {
  adaptAttackResultToContract,
  adaptFailureResultToContract,
} from './utils/simulationContract';
import { AiAssistantPanel } from './components/AiAssistantPanel';
import { AnalysisModal } from './components/AnalysisModal';
import { AttackSimulatorTab } from './components/AttackSimulatorTab';
import { ComponentBlueprintModal } from './components/ComponentBlueprintModal';
import { ComponentCatalog } from './components/ComponentCatalog';
import { DialogModal, type DialogConfig } from './components/DialogModal';
import { DiffModal } from './components/DiffModal';
import { EventExplorerTab } from './components/EventExplorerTab';
import { FailureSimulatorTab } from './components/FailureSimulatorTab';
import { GraphCanvas } from './components/GraphCanvas';
import { GraphExplorerModal } from './components/GraphExplorerModal';
import { HeaderBar } from './components/HeaderBar';
import { HierarchyBar } from './components/HierarchyBar';
import { InventoryTab } from './components/InventoryTab';
import { IacModal } from './components/IacModal';
import { ManualsTab } from './components/ManualsTab';
import { MisconfigurationsTab } from './components/MisconfigurationsTab';
import { PlatformSecurityModal } from './components/PlatformSecurityModal';
import { PropertiesPanel } from './components/PropertiesPanel';
import { SecurityCenterTab } from './components/SecurityCenterTab';
import { TemplatesModal } from './components/TemplatesModal';
import { VulnerabilitiesTab } from './components/VulnerabilitiesTab';
import type {
  AiUiContextKey,
  AnalysisReport,
  BlueprintEditorTab,
  ComponentNode,
  ComponentTypeDef,
  CustomLayerMembershipInput,
  EventExplorerPreset,
  ImpactResult,
  InfraModel,
  LayoutAlgorithm,
  LogicalBlueprint,
  ModelVulnerabilityMatchResponse,
  NamedEntity,
  PropValue,
  RelationshipEdge,
  RelationshipTypeDef,
  RuntimeStackItem,
  Selection,
  SnapshotSummary,
  TemplateSummary,
  TwinEntity,
  ViewDefinitionItem,
  ViewLayoutResponse,
  WorkspaceTab,
} from './types/infratwin';
import {
  applySavedViewToWorkspace,
  canEditSavedView,
  captureWorkspaceViewConfig,
  createViewLayoutPatchQueue,
  parseImportedViewBundle,
  resolveLayoutPersistenceTarget,
  slugifyViewKey,
  type ViewLayoutPatchQueue,
} from './utils/viewConfig';
import { downloadTextFile } from './utils/format';
import { describeGraphStatus } from './utils/graphStatus';
import { getBlueprintOwnerId, getDescendants } from './utils/hierarchy';
import type { InventoryImportSource } from './utils/inventoryImport';
import { autoLayoutModel, computeViewAutoLayoutAsync } from './utils/layout';
import {
  BUILTIN_MODULES,
  loadCustomModules,
  modelToCustomModule,
  saveCustomModules,
  stampModuleIntoModel,
  type InfraModuleDef,
} from './utils/modules';
import { generateUuid } from './utils/uuid';
import { resolveComponentVisibility } from './utils/visibilityEngine';

const emptyModel = (): InfraModel => ({
  schema_version: '0.1',
  components: [],
  relationships: [],
});

export function App() {
  const [projects, setProjects] = useState<NamedEntity[]>([]);
  const [twins, setTwins] = useState<TwinEntity[]>([]);
  const [pid, setPid] = useState('');
  const [tid, setTid] = useState('');
  const [previousLayout, setPreviousLayout] = useState<Map<string, InfraModel['components'][number]['layout']> | null>(null);

  const [types, setTypes] = useState<ComponentTypeDef[]>([]);
  const [rtypes, setRtypes] = useState<RelationshipTypeDef[]>([]);
  const [templates, setTemplates] = useState<TemplateSummary[]>([]);

  const [model, setModel] = useState<InfraModel>(emptyModel);
  const [revision, setRevision] = useState(0);
  const [dirty, setDirty] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const [selection, setSelection] = useState<Selection>(null);
  const [relKind, setRelKind] = useState('REQUIRES');
  const [groupByHost, setGroupByHost] = useState(false);
  const [hideHostEdges, setHideHostEdges] = useState(false);
  const [snapshots, setSnapshots] = useState<SnapshotSummary[]>([]);
  const [analysisResult, setAnalysisResult] = useState<{ report: AnalysisReport; model: InfraModel; domainSignature: string; scopeLabel: string } | null>(null);
  const [analysisOpen, setAnalysisOpen] = useState(false);
  const [diffOpen, setDiffOpen] = useState(false);
  const [templatesOpen, setTemplatesOpen] = useState(false);
  const [iacOpen, setIacOpen] = useState(false);
  const [accessModalOpen, setAccessModalOpen] = useState(false);
  const [aiOpen, setAiOpen] = useState(false);
  const [aiSyncVersion, setAiSyncVersion] = useState(0);
  const [activeBpTab, setActiveBpTab] = useState<BlueprintEditorTab>('stack');
  const [activeBpGroup, setActiveBpGroup] = useState<string>('');
  const [lastMenuHighlight, setLastMenuHighlight] = useState<'group_by_host' | null>(null);
  const [graphExplorerOpen, setGraphExplorerOpen] = useState(false);
  const [graphState, setGraphState] = useState('');
  const [activeImpact, setActiveImpact] = useState<ImpactResult | null>(null);
  const [dialog, setDialog] = useState<DialogConfig | null>(null);
  const [activeTab, setActiveTab] = useState<WorkspaceTab>('editor');
  const [eventExplorerPreset, setEventExplorerPreset] = useState<EventExplorerPreset | null>(null);
  const [pendingEventTarget, setPendingEventTarget] = useState<
    | { kind: 'component'; projectId: string; componentId: string; notifiedVariantChoice?: boolean }
    | { kind: 'snapshot'; projectId: string; snapshotId: string; notifiedVariantChoice?: boolean }
    | null
  >(null);
  const [twinsLoadedPid, setTwinsLoadedPid] = useState<string>('');
  const openEventExplorer = useCallback((preset: EventExplorerPreset) => {
    setEventExplorerPreset(preset);
    setActiveTab('events');
  }, []);
  const [focusFieldRequest, setFocusFieldRequest] = useState<{
    componentId: string;
    fieldKey?: string;
    profile?: string;
    nonce: number;
  } | null>(null);
  const [modelVulnMatch, setModelVulnMatch] = useState<ModelVulnerabilityMatchResponse | null>(null);
  const [attackPreset, setAttackPreset] = useState<{ cveId?: string; entryId?: string } | null>(null);
  const [savedViews, setSavedViews] = useState<ViewDefinitionItem[]>([]);
  const [defaultViewId, setDefaultViewId] = useState<string | null>(null);
  const [currentUserId, setCurrentUserId] = useState<string | null>(null);
  const [canWriteSharedViews, setCanWriteSharedViews] = useState(false);
  const [isProjectAdminViews, setIsProjectAdminViews] = useState(false);
  const [autoLayoutRunning, setAutoLayoutRunning] = useState(false);
  const [blueprintModal, setBlueprintModal] = useState<{
    componentId: string;
    tab: BlueprintEditorTab;
    importOnly?: boolean;
    importSource?: InventoryImportSource;
    readObservation?: boolean;
    focusChildId?: string;
    focusChildField?: string;
  } | null>(null);
  const [observationVersion, setObservationVersion] = useState(0);
  const currentModelScope = [
    projects.find((item) => item.id === pid)?.name,
    twins.find((item) => item.id === tid)?.name,
  ]
    .filter(Boolean)
    .join(' / ');
  const [customModules, setCustomModules] = useState<InfraModuleDef[]>(() => loadCustomModules());
  const allModules = [...BUILTIN_MODULES, ...customModules];

  const flow = useReactFlow();
  const fileInputRef = useRef<HTMLInputElement>(null);
  const lockRef = useRef(false);
  const activeGraphContext = useRef({ tid, revision });
  activeGraphContext.current = { tid, revision };
  const liveBpDraftRef = useRef<{ componentId: string; bp: LogicalBlueprint } | null>(null);

  const fail = (e: unknown) => setError(e instanceof Error ? e.message : String(e));

  const run = useCallback(async (fn: () => Promise<void>) => {
    if (lockRef.current) return;
    lockRef.current = true;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      await fn();
    } catch (e) {
      fail(e);
    } finally {
      lockRef.current = false;
      setBusy(false);
    }
  }, []);

  const reloadBootstrapData = useCallback(() => {
    void Promise.all([
      api.listProjects(),
      api.listComponentTypes(),
      api.listRelationshipTypes(),
      api.listTemplates(),
    ])
      .then(([p, t, r, tpls]) => {
        setProjects(p);
        setTypes(t);
        setRtypes(r);
        setTemplates(tpls);
        setError('');
      })
      .catch((err) => {
        setProjects([]);
        setTwins([]);
        setPid('');
        fail(err);
      });
  }, []);

  useEffect(() => {
    reloadBootstrapData();
  }, [reloadBootstrapData]);

  useEffect(() => {
    const warnInvalidRegistry = (endpoint: string) => {
      if (import.meta.env.MODE !== 'test') {
        console.warn(`[InfraTwin] Unexpected API payload from ${endpoint}; falling back to built-in registry.`);
      }
    };
    api
      .getBuiltinLayers()
      .then((reg) => {
        if (Array.isArray(reg?.layers) && reg.layers.length > 0) {
          workspaceStore.setBuiltinLayersRegistry(reg);
        } else {
          warnInvalidRegistry('/views/builtin-layers');
        }
      })
      .catch(() => {
        // Fallback built-in layers table in utils/builtinLayers.ts remains active
      });
    api
      .getBuiltinOverlays()
      .then((reg) => {
        if (Array.isArray(reg?.overlays) && reg.overlays.length > 0) {
          workspaceStore.setBuiltinOverlaysRegistry(reg);
        } else {
          warnInvalidRegistry('/views/builtin-overlays');
        }
      })
      .catch(() => {
        // Fallback built-in overlays table in utils/builtinOverlays.ts remains active
      });
    api
      .getBuiltinPresets()
      .then((reg) => {
        if (Array.isArray(reg?.presets) && reg.presets.length > 0) {
          workspaceStore.setBuiltinPresetsRegistry(reg);
        } else {
          warnInvalidRegistry('/views/builtin-presets');
        }
      })
      .catch(() => {
        // Fallback built-in presets table in utils/builtinPresets.ts remains active
      });
  }, []);

  const latestPidRef = useRef(pid);
  latestPidRef.current = pid;
  const savedViewsRef = useRef(savedViews);
  savedViewsRef.current = savedViews;
  const currentUserIdRef = useRef(currentUserId);
  currentUserIdRef.current = currentUserId;
  const canWriteSharedViewsRef = useRef(canWriteSharedViews);
  canWriteSharedViewsRef.current = canWriteSharedViews;
  const isProjectAdminViewsRef = useRef(isProjectAdminViews);
  isProjectAdminViewsRef.current = isProjectAdminViews;
  const membershipsReqSeqRef = useRef(0);
  const lastMembershipsPidRef = useRef('');
  const accessReqSeqRef = useRef(0);
  const lastAccessPidRef = useRef('');
  const savedViewsReqSeqRef = useRef(0);
  const lastSavedViewsPidRef = useRef('');
  const viewLayoutReqSeqRef = useRef(0);
  const viewLayoutQueueRef = useRef<ViewLayoutPatchQueue | null>(null);
  if (!viewLayoutQueueRef.current) {
    viewLayoutQueueRef.current = createViewLayoutPatchQueue();
  }
  const autoLayoutAbortRef = useRef<AbortController | null>(null);
  const cameraCommitTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const lastHydratedViewLayoutRef = useRef<{
    viewId: string;
    entries: Array<{ component_uid: string; x: number; y: number; locked: boolean }>;
    camera?: { x: number; y: number; zoom: number } | null;
    layout_algorithm?: LayoutAlgorithm;
  } | null>(null);

  const canEditActiveSavedView = useCallback((viewId: string | null): boolean => {
    if (!viewId) return false;
    const target = savedViewsRef.current.find((v) => v.id === viewId);
    return canEditSavedView(target, {
      canWriteSharedViews: canWriteSharedViewsRef.current,
      isProjectAdminViews: isProjectAdminViewsRef.current,
      currentUserId: currentUserIdRef.current,
    });
  }, []);

  const cancelPendingViewLayoutWork = useCallback(() => {
    viewLayoutReqSeqRef.current += 1;
    viewLayoutQueueRef.current?.cancelAll();
    autoLayoutAbortRef.current?.abort();
    if (cameraCommitTimerRef.current) {
      clearTimeout(cameraCommitTimerRef.current);
      cameraCommitTimerRef.current = null;
    }
  }, []);

  const syncHydratedViewLayoutCache = useCallback(
    (
      viewId: string,
      resp: ViewLayoutResponse | null | undefined,
      expectedGen: number,
      expectedTid?: string | null
    ): boolean => {
      if (
        !resp ||
        viewLayoutQueueRef.current?.getGeneration() !== expectedGen ||
        workspaceStore.getState().view.activeViewId !== viewId ||
        (expectedTid && latestTidRef.current !== expectedTid)
      ) {
        return false;
      }
      const entries = Array.isArray(resp.entries) ? resp.entries : [];
      lastHydratedViewLayoutRef.current = {
        viewId,
        entries,
        camera: resp.camera ?? null,
        layout_algorithm: resp.layout_algorithm ?? 'manual',
      };
      return true;
    },
    []
  );

  const applyCachedViewLayoutToModel = useCallback(
    (
      viewId: string,
      entries: Array<{ component_uid: string; x: number; y: number; locked: boolean }>,
      algorithm: LayoutAlgorithm = 'manual',
      camera?: { x: number; y: number; zoom: number } | null
    ) => {
      if (workspaceStore.getState().view.activeViewId !== viewId) return;
      const uidToId = new Map<string, string>();
      for (const comp of latestModelRef.current.components) {
        if (comp.component_uid) {
          uidToId.set(comp.component_uid, comp.id);
        }
      }
      const posById: Record<string, { x: number; y: number }> = {};
      const pinnedIds: string[] = [];
      for (const entry of entries) {
        const compId = uidToId.get(entry.component_uid);
        if (!compId) continue;
        posById[compId] = { x: entry.x, y: entry.y };
        if (entry.locked) pinnedIds.push(compId);
      }
      workspaceStore.hydrateViewLayout(posById, pinnedIds, algorithm, camera ?? null);
      if (camera) {
        void flow.setViewport(camera);
      }
    },
    [flow]
  );

  const hydrateSavedViewLayout = useCallback(
    async (projectId: string, viewId: string) => {
      const seq = ++viewLayoutReqSeqRef.current;
      try {
        const resp = await api.getViewLayout(projectId, viewId);
        if (
          viewLayoutReqSeqRef.current !== seq ||
          latestPidRef.current !== projectId ||
          workspaceStore.getState().view.activeViewId !== viewId
        ) {
          return;
        }
        const entries = Array.isArray(resp?.entries) ? resp.entries : [];
        const algorithm = resp?.layout_algorithm ?? 'manual';
        const camera = resp?.camera ?? null;
        lastHydratedViewLayoutRef.current = { viewId, entries, camera, layout_algorithm: algorithm };
        applyCachedViewLayoutToModel(viewId, entries, algorithm, camera);
      } catch {
        // Fallback to base twin positions if view layout fetch fails
        if (
          viewLayoutReqSeqRef.current === seq &&
          latestPidRef.current === projectId &&
          workspaceStore.getState().view.activeViewId === viewId
        ) {
          lastHydratedViewLayoutRef.current = null;
          workspaceStore.hydrateViewLayout({}, [], 'manual');
        }
      }
    },
    [applyCachedViewLayoutToModel]
  );

  useEffect(() => {
    return () => {
      cancelPendingViewLayoutWork();
    };
  }, [cancelPendingViewLayoutWork]);

  const reloadAccessContext = useCallback(async (projectId: string) => {
    const seq = ++accessReqSeqRef.current;
    if (lastAccessPidRef.current !== projectId) {
      lastAccessPidRef.current = projectId;
      setCanWriteSharedViews(false);
      setIsProjectAdminViews(false);
    }
    try {
      const status = await api.getAccessStatus(projectId || undefined);
      if (accessReqSeqRef.current !== seq || latestPidRef.current !== projectId) return;
      setCurrentUserId(status?.actor?.id ?? null);
      const isSingleOrAdmin =
        status?.auth_mode === 'single_user' || Boolean(status?.actor?.is_admin);
      const perms = Array.isArray(status?.project_permissions) ? status.project_permissions : [];
      setCanWriteSharedViews(isSingleOrAdmin || perms.includes('view:write_shared'));
      setIsProjectAdminViews(isSingleOrAdmin || status?.project_role === 'admin');
    } catch {
      if (accessReqSeqRef.current === seq && latestPidRef.current === projectId) {
        setCurrentUserId(null);
        setCanWriteSharedViews(false);
        setIsProjectAdminViews(false);
      }
    }
  }, []);

  useEffect(() => {
    void reloadAccessContext(pid);
  }, [pid, reloadAccessContext]);

  const reloadSavedViews = useCallback(
    async (projectId: string, applyDefaultIfProjectSwitched = false, forceReset = false) => {
      const seq = ++savedViewsReqSeqRef.current;
      const projectSwitched = lastSavedViewsPidRef.current !== projectId;
      if (projectSwitched || forceReset) {
        cancelPendingViewLayoutWork();
        lastSavedViewsPidRef.current = projectId;
        lastHydratedViewLayoutRef.current = null;
        setSavedViews([]);
        setDefaultViewId(null);
        workspaceStore.setActiveViewId(null);
        workspaceStore.hydrateViewLayout({}, [], 'manual');
      }
      if (!projectId) return;
      try {
        const [viewsList, prefs] = await Promise.all([
          api.listViews(projectId),
          api.getViewPreferences(projectId).catch(() => null),
        ]);
        if (savedViewsReqSeqRef.current !== seq || latestPidRef.current !== projectId) return;
        if (!Array.isArray(viewsList) && import.meta.env.MODE !== 'test') {
          console.warn('[InfraTwin] Unexpected non-array payload from /views; treating as empty list.');
        }
        const safeViews = Array.isArray(viewsList) ? viewsList : [];
        setSavedViews(safeViews);
        const nextDefaultId = prefs?.default_view_id ?? null;
        setDefaultViewId(nextDefaultId);
        if (applyDefaultIfProjectSwitched && (projectSwitched || forceReset) && nextDefaultId) {
          const defaultView = safeViews.find((v) => v.id === nextDefaultId);
          if (defaultView) {
            applySavedViewToWorkspace(defaultView, {
              onGroupByHost: setGroupByHost,
              onHideHostEdges: setHideHostEdges,
              onSetCamera: (cam) => {
                void flow.setViewport(cam);
              },
            });
            void hydrateSavedViewLayout(projectId, defaultView.id);
          }
        }
      } catch {
        if (savedViewsReqSeqRef.current === seq && latestPidRef.current === projectId) {
          setSavedViews([]);
          setDefaultViewId(null);
        }
      }
    },
    [flow, hydrateSavedViewLayout, cancelPendingViewLayoutWork]
  );

  useEffect(() => {
    void reloadSavedViews(pid, true);
  }, [pid, reloadSavedViews]);

  const reloadCustomLayerMemberships = useCallback(async (projectId: string) => {
    const seq = ++membershipsReqSeqRef.current;
    if (lastMembershipsPidRef.current !== projectId) {
      lastMembershipsPidRef.current = projectId;
      workspaceStore.setCustomMembershipsByUid({});
    }
    if (!projectId) {
      return;
    }
    try {
      const layers = await api.listLayers(projectId);
      if (membershipsReqSeqRef.current !== seq || latestPidRef.current !== projectId) return;
      if (!Array.isArray(layers)) {
        if (import.meta.env.MODE !== 'test') {
          console.warn('[InfraTwin] Unexpected non-array payload from /layers; skipping custom memberships.');
        }
        workspaceStore.setCustomMembershipsByUid({});
        return;
      }
      if (!layers.length) {
        workspaceStore.setCustomMembershipsByUid({});
        return;
      }
      const membershipGroups = await Promise.all(
        layers.map(async (layer) => {
          try {
            const rows = await api.listLayerMemberships(projectId, layer.id);
            return { layer, rows };
          } catch {
            return { layer, rows: [] };
          }
        })
      );
      if (membershipsReqSeqRef.current !== seq || latestPidRef.current !== projectId) return;
      const byUid: Record<string, CustomLayerMembershipInput[]> = {};
      for (const { layer, rows } of membershipGroups) {
        for (const row of rows) {
          if (!byUid[row.component_uid]) byUid[row.component_uid] = [];
          byUid[row.component_uid].push({
            layer_id: layer.id,
            layer_key: layer.key,
            layer_name: layer.name,
            mode: row.mode,
            scope: layer.scope,
          });
        }
      }
      workspaceStore.setCustomMembershipsByUid(byUid);
    } catch {
      if (membershipsReqSeqRef.current === seq && latestPidRef.current === projectId) {
        workspaceStore.setCustomMembershipsByUid({});
      }
    }
  }, []);

  useEffect(() => {
    void reloadCustomLayerMemberships(pid);
  }, [pid, reloadCustomLayerMemberships]);

  useEffect(() => {
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      if (dirty) {
        e.preventDefault();
        e.returnValue = '';
      }
    };
    window.addEventListener('beforeunload', onBeforeUnload);
    return () => window.removeEventListener('beforeunload', onBeforeUnload);
  }, [dirty]);

  const domainSignature = useMemo(() => computeDomainSignature(model), [model]);
  const simCacheKey = useMemo(
    () => (tid ? buildSimulationCacheKey(tid, revision, domainSignature) : ''),
    [tid, revision, domainSignature]
  );
  const simCacheKeyRef = useRef(simCacheKey);
  simCacheKeyRef.current = simCacheKey;
  const latestModelRef = useRef<InfraModel>(model);
  latestModelRef.current = model;
  const latestTidRef = useRef(tid);
  latestTidRef.current = tid;
  const layoutBatcherRef = useRef<LayoutSaveBatcher | null>(null);
  if (!layoutBatcherRef.current) {
    layoutBatcherRef.current = new LayoutSaveBatcher({
      debounceMs: 400,
      saveFn: (targetTid, positions, opts) => api.saveTwinLayout(targetTid, positions, opts),
      onSaved: () => workspaceStore.markLayoutSaved(),
      onError: (_targetTid, err) => {
        const msg = err.message || 'Nie udalo sie zapisac pozycji ukladu.';
        workspaceStore.markLayoutSaveFailed(msg);
        setNotice(`Pozycje ukladu zapisane tylko lokalnie (${msg})`);
      },
    });
  }

  useEffect(() => {
    const onPageHideOrUnload = () => {
      if (layoutBatcherRef.current?.hasPending()) {
        void layoutBatcherRef.current.flush({ keepalive: true });
      }
    };
    window.addEventListener('beforeunload', onPageHideOrUnload);
    window.addEventListener('pagehide', onPageHideOrUnload);
    return () => {
      window.removeEventListener('beforeunload', onPageHideOrUnload);
      window.removeEventListener('pagehide', onPageHideOrUnload);
      layoutBatcherRef.current?.dispose();
    };
  }, []);

  useEffect(() => {
    return () => {
      if (layoutBatcherRef.current?.hasPending()) {
        void layoutBatcherRef.current.flush({ keepalive: true });
      }
    };
  }, [tid]);

  const layerLocks = useWorkspaceStore((s) => s.view.layerLocks);
  const soloLayerKeys = useWorkspaceStore((s) => s.view.soloLayerKeys);
  const soloOthersMode = useWorkspaceStore((s) => s.view.soloOthersMode);
  const multiLayerLockPolicy = useWorkspaceStore((s) => s.view.multiLayerLockPolicy);
  const customMembershipsByUid = useWorkspaceStore((s) => s.view.customMembershipsByUid);
  const builtinLayersRegistry = useWorkspaceStore((s) => s.view.builtinLayersRegistry);

  const getComponentEditLock = useCallback(
    (componentId: string): { locked: boolean; layers: string[]; reason: string } => {
      const comp = latestModelRef.current.components.find((c) => c.id === componentId);
      if (!comp) return { locked: false, layers: [], reason: '' };
      const compType = types.find((t) => t.key === comp.type_key && t.version === comp.type_version);
      const v = workspaceStore.getState().view;
      const warningNodeIds = new Set<string>();
      const liveReport = analysisResult?.domainSignature === domainSignature ? analysisResult.report : null;
      if (liveReport) {
        for (const issue of liveReport.compatibility_issues) {
          if (issue.component_id && (issue.severity === 'error' || issue.severity === 'warning')) {
            warningNodeIds.add(issue.component_id);
          }
        }
        for (const prov of liveReport.providers) {
          if ((prov.utilization_pct.cpu_cores ?? 0) > 100 || (prov.utilization_pct.memory_gb ?? 0) > 100) {
            warningNodeIds.add(prov.id);
          }
        }
      }
      const cveNodeIds = new Set<string>();
      if (modelVulnMatch) {
        for (const c of modelVulnMatch.components) {
          if (c.vulnerability_count > 0) cveNodeIds.add(c.component_id);
        }
      }
      const resolved = resolveComponentVisibility(comp, compType, {
        layerVisibility: v.layerVisibility,
        layerOpacity: v.layerOpacity,
        strictExcludeLayers: v.strictExcludeLayers,
        layerLocks: v.layerLocks,
        soloLayerKeys: v.soloLayerKeys,
        soloOthersMode: v.soloOthersMode,
        multiLayerPolicy: v.multiLayerPolicy,
        multiLayerLockPolicy: v.multiLayerLockPolicy,
        globalGhostOpacity: v.globalGhostOpacity,
        elementOpacity: v.elementOpacity,
        dimUnselected: v.dimUnselected,
        selectedComponentIds: new Set<string>(),
        overrideHiddenComponentIds: new Set(v.overrideHiddenComponentIds),
        tempRevealedComponentIds: new Set(v.tempRevealedComponentIds),
        tempRevealedLayerKeys: new Set(v.tempRevealedLayerKeys),
        masterFilter: v.masterFilter,
        warningNodeIds,
        cveNodeIds,
        registry: v.builtinLayersRegistry,
        customMembershipsByUid: v.customMembershipsByUid,
      });
      if (!resolved.locks.edit_locked && !resolved.solo_readonly) {
        return { locked: false, layers: [], reason: '' };
      }
      const lockedSet = new Set<string>();
      for (const ml of resolved.member_layers) {
        if (ml.layer_id && v.layerLocks[ml.layer_id]?.edit) {
          lockedSet.add(ml.layer_id);
        }
        if (v.layerLocks[ml.layer_key]?.edit) {
          lockedSet.add(ml.layer_key);
        }
      }
      const lockedLayers = Array.from(lockedSet);
      const reason = resolved.solo_readonly
        ? `Komponent "${comp.name}" jest tylko do odczytu w trybie Solo (Ghost Read-Only). Zmien tryb Solo lub wylacz Solo, aby go edytowac.`
        : `Edycja komponentu "${comp.name}" jest zablokowana w widoku (Lock Edit: ${lockedLayers.join(', ')}). Odblokuj warstwe w panelu Warstwy lub inspektorze.`;
      return { locked: true, layers: lockedLayers, reason };
    },
    [types, analysisResult, domainSignature, modelVulnMatch]
  );

  const selectedNodeEditLock = useMemo(() => {
    if (!selection) return { locked: false, layers: [] as string[], reason: '' };
    if (selection.kind === 'node') {
      return getComponentEditLock(selection.id);
    }
    const edge = latestModelRef.current.relationships.find((e) => e.id === selection.id);
    if (!edge) return { locked: false, layers: [] as string[], reason: '' };
    const srcLock = getComponentEditLock(edge.source);
    const dstLock = getComponentEditLock(edge.target);
    if (!srcLock.locked && !dstLock.locked) {
      return { locked: false, layers: [] as string[], reason: '' };
    }
    const layers = Array.from(new Set([...srcLock.layers, ...dstLock.layers]));
    return { locked: true, layers, reason: srcLock.locked ? srcLock.reason : dstLock.reason };
  }, [
    selection,
    domainSignature,
    getComponentEditLock,
    layerLocks,
    soloLayerKeys,
    soloOthersMode,
    multiLayerLockPolicy,
    customMembershipsByUid,
    builtinLayersRegistry,
  ]);

  useEffect(() => {
    workspaceStore.syncDomain(tid, revision, model, dirty);
  }, [tid, revision, model, dirty]);

  const mutateModel = useCallback((fn: (m: InfraModel) => InfraModel) => {
    setModel(fn);
    setDirty(true);
    setAnalysisResult(null);
    setAnalysisOpen(false);
    setActiveImpact(null);
    setGraphState('Niezapisany model');
  }, []);

  /**
   * VIEW-ARCH-04 / VIEW-PRESET-17 (INFRA-151, INFRA-177): Presentation-only live layout update during drag.
   * Updates only workspaceStore.view.layoutPositions (NEVER mutates React `model`, domain dirty flag,
   * analysis/impact results, or /vulnerabilities/match). Persistence happens on drag-stop in `commitNodePositions`.
   */
  const updatePresentationLayout = useCallback(
    (posMap: Map<string, { x: number; y: number }>) => {
      if (posMap.size === 0) return;
      const posRecord: Record<string, { x: number; y: number }> = {};
      posMap.forEach((pos, id) => {
        posRecord[id] = pos;
      });
      workspaceStore.updatePresentationLayout(posRecord);
    },
    []
  );

  /**
   * VIEW-PRESET-17 (INFRA-177): Persist final node positions on drag-stop (NOT on every mousemove).
   * Active saved views persist to PATCH /projects/{pid}/views/{vid}/layout keyed by durable component_uid;
   * base twin mode (no active view) persists via debounced LayoutSaveBatcher.
   */
  const commitNodePositions = useCallback(
    (posMap: Map<string, { x: number; y: number }>) => {
      if (posMap.size === 0) return;
      const posRecord: Record<string, { x: number; y: number }> = {};
      posMap.forEach((pos, id) => {
        posRecord[id] = pos;
      });
      workspaceStore.updatePresentationLayout(posRecord);

      const viewState = workspaceStore.getState().view;
      const activeViewId = viewState.activeViewId;
      const targetPid = latestPidRef.current;
      const persistTarget = resolveLayoutPersistenceTarget({
        activeViewId,
        projectId: targetPid,
        twinId: tid,
        canEditView: canEditActiveSavedView(activeViewId),
      });
      if (persistTarget === 'saved_view' && activeViewId && targetPid) {
        const pinnedSet = new Set(viewState.pinnedComponentIds);
        const byId = new Map(latestModelRef.current.components.map((c) => [c.id, c]));
        const entries: Array<{ component_uid: string; x: number; y: number; locked: boolean }> = [];
        for (const [id, pos] of Object.entries(posRecord)) {
          const comp = byId.get(id);
          if (!comp?.component_uid) continue;
          entries.push({
            component_uid: comp.component_uid,
            x: pos.x,
            y: pos.y,
            locked: pinnedSet.has(id),
          });
        }
        if (entries.length === 0) return;
        const startTid = latestTidRef.current;
        viewLayoutReqSeqRef.current += 1;
        void viewLayoutQueueRef.current?.enqueue({
          tracksDirty: true,
          shouldRun: () =>
            latestPidRef.current === targetPid &&
            latestTidRef.current === startTid &&
            workspaceStore.getState().view.activeViewId === activeViewId &&
            canEditActiveSavedView(activeViewId),
          run: () => api.patchViewLayout(targetPid, activeViewId, { entries }),
          onSuccess: (resp, ctx) => {
            if (
              syncHydratedViewLayoutCache(activeViewId, resp, ctx.generation, startTid) &&
              !ctx.hasPendingEntriesSaves
            ) {
              workspaceStore.markLayoutSaved();
            }
          },
          onError: (err) => {
            if (
              latestTidRef.current !== startTid ||
              workspaceStore.getState().view.activeViewId !== activeViewId
            ) {
              return;
            }
            const msg = err instanceof Error ? err.message : 'Nie udalo sie zapisac ukladu widoku.';
            workspaceStore.markLayoutSaveFailed(msg);
            setNotice(`Uklad widoku zapisany tylko lokalnie (${msg})`);
          },
        });
        return;
      }

      if (persistTarget === 'base_twin' && tid) {
        layoutBatcherRef.current?.enqueue(tid, posRecord);
      }
    },
    [tid, canEditActiveSavedView, syncHydratedViewLayoutCache]
  );

  const handleCameraCommit = useCallback(
    (camera: { x: number; y: number; zoom: number }) => {
      const activeViewId = workspaceStore.getState().view.activeViewId;
      const targetPid = latestPidRef.current;
      const startTid = latestTidRef.current;
      if (!activeViewId || !targetPid || !canEditActiveSavedView(activeViewId)) return;
      if (cameraCommitTimerRef.current) {
        clearTimeout(cameraCommitTimerRef.current);
      }
      cameraCommitTimerRef.current = setTimeout(() => {
        cameraCommitTimerRef.current = null;
        if (
          latestPidRef.current !== targetPid ||
          latestTidRef.current !== startTid ||
          workspaceStore.getState().view.activeViewId !== activeViewId ||
          !canEditActiveSavedView(activeViewId)
        ) {
          return;
        }
        viewLayoutReqSeqRef.current += 1;
        void viewLayoutQueueRef.current?.enqueue({
          tracksDirty: false,
          shouldRun: () =>
            latestPidRef.current === targetPid &&
            latestTidRef.current === startTid &&
            workspaceStore.getState().view.activeViewId === activeViewId &&
            canEditActiveSavedView(activeViewId),
          run: () => api.patchViewLayout(targetPid, activeViewId, { camera }),
          onSuccess: (resp, ctx) => {
            syncHydratedViewLayoutCache(activeViewId, resp, ctx.generation, startTid);
          },
          onError: () => {
            // Non-blocking camera persistence
          },
        });
      }, 450);
    },
    [canEditActiveSavedView, syncHydratedViewLayoutCache]
  );

  const handleTogglePinNode = useCallback(
    (nodeId: string) => {
      const nextPinned = workspaceStore.togglePinComponent(nodeId);
      setNotice(
        nextPinned
          ? 'Zablokowano pozycje komponentu w biezacym widoku.'
          : 'Odblokowano pozycje komponentu w biezacym widoku.'
      );
      const viewState = workspaceStore.getState().view;
      const activeViewId = viewState.activeViewId;
      const targetPid = latestPidRef.current;
      const startTid = latestTidRef.current;
      if (!activeViewId || !targetPid || !canEditActiveSavedView(activeViewId)) return;
      const comp = latestModelRef.current.components.find((c) => c.id === nodeId);
      if (!comp?.component_uid) return;
      const pos = viewState.layoutPositions[nodeId] ?? comp.layout;
      viewLayoutReqSeqRef.current += 1;
      void viewLayoutQueueRef.current?.enqueue({
        tracksDirty: true,
        shouldRun: () =>
          latestPidRef.current === targetPid &&
          latestTidRef.current === startTid &&
          workspaceStore.getState().view.activeViewId === activeViewId &&
          canEditActiveSavedView(activeViewId),
        run: () =>
          api.patchViewLayout(targetPid, activeViewId, {
            entries: [
              {
                component_uid: comp.component_uid!,
                x: pos.x,
                y: pos.y,
                locked: nextPinned,
              },
            ],
          }),
        onSuccess: (resp, ctx) => {
          if (
            syncHydratedViewLayoutCache(activeViewId, resp, ctx.generation, startTid) &&
            !ctx.hasPendingEntriesSaves
          ) {
            workspaceStore.markLayoutSaved();
          }
        },
        onError: (err) => {
          if (
            latestTidRef.current !== startTid ||
            workspaceStore.getState().view.activeViewId !== activeViewId
          ) {
            return;
          }
          const msg = err instanceof Error ? err.message : 'Nie udalo sie zapisac blokady pozycji.';
          workspaceStore.markLayoutSaveFailed(msg);
        },
      });
    },
    [canEditActiveSavedView, syncHydratedViewLayoutCache]
  );

  const handleApplyAutoLayout = useCallback(
    async (algorithm: Exclude<LayoutAlgorithm, 'manual'>) => {
      const currentModel = latestModelRef.current;
      if (currentModel.components.length === 0) return;
      autoLayoutAbortRef.current?.abort();
      const ctrl = new AbortController();
      autoLayoutAbortRef.current = ctrl;
      const startTid = latestTidRef.current;
      const startPid = latestPidRef.current;
      const startViewId = workspaceStore.getState().view.activeViewId;
      setAutoLayoutRunning(true);
      try {
        const viewState = workspaceStore.getState().view;
        const pinnedIds = new Set<string>(viewState.pinnedComponentIds);
        const typeByKey = new Map(types.map((t) => [`${t.key}@${t.version}`, t]));
        for (const comp of currentModel.components) {
          const vis = resolveComponentVisibility(
            comp,
            typeByKey.get(`${comp.type_key}@${comp.type_version}`),
            {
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
              selectedComponentIds: new Set<string>(),
              overrideHiddenComponentIds: new Set(viewState.overrideHiddenComponentIds),
              tempRevealedComponentIds: new Set(viewState.tempRevealedComponentIds),
              tempRevealedLayerKeys: new Set(viewState.tempRevealedLayerKeys),
              masterFilter: viewState.masterFilter,
              warningNodeIds: new Set<string>(),
              cveNodeIds: new Set<string>(),
              registry: viewState.builtinLayersRegistry,
              customMembershipsByUid: viewState.customMembershipsByUid,
            }
          );
          if (vis.locks.layout_locked) {
            pinnedIds.add(comp.id);
          }
        }
        const currentPositions: Record<string, { x: number; y: number }> = {};
        for (const comp of currentModel.components) {
          currentPositions[comp.id] = viewState.layoutPositions[comp.id] ?? comp.layout;
        }
        const nextPositions = await computeViewAutoLayoutAsync(
          currentModel,
          types,
          algorithm,
          pinnedIds,
          currentPositions,
          ctrl.signal
        );
        const currentActiveViewId = workspaceStore.getState().view.activeViewId;
        if (ctrl.signal.aborted || latestTidRef.current !== startTid || currentActiveViewId !== startViewId) {
          return;
        }

        workspaceStore.applyAutoLayoutPositions(nextPositions, algorithm);
        setNotice(`Zastosowano automatyczny uklad (${algorithm}). Model infrastruktury pozostal nienaruszony.`);

        const persistTarget = resolveLayoutPersistenceTarget({
          activeViewId: currentActiveViewId,
          startViewId,
          projectId: startPid,
          twinId: startTid,
          canEditView: canEditActiveSavedView(currentActiveViewId),
        });
        if (persistTarget === 'saved_view' && currentActiveViewId && startPid) {
          const pinnedSet = new Set(workspaceStore.getState().view.pinnedComponentIds);
          const entries = currentModel.components
            .filter((c) => Boolean(c.component_uid) && Boolean(nextPositions[c.id]))
            .map((c) => ({
              component_uid: c.component_uid!,
              x: nextPositions[c.id].x,
              y: nextPositions[c.id].y,
              locked: pinnedSet.has(c.id),
            }));
          viewLayoutReqSeqRef.current += 1;
          void viewLayoutQueueRef.current?.enqueue({
            tracksDirty: true,
            shouldRun: () =>
              latestPidRef.current === startPid &&
              latestTidRef.current === startTid &&
              workspaceStore.getState().view.activeViewId === currentActiveViewId &&
              canEditActiveSavedView(currentActiveViewId),
            run: () =>
              api.patchViewLayout(startPid, currentActiveViewId, {
                entries,
                layout_algorithm: algorithm,
              }),
            onSuccess: (resp, ctx) => {
              if (
                syncHydratedViewLayoutCache(currentActiveViewId, resp, ctx.generation, startTid) &&
                !ctx.hasPendingEntriesSaves
              ) {
                workspaceStore.markLayoutSaved();
              }
            },
            onError: (err) => {
              if (
                latestTidRef.current !== startTid ||
                workspaceStore.getState().view.activeViewId !== currentActiveViewId
              ) {
                return;
              }
              const msg = err instanceof Error ? err.message : 'Nie udalo sie zapisac ukladu widoku.';
              workspaceStore.markLayoutSaveFailed(msg);
            },
          });
        } else if (persistTarget === 'base_twin' && startTid) {
          layoutBatcherRef.current?.enqueue(startTid, nextPositions);
        }
        setTimeout(() => void flow.fitView({ padding: 0.18 }), 100);
      } catch (err) {
        if (err instanceof DOMException && err.name === 'AbortError') {
          setNotice('Anulowano przeliczanie automatycznego ukladu.');
          return;
        }
        fail(err);
      } finally {
        if (autoLayoutAbortRef.current === ctrl) {
          autoLayoutAbortRef.current = null;
          setAutoLayoutRunning(false);
        }
      }
    },
    [types, canEditActiveSavedView, syncHydratedViewLayoutCache, flow]
  );

  const handleCancelAutoLayout = useCallback(() => {
    autoLayoutAbortRef.current?.abort();
    autoLayoutAbortRef.current = null;
    setAutoLayoutRunning(false);
  }, []);

  const handleResetViewLayout = useCallback(async () => {
    const activeViewId = workspaceStore.getState().view.activeViewId;
    const targetPid = latestPidRef.current;
    const startTid = latestTidRef.current;
    cancelPendingViewLayoutWork();
    const resetGen = viewLayoutQueueRef.current?.getGeneration() ?? 0;
    if (activeViewId && targetPid && canEditActiveSavedView(activeViewId)) {
      await run(async () => {
        let resetErr: unknown = null;
        let ranReset = false;
        await viewLayoutQueueRef.current?.enqueue({
          tracksDirty: false,
          shouldRun: () =>
            latestPidRef.current === targetPid &&
            workspaceStore.getState().view.activeViewId === activeViewId,
          run: async () => {
            await api.resetViewLayout(targetPid, activeViewId);
            ranReset = true;
          },
          onError: (err) => {
            resetErr = err;
          },
        });
        if (resetErr !== null) {
          throw resetErr;
        }
        if (
          !ranReset ||
          viewLayoutQueueRef.current?.getGeneration() !== resetGen ||
          workspaceStore.getState().view.activeViewId !== activeViewId
        ) {
          return;
        }
        lastHydratedViewLayoutRef.current = null;
        if (!startTid || latestTidRef.current === startTid) {
          workspaceStore.hydrateViewLayout({}, [], 'manual');
          setNotice('Zresetowano uklad widoku do pozycji bazowych modelu.');
          setTimeout(() => void flow.fitView({ padding: 0.18 }), 100);
        }
      });
      return;
    }
    lastHydratedViewLayoutRef.current = null;
    workspaceStore.hydrateViewLayout({}, [], 'manual');
    setNotice('Zresetowano lokalne nadpisania pozycji do ukladu bazowego modelu.');
    setTimeout(() => void flow.fitView({ padding: 0.18 }), 100);
  }, [canEditActiveSavedView, cancelPendingViewLayoutWork, flow, run]);

  const syncRestoredViewLayout = useCallback(
    (res: {
      cameraChanged: boolean;
      camera: { x: number; y: number; zoom: number };
      layoutPositions: Record<string, { x: number; y: number }>;
      pinnedComponentIds: string[];
      layoutAlgorithm: LayoutAlgorithm;
    }) => {
      if (res.cameraChanged) {
        void flow.setViewport(res.camera);
      }
      const activeViewId = workspaceStore.getState().view.activeViewId;
      const targetPid = latestPidRef.current;
      const startTid = latestTidRef.current;
      const persistTarget = resolveLayoutPersistenceTarget({
        activeViewId,
        projectId: targetPid,
        twinId: tid,
        canEditView: canEditActiveSavedView(activeViewId),
      });
      if (persistTarget === 'saved_view' && activeViewId && targetPid) {
        const pinnedSet = new Set(res.pinnedComponentIds);
        const entries = latestModelRef.current.components
          .filter((c) => Boolean(c.component_uid))
          .map((c) => {
            const pos = res.layoutPositions[c.id] ?? c.layout;
            return {
              component_uid: c.component_uid!,
              x: pos.x,
              y: pos.y,
              locked: pinnedSet.has(c.id),
            };
          });
        viewLayoutReqSeqRef.current += 1;
        void viewLayoutQueueRef.current?.enqueue({
          tracksDirty: true,
          shouldRun: () =>
            latestPidRef.current === targetPid &&
            latestTidRef.current === startTid &&
            workspaceStore.getState().view.activeViewId === activeViewId &&
            canEditActiveSavedView(activeViewId),
          run: () =>
            api.patchViewLayout(targetPid, activeViewId, {
              entries,
              camera: res.camera,
              layout_algorithm: res.layoutAlgorithm,
            }),
          onSuccess: (resp, ctx) => {
            if (
              syncHydratedViewLayoutCache(activeViewId, resp, ctx.generation, startTid) &&
              !ctx.hasPendingEntriesSaves
            ) {
              workspaceStore.markLayoutSaved();
            }
          },
          onError: () => {
            // Non-blocking undo/redo persistence
          },
        });
      } else if (persistTarget === 'base_twin' && tid && Object.keys(res.layoutPositions).length > 0) {
        layoutBatcherRef.current?.enqueue(tid, res.layoutPositions);
      }
    },
    [tid, canEditActiveSavedView, syncHydratedViewLayoutCache, flow]
  );

  const handleUndoView = useCallback(() => {
    const res = workspaceStore.undoViewAction();
    if (!res) return;
    syncRestoredViewLayout(res);
  }, [syncRestoredViewLayout]);

  const handleRedoView = useCallback(() => {
    const res = workspaceStore.redoViewAction();
    if (!res) return;
    syncRestoredViewLayout(res);
  }, [syncRestoredViewLayout]);

  const refreshModelVulnMatch = useCallback(async () => {
    const current = latestModelRef.current;
    const cacheKeyAtStart = simCacheKeyRef.current;
    if (!tid || current.components.length === 0) {
      setModelVulnMatch(null);
      return;
    }
    try {
      const matched = await api.matchModelVulnerabilities(current);
      if (cacheKeyAtStart !== simCacheKeyRef.current) return;
      setModelVulnMatch(matched);
      if (cacheKeyAtStart) {
        workspaceStore.putSimulationCache(cacheKeyAtStart, { vulnMatch: matched });
      }
    } catch {
      // ignore transient validation errors while user edits fields
    }
  }, [tid]);

  useEffect(() => {
    if (!tid || latestModelRef.current.components.length === 0) {
      setModelVulnMatch(null);
      return;
    }
    const timer = setTimeout(() => {
      void refreshModelVulnMatch();
    }, 350);
    return () => clearTimeout(timer);
  }, [tid, domainSignature, refreshModelVulnMatch]);

  const focusComponentInEditor = useCallback(
    (componentId: string, fieldKey?: string, profile?: string) => {
      setActiveTab('editor');
      setSelection({ kind: 'node', id: componentId });
      if (fieldKey || profile) {
        setFocusFieldRequest({ componentId, fieldKey, profile, nonce: Date.now() });
      }
    },
    []
  );

  const inspectModelResource = useCallback(
    (componentId: string, fieldKey?: string, profile?: string) => {
      const nodesById = new Map(model.components.map((node) => [node.id, node]));
      const typeMap = new Map(types.map((type) => [`${type.key}@${type.version}`, type]));
      const ownerId = getBlueprintOwnerId(componentId, nodesById, typeMap);
      if (ownerId) {
        setBlueprintModal({ componentId: ownerId, tab: 'logical', focusChildId: componentId, focusChildField: fieldKey });
      } else {
        focusComponentInEditor(componentId, fieldKey, profile);
      }
    },
    [model.components, types, focusComponentInEditor]
  );

  const loadSnapshotIntoEditor = useCallback(
    (twinId: string, snapshotId: string) => {
      void run(async () => {
        const snapModel = await api.getSnapshot(twinId, snapshotId);
        mutateModel(() => snapModel);
        setSelection(null);
        setActiveTab('editor');
        setNotice('Wczytano snapshot z Event Explorer. Kliknij „Zapisz”, aby przywrócić go jako nową rewizję.');
      });
    },
    [mutateModel, run]
  );

  const clearTwinState = useCallback(
    (options?: { flushLayout?: boolean }) => {
      const shouldFlush = options?.flushLayout !== false;
      if (shouldFlush && layoutBatcherRef.current?.hasPending()) {
        void layoutBatcherRef.current.flush({ keepalive: true });
      } else {
        layoutBatcherRef.current?.dispose();
      }
      autoLayoutAbortRef.current?.abort();
      if (cameraCommitTimerRef.current) {
        clearTimeout(cameraCommitTimerRef.current);
        cameraCommitTimerRef.current = null;
      }
      workspaceStore.hydrateViewLayout({}, [], 'manual');
      setTid('');
      setPreviousLayout(null);
      setModel(emptyModel());
      setRevision(0);
      setDirty(false);
      setSelection(null);
      setSnapshots([]);
      setAnalysisResult(null);
      setAnalysisOpen(false);
      setGraphExplorerOpen(false);
      setActiveImpact(null);
      setModelVulnMatch(null);
      setGraphState('');
    },
    []
  );

  const guardUnsaved = (action: () => void) => {
    if (!dirty) {
      action();
      return;
    }
    setDialog({
      mode: 'confirm',
      title: 'Niezapisane zmiany',
      message: 'Masz niezapisane zmiany w bieżącym modelu. Czy na pewno chcesz je odrzucić?',
      confirmLabel: 'Odrzuć zmiany',
      danger: true,
      onConfirm: action,
    });
  };

  const loadTwin = useCallback(
    async (id: string) => {
      clearTwinState();
      if (!id) return;
      const [loaded, snaps] = await Promise.all([api.getModel(id), api.listSnapshots(id)]);
      latestModelRef.current = loaded.model;
      setTid(id);
      setModel(loaded.model);
      setRevision(loaded.revision);
      setSnapshots(snaps);
      setGraphState(describeGraphStatus(loaded.graph_revision, loaded.revision));
      const activeViewId = workspaceStore.getState().view.activeViewId;
      if (activeViewId && lastHydratedViewLayoutRef.current?.viewId === activeViewId) {
        const cached = lastHydratedViewLayoutRef.current;
        applyCachedViewLayoutToModel(
          activeViewId,
          cached.entries,
          cached.layout_algorithm ?? 'manual',
          cached.camera ?? null
        );
      }
      setTimeout(() => {
        if (!workspaceStore.getState().view.hasSavedCamera) {
          void flow.fitView({ padding: 0.18 });
        }
      }, 120);
    },
    [clearTwinState, flow, applyCachedViewLayoutToModel]
  );

  const saveCurrentModel = useCallback(async () => {
    if (!tid || !dirty) return;
    await run(async () => {
      const viewState = workspaceStore.getState().view;
      let modelToSave = model;
      if (!viewState.activeViewId && Object.keys(viewState.layoutPositions).length > 0) {
        modelToSave = {
          ...model,
          components: model.components.map((c) => {
            const overridePos = viewState.layoutPositions[c.id];
            return overridePos ? { ...c, layout: overridePos } : c;
          }),
        };
      }
      const updated = await api.saveModel(tid, modelToSave, revision);
      if (modelToSave !== model) {
        setModel(modelToSave);
      }
      setRevision(updated.revision);
      setDirty(false);
      setGraphState(describeGraphStatus(updated.graph_revision, updated.revision));
      setNotice(`Zapisano model (rewizja ${updated.revision})`);
      setTimeout(async () => {
        try {
          const g = await api.getProjectedGraph(tid);
          const active = activeGraphContext.current;
          if (active.tid === tid && active.revision === updated.revision) {
            setGraphState(describeGraphStatus(g.revision, updated.revision));
          }
        } catch {
          // worker might still be processing; user can click refresh anytime
        }
      }, 2200);
    });
  }, [tid, dirty, model, revision, run]);

  const deleteSelected = useCallback(() => {
    if (!selection) return;
    const descendants = selection.kind === 'node' ? getDescendants(selection.id, model.components) : [];
    if (selection.kind === 'node') {
      const candidateIds = [selection.id, ...descendants.map((node) => node.id)];
      for (const cid of candidateIds) {
        const lock = getComponentEditLock(cid);
        if (lock.locked) {
          setError(lock.reason);
          return;
        }
      }
    } else if (selection.kind === 'edge') {
      const edge = model.relationships.find((e) => e.id === selection.id);
      if (edge) {
        const srcLock = getComponentEditLock(edge.source);
        if (srcLock.locked) {
          setError(srcLock.reason);
          return;
        }
        const dstLock = getComponentEditLock(edge.target);
        if (dstLock.locked) {
          setError(dstLock.reason);
          return;
        }
      }
    }
    const remove = () => {
      mutateModel((m) => {
        if (selection.kind === 'edge') {
          return { ...m, relationships: m.relationships.filter((edge) => edge.id !== selection.id) };
        }
        const removeIds = new Set([selection.id, ...getDescendants(selection.id, m.components).map((node) => node.id)]);
        return {
          ...m,
          components: m.components.filter((node) => !removeIds.has(node.id)),
          relationships: m.relationships.filter((edge) => !removeIds.has(edge.source) && !removeIds.has(edge.target)),
        };
      });
      setSelection(null);
    };
    if (descendants.length) {
      const name = model.components.find((node) => node.id === selection.id)?.name ?? selection.id;
      setDialog({
        mode: 'confirm',
        title: `Usunąć „${name}” wraz z zasobami?`,
        message: `Z modelu zniknie ten komponent, ${descendants.length} powiązanych zasobów podrzędnych oraz ich relacje.`,
        confirmLabel: 'Usuń zasoby',
        danger: true,
        onConfirm: remove,
      });
    } else {
      remove();
    }
  }, [selection, model.components, model.relationships, mutateModel, getComponentEditLock]);

  // Keyboard shortcuts: Ctrl+S to save, Delete/Backspace to remove selected element
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') {
        e.preventDefault();
        void saveCurrentModel();
        return;
      }
      if (e.key === 'Delete' && selection && activeTab === 'editor' && !dialog && !blueprintModal) {
        const tag = (e.target as HTMLElement | null)?.tagName;
        if (tag && ['INPUT', 'TEXTAREA', 'SELECT'].includes(tag)) return;
        deleteSelected();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [saveCurrentModel, selection, deleteSelected, activeTab, dialog, blueprintModal]);

  const handleSelectProject = (
    id: string,
    nextPendingTarget:
      | { kind: 'component'; projectId: string; componentId: string }
      | { kind: 'snapshot'; projectId: string; snapshotId: string }
      | null = null,
    options?: { openEditor?: boolean }
  ) => {
    guardUnsaved(() => {
      if (options?.openEditor) {
        setActiveTab('editor');
      }
      void run(async () => {
        setPendingEventTarget(nextPendingTarget);
        setTwinsLoadedPid('');
        clearTwinState();
        setPid(id);
        setTwins([]);
        if (id) {
          const loadedTwins = await api.listProjectTwins(id);
          setTwins(loadedTwins);
          if (loadedTwins.length === 1) {
            await loadTwin(loadedTwins[0].id);
          }
          setTwinsLoadedPid(id);
        }
      });
    });
  };

  useEffect(() => {
    if (!pendingEventTarget || busy) return;
    if (pid !== pendingEventTarget.projectId || twinsLoadedPid !== pendingEventTarget.projectId) return;

    if (pendingEventTarget.kind === 'component') {
      if (!tid) {
        if (twins.length === 0) {
          setPendingEventTarget(null);
          setActiveTab('editor');
          setNotice(
            `Przelaczono projekt, ale nie posiada on zaladowanego modelu dla komponentu ${pendingEventTarget.componentId}.`
          );
        } else if (!pendingEventTarget.notifiedVariantChoice) {
          setPendingEventTarget({ ...pendingEventTarget, notifiedVariantChoice: true });
          setActiveTab('editor');
          setNotice(
            `Przelaczono projekt. Wybierz wariant modelu, aby zlokalizowac komponent ${pendingEventTarget.componentId}.`
          );
        }
        return;
      }
      const targetCompId = pendingEventTarget.componentId;
      setPendingEventTarget(null);
      setActiveTab('editor');
      if (model.components.some((c) => c.id === targetCompId)) {
        inspectModelResource(targetCompId);
      } else {
        setNotice(`Komponent ${targetCompId} nie istnieje w wybranym wariancie modelu.`);
      }
      return;
    }

    if (!tid) {
      if (twins.length === 0) {
        setPendingEventTarget(null);
        setActiveTab('editor');
        setNotice(
          `Przelaczono projekt, ale nie posiada on wariantu modelu dla snapshotu ${pendingEventTarget.snapshotId.slice(0, 8)}.`
        );
      } else if (!pendingEventTarget.notifiedVariantChoice) {
        setPendingEventTarget({ ...pendingEventTarget, notifiedVariantChoice: true });
        setActiveTab('editor');
        setNotice(
          `Przelaczono projekt. Wybierz wariant modelu, aby wczytac snapshot ${pendingEventTarget.snapshotId.slice(0, 8)}.`
        );
      }
      return;
    }
    const targetSnapId = pendingEventTarget.snapshotId;
    setPendingEventTarget(null);
    if (snapshots.some((s) => s.id === targetSnapId)) {
      loadSnapshotIntoEditor(tid, targetSnapId);
    } else {
      setActiveTab('editor');
      setNotice(`Snapshot ${targetSnapId.slice(0, 8)} nie nalezy do wybranego wariantu modelu.`);
    }
  }, [
    pendingEventTarget,
    busy,
    pid,
    twinsLoadedPid,
    tid,
    twins.length,
    model.components,
    snapshots,
    inspectModelResource,
    loadSnapshotIntoEditor,
  ]);

  const handleSelectTwin = (id: string) => {
    guardUnsaved(() => {
      void run(() => loadTwin(id));
    });
  };

  const handleCreateEntity = (kind: 'project' | 'twin') => {
    guardUnsaved(() => {
      const labels = {
        project: 'Nowy projekt',
        twin: 'Nowy wariant modelu (np. Baseline, Scenariusz HA)',
      };
      setDialog({
        mode: 'input',
        title: labels[kind],
        confirmLabel: 'Utwórz',
        onConfirm: (name) => {
          if (!name) return;
          void run(async () => {
            if (kind === 'project') {
              const created = await api.createProject(name);
              setProjects(await api.listProjects());
              clearTwinState();
              setPid(created.id);
              setTwins([]);
            } else {
              const created = await api.createProjectTwin(pid, name);
              setTwins(await api.listProjectTwins(pid));
              await loadTwin(created.id);
            }
          });
        },
      });
    });
  };

  const handleRenameEntity = (kind: 'projects' | 'twins', id: string) => {
    const current = (kind === 'projects' ? projects : twins).find((x) => x.id === id);
    setDialog({
      mode: 'input',
      title: 'Zmiana nazwy',
      initialValue: current?.name ?? '',
      confirmLabel: 'Zmień nazwę',
      onConfirm: (name) => {
        if (!name) return;
        void run(async () => {
          if (kind === 'projects') {
            await api.updateProject(id, name, current?.description ?? '');
            setProjects(await api.listProjects());
          } else {
            await api.renameTwin(id, name);
            setTwins(await api.listProjectTwins(pid));
          }
        });
      },
    });
  };

  const handleDeleteEntity = (kind: 'projects' | 'twins', id: string) => {
    setDialog({
      mode: 'confirm',
      title: 'Potwierdź usunięcie',
      message: 'Czy na pewno usunąć wybrany obiekt wraz z całą jego zawartością? Operacji nie można cofnąć.',
      confirmLabel: 'Usuń trwale',
      danger: true,
      onConfirm: () => {
        void run(async () => {
          if (kind === 'projects') {
            await api.deleteProject(id);
            clearTwinState({ flushLayout: false });
            setProjects(await api.listProjects());
            setPid('');
            setTwins([]);
          } else {
            await api.deleteTwin(id);
            clearTwinState({ flushLayout: false });
            setTwins(await api.listProjectTwins(pid));
          }
        });
      },
    });
  };

  const handleQuickStartTemplate = (templateKey: string, templateName: string) => {
    void run(async () => {
      const suffix = new Date().toLocaleTimeString('pl-PL', { hour12: false }).replace(/:/g, '');
      const baseName = templateName.slice(0, 80);
      const projName = projects.some((p) => p.name === baseName)
        ? `${baseName.slice(0, 68)} ${suffix}`
        : baseName;
      const tpl = await api.getTemplate(templateKey);
      const p = await api.createProject(projName, tpl.description);
      const t = await api.createProjectTwin(p.id, 'Baseline');
      await api.saveModel(t.id, tpl.model, 0);

      setProjects(await api.listProjects());
      setPid(p.id);
      setTwins(await api.listProjectTwins(p.id));
      await loadTwin(t.id);
      setNotice(`Utworzono i zapisano projekt z szablonu „${tpl.name}”!`);
    });
  };

  const handleQuickStartEmptyVariant = (preset: 'baseline' | 'scenario' | 'new_project') => {
    void run(async () => {
      let targetPid = preset === 'new_project' ? '' : pid;
      let projLabel = targetPid ? projects.find((p) => p.id === targetPid)?.name ?? '' : '';

      if (!targetPid) {
        const suffix = new Date().toLocaleTimeString('pl-PL', { hour12: false }).replace(/:/g, '');
        const baseName = 'Nowy projekt';
        const projName = projects.some((p) => p.name === baseName)
          ? `${baseName} ${suffix}`
          : baseName;
        const p = await api.createProject(projName, 'Projekt infrastrukturalny');
        targetPid = p.id;
        projLabel = p.name;
      }

      const existingTwins = await api.listProjectTwins(targetPid);
      const baseVariantName = preset === 'scenario' ? 'Scenariusz-1' : 'Baseline';
      let twinName = baseVariantName;
      let idx = 2;
      while (existingTwins.some((t) => t.name.toLowerCase() === twinName.toLowerCase())) {
        twinName = preset === 'scenario' ? `Scenariusz-${idx++}` : `Baseline-${idx++}`;
      }
      const t = await api.createProjectTwin(targetPid, twinName);

      setProjects(await api.listProjects());
      setPid(targetPid);
      setTwins(await api.listProjectTwins(targetPid));
      await loadTwin(t.id);
      setNotice(`Utworzono pusty wariant „${t.name}” w projekcie „${projLabel}”.`);
    });
  };

  const handleAddModule = (mod: InfraModuleDef) => {
    if (!tid || busy) return;
    const { nextModel, addedNodes, addedEdges } = stampModuleIntoModel(model, mod, types);
    mutateModel(() => nextModel);
    setNotice(`Dodano moduł „${mod.name}” (+${addedNodes} komponentów, +${addedEdges} relacji)`);
    setTimeout(() => flow.fitView({ padding: 0.18 }), 120);
  };

  const handleSaveCurrentAsModule = () => {
    if (!tid || model.components.length === 0) return;
    setDialog({
      mode: 'input',
      title: 'Zapisz bieżący graf jako wielokrotny moduł',
      placeholder: 'np. Mój zestaw API + Baza',
      confirmLabel: 'Zapisz moduł',
      onConfirm: (name) => {
        if (!name || !name.trim()) return;
        const created = modelToCustomModule(name, model);
        const next = [...customModules, created];
        setCustomModules(next);
        saveCustomModules(next);
        setNotice(`Zapisano własny moduł „${created.name}” w sekcji Gotowe moduły.`);
      },
    });
  };

  const handleDeleteCustomModule = (moduleId: string) => {
    const next = customModules.filter((m) => m.id !== moduleId);
    setCustomModules(next);
    saveCustomModules(next);
  };

  const addComponent = (t: ComponentTypeDef, pos?: { x: number; y: number }) => {
    if (!tid || busy) return;
    const id = generateUuid();
    let idx = 1;
    while (model.components.some((n) => n.name === `${t.key}-${idx}`)) idx++;
    const defaults = Object.fromEntries(
      Object.entries(t.schema.properties)
        .filter(([, f]) => f.default !== undefined)
        .map(([k, f]) => [k, f.default as PropValue])
    );
    // Pre-fill recommended version and its resource requirements when available in catalog
    const defaultVer =
      t.versions?.find((v) => v.lifecycle === 'latest') ?? t.versions?.[t.versions.length - 1];
    if (defaultVer) {
      const allowed = new Set(Object.keys(t.schema.properties));
      defaults.version = defaultVer.version;
      if (allowed.has('patch_level')) defaults.patch_level = defaultVer.patch_level;
      if (defaultVer.eol_date && allowed.has('eol_date')) defaults.eol_date = defaultVer.eol_date;
      for (const [k, v] of Object.entries(defaultVer.requirements)) {
        if (allowed.has(k)) defaults[k] = v;
      }
    }
    mutateModel((m) => ({
      ...m,
      components: [
        ...m.components,
        {
          id,
          name: `${t.key}-${idx}`,
          type_key: t.key,
          type_version: t.version,
          properties: defaults,
          layout: pos ?? {
            x: 80 + (m.components.length % 4) * 240,
            y: 60 + Math.floor(m.components.length / 4) * 150,
          },
        },
      ],
    }));
    setSelection({ kind: 'node', id });
  };

  const handleConnect = (c: Connection, overrideRelKind?: string) => {
    const activeRel = overrideRelKind ?? relKind;
    if (overrideRelKind && overrideRelKind !== relKind) {
      setRelKind(overrideRelKind);
    }
    if (busy || !tid || !c.source || !c.target || c.source === c.target) return;
    const srcLock = getComponentEditLock(c.source);
    if (srcLock.locked) {
      setError(srcLock.reason);
      return;
    }
    const dstLock = getComponentEditLock(c.target);
    if (dstLock.locked) {
      setError(dstLock.reason);
      return;
    }
    if (
      model.relationships.some(
        (e) => e.source === c.source && e.target === c.target && e.type_key === activeRel
      )
    ) {
      return;
    }
    const id = generateUuid();
    const edgeProps: Record<string, string> = {};
    if (c.sourceHandle) edgeProps.source_handle = c.sourceHandle;
    if (c.targetHandle) edgeProps.target_handle = c.targetHandle;
    mutateModel((m) => ({
      ...m,
      relationships: [
        ...m.relationships,
        { id, source: c.source!, target: c.target!, type_key: activeRel, properties: edgeProps },
      ],
    }));
    setSelection({ kind: 'edge', id });
  };

  const handleQuickAddPort = (nodeId: string, portType: 'source' | 'target') => {
    const lock = getComponentEditLock(nodeId);
    if (lock.locked) {
      setError(lock.reason);
      return;
    }
    const comp = model.components.find((c) => c.id === nodeId);
    if (!comp) return;
    const existing = Array.isArray(comp.properties.custom_ports)
      ? (comp.properties.custom_ports as { id: string; type: 'source' | 'target'; position: 'top' | 'bottom' | 'left' | 'right'; label: string; color?: string }[])
      : [];
    const idx = existing.length + 1;
    const newPort = {
      id: `custom-${portType}-${Date.now().toString(36)}-${idx}`,
      type: portType,
      position: (portType === 'target' ? 'top' : 'bottom') as 'top' | 'bottom',
      label: portType === 'target' ? `Port WE #${idx}` : `Port WY #${idx}`,
      color: portType === 'target' ? '#38bdf8' : '#34d399',
    };
    mutateModel((m) => ({
      ...m,
      components: m.components.map((c) =>
        c.id === nodeId
          ? {
              ...c,
              properties: {
                ...c.properties,
                custom_ports: [...existing, newPort],
              },
            }
          : c
      ),
    }));
    setSelection({ kind: 'node', id: nodeId });
    setNotice(`Dodano gniazdo „${newPort.label}” do komponentu „${comp.name}”.`);
  };

  const handleImportFile = async (file: File) => {
    try {
      if (file.size > 5 * 1024 * 1024) {
        throw new Error('Plik przekracza maksymalny bezpieczny rozmiar 5 MB.');
      }
      const text = await file.text();
      await run(async () => {
        let imported: InfraModel;
        if (file.name.endsWith('.yaml') || file.name.endsWith('.yml')) {
          imported = await api.parseYamlModel(text);
        } else {
          const parsed = JSON.parse(text);
          if (
            parsed.schema_version !== '0.1' ||
            !Array.isArray(parsed.components) ||
            !Array.isArray(parsed.relationships)
          ) {
            throw new Error('Nieprawidłowy format pliku JSON modelu InfraTwin.');
          }
          await api.analyzeModel(parsed);
          imported = parsed as InfraModel;
        }
        mutateModel(() => imported);
        setSelection(null);
        setNotice(`Zaimportowano ${file.name} do edytora. Kliknij „Zapisz”, aby utrwalić zmiany.`);
        setTimeout(() => flow.fitView({ padding: 0.18 }), 120);
      });
    } catch (e) {
      fail(e);
    }
  };

  const handleExportYaml = () => {
    void run(async () => {
      const yamlText = await api.exportModelYaml(model);
      const name = twins.find((t) => t.id === tid)?.name ?? 'infratwin-model';
      downloadTextFile(`${name}.yaml`, yamlText, 'application/x-yaml');
    });
  };

  const handleLoadTemplate = (key: string) => {
    guardUnsaved(() => {
      void run(async () => {
        const tpl = await api.getTemplate(key);
        mutateModel(() => tpl.model);
        setSelection(null);
        setNotice(`Wczytano szablon „${tpl.name}”. Kliknij „Zapisz”, aby utrwalić.`);
        setTimeout(() => flow.fitView({ padding: 0.18 }), 120);
      });
    });
  };

  const handleRunAnalysis = () => {
    if (!tid) return;
    const versionLabel = dirty ? `Szkic na podstawie rewizji ${revision}` : `Rewizja ${revision}`;
    const cacheKeyAtStart = simCacheKey;
    void run(async () => {
      const report = await api.analyzeModel(model);
      if (cacheKeyAtStart !== simCacheKeyRef.current) return;
      setAnalysisResult({ report, model, domainSignature, scopeLabel: `${currentModelScope} · ${versionLabel}` });
      if (cacheKeyAtStart) {
        workspaceStore.putSimulationCache(cacheKeyAtStart, { analysisReport: report });
      }
      setAnalysisOpen(true);
    });
  };

  const handleCheckGraph = () => {
    void run(async () => {
      try {
        const graph = await api.getProjectedGraph(tid);
        setGraphState(describeGraphStatus(graph.revision, revision));
      } catch (error) {
        setGraphState(error instanceof Error ? error.message : 'Graf zależności jest chwilowo niedostępny.');
      }
    });
  };

  const handleHighlightImpact = (componentId: string) => {
    if (!tid) return;
    const cacheKeyAtStart = simCacheKey;
    void run(async () => {
      const res = await api.getComponentImpact(tid, componentId);
      if (cacheKeyAtStart !== simCacheKeyRef.current) return;
      setActiveImpact(res);
      if (cacheKeyAtStart) {
        workspaceStore.putSimulationCache(cacheKeyAtStart, { activeImpact: res });
      }
    });
  };

  const handleRegisterCustomType = async (rawJson: string): Promise<boolean> => {
    let ok = false;
    await run(async () => {
      const parsed = JSON.parse(rawJson);
      await api.registerComponentType(parsed);
      setTypes(await api.listComponentTypes());
      setNotice(`Zarejestrowano nowy typ komponentu: ${parsed.label || parsed.key}`);
      ok = true;
    });
    return ok;
  };

  return (
    <div className="studio-app">
      <HeaderBar
        hasTwin={!!tid}
        canDiff={!!tid || projects.length > 0}
        busy={busy}
        dirty={dirty}
        revision={revision}
        aiOpen={aiOpen}
        onSave={() => void saveCurrentModel()}
        onToggleAi={() => setAiOpen((v) => !v)}
        onOpenTemplates={() => setTemplatesOpen(true)}
        onTriggerImport={() => fileInputRef.current?.click()}
        onExportJson={() => {
          const filename = `${twins.find((t) => t.id === tid)?.name ?? 'model'}.json`;
          if (tid && !dirty) {
            void run(async () => {
              const sanitized = await api.exportModelJson(tid);
              downloadTextFile(filename, JSON.stringify(sanitized, null, 2), 'application/json');
            });
          } else {
            downloadTextFile(filename, JSON.stringify(model, null, 2), 'application/json');
          }
        }}
        onExportYaml={handleExportYaml}
        onOpenDiff={() => setDiffOpen(true)}
        onOpenIac={() => setIacOpen(true)}
        onOpenAccessModal={() => setAccessModalOpen(true)}
      />

      <input
        type="file"
        hidden
        ref={fileInputRef}
        accept=".json,.yaml,.yml,application/json,application/x-yaml"
        onChange={(e) => {
          const f = e.target.files?.[0];
          if (f) {
            guardUnsaved(() => void handleImportFile(f));
          }
          e.target.value = '';
        }}
      />

      <HierarchyBar
        projects={projects}
        twins={twins}
        pid={pid}
        tid={tid}
        busy={busy}
        onSelectProject={handleSelectProject}
        onSelectTwin={handleSelectTwin}
        onCreate={handleCreateEntity}
        onRename={handleRenameEntity}
        onDelete={handleDeleteEntity}
      />

      <nav className="workspace-tabs" aria-label="Moduły InfraTwin">
        <div className="workspace-tab-group" aria-label="Model i analizy">
          <span className="workspace-group-label">Model i analizy</span>
          <button
            className={`workspace-tab${activeTab === 'editor' ? ' active' : ''}`}
            onClick={() => setActiveTab('editor')}
          >
            <Layers size={14} /> Architektura
          </button>
          <button
            className={`workspace-tab${activeTab === 'inventory' ? ' active' : ''}`}
            onClick={() => setActiveTab('inventory')}
          >
            <List size={14} /> Inwentarz
          </button>
          <button type="button" className="workspace-tab" disabled={!tid || busy} aria-haspopup="dialog" onClick={handleRunAnalysis}>
            <Activity size={14} /> Analiza modelu
          </button>
          <button type="button" className="workspace-tab" disabled={!tid || busy} aria-haspopup="dialog" onClick={() => setGraphExplorerOpen(true)}>
            <Network size={14} /> Zależności modelu
          </button>
          <button
            className={`workspace-tab${activeTab === 'security_center' ? ' active' : ''}`}
            onClick={() => setActiveTab('security_center')}
          >
            <ShieldCheck size={14} /> Security Center
          </button>
          <button
            className={`workspace-tab${activeTab === 'attack' ? ' active' : ''}`}
            onClick={() => setActiveTab('attack')}
          >
            <Swords size={14} /> Symulacja ataków
          </button>
          <button
            className={`workspace-tab${activeTab === 'failure' ? ' active' : ''}`}
            onClick={() => setActiveTab('failure')}
          >
            <Zap size={14} /> Symulacja uszkodzeń
          </button>
          <button
            className={`workspace-tab${activeTab === 'events' ? ' active' : ''}`}
            onClick={() => setActiveTab('events')}
          >
            <Terminal size={14} /> Zdarzenia i logi
          </button>
        </div>

        <span className="workspace-tabs-sep" aria-hidden="true" />

        <div className="workspace-tab-group" aria-label="Bazy wiedzy">
          <span className="workspace-group-label">Bazy wiedzy</span>
          <button
            className={`workspace-tab${activeTab === 'vulnerabilities' ? ' active' : ''}`}
            onClick={() => setActiveTab('vulnerabilities')}
          >
            <ShieldAlert size={14} /> Podatności
            {modelVulnMatch && modelVulnMatch.summary.total_matched_cves > 0 && (
              <span className="tab-badge tab-badge-crit">
                {modelVulnMatch.summary.total_matched_cves}
              </span>
            )}
          </button>
          <button
            className={`workspace-tab${activeTab === 'misconfigurations' ? ' active' : ''}`}
            onClick={() => setActiveTab('misconfigurations')}
          >
            <SlidersHorizontal size={14} /> Błędy konfig.
            {modelVulnMatch && modelVulnMatch.summary.misconfiguration_count > 0 && (
              <span className="tab-badge tab-badge-warn">
                {modelVulnMatch.summary.misconfiguration_count}
              </span>
            )}
          </button>
          <button
            className={`workspace-tab${activeTab === 'manuals' ? ' active' : ''}`}
            onClick={() => setActiveTab('manuals')}
          >
            <BookOpen size={14} /> Baza manuali
          </button>
        </div>
      </nav>

      {(error || notice) && (
        <div className={error ? 'toast toast-error' : 'toast toast-ok'}>
          <span>{error || notice}</span>
          <button onClick={() => { setError(''); setNotice(''); }}>
            <X size={14} />
          </button>
        </div>
      )}

      {activeTab === 'editor' && (
      <main className="studio-workspace">
        <ComponentCatalog
          types={types}
          modules={allModules}
          hasTwin={!!tid}
          canSaveModule={!!tid && model.components.length > 0}
          busy={busy}
          onAddComponent={(t) => addComponent(t)}
          onAddModule={handleAddModule}
          onSaveCurrentAsModule={handleSaveCurrentAsModule}
          onDeleteCustomModule={handleDeleteCustomModule}
          onRegisterCustomType={handleRegisterCustomType}
        />

        <GraphCanvas
          tid={tid}
          projectId={pid}
          model={model}
          types={types}
          rtypes={rtypes}
          selection={selection}
          relKind={relKind}
          groupByHost={groupByHost}
          hideHostEdges={hideHostEdges}
          revision={revision}
          dirty={dirty}
          busy={busy}
          graphState={graphState}
          liveAnalysis={analysisResult?.domainSignature === domainSignature ? analysisResult.report : null}
          activeImpact={activeImpact}
          vulnMatch={modelVulnMatch}
          templates={templates}
          currentProjectName={projects.find((p) => p.id === pid)?.name}
          onRelKindChange={setRelKind}
          autoLayoutActive={previousLayout !== null}
          onToggleAutoLayout={() => {
            const arranged = previousLayout ? {
              ...model,
              components: model.components.map((node) => {
                const layout = previousLayout.get(node.id);
                return layout ? { ...node, layout } : node;
              }),
            } : autoLayoutModel(model, types);
            setPreviousLayout(previousLayout ? null : new Map(model.components.map((node) => [node.id, node.layout])));
            const movedMap = new Map<string, { x: number; y: number }>();
            model.components.forEach(({ id, layout }, i) => {
              const nextLayout = arranged.components[i].layout;
              if (layout.x !== nextLayout.x || layout.y !== nextLayout.y) {
                movedMap.set(id, nextLayout);
              }
            });
            if (movedMap.size > 0) commitNodePositions(movedMap);
            setTimeout(() => flow.fitView({ padding: 0.18 }), 100);
          }}
          onApplyAutoLayout={handleApplyAutoLayout}
          onCancelAutoLayout={handleCancelAutoLayout}
          autoLayoutRunning={autoLayoutRunning}
          onResetViewLayout={handleResetViewLayout}
          onCommitNodePositions={commitNodePositions}
          onTogglePinNode={handleTogglePinNode}
          onUndoView={handleUndoView}
          onRedoView={handleRedoView}
          onCameraCommit={handleCameraCommit}
          onToggleGroupByHost={() => {
            setGroupByHost((v) => {
              const next = !v;
              setLastMenuHighlight(next ? 'group_by_host' : null);
              return next;
            });
            setTimeout(() => flow.fitView({ padding: 0.16 }), 120);
          }}
          onToggleHideHostEdges={() => setHideHostEdges((v) => !v)}
          onSelect={setSelection}
          onNodesPositionChange={updatePresentationLayout}
          onConnectEdge={handleConnect}
          onQuickAddPort={handleQuickAddPort}
          onDropComponent={(key, version, pos) => {
            const found = types.find((t) => t.key === key && t.version === version);
            if (found) addComponent(found, pos);
          }}
          onCheckGraph={handleCheckGraph}
          onClearImpact={() => setActiveImpact(null)}
          onQuickStartTemplate={handleQuickStartTemplate}
          onQuickStartEmptyVariant={handleQuickStartEmptyVariant}
          onOpenBlueprint={(componentId, tab) => {
            const lock = getComponentEditLock(componentId);
            if (lock.locked) {
              setSelection({ kind: 'node', id: componentId });
              setError(lock.reason);
              return;
            }
            setSelection({ kind: 'node', id: componentId });
            setBlueprintModal({ componentId, tab });
          }}
          onCloneBuiltinLayer={async (layer) => {
            if (!pid) return;
            try {
              const created = await api.cloneBuiltinLayer(pid, layer.key, {
                key: `${layer.key}_copy_${Date.now().toString(36).slice(-4)}`,
                name: `${layer.name_pl} (szablon)`,
                scope: 'private',
              });
              void reloadCustomLayerMemberships(pid);
              setNotice(`Skopiowano warstwe "${created.name}" jako wlasny szablon (widok prywatny).`);
            } catch (err) {
              fail(err);
            }
          }}
          onCloneBuiltinOverlay={async (overlay) => {
            if (!pid) return;
            try {
              const created = await api.cloneBuiltinOverlay(pid, overlay.key, {
                name: `${overlay.name_pl} (szablon)`,
                scope: 'private',
              });
              setNotice(`Skopiowano nakladke "${created.name}" jako wlasny szablon (prywatny).`);
            } catch (err) {
              fail(err);
            }
          }}
          onCloneBuiltinPreset={async (preset) => {
            if (!pid) return;
            try {
              const created = await api.cloneBuiltinPreset(pid, preset.key, {
                name: `${preset.name_pl} (wlasny widok)`,
                twin_id: tid || null,
                scope: 'private',
              });
              await reloadSavedViews(pid, false);
              setNotice(`Skopiowano preset "${created.name}" jako wlasny widok (prywatny).`);
            } catch (err) {
              fail(err);
            }
          }}
          onApplyBuiltinPreset={() => {
            cancelPendingViewLayoutWork();
            lastHydratedViewLayoutRef.current = null;
          }}
          savedViews={savedViews}
          defaultViewId={defaultViewId}
          currentUserId={currentUserId}
          canWriteSharedViews={canWriteSharedViews}
          isProjectAdminViews={isProjectAdminViews}
          onSelectSavedView={(view) => {
            cancelPendingViewLayoutWork();
            lastHydratedViewLayoutRef.current = null;
            applySavedViewToWorkspace(view, {
              onGroupByHost: setGroupByHost,
              onHideHostEdges: setHideHostEdges,
              onSetCamera: (cam) => {
                void flow.setViewport(cam);
              },
            });
            if (pid) {
              void hydrateSavedViewLayout(pid, view.id);
            }
            setNotice(`Zaladowano zapisany widok "${view.name}" (bez zmian w modelu infrastruktury).`);
          }}
          onCreateSavedView={async (input) => {
            if (!pid) return;
            const viewState = workspaceStore.getState().view;
            const cfg = captureWorkspaceViewConfig(viewState, {
              groupByHost,
              hideHostEdges,
            });
            const baseKey = slugifyViewKey(input.name);
            const existingKeys = new Set(savedViews.map((v) => v.key));
            let key = baseKey;
            let idx = 2;
            while (existingKeys.has(key)) {
              key = `${baseKey.slice(0, 72)}-${idx}`;
              idx += 1;
            }
            const created = await api.createView(pid, {
              key,
              name: input.name,
              twin_id: tid || null,
              view_mode: 'live',
              perspective: input.perspective,
              scope: input.scope,
              description: input.description,
              config: cfg as unknown as Record<string, unknown>,
            });
            cancelPendingViewLayoutWork();
            lastHydratedViewLayoutRef.current = null;
            workspaceStore.setActiveViewId(created.id);
            const pinnedSet = new Set(viewState.pinnedComponentIds);
            const layoutEntries = latestModelRef.current.components
              .filter((c) => Boolean(c.component_uid))
              .map((c) => {
                const pos = viewState.layoutPositions[c.id] ?? c.layout;
                return {
                  component_uid: c.component_uid!,
                  x: pos.x,
                  y: pos.y,
                  locked: pinnedSet.has(c.id),
                };
              });
            if (layoutEntries.length > 0 || viewState.hasSavedCamera) {
              const startTid = latestTidRef.current;
              viewLayoutReqSeqRef.current += 1;
              void viewLayoutQueueRef.current?.enqueue({
                tracksDirty: false,
                shouldRun: () =>
                  latestPidRef.current === pid &&
                  latestTidRef.current === startTid &&
                  workspaceStore.getState().view.activeViewId === created.id,
                run: () =>
                  api.patchViewLayout(pid, created.id, {
                    entries: layoutEntries,
                    camera: viewState.camera,
                    layout_algorithm: viewState.layoutAlgorithm,
                  }),
                onSuccess: (resp, ctx) => {
                  syncHydratedViewLayoutCache(created.id, resp, ctx.generation, startTid);
                },
                onError: () => {
                  // Non-blocking initial layout snapshot
                },
              });
            }
            await reloadSavedViews(pid, false);
            setNotice(`Zapisano widok "${created.name}" (${created.scope}).`);
          }}
          onUpdateActiveSavedView={async (view) => {
            if (!pid) return;
            await run(async () => {
              const cfg = captureWorkspaceViewConfig(workspaceStore.getState().view, {
                groupByHost,
                hideHostEdges,
              });
              const updated = await api.updateView(pid, view.id, {
                expected_view_version: view.view_version,
                name: view.name,
                view_mode: view.view_mode,
                perspective: view.perspective as
                  | 'architecture'
                  | 'environment'
                  | 'location'
                  | 'security'
                  | 'cloud'
                  | 'business'
                  | 'ownership'
                  | 'custom',
                scope: view.scope,
                description: view.description,
                config: cfg as unknown as Record<string, unknown>,
                is_default: view.is_default,
              });
              await reloadSavedViews(pid, false);
              setNotice(`Zaktualizowano konfiguracje widoku "${updated.name}" (v${updated.view_version}).`);
            });
          }}
          onRenameSavedView={async (view, newName) => {
            if (!pid) return;
            await run(async () => {
              const updated = await api.updateView(pid, view.id, {
                expected_view_version: view.view_version,
                name: newName,
                view_mode: view.view_mode,
                perspective: view.perspective as
                  | 'architecture'
                  | 'environment'
                  | 'location'
                  | 'security'
                  | 'cloud'
                  | 'business'
                  | 'ownership'
                  | 'custom',
                scope: view.scope,
                description: view.description,
                config: view.config,
                is_default: view.is_default,
              });
              await reloadSavedViews(pid, false);
              setNotice(`Zmieniono nazwe widoku na "${updated.name}".`);
            });
          }}
          onDuplicateSavedView={async (view) => {
            if (!pid) return;
            await run(async () => {
              const dup = await api.duplicateView(pid, view.id, {
                name: `${view.name} (kopia)`,
                scope: 'private',
              });
              await reloadSavedViews(pid, false);
              setNotice(`Zduplikowano widok jako "${dup.name}".`);
            });
          }}
          onShareSavedView={async (view, targetScope) => {
            if (!pid) return;
            await run(async () => {
              const updated = await api.shareView(pid, view.id, {
                expected_view_version: view.view_version,
                scope: targetScope,
              });
              await reloadSavedViews(pid, false);
              setNotice(
                targetScope === 'project'
                  ? `Udostepniono widok "${updated.name}" calemu projektowi.`
                  : `Zmieniono widok "${updated.name}" na prywatny.`
              );
            });
          }}
          onSetDefaultSavedView={async (view) => {
            if (!pid) return;
            await run(async () => {
              const pref = await api.setDefaultView(pid, view.id);
              setDefaultViewId(pref.default_view_id);
              setNotice(`Ustawiono "${view.name}" jako Twoj domyslny widok projektu.`);
            });
          }}
          onExportSavedView={async (view) => {
            if (!pid) return;
            await run(async () => {
              const exported = await api.exportView(pid, view.id);
              downloadTextFile(
                `infratwin-view-${view.key}.json`,
                JSON.stringify(exported, null, 2),
                'application/json'
              );
              setNotice(`Wyeksportowano widok "${view.name}" do JSON.`);
            });
          }}
          onImportSavedViewJson={async (rawJson) => {
            if (!pid) return;
            const bundle = parseImportedViewBundle(rawJson);
            const res = await api.importViewBundle(pid, bundle);
            await reloadSavedViews(pid, false);
            setNotice(
              `Zaimportowano pakiet widokow (${res.views_created} widokow, ${res.layers_created} warstw, ${res.overlays_created} nakladek).`
            );
          }}
          onDeleteSavedView={async (view) => {
            if (!pid) return;
            await run(async () => {
              await api.deleteView(pid, view.id);
              if (workspaceStore.getState().view.activeViewId === view.id) {
                cancelPendingViewLayoutWork();
                workspaceStore.setActiveViewId(null);
                lastHydratedViewLayoutRef.current = null;
                workspaceStore.hydrateViewLayout({}, [], 'manual');
              }
              if (defaultViewId === view.id) {
                setDefaultViewId(null);
              }
              await reloadSavedViews(pid, false);
              setNotice(`Usunieto widok "${view.name}". Komponenty i relacje pozostaly nienaruszone.`);
            });
          }}
          onRunScopedSimulation={async (params) => {
            if (!pid || !tid || dirty) return;
            const cacheKeyAtStart = simCacheKeyRef.current;
            const targetTid = tid;
            await run(async () => {
              const resp = await api.visualizeTwinSimulation(pid, targetTid, {
                simulation_kind: params.simulationKind,
                scope_mode: 'view_subset',
                confirmed_view_scope: true,
                boundary_policy: params.boundaryPolicy,
                visible_component_ids: params.visibleComponentIds,
                visibility_by_component_id: params.visibilityByComponentId,
                expected_revision: revision,
                failed_component_ids: params.failedComponentIds,
              });
              if (cacheKeyAtStart !== simCacheKeyRef.current || latestTidRef.current !== targetTid) {
                return;
              }
              workspaceStore.recordSimulationVisualization(targetTid, resp.simulation);
              if (cacheKeyAtStart && resp.raw_result) {
                if (params.simulationKind === 'attack') {
                  workspaceStore.putSimulationCache(cacheKeyAtStart, {
                    attackResult: resp.raw_result as import('./types/infratwin').AttackSimulationResult,
                  });
                } else {
                  workspaceStore.putSimulationCache(cacheKeyAtStart, {
                    failureResult: resp.raw_result as import('./types/infratwin').FailureSimulationResult,
                  });
                }
              }
              workspaceStore.setActiveOverlayKey(
                params.simulationKind === 'attack' ? 'sim_attack_paths' : 'sim_failure_propagation'
              );
              setNotice(
                `Uruchomiono symulacje dla zakresu biezacego widoku (${params.boundaryPolicy}).`
              );
            });
          }}
          onOverlayQuickAction={(action) => {
            if (action === 'analysis') {
              handleRunAnalysis();
            } else {
              setActiveTab(action);
            }
          }}
        />

        <PropertiesPanel
          model={model}
          types={types}
          rtypes={rtypes}
          selection={selection}
          snapshots={snapshots}
          hasTwin={!!tid}
          busy={busy}
          dirty={dirty}
          activeImpact={activeImpact}
          vulnMatch={modelVulnMatch}
          focusField={focusFieldRequest}
          viewEditLocked={selectedNodeEditLock.locked}
          viewEditLockedByLayers={selectedNodeEditLock.layers}
          onUnlockViewEdit={() => workspaceStore.unlockEditLayers(selectedNodeEditLock.layers)}
          onSelect={setSelection}
          onPatchNode={(patch: Partial<ComponentNode>) => {
            if (selection?.kind === 'node') {
              const lock = getComponentEditLock(selection.id);
              if (lock.locked) {
                setError(lock.reason);
                return;
              }
            }
            mutateModel((m) => ({
              ...m,
              components: m.components.map((n) =>
                selection?.kind === 'node' && n.id === selection.id ? { ...n, ...patch } : n
              ),
            }));
          }}
          onPatchEdge={(patch: Partial<RelationshipEdge>) => {
            if (selection?.kind === 'edge') {
              const edge = latestModelRef.current.relationships.find((e) => e.id === selection.id);
              const endpoints = new Set<string>();
              if (edge) {
                endpoints.add(edge.source);
                endpoints.add(edge.target);
              }
              if (patch.source) endpoints.add(patch.source);
              if (patch.target) endpoints.add(patch.target);
              for (const cid of endpoints) {
                const lock = getComponentEditLock(cid);
                if (lock.locked) {
                  setError(lock.reason);
                  return;
                }
              }
            }
            mutateModel((m) => ({
              ...m,
              relationships: m.relationships.map((e) =>
                selection?.kind === 'edge' && e.id === selection.id ? { ...e, ...patch } : e
              ),
            }));
          }}
          onDeleteSelected={deleteSelected}
          onHighlightImpact={handleHighlightImpact}
          onClearImpact={() => setActiveImpact(null)}
          onCloneTwin={() =>
            setDialog({
              mode: 'input',
              title: 'Klonuj zapisany model (nowy wariant)',
              placeholder: 'np. HA-Variant-01',
              confirmLabel: 'Sklonuj',
              onConfirm: (name) => {
                if (!name) return;
                void run(async () => {
                  const cloned = await api.cloneTwin(tid, name);
                  setTwins(await api.listProjectTwins(pid));
                  await loadTwin(cloned.id);
                  setNotice(`Utworzono wariant „${cloned.name}”`);
                });
              },
            })
          }
          onCreateSnapshot={() =>
            setDialog({
              mode: 'input',
              title: 'Zapisz snapshot bieżącej rewizji',
              placeholder: 'np. Baseline-v1',
              confirmLabel: 'Zapisz snapshot',
              onConfirm: (name) => {
                if (!name) return;
                void run(async () => {
                  await api.createSnapshot(tid, name);
                  setSnapshots(await api.listSnapshots(tid));
                  setNotice(`Zapisano snapshot „${name}”`);
                });
              },
            })
          }
          onLoadSnapshot={(sid) =>
            guardUnsaved(() => {
              void run(async () => {
                const snapModel = await api.getSnapshot(tid, sid);
                mutateModel(() => snapModel);
                setSelection(null);
                setNotice('Wczytano snapshot do edytora. Kliknij „Zapisz”, aby przywrócić go jako nową rewizję.');
              });
            })
          }
          onOpenBlueprint={(componentId, tab) => {
            const lock = getComponentEditLock(componentId);
            if (lock.locked) {
              setError(lock.reason);
              return;
            }
            setBlueprintModal({ componentId, tab });
          }}
          projectId={pid}
          onOpenEventExplorer={openEventExplorer}
        />
      </main>
      )}

      {activeTab === 'inventory' && (
        <InventoryTab
          key={`inventory-${tid}`}
          twinId={tid}
          revision={revision}
          captureVersion={observationVersion}
          model={model}
          types={types}
          busy={busy}
          onOpenArchitecture={() => setActiveTab('editor')}
          onInspect={inspectModelResource}
          onImport={({ component, source }) => {
            setAiOpen(false);
            setBlueprintModal({ componentId: component.id, tab: 'sync', importOnly: true, importSource: source });
          }}
          onCapture={(componentId) => {
            setAiOpen(false);
            setBlueprintModal({ componentId, tab: 'sync', importOnly: true, readObservation: true });
          }}
        />
      )}

      {activeTab === 'security_center' && (
        <SecurityCenterTab
          hasTwin={!!tid}
          twinId={tid}
          twinName={twins.find((t) => t.id === tid)?.name ?? ''}
          revision={revision}
          dirty={dirty}
          model={model}
          snapshots={snapshots}
          onSaveModel={saveCurrentModel}
          onFocusComponent={focusComponentInEditor}
          onAssessmentLoaded={(det) => {
            if (simCacheKeyRef.current) {
              workspaceStore.putSimulationCache(simCacheKeyRef.current, { securityAssessment: det });
            }
          }}
        />
      )}

      {activeTab === 'vulnerabilities' && (
        <VulnerabilitiesTab
          hasTwin={!!tid}
          model={model}
          modelMatch={modelVulnMatch}
          onRefreshModelMatch={refreshModelVulnMatch}
          onFocusComponent={focusComponentInEditor}
          onLaunchAttackWithCve={(cveId, componentId) => {
            setAttackPreset({ cveId, entryId: componentId });
            setActiveTab('attack');
          }}
        />
      )}

      {activeTab === 'misconfigurations' && (
        <MisconfigurationsTab
          hasTwin={!!tid}
          model={model}
          types={types}
          modelMatch={modelVulnMatch}
          onRefreshModelMatch={refreshModelVulnMatch}
          onFocusComponent={focusComponentInEditor}
          onOpenComponentMisconfigs={(componentId) => {
            setActiveTab('editor');
            setSelection({ kind: 'node', id: componentId });
            setBlueprintModal({ componentId, tab: 'misconfigs' });
          }}
          onToggleMisconfigOnComponents={(componentIds, code, enable) => {
            const idSet = new Set(componentIds);
            mutateModel((m) => ({
              ...m,
              components: m.components.map((c) => {
                if (!idSet.has(c.id)) return c;
                const cur = Array.isArray(c.properties.active_misconfigs)
                  ? (c.properties.active_misconfigs as string[])
                  : [];
                const next = enable
                  ? cur.includes(code)
                    ? cur
                    : [...cur, code]
                  : cur.filter((x) => x !== code);
                return {
                  ...c,
                  properties: {
                    ...c.properties,
                    active_misconfigs: next,
                  },
                };
              }),
            }));
            setNotice(
              enable
                ? `Włączono błąd ${code} na ${componentIds.length} komponencie(ach) w modelu.`
                : `Wyłączono błąd ${code} na ${componentIds.length} komponencie(ach) w modelu.`
            );
          }}
          onLaunchAttackOnComponent={(componentId) => {
            setAttackPreset({ entryId: componentId });
            setActiveTab('attack');
          }}
        />
      )}

      {activeTab === 'attack' && (
        <AttackSimulatorTab
          hasTwin={!!tid}
          twinId={tid}
          revision={revision}
          model={model}
          types={types}
          modelMatch={modelVulnMatch}
          preselectedCve={attackPreset?.cveId}
          preselectedEntry={attackPreset?.entryId}
          onFocusComponent={(componentId) => {
            setActiveTab('editor');
            inspectModelResource(componentId);
          }}
          onResultReady={(res, meta) => {
            if (!meta.twinId || meta.twinId !== latestTidRef.current) return;
            const evaluatedSig = computeDomainSignature(meta.model);
            const currentSig = computeDomainSignature(latestModelRef.current);
            const startCacheKey = buildSimulationCacheKey(meta.twinId, meta.revision, evaluatedSig);
            if (evaluatedSig === currentSig && startCacheKey === simCacheKeyRef.current) {
              workspaceStore.putSimulationCache(startCacheKey, { attackResult: res });
            }
            workspaceStore.recordSimulationVisualization(
              meta.twinId,
              adaptAttackResultToContract(meta.model, meta.twinId, meta.revision, evaluatedSig, res)
            );
          }}
        />
      )}

      {activeTab === 'failure' && (
        <FailureSimulatorTab
          hasTwin={!!tid}
          twinId={tid}
          revision={revision}
          model={model}
          types={types}
          onFocusComponent={focusComponentInEditor}
          onResultReady={(res, meta) => {
            if (!meta.twinId || meta.twinId !== latestTidRef.current) return;
            const evaluatedSig = computeDomainSignature(meta.model);
            const currentSig = computeDomainSignature(latestModelRef.current);
            const startCacheKey = buildSimulationCacheKey(meta.twinId, meta.revision, evaluatedSig);
            if (evaluatedSig === currentSig && startCacheKey === simCacheKeyRef.current) {
              workspaceStore.putSimulationCache(startCacheKey, { failureResult: res });
            }
            workspaceStore.recordSimulationVisualization(
              meta.twinId,
              adaptFailureResultToContract(meta.model, meta.twinId, meta.revision, evaluatedSig, res)
            );
          }}
        />
      )}

      {activeTab === 'events' && (
        <EventExplorerTab
          projects={projects}
          activeProjectId={pid}
          components={model.components}
          snapshots={snapshots}
          preset={eventExplorerPreset}
          onSelectProject={(targetPid) => {
            if (targetPid && targetPid !== pid) {
              handleSelectProject(targetPid, null, { openEditor: true });
              return;
            }
            setActiveTab('editor');
          }}
          onFocusComponent={(componentId, targetPid) => {
            if (targetPid && targetPid !== pid) {
              handleSelectProject(
                targetPid,
                {
                  kind: 'component',
                  projectId: targetPid,
                  componentId,
                },
                { openEditor: true }
              );
              return;
            }
            setActiveTab('editor');
            if (!tid) {
              setNotice(`Brak zaladowanego modelu - wybierz wariant, aby zlokalizowac komponent ${componentId}.`);
              return;
            }
            if (!model.components.some((c) => c.id === componentId)) {
              setNotice(`Komponent ${componentId} nie istnieje w biezacym wariancie modelu.`);
              return;
            }
            inspectModelResource(componentId);
          }}
          onLoadSnapshot={(snapshotId, targetPid) => {
            if (targetPid && targetPid !== pid) {
              handleSelectProject(
                targetPid,
                {
                  kind: 'snapshot',
                  projectId: targetPid,
                  snapshotId,
                },
                { openEditor: true }
              );
              return;
            }
            if (!tid) {
              setActiveTab('editor');
              setNotice(`Brak zaladowanego modelu - wybierz wariant, aby wczytac snapshot ${snapshotId.slice(0, 8)}.`);
              return;
            }
            guardUnsaved(() => {
              loadSnapshotIntoEditor(tid, snapshotId);
            });
          }}
        />
      )}

      {activeTab === 'manuals' && (
        <ManualsTab
          onManualsChanged={() => {
            void api.listComponentTypes().then(setTypes).catch(fail);
          }}
        />
      )}

      <AnalysisModal
        report={analysisOpen ? analysisResult?.report ?? null : null}
        model={analysisResult?.model ?? model}
        scopeLabel={analysisResult?.scopeLabel ?? ''}
        types={types}
        onClose={() => setAnalysisOpen(false)}
        onFocusComponent={inspectModelResource}
      />

      <DiffModal
        open={diffOpen}
        currentProjectId={pid}
        currentTwinId={tid}
        currentModel={model}
        twins={twins}
        snapshots={snapshots}
        onClose={() => setDiffOpen(false)}
      />

      <TemplatesModal
        open={templatesOpen}
        templates={templates}
        busy={busy}
        onClose={() => setTemplatesOpen(false)}
        onSelectTemplate={handleLoadTemplate}
      />

      <GraphExplorerModal
        key={tid}
        open={graphExplorerOpen}
        twinId={tid}
        scopeLabel={currentModelScope}
        savedRevision={revision}
        dirty={dirty}
        onClose={() => setGraphExplorerOpen(false)}
        onApplyImpactToCanvas={(imp) => {
          setActiveImpact(imp);
          focusComponentInEditor(imp.component_id);
        }}
      />

      <ComponentBlueprintModal
        open={!!blueprintModal}
        initialTab={blueprintModal?.tab ?? 'stack'}
        importOnly={blueprintModal?.importOnly}
        importSource={blueprintModal?.importSource}
        observationTwinId={blueprintModal?.readObservation ? tid : undefined}
        focusChildId={blueprintModal?.focusChildId}
        focusChildField={blueprintModal?.focusChildField}
        node={
          blueprintModal
            ? model.components.find((c) => c.id === blueprintModal.componentId) ?? null
            : null
        }
        nodeType={
          blueprintModal
            ? (() => {
                const n = model.components.find((c) => c.id === blueprintModal.componentId);
                return n
                  ? types.find((t) => t.key === n.type_key && t.version === n.type_version)
                  : undefined;
              })()
            : undefined
        }
        model={model}
        allTypes={types}
        relationshipTypes={rtypes}
        vulnMatch={modelVulnMatch}
        externalSyncVersion={aiSyncVersion}
        onTabChange={setActiveBpTab}
        onGroupChange={setActiveBpGroup}
        onBlueprintSnapshot={(cid, draftBp) => {
          liveBpDraftRef.current = { componentId: cid, bp: draftBp };
        }}
        onOpenAi={() => setAiOpen(true)}
        onSwitchBlueprint={(targetCid) => setBlueprintModal({ componentId: targetCid, tab: 'logical' })}
        onApplyInventory={(nextModel, count) => {
          mutateModel(() => nextModel);
          setNotice(`Zastosowano zmiany (${count}). Kliknij „Zapisz”, aby zapisać model.`);
        }}
        onObservationSaved={(scopeId) => {
          setBlueprintModal((current) => current?.readObservation && current.componentId === scopeId ? null : current);
          setObservationVersion((version) => version + 1);
        }}
        onClose={() => {
          liveBpDraftRef.current = null;
          setBlueprintModal(null);
        }}
        onSave={(
          componentId,
          nextStack: RuntimeStackItem[],
          nextBlueprint: LogicalBlueprint,
          extraProps,
          nextHierarchicalModel
        ) => {
          const lock = getComponentEditLock(componentId);
          if (lock.locked) {
            setError(lock.reason);
            return;
          }
          mutateModel((m) => {
            const base = nextHierarchicalModel ?? m;
            return {
              ...base,
              components: base.components.map((c) =>
                c.id === componentId
                  ? {
                      ...c,
                      properties: {
                        ...c.properties,
                        ...(extraProps ?? {}),
                        runtime_stack: nextStack,
                        logical_blueprint: nextBlueprint,
                      },
                    }
                  : c
              ),
            };
          });
          setNotice('Zapisano Blueprint, zasoby wewnętrzne, Stos wykonawczy oraz ustawienia IaC.');
        }}
      />

      <IacModal
        open={iacOpen}
        hasTwin={!!tid}
        model={model}
        onClose={() => setIacOpen(false)}
        onApplyImportedModel={(imported, mode, summaryText) => {
          if (mode === 'replace') {
            mutateModel(() => imported);
          } else {
            mutateModel((cur) => {
              const usedIds = new Set(cur.components.map((c) => c.id));
              const usedRootNames = new Set(cur.components.filter((c) => !c.parent_id).map((c) => c.name));
              const idMap = new Map<string, string>();
              const maxX = cur.components.filter((c) => !c.parent_id).reduce((acc, c) => Math.max(acc, c.layout.x), 0);
              const offsetX = cur.components.length > 0 ? maxX + 320 : 0;
              // Pass 1: assign unique IDs
              for (const c of imported.components) {
                let nid = c.id;
                while (usedIds.has(nid)) nid = `${c.id}-${Math.random().toString(36).slice(2, 5)}`;
                usedIds.add(nid);
                idMap.set(c.id, nid);
              }
              // Pass 2: remap parent_id and preserve scoped child names
              const addedNodes = imported.components.map((c) => {
                const nid = idMap.get(c.id)!;
                const mappedParent = c.parent_id ? idMap.get(c.parent_id) ?? c.parent_id : null;
                const source = c.properties.discovery_source;
                const mappedScope = source && typeof source === 'object' && 'scope_id' in source
                  ? idMap.get(source.scope_id) : undefined;
                let nm = c.name;
                if (!mappedParent) {
                  let idx = 2;
                  while (usedRootNames.has(nm)) {
                    nm = `${c.name}-${idx++}`;
                  }
                  usedRootNames.add(nm);
                }
                return {
                  ...c,
                  id: nid,
                  name: nm,
                  parent_id: mappedParent,
                  properties: mappedScope && typeof source === 'object'
                    ? { ...c.properties, discovery_source: { ...source, scope_id: mappedScope } }
                    : c.properties,
                  layout: mappedParent
                    ? c.layout
                    : { x: c.layout.x + offsetX, y: c.layout.y },
                };
              });
              const addedEdges = imported.relationships.map((e) => ({
                ...e,
                id: `${e.id}-${Math.random().toString(36).slice(2, 5)}`,
                source: idMap.get(e.source) ?? e.source,
                target: idMap.get(e.target) ?? e.target,
              }));
              return {
                ...cur,
                components: [...cur.components, ...addedNodes],
                relationships: [...cur.relationships, ...addedEdges],
              };
            });
          }
          setSelection(null);
          setNotice(`${summaryText} Kliknij „Zapisz”, aby utrwalić zmiany.`);
        }}
      />

      {(() => {
        const aiUiContext: AiUiContextKey = blueprintModal
          ? (`bp_${activeBpTab}` as AiUiContextKey)
          : iacOpen
            ? 'iac'
            : templatesOpen
              ? 'templates'
              : analysisOpen
                ? 'analysis'
                : diffOpen
                  ? 'diff'
                  : graphExplorerOpen
                    ? 'neo4j'
                    : activeTab !== 'editor'
                      ? activeTab
                      : lastMenuHighlight === 'group_by_host' && groupByHost
                        ? 'group_by_host'
                        : 'editor';

        const aiTargetNode = blueprintModal
          ? model.components.find((c) => c.id === blueprintModal.componentId) ?? null
          : selection?.kind === 'node'
            ? model.components.find((c) => c.id === selection.id) ?? null
            : null;
        const aiTargetCategory = aiTargetNode
          ? types.find((t) => t.key === aiTargetNode.type_key && t.version === aiTargetNode.type_version)
              ?.category
          : undefined;

        const modelForAi: InfraModel =
          blueprintModal && liveBpDraftRef.current?.componentId === blueprintModal.componentId
            ? {
                ...model,
                components: model.components.map((c) =>
                  c.id === blueprintModal.componentId
                    ? {
                        ...c,
                        properties: {
                          ...c.properties,
                          logical_blueprint: liveBpDraftRef.current!.bp,
                        },
                      }
                    : c
                ),
              }
            : model;

        return (
          <AiAssistantPanel key={`assistant-${tid}`}
            open={aiOpen}
            hasTwin={!!tid}
            model={modelForAi}
            uiContext={aiUiContext}
            selectedComponent={aiTargetNode}
            selectedComponentCategory={aiTargetCategory}
            activeBlueprintGroup={blueprintModal ? activeBpGroup : undefined}
            onClose={() => setAiOpen(false)}
            onApplyModel={(nextModel, summary) => {
              mutateModel(() => nextModel);
              setAiSyncVersion((v) => v + 1);
              setNotice(summary);
              if (!blueprintModal) {
                setTimeout(() => flow.fitView({ padding: 0.18 }), 120);
              }
            }}
          />
        );
      })()}

      <PlatformSecurityModal
        open={accessModalOpen}
        projects={projects}
        activeProjectId={pid}
        onClose={() => setAccessModalOpen(false)}
        onOpenEventExplorer={openEventExplorer}
        onAuthChanged={() => {
          cancelPendingViewLayoutWork();
          lastHydratedViewLayoutRef.current = null;
          setCurrentUserId(null);
          setCanWriteSharedViews(false);
          setIsProjectAdminViews(false);
          setSavedViews([]);
          setDefaultViewId(null);
          workspaceStore.setActiveViewId(null);
          workspaceStore.hydrateViewLayout({}, [], 'manual');
          reloadBootstrapData();
          void reloadAccessContext(pid);
          if (pid) {
            void reloadCustomLayerMemberships(pid);
            void reloadSavedViews(pid, true, true);
          }
        }}
      />

      <DialogModal dialog={dialog} onClose={() => setDialog(null)} />
    </div>
  );
}
