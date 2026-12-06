import { useCallback, useEffect, useMemo, useRef, useState, type CSSProperties } from 'react';
import { useReactFlow, type Connection } from '@xyflow/react';
import { Box, Layers, Maximize, Minimize, PanelRight, RotateCcw, Rows3, Sparkles, X } from 'lucide-react';
import { api } from './api/client';
import { AnalysisDrawer } from './components/AnalysisDrawer';
import { AppModalsHost } from './components/AppModalsHost';
import {
  AppSecondaryTabsHost,
  type BlueprintModalRequest,
} from './components/AppSecondaryTabsHost';
import { ComponentCatalog } from './components/ComponentCatalog';
import type { DialogConfig } from './components/DialogModal';
import { GraphCanvas } from './components/GraphCanvas';
import { HeaderBar } from './components/HeaderBar';
import { HierarchyBar } from './components/HierarchyBar';
import { ProjectExplorer } from './components/ProjectExplorer';
import { PropertiesPanel } from './components/PropertiesPanel';
import { WorkspaceContextBar } from './components/WorkspaceContextBar';
import { WorkspaceTabBar } from './components/WorkspaceTabBar';
import { WorkspaceResizeHandle } from './components/WorkspaceResizeHandle';
import { useKeyboardShortcuts } from './hooks/useKeyboardShortcuts';
import { getDeleteSelectionLockError, useModelEditLock } from './hooks/useModelEditLock';
import { useProjectTwinLifecycle } from './hooks/useProjectTwinLifecycle';
import { useViewAndLayoutController } from './hooks/useViewAndLayoutController';
import { useWorkspaceNavigation } from './hooks/useWorkspaceNavigation';
import { useI18n } from './i18n';
import {
  buildSimulationCacheKey,
  computeDomainSignature,
  useWorkspaceStore,
  workspaceStore,
} from './state/workspaceStore';
import type {
  AnalysisReport,
  BlueprintEditorTab,
  BuiltinOverlayDef,
  ComponentNode,
  ComponentTypeDef,
  EventExplorerPreset,
  ImpactResult,
  InfraModel,
  LogicalBlueprint,
  ModelVulnerabilityMatchResponse,
  NamedEntity,
  PropValue,
  RelationshipEdge,
  RelationshipTypeDef,
  Selection,
  SnapshotSummary,
  TemplateSummary,
  TwinEntity,
  WorkspaceTab,
} from './types/infratwin';
import { downloadTextFile } from './utils/format';
import { BUILTIN_LAYERS_FALLBACK, computeLayerCounts } from './utils/builtinLayers';
import { describeGraphStatus } from './utils/graphStatus';
import { getBlueprintOwnerId, getDescendants, getMainGraphComponents } from './utils/hierarchy';
import { autoLayoutModel } from './utils/layout';
import {
  BUILTIN_MODULES,
  loadCustomModules,
  modelToCustomModule,
  saveCustomModules,
  stampModuleIntoModel,
  type InfraModuleDef,
} from './utils/modules';
import { generateUuid } from './utils/uuid';
import { GRAPH_FIT_MAX_ZOOM } from './utils/semanticZoom';
import './styles/workspaceDocks.css';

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
  const [previousLayout, setPreviousLayout] = useState<
    Map<string, InfraModel['components'][number]['layout']> | null
  >(null);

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
  const [graphFocus, setGraphFocus] = useState(false);
  const [inspectorRequested, setInspectorRequested] = useState(false);
  const [dismissedInspectorSelection, setDismissedInspectorSelection] = useState<string | null>(null);
  const [viewInspector, setViewInspector] = useState<
    { kind: 'layer'; key: string } | { kind: 'overlay'; overlay: BuiltinOverlayDef } | null
  >(null);
  const [viewDockHost, setViewDockHost] = useState<HTMLDivElement | null>(null);
  const [relKind, setRelKind] = useState('REQUIRES');
  const [groupByHost, setGroupByHost] = useState(false);
  const [hideHostEdges, setHideHostEdges] = useState(false);
  const [snapshots, setSnapshots] = useState<SnapshotSummary[]>([]);
  const [analysisResult, setAnalysisResult] = useState<{
    report: AnalysisReport;
    model: InfraModel;
    domainSignature: string;
    scopeLabel: string;
  } | null>(null);
  const [analysisOpen, setAnalysisOpen] = useState(false);
  const [diffOpen, setDiffOpen] = useState(false);
  const [templatesOpen, setTemplatesOpen] = useState(false);
  const [iacOpen, setIacOpen] = useState(false);
  const [accessModalOpen, setAccessModalOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [workspaceTabsOnly, setWorkspaceTabsOnly] = useState(false);
  const [explorerHighlightedNodeId, setExplorerHighlightedNodeId] = useState<string | null>(null);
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
  const [focusFieldRequest, setFocusFieldRequest] = useState<{
    componentId: string;
    fieldKey?: string;
    profile?: string;
    nonce: number;
  } | null>(null);
  const [modelVulnMatch, setModelVulnMatch] = useState<ModelVulnerabilityMatchResponse | null>(null);
  const [attackPreset, setAttackPreset] = useState<{ cveId?: string; entryId?: string } | null>(null);
  const [blueprintModal, setBlueprintModal] = useState<BlueprintModalRequest | null>(null);
  const [observationVersion, setObservationVersion] = useState(0);
  const [customModules, setCustomModules] = useState<InfraModuleDef[]>(() => loadCustomModules());

  const { locale, t } = useI18n();
  const leftSidebarMode = useWorkspaceStore((s) => s.view.leftSidebarMode);
  const layerPanelOpen = useWorkspaceStore((s) => s.view.layerPanelOpen);
  const overlayPanelOpen = useWorkspaceStore((s) => s.view.overlayPanelOpen);
  const inspectorPinned = useWorkspaceStore((s) => s.view.inspectorPinned);
  const dockSizes = useWorkspaceStore((s) => s.view.dockSizes);
  const builtinLayersRegistry = useWorkspaceStore((s) => s.view.builtinLayersRegistry);
  const customMembershipsByUid = useWorkspaceStore((s) => s.view.customMembershipsByUid);
  const overlayActive = useWorkspaceStore((s) => s.view.activeOverlayKey !== null);
  const selectionKey = selection ? `${selection.kind}:${selection.id}` : null;
  const leftDockOpen = !graphFocus && Boolean(leftSidebarMode || (tid && (layerPanelOpen || overlayPanelOpen)));
  const inspectorOpen = !graphFocus && (inspectorPinned || inspectorRequested || Boolean(selectionKey && selectionKey !== dismissedInspectorSelection));

  useEffect(() => {
    setDismissedInspectorSelection(null);
    if (selectionKey) setViewInspector(null);
  }, [selectionKey]);

  useEffect(() => setViewInspector(null), [pid, tid]);

  const closeInspector = () => {
    setInspectorRequested(false);
    setDismissedInspectorSelection(selectionKey);
    setViewInspector(null);
    if (inspectorPinned) workspaceStore.setInspectorPinned(false);
  };
  const flow = useReactFlow();
  const fileInputRef = useRef<HTMLInputElement>(null);
  const contextSearchInputRef = useRef<HTMLInputElement>(null);
  const lockRef = useRef(false);
  const activeGraphContextRef = useRef({ tid, revision });
  activeGraphContextRef.current = { tid, revision };
  const liveBpDraftRef = useRef<{ componentId: string; bp: LogicalBlueprint } | null>(null);

  const currentModelScope = [
    projects.find((item) => item.id === pid)?.name,
    twins.find((item) => item.id === tid)?.name,
  ]
    .filter(Boolean)
    .join(' / ');
  const allModules = [...BUILTIN_MODULES, ...customModules];

  const domainSignature = useMemo(() => computeDomainSignature(model), [model]);
  const simCacheKey = useMemo(
    () => (tid ? buildSimulationCacheKey(tid, revision, domainSignature) : ''),
    [tid, revision, domainSignature]
  );
  const simCacheKeyRef = useRef(simCacheKey);
  simCacheKeyRef.current = simCacheKey;
  const latestPidRef = useRef(pid);
  latestPidRef.current = pid;
  const latestTidRef = useRef(tid);
  latestTidRef.current = tid;
  const latestModelRef = useRef<InfraModel>(model);
  latestModelRef.current = model;

  const fail = useCallback((e: unknown) => setError(e instanceof Error ? e.message : String(e)), []);

  const run = useCallback(
    async (fn: () => Promise<void>) => {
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
    },
    [fail]
  );

  const openEventExplorer = useCallback((preset: EventExplorerPreset) => {
    setEventExplorerPreset(preset);
    setActiveTab('events');
  }, []);

  const reloadBootstrapData = useCallback(() => {
    void Promise.all([
      api.listProjects(),
      api.listComponentTypes(),
      api.listRelationshipTypes(),
      api.listTemplates(),
    ])
      .then(([p, ct, rt, tpls]) => {
        setProjects(p);
        setTypes(ct);
        setRtypes(rt);
        setTemplates(tpls);
        setError('');
      })
      .catch((err) => {
        setProjects([]);
        setTwins([]);
        setPid('');
        fail(err);
      });
  }, [fail]);

  useEffect(() => {
    reloadBootstrapData();
  }, [reloadBootstrapData]);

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
      setGraphFocus(false);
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
        setBlueprintModal({
          componentId: ownerId,
          tab: 'logical',
          focusChildId: componentId,
          focusChildField: fieldKey,
        });
      } else {
        focusComponentInEditor(componentId, fieldKey, profile);
      }
    },
    [model.components, types, focusComponentInEditor]
  );

  // INFRA-7: Modular controllers extracted from App.tsx
  const viewCtrl = useViewAndLayoutController({
    pid,
    tid,
    revision,
    dirty,
    types,
    groupByHost,
    hideHostEdges,
    latestPidRef,
    latestTidRef,
    latestModelRef,
    simCacheKeyRef,
    setGroupByHost,
    setHideHostEdges,
    setNotice,
    fail,
    run,
  });

  const inspectedLayerInfo = useMemo(() => {
    if (viewInspector?.kind !== 'layer') return null;
    const key = viewInspector.key;
    const custom = viewCtrl.customLayers.find((layer) => layer.id === key || layer.key === key);
    const builtin = custom
      ? undefined
      : (builtinLayersRegistry?.layers ?? BUILTIN_LAYERS_FALLBACK).find((layer) => layer.key === key);
    if (!custom && !builtin) return null;
    const typeMap = new Map(types.map((type) => [`${type.key}@${type.version}`, type]));
    const mainComponents = getMainGraphComponents(model, typeMap);
    const counts = computeLayerCounts(mainComponents, typeMap, builtinLayersRegistry, customMembershipsByUid);
    if (custom) {
      return {
        name: custom.name,
        description: custom.description,
        count: counts.get(custom.id) ?? 0,
      };
    }
    return {
      name: locale === 'pl' ? builtin!.name_pl : builtin!.name,
      description: builtin!.description,
      count: counts.get(builtin!.key) ?? 0,
    };
  }, [viewInspector, viewCtrl.customLayers, builtinLayersRegistry, types, model, customMembershipsByUid, locale]);

  useEffect(() => {
    if (viewInspector?.kind === 'layer' && !inspectedLayerInfo) {
      setViewInspector(null);
    }
  }, [viewInspector, inspectedLayerInfo]);

  const { getComponentEditLock, selectedNodeEditLock } = useModelEditLock({
    latestModelRef,
    types,
    selection,
    domainSignature,
    analysisResult,
    modelVulnMatch,
  });

  const navCtrl = useWorkspaceNavigation({
    pid,
    model,
    setSelection,
    setActiveTab,
    setNotice,
    setExplorerHighlightedNodeId,
  });

  const lifecycle = useProjectTwinLifecycle({
    pid,
    tid,
    revision,
    dirty,
    busy,
    projects,
    twins,
    snapshots,
    model,
    emptyModel,
    latestModelRef,
    activeGraphContextRef,
    layoutBatcherRef: viewCtrl.layoutBatcherRef,
    autoLayoutAbortRef: viewCtrl.autoLayoutAbortRef,
    cameraCommitTimerRef: viewCtrl.cameraCommitTimerRef,
    lastHydratedViewLayoutRef: viewCtrl.lastHydratedViewLayoutRef,
    applyCachedViewLayoutToModel: viewCtrl.applyCachedViewLayoutToModel,
    setProjects,
    setTwins,
    setPid,
    setTid,
    setModel,
    setRevision,
    setDirty,
    setSelection,
    setSnapshots,
    setPreviousLayout,
    setAnalysisResult,
    setAnalysisOpen,
    setGraphExplorerOpen,
    setActiveImpact,
    setModelVulnMatch,
    setGraphState,
    setActiveTab,
    setDialog,
    setNotice,
    fail,
    run,
    mutateModel,
    inspectModelResource,
  });

  const deleteSelected = useCallback(() => {
    if (!selection) return;
    const lockErr = getDeleteSelectionLockError(selection, model, getComponentEditLock);
    if (lockErr) {
      setError(lockErr);
      return;
    }
    const descendants = selection.kind === 'node' ? getDescendants(selection.id, model.components) : [];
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

  useKeyboardShortcuts({
    canSave: Boolean(tid && !busy),
    canDelete: Boolean(
      selection &&
        activeTab === 'editor' &&
        !dialog &&
        !blueprintModal &&
        !settingsOpen &&
        !analysisOpen &&
        !diffOpen &&
        !templatesOpen &&
        !graphExplorerOpen &&
        !iacOpen &&
        !accessModalOpen
    ),
    onSave: () => {
      void lifecycle.saveCurrentModel();
    },
    onDelete: deleteSelected,
    onOpenSettings: () => setSettingsOpen(true),
    onFocusSearch: () => {
      setActiveTab('editor');
      setTimeout(() => contextSearchInputRef.current?.focus(), 20);
    },
    onToggleBasicAdvanced: () => {
      const cur = workspaceStore.getState().view.uiMode;
      workspaceStore.setUiMode(cur === 'basic' ? 'advanced' : 'basic');
    },
    onToggleGraphFocus: activeTab === 'editor' && !dialog && !settingsOpen && !blueprintModal &&
      !analysisOpen && !diffOpen && !templatesOpen && !graphExplorerOpen && !iacOpen && !accessModalOpen
      ? () => setGraphFocus((value) => !value)
      : undefined,
  });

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

  const addComponent = (compType: ComponentTypeDef, pos?: { x: number; y: number }) => {
    if (!tid || busy) return;
    const id = generateUuid();
    let idx = 1;
    while (model.components.some((n) => n.name === `${compType.key}-${idx}`)) idx++;
    const defaults = Object.fromEntries(
      Object.entries(compType.schema.properties)
        .filter(([, f]) => f.default !== undefined)
        .map(([k, f]) => [k, f.default as PropValue])
    );
    const defaultVer =
      compType.versions?.find((v) => v.lifecycle === 'latest') ??
      compType.versions?.[compType.versions.length - 1];
    if (defaultVer) {
      const allowed = new Set(Object.keys(compType.schema.properties));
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
          name: `${compType.key}-${idx}`,
          type_key: compType.key,
          type_version: compType.version,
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
      ? (comp.properties.custom_ports as {
          id: string;
          type: 'source' | 'target';
          position: 'top' | 'bottom' | 'left' | 'right';
          label: string;
          color?: string;
        }[])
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

  const handleRunAnalysis = () => {
    if (!tid) return;
    const versionLabel = dirty ? `Szkic na podstawie rewizji ${revision}` : `Rewizja ${revision}`;
    const cacheKeyAtStart = simCacheKey;
    void run(async () => {
      const report = await api.analyzeModel(model);
      if (cacheKeyAtStart !== simCacheKeyRef.current) return;
      setAnalysisResult({
        report,
        model,
        domainSignature,
        scopeLabel: `${currentModelScope} · ${versionLabel}`,
      });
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
      } catch (err) {
        setGraphState(err instanceof Error ? err.message : 'Graf zależności jest chwilowo niedostępny.');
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

  const handleOpenBlueprintFromCanvas = useCallback(
    (componentId: string, tab: BlueprintEditorTab) => {
      const lock = getComponentEditLock(componentId);
      if (lock.locked) {
        setSelection({ kind: 'node', id: componentId });
        setError(lock.reason);
        return;
      }
      setSelection({ kind: 'node', id: componentId });
      setBlueprintModal({ componentId, tab });
    },
    [getComponentEditLock]
  );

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
      <a href="#studio-main-workspace" className="skip-to-content-link">
        {t('a11y.skipToCanvas')}
      </a>
      <HeaderBar
        hasTwin={!!tid}
        canDiff={!!tid || projects.length > 0}
        busy={busy}
        dirty={dirty}
        revision={revision}
        showRevision={activeTab !== 'editor'}
        projectNavigation={(
          <HierarchyBar
            compact
            projects={projects}
            twins={twins}
            pid={pid}
            tid={tid}
            busy={busy}
            onSelectProject={lifecycle.handleSelectProject}
            onSelectTwin={lifecycle.handleSelectTwin}
            onCreate={lifecycle.handleCreateEntity}
            onRename={lifecycle.handleRenameEntity}
            onDelete={lifecycle.handleDeleteEntity}
          />
        )}
        aiOpen={aiOpen}
        onSave={() => void lifecycle.saveCurrentModel()}
        onToggleAi={() => setAiOpen((v) => !v)}
        onOpenTemplates={() => setTemplatesOpen(true)}
        onTriggerImport={() => fileInputRef.current?.click()}
        onExportJson={() => {
          const filename = `${twins.find((tw) => tw.id === tid)?.name ?? 'model'}.json`;
          if (tid && !dirty) {
            void run(async () => {
              const sanitized = await api.exportModelJson(tid);
              downloadTextFile(filename, JSON.stringify(sanitized, null, 2), 'application/json');
            });
          } else {
            downloadTextFile(filename, JSON.stringify(model, null, 2), 'application/json');
          }
        }}
        onExportYaml={lifecycle.handleExportYaml}
        onOpenDiff={() => setDiffOpen(true)}
        onOpenIac={() => setIacOpen(true)}
        onOpenAccessModal={() => setAccessModalOpen(true)}
        onOpenSettings={() => setSettingsOpen(true)}
        onSelectWorkspace={navCtrl.handleSelectWorkspace}
      />

      <input
        type="file"
        hidden
        ref={fileInputRef}
        accept=".json,.yaml,.yml,application/json,application/x-yaml"
        onChange={(e) => {
          const f = e.target.files?.[0];
          if (f) {
            lifecycle.guardUnsaved(() => void lifecycle.handleImportFile(f));
          }
          e.target.value = '';
        }}
      />

      <WorkspaceTabBar
        activeTab={activeTab}
        activeWorkspaceDef={navCtrl.activeWorkspaceDef}
        workspaceTabsOnly={workspaceTabsOnly}
        hasTwin={!!tid}
        busy={busy}
        modelVulnMatch={modelVulnMatch}
        onSelectTab={setActiveTab}
        onToggleWorkspaceTabsOnly={() => setWorkspaceTabsOnly((v) => !v)}
        onRunAnalysis={handleRunAnalysis}
        onOpenGraphExplorer={() => setGraphExplorerOpen(true)}
      />

      {(error || notice) && (
        <div className={error ? 'toast toast-error' : 'toast toast-ok'} role="status" aria-live="polite">
          <span>{error || notice}</span>
          <button
            onClick={() => {
              setError('');
              setNotice('');
            }}
            aria-label={t('common.close')}
          >
            <X size={14} />
          </button>
        </div>
      )}

      {activeTab === 'editor' && (
        <div
          id="studio-main-workspace"
          className={`studio-editor-shell studio-docked-editor${graphFocus ? ' is-graph-focused' : ''}`}
          style={{ '--workspace-left-size': `${dockSizes.left}px`, '--workspace-right-size': `${dockSizes.right}px`, '--workspace-bottom-size': `${dockSizes.bottom}px` } as CSSProperties}
        >
          <WorkspaceContextBar
            model={model}
            searchInputRef={contextSearchInputRef}
            onSelectSearchResult={(nid) => {
              setGraphFocus(false);
              navCtrl.handleFocusNodeScope(nid, 'component');
            }}
            trailing={(
              <button
                type="button"
                className="btn-xs workspace-focus-toggle"
                data-testid="workspace-focus-toggle"
                aria-pressed={graphFocus}
                aria-keyshortcuts="Alt+Shift+F"
                title={`${t(graphFocus ? 'docks.exitFocus' : 'docks.focus')} (Alt+Shift+F)`}
                onClick={() => setGraphFocus((value) => !value)}
              >
                {graphFocus ? <Minimize size={13} /> : <Maximize size={13} />}
                {t(graphFocus ? 'docks.exitFocus' : 'docks.focus')}
              </button>
            )}
            onFitView={() => {
              try {
                void flow.fitView({ padding: 0.16, maxZoom: GRAPH_FIT_MAX_ZOOM });
              } catch {
                // ignore
              }
            }}
            onNavigateBack={navCtrl.handleNavigateScopeBack}
            onResetScope={navCtrl.handleResetScope}
          />
          <main className="studio-workspace" data-left-dock={leftDockOpen} data-right-dock={inspectorOpen}>
            {!graphFocus && (
              <nav className="workspace-tool-rail" aria-label={t('a11y.leftSidebarAria')}>
                {([
                  ['explorer', Rows3, t('context.sidebarExplorer')],
                  ['catalog', Box, t('context.sidebarCatalog')],
                  ['layers', Layers, t('layers.title')],
                  ['overlays', Sparkles, t('docks.overlays')],
                  ['inspector', PanelRight, t('docks.inspector')],
                ] as const).map(([tool, Icon, label]) => {
                  const pressed = tool === 'layers' ? layerPanelOpen : tool === 'overlays' ? overlayPanelOpen : tool === 'inspector' ? inspectorOpen : leftSidebarMode === tool;
                  return (
                    <button
                      key={tool}
                      type="button"
                      className={`workspace-tool${tool === 'overlays' && overlayActive ? ' tool-overlay-active' : ''}`}
                      data-testid={`workspace-tool-${tool}`}
                      aria-label={tool === 'overlays' && overlayActive ? `${label} (${t('docks.active')})` : label}
                      title={label}
                      aria-pressed={pressed}
                      disabled={(tool === 'layers' || tool === 'overlays') && !tid}
                      onClick={() => {
                        if (tool === 'layers') workspaceStore.toggleLayerPanel();
                        else if (tool === 'overlays') workspaceStore.toggleOverlayPanel();
                        else if (tool === 'inspector') {
                          if (inspectorOpen) closeInspector();
                          else setInspectorRequested(true);
                        } else workspaceStore.setLeftSidebarMode(pressed ? null : tool);
                      }}
                    >
                      <Icon size={17} />
                    </button>
                  );
                })}
                <button
                  type="button"
                  className="workspace-tool workspace-layout-reset"
                  data-testid="workspace-layout-reset"
                  aria-label={t('docks.reset')}
                  title={t('docks.reset')}
                  onClick={() => {
                    workspaceStore.resetWorkspaceDocks();
                    closeInspector();
                  }}
                >
                  <RotateCcw size={15} />
                </button>
              </nav>
            )}
            {leftDockOpen && (
              <div id="workspace-left-dock" className="left-sidebar-shell workspace-left-dock">
              {leftSidebarMode === 'explorer' ? (
                <ProjectExplorer
                  model={model}
                  types={types}
                  selection={selection}
                  highlightedNodeId={explorerHighlightedNodeId}
                  onSelectNode={(nid) => setSelection({ kind: 'node', id: nid })}
                  onFocusNode={(nid) => navCtrl.handleFocusNodeScope(nid, 'component')}
                  onIsolateNode={(nid) => navCtrl.handleFocusNodeScope(nid, 'isolate')}
                  onShowDependencies={(nid) => navCtrl.handleFocusNodeScope(nid, 'dependencies')}
                  onShowDependents={(nid) => navCtrl.handleFocusNodeScope(nid, 'dependents')}
                  onOpenBlueprint={(nid) => setBlueprintModal({ componentId: nid, tab: 'logical' })}
                />
              ) : leftSidebarMode === 'catalog' ? (
                <ComponentCatalog
                  types={types}
                  modules={allModules}
                  hasTwin={!!tid}
                  canSaveModule={!!tid && model.components.length > 0}
                  busy={busy}
                  onAddComponent={(ct) => addComponent(ct)}
                  onAddModule={handleAddModule}
                  onSaveCurrentAsModule={handleSaveCurrentAsModule}
                  onDeleteCustomModule={handleDeleteCustomModule}
                  onRegisterCustomType={handleRegisterCustomType}
                />
              ) : <div ref={setViewDockHost} className="workspace-view-dock" />}
              <WorkspaceResizeHandle dock="left" size={dockSizes.left} controls="workspace-left-dock" label={t('docks.resizeLeft')} onResize={(size, save) => workspaceStore.setDockSize('left', size, save)} />
              </div>
            )}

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
              dockHost={graphFocus ? null : viewDockHost}
              graphFocus={graphFocus}
              onExitGraphFocus={() => setGraphFocus(false)}
              layerManagement={{
                customLayers: viewCtrl.customLayers,
                customLayerRefreshError: viewCtrl.customLayerRefreshError,
                reloadCustomLayers: viewCtrl.reloadCustomLayers,
                canCreateCustomLayer: viewCtrl.canCreateCustomLayer,
                canEditCustomLayer: viewCtrl.canEditCustomLayer,
                onSaveCustomLayer: viewCtrl.onSaveCustomLayer,
                onSetCustomLayerMembership: viewCtrl.onSetCustomLayerMembership,
                onInspectLayer: (key) => {
                  setSelection(null);
                  setViewInspector({ kind: 'layer', key });
                  setInspectorRequested(true);
                },
              }}
              onInspectOverlay={(overlay) => {
                setSelection(null);
                setViewInspector({ kind: 'overlay', overlay });
                setInspectorRequested(true);
              }}
              graphState={graphState}
              liveAnalysis={analysisResult?.domainSignature === domainSignature ? analysisResult.report : null}
              activeImpact={activeImpact}
              vulnMatch={modelVulnMatch}
              templates={templates}
              currentProjectName={projects.find((p) => p.id === pid)?.name}
              onRelKindChange={setRelKind}
              autoLayoutActive={previousLayout !== null}
              onToggleAutoLayout={() => {
                const arranged = previousLayout
                  ? {
                      ...model,
                      components: model.components.map((node) => {
                        const layout = previousLayout.get(node.id);
                        return layout ? { ...node, layout } : node;
                      }),
                    }
                  : autoLayoutModel(model, types);
                setPreviousLayout(
                  previousLayout ? null : new Map(model.components.map((node) => [node.id, node.layout]))
                );
                const movedMap = new Map<string, { x: number; y: number }>();
                model.components.forEach(({ id, layout }, i) => {
                  const nextLayout = arranged.components[i].layout;
                  if (layout.x !== nextLayout.x || layout.y !== nextLayout.y) {
                    movedMap.set(id, nextLayout);
                  }
                });
                if (movedMap.size > 0) viewCtrl.commitNodePositions(movedMap);
                setTimeout(() => flow.fitView({ padding: 0.18 }), 100);
              }}
              onApplyAutoLayout={viewCtrl.handleApplyAutoLayout}
              onCancelAutoLayout={viewCtrl.handleCancelAutoLayout}
              autoLayoutRunning={viewCtrl.autoLayoutRunning}
              onResetViewLayout={viewCtrl.handleResetViewLayout}
              onCommitNodePositions={viewCtrl.commitNodePositions}
              onTogglePinNode={viewCtrl.handleTogglePinNode}
              onUndoView={viewCtrl.handleUndoView}
              onRedoView={viewCtrl.handleRedoView}
              onCameraCommit={viewCtrl.handleCameraCommit}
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
              onNodesPositionChange={viewCtrl.updatePresentationLayout}
              onConnectEdge={handleConnect}
              onQuickAddPort={handleQuickAddPort}
              onDropComponent={(key, version, pos) => {
                const found = types.find((ct) => ct.key === key && ct.version === version);
                if (found) addComponent(found, pos);
              }}
              onCheckGraph={handleCheckGraph}
              onClearImpact={() => setActiveImpact(null)}
              onQuickStartTemplate={lifecycle.handleQuickStartTemplate}
              onQuickStartEmptyVariant={lifecycle.handleQuickStartEmptyVariant}
              onOpenBlueprint={handleOpenBlueprintFromCanvas}
              onCloneBuiltinLayer={viewCtrl.handleCloneBuiltinLayer}
              onCloneBuiltinOverlay={viewCtrl.handleCloneBuiltinOverlay}
              onCloneBuiltinPreset={viewCtrl.handleCloneBuiltinPreset}
              onApplyBuiltinPreset={viewCtrl.handleApplyBuiltinPreset}
              savedViews={viewCtrl.savedViews}
              defaultViewId={viewCtrl.defaultViewId}
              currentUserId={viewCtrl.currentUserId}
              canWriteSharedViews={viewCtrl.canWriteSharedViews}
              isProjectAdminViews={viewCtrl.isProjectAdminViews}
              onSelectSavedView={viewCtrl.handleSelectSavedView}
              onCreateSavedView={viewCtrl.handleCreateSavedView}
              onUpdateActiveSavedView={viewCtrl.handleUpdateActiveSavedView}
              onRenameSavedView={viewCtrl.handleRenameSavedView}
              onDuplicateSavedView={viewCtrl.handleDuplicateSavedView}
              onShareSavedView={viewCtrl.handleShareSavedView}
              onSetDefaultSavedView={viewCtrl.handleSetDefaultSavedView}
              onExportSavedView={viewCtrl.handleExportSavedView}
              onImportSavedViewJson={viewCtrl.handleImportSavedViewJson}
              onDeleteSavedView={viewCtrl.handleDeleteSavedView}
              onRunScopedSimulation={viewCtrl.handleRunScopedSimulation}
              onOverlayQuickAction={(action) => {
                if (action === 'analysis') handleRunAnalysis();
                else setActiveTab(action);
              }}
              onFocusNode={(nid) => navCtrl.handleFocusNodeScope(nid, 'component')}
              onIsolateNode={(nid) => navCtrl.handleFocusNodeScope(nid, 'isolate')}
              onShowDependencies={(nid) => navCtrl.handleFocusNodeScope(nid, 'dependencies')}
              onShowDependents={(nid) => navCtrl.handleFocusNodeScope(nid, 'dependents')}
              onRevealInExplorer={navCtrl.handleRevealInExplorer}
            />

            {inspectorOpen && (
            <div id="workspace-right-dock" className="workspace-right-dock">
              <WorkspaceResizeHandle dock="right" size={dockSizes.right} controls="workspace-right-dock" label={t('docks.resizeRight')} onResize={(size, save) => workspaceStore.setDockSize('right', size, save)} />
            <PropertiesPanel
              model={model}
              types={types}
              rtypes={rtypes}
              selection={selection}
              snapshots={snapshots}
              hasTwin={!!tid}
              busy={busy}
              dirty={dirty}
              pinned={inspectorPinned}
              onTogglePinned={() => workspaceStore.setInspectorPinned(!inspectorPinned)}
              onClose={closeInspector}
              showOverview={inspectorRequested}
              groupByHost={groupByHost}
              context={!selection && viewInspector ? viewInspector.kind === 'layer' ? (inspectedLayerInfo ? {
                title: inspectedLayerInfo.name,
                content: <><p>{inspectedLayerInfo.description}</p><p>{t('docks.layerComponents')} <strong>{inspectedLayerInfo.count}</strong></p></>,
              } : undefined) : {
                title: locale === 'pl' ? viewInspector.overlay.name_pl : viewInspector.overlay.name,
                content: <><p>{viewInspector.overlay.description}</p><ul>{viewInspector.overlay.legend.map((item) => <li key={item.key}>{item.label}</li>)}</ul></>,
              } : undefined}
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
                      await lifecycle.loadTwin(cloned.id);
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
                lifecycle.guardUnsaved(() => {
                  void run(async () => {
                    const snapModel = await api.getSnapshot(tid, sid);
                    mutateModel(() => snapModel);
                    setSelection(null);
                    setNotice(
                      'Wczytano snapshot do edytora. Kliknij „Zapisz”, aby przywrócić go jako nową rewizję.'
                    );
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
            </div>
            )}
          </main>
          <AnalysisDrawer
            analysisReport={analysisResult?.domainSignature === domainSignature ? analysisResult.report : null}
            vulnMatch={modelVulnMatch}
            twinId={tid}
            forcedCollapsed={graphFocus}
            busy={busy}
            onFocusComponent={focusComponentInEditor}
            onRunAnalysis={handleRunAnalysis}
            onOpenEvents={() => setActiveTab('events')}
          />
        </div>
      )}

      <AppSecondaryTabsHost
        activeTab={activeTab}
        pid={pid}
        tid={tid}
        revision={revision}
        dirty={dirty}
        busy={busy}
        observationVersion={observationVersion}
        projects={projects}
        twins={twins}
        snapshots={snapshots}
        model={model}
        types={types}
        modelVulnMatch={modelVulnMatch}
        attackPreset={attackPreset}
        eventExplorerPreset={eventExplorerPreset}
        latestTidRef={latestTidRef}
        latestModelRef={latestModelRef}
        simCacheKeyRef={simCacheKeyRef}
        onSetActiveTab={setActiveTab}
        onSetSelection={setSelection}
        onSetAiOpen={setAiOpen}
        onSetBlueprintModal={setBlueprintModal}
        onSetAttackPreset={setAttackPreset}
        onSetNotice={setNotice}
        onSetTypes={setTypes}
        onFail={fail}
        onMutateModel={mutateModel}
        onSaveModel={lifecycle.saveCurrentModel}
        onRefreshModelVulnMatch={refreshModelVulnMatch}
        onFocusComponentInEditor={focusComponentInEditor}
        onInspectModelResource={inspectModelResource}
        onSelectProject={lifecycle.handleSelectProject}
        onGuardUnsaved={lifecycle.guardUnsaved}
        onLoadSnapshotIntoEditor={lifecycle.loadSnapshotIntoEditor}
      />

      <AppModalsHost
        pid={pid}
        tid={tid}
        revision={revision}
        dirty={dirty}
        busy={busy}
        activeTab={activeTab}
        groupByHost={groupByHost}
        lastMenuHighlight={lastMenuHighlight}
        currentModelScope={currentModelScope}
        isGlobalAdmin={viewCtrl.isGlobalAdmin}
        projects={projects}
        twins={twins}
        snapshots={snapshots}
        templates={templates}
        model={model}
        types={types}
        rtypes={rtypes}
        selection={selection}
        modelVulnMatch={modelVulnMatch}
        analysisResult={analysisResult}
        analysisOpen={analysisOpen}
        diffOpen={diffOpen}
        templatesOpen={templatesOpen}
        graphExplorerOpen={graphExplorerOpen}
        iacOpen={iacOpen}
        aiOpen={aiOpen}
        accessModalOpen={accessModalOpen}
        settingsOpen={settingsOpen}
        blueprintModal={blueprintModal}
        activeBpTab={activeBpTab}
        activeBpGroup={activeBpGroup}
        aiSyncVersion={aiSyncVersion}
        dialog={dialog}
        liveBpDraftRef={liveBpDraftRef}
        getComponentEditLock={getComponentEditLock}
        onCloseAnalysis={() => setAnalysisOpen(false)}
        onCloseDiff={() => setDiffOpen(false)}
        onCloseTemplates={() => setTemplatesOpen(false)}
        onCloseGraphExplorer={() => setGraphExplorerOpen(false)}
        onCloseIac={() => setIacOpen(false)}
        onCloseAi={() => setAiOpen(false)}
        onOpenAi={() => setAiOpen(true)}
        onCloseAccessModal={() => setAccessModalOpen(false)}
        onOpenAccessModal={() => setAccessModalOpen(true)}
        onCloseSettings={() => setSettingsOpen(false)}
        onCloseDialog={() => setDialog(null)}
        onSetBlueprintModal={setBlueprintModal}
        onSetActiveBpTab={setActiveBpTab}
        onSetActiveBpGroup={setActiveBpGroup}
        onIncrementObservationVersion={() => setObservationVersion((v) => v + 1)}
        onIncrementAiSyncVersion={() => setAiSyncVersion((v) => v + 1)}
        onSetSelection={setSelection}
        onSetActiveImpact={setActiveImpact}
        onSetNotice={setNotice}
        onSetError={setError}
        onMutateModel={mutateModel}
        onInspectModelResource={inspectModelResource}
        onFocusComponentInEditor={focusComponentInEditor}
        onLoadTemplate={lifecycle.handleLoadTemplate}
        onOpenEventExplorer={openEventExplorer}
        onAuthChanged={() => {
          navCtrl.resetAuthScopedWorkspace();
          viewCtrl.resetAuthScopedViewState(reloadBootstrapData);
        }}
      />
    </div>
  );
}
