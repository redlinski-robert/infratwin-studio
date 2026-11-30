import { useCallback, useEffect, useRef, useState } from 'react';
import { useReactFlow, type Connection } from '@xyflow/react';
import { Activity, BookOpen, Layers, List, Network, ShieldAlert, ShieldCheck, SlidersHorizontal, Swords, X, Zap } from 'lucide-react';
import { api } from './api/client';
import { AiAssistantPanel } from './components/AiAssistantPanel';
import { AnalysisModal } from './components/AnalysisModal';
import { AttackSimulatorTab } from './components/AttackSimulatorTab';
import { ComponentBlueprintModal } from './components/ComponentBlueprintModal';
import { ComponentCatalog } from './components/ComponentCatalog';
import { DialogModal, type DialogConfig } from './components/DialogModal';
import { DiffModal } from './components/DiffModal';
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
  ImpactResult,
  InfraModel,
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
  WorkspaceTab,
} from './types/infratwin';
import { downloadTextFile } from './utils/format';
import { describeGraphStatus } from './utils/graphStatus';
import { getBlueprintOwnerId, getDescendants } from './utils/hierarchy';
import type { InventoryImportSource } from './utils/inventoryImport';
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

const emptyModel = (): InfraModel => ({
  schema_version: '0.1',
  components: [],
  relationships: [],
});

export function App() {
  const [projects, setProjects] = useState<NamedEntity[]>([]);
  const [envs, setEnvs] = useState<NamedEntity[]>([]);
  const [twins, setTwins] = useState<TwinEntity[]>([]);
  const [pid, setPid] = useState('');
  const [eid, setEid] = useState('');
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
  const [analysisResult, setAnalysisResult] = useState<{ report: AnalysisReport; model: InfraModel; scopeLabel: string } | null>(null);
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
  const [focusFieldRequest, setFocusFieldRequest] = useState<{
    componentId: string;
    fieldKey?: string;
    profile?: string;
    nonce: number;
  } | null>(null);
  const [modelVulnMatch, setModelVulnMatch] = useState<ModelVulnerabilityMatchResponse | null>(null);
  const [attackPreset, setAttackPreset] = useState<{ cveId?: string; entryId?: string } | null>(null);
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
  const currentModelScope = [projects.find((item) => item.id === pid)?.name,
    envs.find((item) => item.id === eid)?.name, twins.find((item) => item.id === tid)?.name].filter(Boolean).join(' / ');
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
        setEnvs([]);
        setTwins([]);
        setPid('');
        setEid('');
        fail(err);
      });
  }, []);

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

  const mutateModel = useCallback((fn: (m: InfraModel) => InfraModel) => {
    setModel(fn);
    setDirty(true);
    setAnalysisResult(null);
    setAnalysisOpen(false);
    setActiveImpact(null);
    setGraphState('Niezapisany model');
  }, []);

  const refreshModelVulnMatch = useCallback(async () => {
    if (!tid || model.components.length === 0) {
      setModelVulnMatch(null);
      return;
    }
    try {
      const matched = await api.matchModelVulnerabilities(model);
      setModelVulnMatch(matched);
    } catch {
      // ignore transient validation errors while user edits fields
    }
  }, [tid, model]);

  useEffect(() => {
    if (!tid || model.components.length === 0) {
      setModelVulnMatch(null);
      return;
    }
    const timer = setTimeout(() => {
      void refreshModelVulnMatch();
    }, 350);
    return () => clearTimeout(timer);
  }, [tid, model, refreshModelVulnMatch]);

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

  const inspectModelResource = (componentId: string, fieldKey?: string, profile?: string) => {
    const nodesById = new Map(model.components.map((node) => [node.id, node]));
    const typeMap = new Map(types.map((type) => [`${type.key}@${type.version}`, type]));
    const ownerId = getBlueprintOwnerId(componentId, nodesById, typeMap);
    if (ownerId) {
      setBlueprintModal({ componentId: ownerId, tab: 'logical', focusChildId: componentId, focusChildField: fieldKey });
    } else {
      focusComponentInEditor(componentId, fieldKey, profile);
    }
  };

  const clearTwinState = useCallback(() => {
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
  }, []);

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
      setTid(id);
      setModel(loaded.model);
      setRevision(loaded.revision);
      setSnapshots(snaps);
      setGraphState(describeGraphStatus(loaded.graph_revision, loaded.revision));
      setTimeout(() => flow.fitView({ padding: 0.18 }), 120);
    },
    [clearTwinState, flow]
  );

  const saveCurrentModel = useCallback(async () => {
    if (!tid || !dirty) return;
    await run(async () => {
      const updated = await api.saveModel(tid, model, revision);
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
  }, [selection, model.components, mutateModel]);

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

  const handleSelectProject = (id: string) => {
    guardUnsaved(() => {
      void run(async () => {
        clearTwinState();
        setPid(id);
        setEid('');
        setEnvs([]);
        setTwins([]);
        if (id) setEnvs(await api.listEnvironments(id));
      });
    });
  };

  const handleSelectEnv = (id: string) => {
    guardUnsaved(() => {
      void run(async () => {
        clearTwinState();
        setEid(id);
        setTwins([]);
        if (id) setTwins(await api.listTwins(id));
      });
    });
  };

  const handleSelectTwin = (id: string) => {
    guardUnsaved(() => {
      void run(() => loadTwin(id));
    });
  };

  const handleCreateEntity = (kind: 'project' | 'env' | 'twin') => {
    guardUnsaved(() => {
      const labels = { project: 'Nowy projekt', env: 'Nowe środowisko (np. DEV, PROD)', twin: 'Nowy wariant modelu (np. Baseline)' };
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
              setEid('');
              setEnvs([]);
              setTwins([]);
            } else if (kind === 'env') {
              const created = await api.createEnvironment(pid, name);
              setEnvs(await api.listEnvironments(pid));
              clearTwinState();
              setEid(created.id);
              setTwins([]);
            } else {
              const created = await api.createTwin(eid, name);
              setTwins(await api.listTwins(eid));
              await loadTwin(created.id);
            }
          });
        },
      });
    });
  };

  const handleRenameEntity = (kind: 'projects' | 'environments' | 'twins', id: string) => {
    const current = (kind === 'projects' ? projects : kind === 'environments' ? envs : twins).find(
      (x) => x.id === id
    );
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
          } else if (kind === 'environments') {
            await api.renameEnvironment(id, name);
            setEnvs(await api.listEnvironments(pid));
          } else {
            await api.renameTwin(id, name);
            setTwins(await api.listTwins(eid));
          }
        });
      },
    });
  };

  const handleDeleteEntity = (kind: 'projects' | 'environments' | 'twins', id: string) => {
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
            clearTwinState();
            setProjects(await api.listProjects());
            setPid('');
            setEid('');
            setEnvs([]);
            setTwins([]);
          } else if (kind === 'environments') {
            await api.deleteEnvironment(id);
            clearTwinState();
            setEnvs(await api.listEnvironments(pid));
            setEid('');
            setTwins([]);
          } else {
            await api.deleteTwin(id);
            clearTwinState();
            setTwins(await api.listTwins(eid));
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
      const e = await api.createEnvironment(p.id, 'PROD');
      const t = await api.createTwin(e.id, 'Baseline');
      await api.saveModel(t.id, tpl.model, 0);

      setProjects(await api.listProjects());
      setPid(p.id);
      setEnvs(await api.listEnvironments(p.id));
      setEid(e.id);
      setTwins(await api.listTwins(e.id));
      await loadTwin(t.id);
      setNotice(`Utworzono i zapisano projekt z szablonu „${tpl.name}”!`);
    });
  };

  const handleQuickStartEmptyEnv = (envName: 'DEV' | 'TEST' | 'PROD') => {
    void run(async () => {
      let targetPid = pid;
      let projLabel = projects.find((p) => p.id === pid)?.name ?? '';

      if (!targetPid) {
        const suffix = new Date().toLocaleTimeString('pl-PL', { hour12: false }).replace(/:/g, '');
        const baseName = 'Nowy projekt';
        const projName = projects.some((p) => p.name === baseName)
          ? `${baseName} ${suffix}`
          : baseName;
        const p = await api.createProject(projName, `Projekt startowy (${envName})`);
        targetPid = p.id;
        projLabel = p.name;
      }

      const existingEnvs = await api.listEnvironments(targetPid);
      let envObj = existingEnvs.find((e) => e.name.toUpperCase() === envName);
      if (!envObj) {
        envObj = await api.createEnvironment(targetPid, envName);
      }

      const existingTwins = await api.listTwins(envObj.id);
      let twinName = 'Baseline';
      let idx = 2;
      while (existingTwins.some((t) => t.name.toLowerCase() === twinName.toLowerCase())) {
        twinName = `Baseline-${idx++}`;
      }
      const t = await api.createTwin(envObj.id, twinName);

      setProjects(await api.listProjects());
      setPid(targetPid);
      setEnvs(await api.listEnvironments(targetPid));
      setEid(envObj.id);
      setTwins(await api.listTwins(envObj.id));
      await loadTwin(t.id);
      setNotice(`Utworzono puste środowisko ${envName} z wariantem „${t.name}” w projekcie „${projLabel}”.`);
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
    void run(async () => {
      const report = await api.analyzeModel(model);
      setAnalysisResult({ report, model, scopeLabel: `${currentModelScope} · ${versionLabel}` });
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
    void run(async () => {
      const res = await api.getComponentImpact(tid, componentId);
      setActiveImpact(res);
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
        envs={envs}
        twins={twins}
        pid={pid}
        eid={eid}
        tid={tid}
        busy={busy}
        onSelectProject={handleSelectProject}
        onSelectEnv={handleSelectEnv}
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
          liveAnalysis={analysisResult?.model === model ? analysisResult.report : null}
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
            const moved = model.components.some(({ layout }, i) =>
              layout.x !== arranged.components[i].layout.x || layout.y !== arranged.components[i].layout.y
            );
            if (moved) mutateModel(() => arranged);
            setTimeout(() => flow.fitView({ padding: 0.18 }), 100);
          }}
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
          onNodesPositionChange={(posMap) =>
            mutateModel((m) => ({
              ...m,
              components: m.components.map((c) => ({
                ...c,
                layout: posMap.get(c.id) ?? c.layout,
              })),
            }))
          }
          onConnectEdge={handleConnect}
          onQuickAddPort={handleQuickAddPort}
          onDropComponent={(key, version, pos) => {
            const found = types.find((t) => t.key === key && t.version === version);
            if (found) addComponent(found, pos);
          }}
          onCheckGraph={handleCheckGraph}
          onClearImpact={() => setActiveImpact(null)}
          onQuickStartTemplate={handleQuickStartTemplate}
          onQuickStartEmptyEnv={handleQuickStartEmptyEnv}
          onOpenBlueprint={(componentId, tab) => {
            setSelection({ kind: 'node', id: componentId });
            setBlueprintModal({ componentId, tab });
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
          onSelect={setSelection}
          onPatchNode={(patch: Partial<ComponentNode>) =>
            mutateModel((m) => ({
              ...m,
              components: m.components.map((n) =>
                selection?.kind === 'node' && n.id === selection.id ? { ...n, ...patch } : n
              ),
            }))
          }
          onPatchEdge={(patch: Partial<RelationshipEdge>) =>
            mutateModel((m) => ({
              ...m,
              relationships: m.relationships.map((e) =>
                selection?.kind === 'edge' && e.id === selection.id ? { ...e, ...patch } : e
              ),
            }))
          }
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
                  setTwins(await api.listTwins(eid));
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
          onOpenBlueprint={(componentId, tab) => setBlueprintModal({ componentId, tab })}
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
          model={model}
          types={types}
          modelMatch={modelVulnMatch}
          preselectedCve={attackPreset?.cveId}
          preselectedEntry={attackPreset?.entryId}
          onFocusComponent={(componentId) => {
            setActiveTab('editor');
            inspectModelResource(componentId);
          }}
        />
      )}

      {activeTab === 'failure' && (
        <FailureSimulatorTab
          hasTwin={!!tid}
          model={model}
          types={types}
          onFocusComponent={focusComponentInEditor}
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
        currentEnvId={eid}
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
        onAuthChanged={() => {
          reloadBootstrapData();
        }}
      />

      <DialogModal dialog={dialog} onClose={() => setDialog(null)} />
    </div>
  );
}
