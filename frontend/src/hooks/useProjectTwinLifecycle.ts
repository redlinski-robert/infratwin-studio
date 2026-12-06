import { useCallback, useEffect, useState, type MutableRefObject } from 'react';
import { useReactFlow } from '@xyflow/react';
import { api } from '../api/client';
import type { DialogConfig } from '../components/DialogModal';
import { LayoutSaveBatcher, workspaceStore } from '../state/workspaceStore';
import type {
  InfraModel,
  LayoutAlgorithm,
  NamedEntity,
  Selection,
  SnapshotSummary,
  TwinEntity,
  WorkspaceTab,
} from '../types/infratwin';
import { downloadTextFile } from '../utils/format';
import { describeGraphStatus } from '../utils/graphStatus';
import { GRAPH_FIT_MAX_ZOOM } from '../utils/semanticZoom';
import type { HydratedViewLayoutCache } from './useViewAndLayoutController';

export type PendingCrossProjectTarget =
  | { kind: 'component'; projectId: string; componentId: string; notifiedVariantChoice?: boolean }
  | { kind: 'snapshot'; projectId: string; snapshotId: string; notifiedVariantChoice?: boolean };

export interface UseProjectTwinLifecycleParams {
  pid: string;
  tid: string;
  revision: number;
  dirty: boolean;
  busy: boolean;
  projects: NamedEntity[];
  twins: TwinEntity[];
  snapshots: SnapshotSummary[];
  model: InfraModel;
  emptyModel: () => InfraModel;
  latestModelRef: MutableRefObject<InfraModel>;
  activeGraphContextRef: MutableRefObject<{ tid: string; revision: number }>;
  layoutBatcherRef: MutableRefObject<LayoutSaveBatcher | null>;
  autoLayoutAbortRef: MutableRefObject<AbortController | null>;
  cameraCommitTimerRef: MutableRefObject<ReturnType<typeof setTimeout> | null>;
  lastHydratedViewLayoutRef: MutableRefObject<HydratedViewLayoutCache | null>;
  applyCachedViewLayoutToModel: (
    viewId: string,
    entries: Array<{ component_uid: string; x: number; y: number; locked: boolean }>,
    algorithm?: LayoutAlgorithm,
    camera?: { x: number; y: number; zoom: number } | null
  ) => void;
  setProjects: (list: NamedEntity[]) => void;
  setTwins: (list: TwinEntity[]) => void;
  setPid: (id: string) => void;
  setTid: (id: string) => void;
  setModel: (m: InfraModel) => void;
  setRevision: (rev: number) => void;
  setDirty: (d: boolean) => void;
  setSelection: (sel: Selection) => void;
  setSnapshots: (snaps: SnapshotSummary[]) => void;
  setPreviousLayout: (prev: Map<string, InfraModel['components'][number]['layout']> | null) => void;
  setAnalysisResult: (res: null) => void;
  setAnalysisOpen: (open: boolean) => void;
  setGraphExplorerOpen: (open: boolean) => void;
  setActiveImpact: (imp: null) => void;
  setModelVulnMatch: (m: null) => void;
  setGraphState: (s: string) => void;
  setActiveTab: (tab: WorkspaceTab) => void;
  setDialog: (dlg: DialogConfig | null) => void;
  setNotice: (msg: string) => void;
  fail: (err: unknown) => void;
  run: (fn: () => Promise<void>) => Promise<void>;
  mutateModel: (fn: (m: InfraModel) => InfraModel) => void;
  inspectModelResource: (componentId: string, fieldKey?: string, profile?: string) => void;
}

/**
 * INFRA-7: Encapsulates Project & Twin CRUD, saving revisions, snapshot restore,
 * quick-start templates/variants, file import/export, and cross-project Event Explorer deep links.
 */
export function useProjectTwinLifecycle({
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
  layoutBatcherRef,
  autoLayoutAbortRef,
  cameraCommitTimerRef,
  lastHydratedViewLayoutRef,
  applyCachedViewLayoutToModel,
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
}: UseProjectTwinLifecycleParams) {
  const flow = useReactFlow();
  const [pendingEventTarget, setPendingEventTarget] = useState<PendingCrossProjectTarget | null>(null);
  const [twinsLoadedPid, setTwinsLoadedPid] = useState<string>('');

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
    [
      layoutBatcherRef,
      autoLayoutAbortRef,
      cameraCommitTimerRef,
      emptyModel,
      setTid,
      setPreviousLayout,
      setModel,
      setRevision,
      setDirty,
      setSelection,
      setSnapshots,
      setAnalysisResult,
      setAnalysisOpen,
      setGraphExplorerOpen,
      setActiveImpact,
      setModelVulnMatch,
      setGraphState,
    ]
  );

  const guardUnsaved = useCallback(
    (action: () => void) => {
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
    },
    [dirty, setDialog]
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
    [mutateModel, run, setSelection, setActiveTab, setNotice]
  );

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
          void flow.fitView({ padding: 0.18, maxZoom: GRAPH_FIT_MAX_ZOOM });
        }
      }, 120);
    },
    [
      clearTwinState,
      flow,
      applyCachedViewLayoutToModel,
      latestModelRef,
      lastHydratedViewLayoutRef,
      setTid,
      setModel,
      setRevision,
      setSnapshots,
      setGraphState,
    ]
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
          const active = activeGraphContextRef.current;
          if (active.tid === tid && active.revision === updated.revision) {
            setGraphState(describeGraphStatus(g.revision, updated.revision));
          }
        } catch {
          // worker might still be processing; user can click refresh anytime
        }
      }, 2200);
    });
  }, [tid, dirty, model, revision, run, activeGraphContextRef, setModel, setRevision, setDirty, setGraphState, setNotice]);

  const handleSelectProject = useCallback(
    (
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
    },
    [guardUnsaved, run, clearTwinState, loadTwin, setActiveTab, setPid, setTwins]
  );

  // Resolve deferred cross-project Event Explorer component/snapshot navigation once target project & twin finish loading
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
    setActiveTab,
    setNotice,
  ]);

  const handleSelectTwin = useCallback(
    (id: string) => {
      guardUnsaved(() => {
        void run(() => loadTwin(id));
      });
    },
    [guardUnsaved, run, loadTwin]
  );

  const handleCreateEntity = useCallback(
    (kind: 'project' | 'twin') => {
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
    },
    [guardUnsaved, setDialog, run, clearTwinState, loadTwin, pid, setProjects, setPid, setTwins]
  );

  const handleRenameEntity = useCallback(
    (kind: 'projects' | 'twins', id: string) => {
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
    },
    [projects, twins, pid, setDialog, run, setProjects, setTwins]
  );

  const handleDeleteEntity = useCallback(
    (kind: 'projects' | 'twins', id: string) => {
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
    },
    [pid, setDialog, run, clearTwinState, setProjects, setPid, setTwins]
  );

  const handleQuickStartTemplate = useCallback(
    (templateKey: string, templateName: string) => {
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
    },
    [projects, run, setProjects, setPid, setTwins, loadTwin, setNotice]
  );

  const handleQuickStartEmptyVariant = useCallback(
    (preset: 'baseline' | 'scenario' | 'new_project') => {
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
    },
    [pid, projects, run, setProjects, setPid, setTwins, loadTwin, setNotice]
  );

  const handleImportFile = useCallback(
    async (file: File) => {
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
          setTimeout(() => flow.fitView({ padding: 0.18, maxZoom: GRAPH_FIT_MAX_ZOOM }), 120);
        });
      } catch (e) {
        fail(e);
      }
    },
    [run, mutateModel, setSelection, setNotice, flow, fail]
  );

  const handleExportYaml = useCallback(() => {
    void run(async () => {
      const yamlText = await api.exportModelYaml(model);
      const name = twins.find((t) => t.id === tid)?.name ?? 'infratwin-model';
      downloadTextFile(`${name}.yaml`, yamlText, 'application/x-yaml');
    });
  }, [run, model, twins, tid]);

  const handleLoadTemplate = useCallback(
    (key: string) => {
      guardUnsaved(() => {
        void run(async () => {
          const tpl = await api.getTemplate(key);
          mutateModel(() => tpl.model);
          setSelection(null);
          setNotice(`Wczytano szablon „${tpl.name}”. Kliknij „Zapisz”, aby utrwalić.`);
          setTimeout(() => flow.fitView({ padding: 0.18, maxZoom: GRAPH_FIT_MAX_ZOOM }), 120);
        });
      });
    },
    [guardUnsaved, run, mutateModel, setSelection, setNotice, flow]
  );

  return {
    guardUnsaved,
    loadTwin,
    saveCurrentModel,
    loadSnapshotIntoEditor,
    handleSelectProject,
    handleSelectTwin,
    handleCreateEntity,
    handleRenameEntity,
    handleDeleteEntity,
    handleQuickStartTemplate,
    handleQuickStartEmptyVariant,
    handleImportFile,
    handleExportYaml,
    handleLoadTemplate,
  };
}
