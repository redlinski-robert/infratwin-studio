import { useCallback, useEffect, useRef, useState, type MutableRefObject } from 'react';
import { useReactFlow } from '@xyflow/react';
import { api } from '../api/client';
import { LayoutSaveBatcher, workspaceStore } from '../state/workspaceStore';
import type {
  ComponentTypeDef,
  InfraModel,
  LayoutAlgorithm,
  ViewDefinitionItem,
} from '../types/infratwin';
import { computeViewAutoLayoutAsync } from '../utils/layout';
import { GRAPH_FIT_MAX_ZOOM } from '../utils/semanticZoom';
import {
  applySavedViewToWorkspace,
  canEditSavedView,
  captureWorkspaceViewConfig,
  slugifyViewKey,
} from '../utils/viewConfig';

export interface UseViewAndLayoutControllerParams {
  pid: string;
  tid: string;
  types: ComponentTypeDef[];
  groupByHost: boolean;
  latestPidRef: MutableRefObject<string>;
  latestTidRef: MutableRefObject<string>;
  latestModelRef: MutableRefObject<InfraModel>;
  setGroupByHost: (v: boolean) => void;
  setNotice: (msg: string) => void;
  fail: (err: unknown) => void;
  run: (fn: () => Promise<void>) => Promise<void>;
}

/**
 * Streamlined View & Layout controller:
 * - Hydrates built-in registries (layers, overlays, presets)
 * - Persists node positions strictly per Twin (`PUT /twins/{tid}/layout`) via debounced LayoutSaveBatcher
 * - Runs cancellable Auto-layout (`layered` / `hierarchical`)
 * - Manages lightweight Saved Views Lite bookmarks (create, select, update, delete)
 */
export function useViewAndLayoutController({
  pid,
  tid,
  types,
  groupByHost,
  latestPidRef,
  latestTidRef,
  latestModelRef,
  setGroupByHost,
  setNotice,
  fail,
  run,
}: UseViewAndLayoutControllerParams) {
  const flow = useReactFlow();

  const [savedViews, setSavedViews] = useState<ViewDefinitionItem[]>([]);
  const [currentUserId, setCurrentUserId] = useState<string | null>(null);
  const [canWritePersonalViews, setCanWritePersonalViews] = useState(false);
  const [canWriteSharedViews, setCanWriteSharedViews] = useState(false);
  const [isProjectAdminViews, setIsProjectAdminViews] = useState(false);
  const [isGlobalAdmin, setIsGlobalAdmin] = useState(false);
  const [autoLayoutRunning, setAutoLayoutRunning] = useState(false);

  const savedViewsRef = useRef(savedViews);
  savedViewsRef.current = savedViews;
  const currentUserIdRef = useRef(currentUserId);
  currentUserIdRef.current = currentUserId;
  const canWriteSharedViewsRef = useRef(canWriteSharedViews);
  canWriteSharedViewsRef.current = canWriteSharedViews;
  const isProjectAdminViewsRef = useRef(isProjectAdminViews);
  isProjectAdminViewsRef.current = isProjectAdminViews;

  const accessReqSeqRef = useRef(0);
  const lastAccessPidRef = useRef('');
  const savedViewsReqSeqRef = useRef(0);
  const lastSavedViewsPidRef = useRef('');
  const autoLayoutAbortRef = useRef<AbortController | null>(null);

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

  // Hydrate built-in view registries once on mount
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
      .catch(() => undefined);
    api
      .getBuiltinOverlays()
      .then((reg) => {
        if (Array.isArray(reg?.overlays) && reg.overlays.length > 0) {
          workspaceStore.setBuiltinOverlaysRegistry(reg);
        } else {
          warnInvalidRegistry('/views/builtin-overlays');
        }
      })
      .catch(() => undefined);
    api
      .getBuiltinPresets()
      .then((reg) => {
        if (Array.isArray(reg?.presets) && reg.presets.length > 0) {
          workspaceStore.setBuiltinPresetsRegistry(reg);
        } else {
          warnInvalidRegistry('/views/builtin-presets');
        }
      })
      .catch(() => undefined);
  }, []);

  // Flush pending base-twin layout changes on page unload or twin switch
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

  useEffect(() => {
    return () => {
      autoLayoutAbortRef.current?.abort();
    };
  }, []);

  const canEditView = useCallback((view: ViewDefinitionItem | null | undefined): boolean => {
    return canEditSavedView(view, {
      canWriteSharedViews: canWriteSharedViewsRef.current,
      isProjectAdminViews: isProjectAdminViewsRef.current,
      currentUserId: currentUserIdRef.current,
    });
  }, []);

  const reloadAccessContext = useCallback(async (projectId: string) => {
    const seq = ++accessReqSeqRef.current;
    if (lastAccessPidRef.current !== projectId || !projectId) {
      lastAccessPidRef.current = projectId;
      setCanWritePersonalViews(false);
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
      setIsGlobalAdmin(isSingleOrAdmin);
      setCanWritePersonalViews(isSingleOrAdmin || perms.includes('view:write_personal'));
      setCanWriteSharedViews(isSingleOrAdmin || perms.includes('view:write_shared'));
      setIsProjectAdminViews(isSingleOrAdmin || status?.project_role === 'admin');
    } catch {
      if (accessReqSeqRef.current === seq && latestPidRef.current === projectId) {
        setCurrentUserId(null);
        setIsGlobalAdmin(false);
        setCanWritePersonalViews(false);
        setCanWriteSharedViews(false);
        setIsProjectAdminViews(false);
      }
    }
  }, [latestPidRef]);

  useEffect(() => {
    void reloadAccessContext(pid);
  }, [pid, reloadAccessContext]);

  const reloadSavedViews = useCallback(
    async (projectId: string, forceReset = false) => {
      const seq = ++savedViewsReqSeqRef.current;
      const projectSwitched = lastSavedViewsPidRef.current !== projectId;
      if (projectSwitched || forceReset) {
        lastSavedViewsPidRef.current = projectId;
        setSavedViews([]);
        workspaceStore.setActiveViewId(null);
      }
      if (!projectId) return;
      try {
        const viewsList = await api.listViews(projectId);
        if (savedViewsReqSeqRef.current !== seq || latestPidRef.current !== projectId) return;
        const safeViews = Array.isArray(viewsList) ? viewsList : [];
        setSavedViews(safeViews);
      } catch {
        if (savedViewsReqSeqRef.current === seq && latestPidRef.current === projectId) {
          setSavedViews([]);
        }
      }
    },
    [latestPidRef]
  );

  useEffect(() => {
    void reloadSavedViews(pid);
  }, [pid, reloadSavedViews]);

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

  const commitNodePositions = useCallback(
    (posMap: Map<string, { x: number; y: number }>) => {
      if (posMap.size === 0) return;
      const posRecord: Record<string, { x: number; y: number }> = {};
      posMap.forEach((pos, id) => {
        posRecord[id] = pos;
      });
      workspaceStore.updatePresentationLayout(posRecord);
      if (tid) {
        layoutBatcherRef.current?.enqueue(tid, posRecord);
      }
    },
    [tid]
  );

  const handleApplyAutoLayout = useCallback(
    async (algorithm: Exclude<LayoutAlgorithm, 'manual'>) => {
      const currentModel = latestModelRef.current;
      if (currentModel.components.length === 0) return;
      autoLayoutAbortRef.current?.abort();
      const ctrl = new AbortController();
      autoLayoutAbortRef.current = ctrl;
      const startTid = latestTidRef.current;
      setAutoLayoutRunning(true);
      try {
        const viewState = workspaceStore.getState().view;
        const currentPositions: Record<string, { x: number; y: number }> = {};
        for (const comp of currentModel.components) {
          currentPositions[comp.id] = viewState.layoutPositions[comp.id] ?? comp.layout;
        }
        const nextPositions = await computeViewAutoLayoutAsync(
          currentModel,
          types,
          algorithm,
          new Set<string>(),
          currentPositions,
          ctrl.signal
        );
        if (ctrl.signal.aborted || latestTidRef.current !== startTid) {
          return;
        }
        workspaceStore.applyAutoLayoutPositions(nextPositions, algorithm);
        setNotice(`Zastosowano automatyczny uklad (${algorithm}).`);
        if (startTid) {
          layoutBatcherRef.current?.enqueue(startTid, nextPositions);
        }
        setTimeout(() => void flow.fitView({ padding: 0.18, maxZoom: GRAPH_FIT_MAX_ZOOM }), 100);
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
    [types, flow, latestModelRef, latestTidRef, setNotice, fail]
  );

  const handleCancelAutoLayout = useCallback(() => {
    autoLayoutAbortRef.current?.abort();
    autoLayoutAbortRef.current = null;
    setAutoLayoutRunning(false);
  }, []);

  const handleSelectSavedView = useCallback(
    (view: ViewDefinitionItem) => {
      applySavedViewToWorkspace(view, { onGroupByHost: setGroupByHost });
      setNotice(`Zaladowano zapisany widok "${view.name}".`);
    },
    [setGroupByHost, setNotice]
  );

  const handleCreateSavedView = useCallback(
    async (name: string) => {
      if (!pid) return;
      const trimmed = name.trim();
      if (!trimmed) return;
      const viewState = workspaceStore.getState().view;
      const cfg = captureWorkspaceViewConfig(viewState, { groupByHost });
      const baseKey = slugifyViewKey(trimmed);
      const existingKeys = new Set(savedViewsRef.current.map((v) => v.key));
      let key = baseKey;
      let idx = 2;
      while (existingKeys.has(key)) {
        key = `${baseKey.slice(0, 72)}-${idx}`;
        idx += 1;
      }
      const created = await api.createView(pid, {
        key,
        name: trimmed,
        twin_id: tid || null,
        view_mode: 'live',
        perspective: 'custom',
        scope: 'private',
        description: '',
        config: cfg as unknown as Record<string, unknown>,
      });
      workspaceStore.setActiveViewId(created.id);
      await reloadSavedViews(pid, false);
      setNotice(`Zapisano widok "${created.name}".`);
    },
    [pid, tid, groupByHost, reloadSavedViews, setNotice]
  );

  const handleUpdateActiveSavedView = useCallback(
    async (view: ViewDefinitionItem) => {
      if (!pid) return;
      await run(async () => {
        const cfg = captureWorkspaceViewConfig(workspaceStore.getState().view, { groupByHost });
        const updated = await api.updateView(pid, view.id, {
          expected_view_version: view.view_version,
          name: view.name,
          view_mode: view.view_mode,
          perspective: 'custom',
          scope: view.scope,
          description: view.description,
          config: cfg as unknown as Record<string, unknown>,
          is_default: view.is_default,
        });
        await reloadSavedViews(pid, false);
        setNotice(`Zaktualizowano widok "${updated.name}".`);
      });
    },
    [pid, groupByHost, run, reloadSavedViews, setNotice]
  );

  const handleDeleteSavedView = useCallback(
    async (view: ViewDefinitionItem) => {
      if (!pid) return;
      await run(async () => {
        await api.deleteView(pid, view.id);
        if (workspaceStore.getState().view.activeViewId === view.id) {
          workspaceStore.setActiveViewId(null);
        }
        await reloadSavedViews(pid, false);
        setNotice(`Usunieto zapisany widok "${view.name}".`);
      });
    },
    [pid, run, reloadSavedViews, setNotice]
  );

  const resetAuthScopedViewState = useCallback(
    (reloadBootstrapData: () => void) => {
      autoLayoutAbortRef.current?.abort();
      setCurrentUserId(null);
      setIsGlobalAdmin(false);
      setCanWritePersonalViews(false);
      setCanWriteSharedViews(false);
      setIsProjectAdminViews(false);
      setSavedViews([]);
      workspaceStore.setActiveViewId(null);
      workspaceStore.clearLayoutPositions();
      reloadBootstrapData();
      void reloadAccessContext(pid);
      if (pid) {
        void reloadSavedViews(pid, true);
      }
    },
    [pid, reloadAccessContext, reloadSavedViews]
  );

  return {
    savedViews,
    currentUserId,
    canWritePersonalViews,
    canWriteSharedViews,
    isProjectAdminViews,
    isGlobalAdmin,
    autoLayoutRunning,
    layoutBatcherRef,
    autoLayoutAbortRef,
    canEditView,
    updatePresentationLayout,
    commitNodePositions,
    handleApplyAutoLayout,
    handleCancelAutoLayout,
    handleSelectSavedView,
    handleCreateSavedView,
    handleUpdateActiveSavedView,
    handleDeleteSavedView,
    resetAuthScopedViewState,
  };
}
