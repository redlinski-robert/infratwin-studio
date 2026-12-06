import { useCallback, useEffect, useRef, useState, type MutableRefObject } from 'react';
import { useReactFlow } from '@xyflow/react';
import { api, ApiRequestError } from '../api/client';
import { LayoutSaveBatcher, workspaceStore } from '../state/workspaceStore';
import type {
  AttackSimulationResult,
  BuiltinLayerDef,
  BuiltinOverlayDef,
  BuiltinPresetDef,
  ComponentTypeDef,
  CustomLayerMembershipInput,
  FailureSimulationResult,
  InfraModel,
  LayerDefinitionItem,
  LayerVisMode,
  LayoutAlgorithm,
  SimulationBoundaryPolicy,
  ViewDefinitionItem,
  ViewLayoutResponse,
} from '../types/infratwin';
import { downloadTextFile } from '../utils/format';
import { computeViewAutoLayoutAsync } from '../utils/layout';
import { GRAPH_FIT_MAX_ZOOM } from '../utils/semanticZoom';
import { generateUuid } from '../utils/uuid';
import {
  applySavedViewToWorkspace,
  canEditSavedView,
  captureWorkspaceViewConfig,
  createViewLayoutPatchQueue,
  parseImportedViewBundle,
  resolveLayoutPersistenceTarget,
  slugifyViewKey,
  type ViewLayoutPatchQueue,
} from '../utils/viewConfig';
import { resolveComponentVisibility } from '../utils/visibilityEngine';

export interface HydratedViewLayoutCache {
  viewId: string;
  entries: Array<{ component_uid: string; x: number; y: number; locked: boolean }>;
  camera?: { x: number; y: number; zoom: number } | null;
  layout_algorithm?: LayoutAlgorithm;
}

export interface UseViewAndLayoutControllerParams {
  pid: string;
  tid: string;
  revision: number;
  dirty: boolean;
  types: ComponentTypeDef[];
  groupByHost: boolean;
  hideHostEdges: boolean;
  latestPidRef: MutableRefObject<string>;
  latestTidRef: MutableRefObject<string>;
  latestModelRef: MutableRefObject<InfraModel>;
  simCacheKeyRef: MutableRefObject<string>;
  setGroupByHost: (v: boolean) => void;
  setHideHostEdges: (v: boolean) => void;
  setNotice: (msg: string) => void;
  fail: (err: unknown) => void;
  run: (fn: () => Promise<void>) => Promise<void>;
}

export interface CustomLayerDraft {
  name: string;
  description: string;
  kind?: 'static' | 'group';
  parentGroupId?: string | null;
}

const EMPTY_LAYERS: LayerDefinitionItem[] = [];

/**
 * INFRA-7 / VIEW-MS-A..D1: Manages built-in view registries, project access context (INFRA-369),
 * custom layer memberships, saved views CRUD, per-view layout patch queue, debounced base-twin
 * layout batching, async auto-layout with abort, and view undo/redo persistence.
 */
export function useViewAndLayoutController({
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
}: UseViewAndLayoutControllerParams) {
  const flow = useReactFlow();

  const [savedViews, setSavedViews] = useState<ViewDefinitionItem[]>([]);
  const [defaultViewId, setDefaultViewId] = useState<string | null>(null);
  const [currentUserId, setCurrentUserId] = useState<string | null>(null);
  const [canWritePersonalViews, setCanWritePersonalViews] = useState(false);
  const [canWriteSharedViews, setCanWriteSharedViews] = useState(false);
  const [isProjectAdminViews, setIsProjectAdminViews] = useState(false);
  const [isGlobalAdmin, setIsGlobalAdmin] = useState(false);
  const [autoLayoutRunning, setAutoLayoutRunning] = useState(false);
  const [projectLayers, setProjectLayers] = useState<{ projectId: string; layers: LayerDefinitionItem[] } | null>(null);
  const [layerRefreshError, setLayerRefreshError] = useState<{ projectId: string; message: string } | null>(null);
  const customLayers = projectLayers?.projectId === pid ? projectLayers.layers : EMPTY_LAYERS;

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
  const lastHydratedViewLayoutRef = useRef<HydratedViewLayoutCache | null>(null);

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

  // Hydrate built-in view registries (layers, overlays, presets, workspaces) once on mount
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
    void api
      .getBuiltinWorkspaces()
      .then((reg) => {
        if (reg && Array.isArray(reg.workspaces) && reg.workspaces.length > 0) {
          workspaceStore.setBuiltinWorkspacesRegistry(reg);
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

  useEffect(() => {
    return () => {
      cancelPendingViewLayoutWork();
    };
  }, [cancelPendingViewLayoutWork]);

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
    [latestTidRef]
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
    [flow, latestModelRef]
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
    [applyCachedViewLayoutToModel, latestPidRef]
  );

  const reloadAccessContext = useCallback(async (projectId: string) => {
    const seq = ++accessReqSeqRef.current;
    // INFRA-369: Immediately zero project-scoped view permissions on any project switch (or empty projectId)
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
    [flow, hydrateSavedViewLayout, cancelPendingViewLayoutWork, latestPidRef, setGroupByHost, setHideHostEdges]
  );

  useEffect(() => {
    void reloadSavedViews(pid, true);
  }, [pid, reloadSavedViews]);

  const reloadCustomLayerMemberships = useCallback(async (projectId: string) => {
    if (latestPidRef.current !== projectId) return;
    const seq = ++membershipsReqSeqRef.current;
    if (lastMembershipsPidRef.current !== projectId) {
      lastMembershipsPidRef.current = projectId;
      setProjectLayers(null);
      setLayerRefreshError(null);
      workspaceStore.setCustomMembershipsByUid({}, []);
    }
    if (!projectId) return;
    try {
      const layers = await api.listLayers(projectId);
      if (membershipsReqSeqRef.current !== seq || latestPidRef.current !== projectId) return;
      if (!Array.isArray(layers)) throw new Error('Invalid layer list');
      const custom = layers.filter((layer) => !layer.is_builtin);
      const membershipGroups = await Promise.all(
        custom.filter((layer) => layer.layer_kind !== 'group').map(async (layer) => {
          const rows = await api.listLayerMemberships(projectId, layer.id);
          if (!Array.isArray(rows)) throw new Error('Invalid layer memberships');
          return { layer, rows };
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
      workspaceStore.setCustomMembershipsByUid(byUid, custom);
      setProjectLayers({ projectId, layers: custom });
      setLayerRefreshError(null);
    } catch (error) {
      if (membershipsReqSeqRef.current !== seq || latestPidRef.current !== projectId) return;
      if (error instanceof ApiRequestError && [401, 403, 404].includes(error.status)) {
        setProjectLayers(null);
        workspaceStore.setCustomMembershipsByUid({}, []);
        if (error.status !== 404) {
          setCanWritePersonalViews(false);
          setCanWriteSharedViews(false);
        }
      }
      setLayerRefreshError({ projectId, message: error instanceof Error ? error.message : String(error) });
    }
  }, [latestPidRef]);

  useEffect(() => {
    void reloadCustomLayerMemberships(pid);
  }, [pid, reloadCustomLayerMemberships]);

  const canCreateCustomLayer = Boolean(pid && lastAccessPidRef.current === pid && canWritePersonalViews);
  const canEditCustomLayer = useCallback((layer: LayerDefinitionItem) => {
    if (!pid || lastAccessPidRef.current !== pid || layer.project_id !== pid || layer.is_builtin) return false;
    return layer.scope === 'private'
      ? canWritePersonalViews && layer.owner_user_id === currentUserId
      : canWriteSharedViews;
  }, [pid, canWritePersonalViews, canWriteSharedViews, currentUserId]);

  const refreshLayerAccessAfterFailure = useCallback((projectId: string, error: unknown) => {
    if (error instanceof ApiRequestError && [401, 403, 404].includes(error.status)) {
      void reloadAccessContext(projectId);
      void reloadCustomLayerMemberships(projectId);
    }
  }, [reloadAccessContext, reloadCustomLayerMemberships]);

  const onSaveCustomLayer = useCallback(async (input: CustomLayerDraft, layer?: LayerDefinitionItem) => {
    if (!pid || latestPidRef.current !== pid || (layer ? !canEditCustomLayer(layer) : !canCreateCustomLayer)) return false;
    const name = input.name.trim();
    if (!name) return false;
    const accessSeq = accessReqSeqRef.current;
    const payload = {
      name,
      description: input.description.trim(),
      layer_kind: input.kind ?? layer?.layer_kind ?? 'static',
      parent_group_id: input.parentGroupId === undefined ? layer?.parent_group_id ?? null : input.parentGroupId,
      rules: layer?.rules ?? {},
    } as const;
    try {
      if (layer) {
        await api.updateLayer(pid, layer.id, payload);
      } else {
        const key = `custom-${slugifyViewKey(name).slice(0, 60)}-${generateUuid().slice(0, 8)}`;
        await api.createLayer(pid, { ...payload, key, scope: 'private' });
      }
    } catch (error) {
      if (accessReqSeqRef.current !== accessSeq || latestPidRef.current !== pid) return false;
      refreshLayerAccessAfterFailure(pid, error);
      throw error;
    }
    if (accessReqSeqRef.current !== accessSeq || latestPidRef.current !== pid) return false;
    await reloadCustomLayerMemberships(pid);
    return accessReqSeqRef.current === accessSeq && latestPidRef.current === pid;
  }, [pid, latestPidRef, canEditCustomLayer, canCreateCustomLayer, reloadCustomLayerMemberships, refreshLayerAccessAfterFailure]);

  const onSetCustomLayerMembership = useCallback(async (
    layer: LayerDefinitionItem,
    componentUid: string,
    mode: 'include' | 'exclude' | null
  ) => {
    if (!componentUid || latestPidRef.current !== pid || !canEditCustomLayer(layer)) return false;
    const accessSeq = accessReqSeqRef.current;
    try {
      if (mode === null) {
        await api.deleteLayerMembership(pid, layer.id, componentUid);
      } else {
        await api.setLayerMembership(pid, layer.id, componentUid, mode);
      }
    } catch (error) {
      if (accessReqSeqRef.current !== accessSeq || latestPidRef.current !== pid) return false;
      refreshLayerAccessAfterFailure(pid, error);
      throw error;
    }
    if (accessReqSeqRef.current !== accessSeq || latestPidRef.current !== pid) return false;
    await reloadCustomLayerMemberships(pid);
    return accessReqSeqRef.current === accessSeq && latestPidRef.current === pid;
  }, [pid, latestPidRef, canEditCustomLayer, reloadCustomLayerMemberships, refreshLayerAccessAfterFailure]);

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
    [tid, canEditActiveSavedView, syncHydratedViewLayoutCache, latestPidRef, latestTidRef, latestModelRef, setNotice]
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
          onError: () => undefined,
        });
      }, 450);
    },
    [canEditActiveSavedView, syncHydratedViewLayoutCache, latestPidRef, latestTidRef]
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
    [canEditActiveSavedView, syncHydratedViewLayoutCache, latestPidRef, latestTidRef, latestModelRef, setNotice]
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
    [types, canEditActiveSavedView, syncHydratedViewLayoutCache, flow, latestModelRef, latestPidRef, latestTidRef, setNotice, fail]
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
        if (resetErr !== null) throw resetErr;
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
          setTimeout(() => void flow.fitView({ padding: 0.18, maxZoom: GRAPH_FIT_MAX_ZOOM }), 100);
        }
      });
      return;
    }
    lastHydratedViewLayoutRef.current = null;
    workspaceStore.hydrateViewLayout({}, [], 'manual');
    setNotice('Zresetowano lokalne nadpisania pozycji do ukladu bazowego modelu.');
    setTimeout(() => void flow.fitView({ padding: 0.18, maxZoom: GRAPH_FIT_MAX_ZOOM }), 100);
  }, [canEditActiveSavedView, cancelPendingViewLayoutWork, flow, run, latestPidRef, latestTidRef, setNotice]);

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
          onError: () => undefined,
        });
      } else if (persistTarget === 'base_twin' && tid && Object.keys(res.layoutPositions).length > 0) {
        layoutBatcherRef.current?.enqueue(tid, res.layoutPositions);
      }
    },
    [tid, canEditActiveSavedView, syncHydratedViewLayoutCache, flow, latestModelRef, latestPidRef, latestTidRef]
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

  const handleCloneBuiltinLayer = useCallback(
    async (layer: BuiltinLayerDef) => {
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
    },
    [pid, reloadCustomLayerMemberships, setNotice, fail]
  );

  const handleCloneBuiltinOverlay = useCallback(
    async (overlay: BuiltinOverlayDef) => {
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
    },
    [pid, setNotice, fail]
  );

  const handleCloneBuiltinPreset = useCallback(
    async (preset: BuiltinPresetDef) => {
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
    },
    [pid, tid, reloadSavedViews, setNotice, fail]
  );

  const handleApplyBuiltinPreset = useCallback(() => {
    cancelPendingViewLayoutWork();
    lastHydratedViewLayoutRef.current = null;
  }, [cancelPendingViewLayoutWork]);

  const handleSelectSavedView = useCallback(
    (view: ViewDefinitionItem) => {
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
    },
    [pid, flow, cancelPendingViewLayoutWork, hydrateSavedViewLayout, setGroupByHost, setHideHostEdges, setNotice]
  );

  const handleCreateSavedView = useCallback(
    async (input: {
      name: string;
      description: string;
      scope: 'private' | 'project';
      perspective: 'architecture' | 'environment' | 'location' | 'security' | 'cloud' | 'business' | 'ownership' | 'custom';
    }) => {
      if (!pid) return;
      const viewState = workspaceStore.getState().view;
      const cfg = captureWorkspaceViewConfig(viewState, {
        groupByHost,
        hideHostEdges,
      });
      const baseKey = slugifyViewKey(input.name);
      const existingKeys = new Set(savedViewsRef.current.map((v) => v.key));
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
          onError: () => undefined,
        });
      }
      await reloadSavedViews(pid, false);
      setNotice(`Zapisano widok "${created.name}" (${created.scope}).`);
    },
    [pid, tid, groupByHost, hideHostEdges, cancelPendingViewLayoutWork, syncHydratedViewLayoutCache, reloadSavedViews, latestModelRef, latestPidRef, latestTidRef, setNotice]
  );

  const handleUpdateActiveSavedView = useCallback(
    async (view: ViewDefinitionItem) => {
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
    },
    [pid, groupByHost, hideHostEdges, run, reloadSavedViews, setNotice]
  );

  const handleRenameSavedView = useCallback(
    async (view: ViewDefinitionItem, newName: string) => {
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
    },
    [pid, run, reloadSavedViews, setNotice]
  );

  const handleDuplicateSavedView = useCallback(
    async (view: ViewDefinitionItem) => {
      if (!pid) return;
      await run(async () => {
        const dup = await api.duplicateView(pid, view.id, {
          name: `${view.name} (kopia)`,
          scope: 'private',
        });
        await reloadSavedViews(pid, false);
        setNotice(`Zduplikowano widok jako "${dup.name}".`);
      });
    },
    [pid, run, reloadSavedViews, setNotice]
  );

  const handleShareSavedView = useCallback(
    async (view: ViewDefinitionItem, targetScope: 'private' | 'project') => {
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
    },
    [pid, run, reloadSavedViews, setNotice]
  );

  const handleSetDefaultSavedView = useCallback(
    async (view: ViewDefinitionItem) => {
      if (!pid) return;
      await run(async () => {
        const pref = await api.setDefaultView(pid, view.id);
        setDefaultViewId(pref.default_view_id);
        setNotice(`Ustawiono "${view.name}" jako Twoj domyslny widok projektu.`);
      });
    },
    [pid, run, setNotice]
  );

  const handleExportSavedView = useCallback(
    async (view: ViewDefinitionItem) => {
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
    },
    [pid, run, setNotice]
  );

  const handleImportSavedViewJson = useCallback(
    async (rawJson: string) => {
      if (!pid) return;
      const bundle = parseImportedViewBundle(rawJson);
      const res = await api.importViewBundle(pid, bundle);
      await reloadSavedViews(pid, false);
      setNotice(
        `Zaimportowano pakiet widokow (${res.views_created} widokow, ${res.layers_created} warstw, ${res.overlays_created} nakladek).`
      );
    },
    [pid, reloadSavedViews, setNotice]
  );

  const handleDeleteSavedView = useCallback(
    async (view: ViewDefinitionItem) => {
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
    },
    [pid, defaultViewId, run, cancelPendingViewLayoutWork, reloadSavedViews, setNotice]
  );

  const handleRunScopedSimulation = useCallback(
    async (params: {
      simulationKind: 'attack' | 'failure';
      boundaryPolicy: SimulationBoundaryPolicy;
      visibleComponentIds: string[];
      visibilityByComponentId: Record<string, LayerVisMode>;
      failedComponentIds?: string[];
    }) => {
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
              attackResult: resp.raw_result as AttackSimulationResult,
            });
          } else {
            workspaceStore.putSimulationCache(cacheKeyAtStart, {
              failureResult: resp.raw_result as FailureSimulationResult,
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
    },
    [pid, tid, dirty, revision, run, simCacheKeyRef, latestTidRef, setNotice]
  );

  const resetAuthScopedViewState = useCallback(
    (reloadBootstrapData: () => void) => {
      cancelPendingViewLayoutWork();
      lastHydratedViewLayoutRef.current = null;
      setCurrentUserId(null);
      setIsGlobalAdmin(false);
      setCanWritePersonalViews(false);
      setCanWriteSharedViews(false);
      setIsProjectAdminViews(false);
      setSavedViews([]);
      setDefaultViewId(null);
      setProjectLayers(null);
      setLayerRefreshError(null);
      workspaceStore.setCustomMembershipsByUid({}, []);
      workspaceStore.setActiveViewId(null);
      workspaceStore.hydrateViewLayout({}, [], 'manual');
      reloadBootstrapData();
      void reloadAccessContext(pid);
      if (pid) {
        void reloadCustomLayerMemberships(pid);
        void reloadSavedViews(pid, true, true);
      }
    },
    [pid, cancelPendingViewLayoutWork, reloadAccessContext, reloadCustomLayerMemberships, reloadSavedViews]
  );

  return {
    savedViews,
    customLayers,
    customLayerRefreshError: layerRefreshError?.projectId === pid ? layerRefreshError.message : null,
    reloadCustomLayers: () => { void reloadCustomLayerMemberships(pid); },
    canCreateCustomLayer,
    canEditCustomLayer,
    onSaveCustomLayer,
    onSetCustomLayerMembership,
    defaultViewId,
    currentUserId,
    canWriteSharedViews,
    isProjectAdminViews,
    isGlobalAdmin,
    autoLayoutRunning,
    layoutBatcherRef,
    autoLayoutAbortRef,
    cameraCommitTimerRef,
    lastHydratedViewLayoutRef,
    applyCachedViewLayoutToModel,
    updatePresentationLayout,
    commitNodePositions,
    handleCameraCommit,
    handleTogglePinNode,
    handleApplyAutoLayout,
    handleCancelAutoLayout,
    handleResetViewLayout,
    handleUndoView,
    handleRedoView,
    handleCloneBuiltinLayer,
    handleCloneBuiltinOverlay,
    handleCloneBuiltinPreset,
    handleApplyBuiltinPreset,
    handleSelectSavedView,
    handleCreateSavedView,
    handleUpdateActiveSavedView,
    handleRenameSavedView,
    handleDuplicateSavedView,
    handleShareSavedView,
    handleSetDefaultSavedView,
    handleExportSavedView,
    handleImportSavedViewJson,
    handleDeleteSavedView,
    handleRunScopedSimulation,
    resetAuthScopedViewState,
  };
}
