import { act, renderHook, waitFor } from '@testing-library/react';
import { ReactFlowProvider } from '@xyflow/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { useViewAndLayoutController } from '../../src/hooks/useViewAndLayoutController';
import { workspaceStore } from '../../src/state/workspaceStore';
import type { ViewDefinitionItem } from '../../src/types/infratwin';

const projectId = 'project-1';
const twinId = 'twin-1';
const actorId = 'viewer-1';
const viewsPath = `/api/v1/projects/${projectId}/views`;

const ownView: ViewDefinitionItem = {
  id: 'own-view',
  project_id: projectId,
  twin_id: twinId,
  key: 'moj-widok',
  name: 'Mój widok',
  view_mode: 'live',
  perspective: 'custom',
  scope: 'private',
  owner_user_id: actorId,
  snapshot_id: null,
  simulation_run_id: null,
  description: '',
  config: {
    layer_visibility: { physical_infrastructure: 'hidden' },
    active_overlay_key: 'sec_vulnerabilities',
    edge_visibility_mode: 'all',
    group_by_host: true,
  },
  view_version: 1,
  is_default: false,
};

const sharedView: ViewDefinitionItem = {
  ...ownView,
  id: 'shared-view',
  key: 'shared-view',
  name: 'Shared view',
  scope: 'project',
  owner_user_id: 'another-user',
};

function renderController(setGroupByHost = vi.fn()) {
  const props: Parameters<typeof useViewAndLayoutController>[0] = {
    pid: projectId,
    tid: twinId,
    types: [],
    groupByHost: false,
    latestPidRef: { current: projectId },
    latestTidRef: { current: twinId },
    latestModelRef: {
      current: {
        schema_version: '0.1',
        components: [
          {
            id: 'c1',
            name: 'Web 1',
            type_key: 'nginx',
            type_version: 1,
            properties: {},
            layout: { x: 10, y: 20 },
          },
        ],
        relationships: [],
      },
    },
    setGroupByHost,
    setNotice: vi.fn(),
    fail: vi.fn(),
    run: async (fn) => {
      await fn();
    },
  };
  return renderHook(() => useViewAndLayoutController(props), { wrapper: ReactFlowProvider });
}

describe('useViewAndLayoutController (Saved Views Lite & Base-Twin Layout)', () => {
  beforeEach(() => {
    workspaceStore.reset();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('loads saved views, enforces RBAC edit checks, and supports create/select/update/delete without touching domain', async () => {
    let views: ViewDefinitionItem[] = [ownView, sharedView];
    const fetchMock = vi.fn(async (path: string, init?: RequestInit) => {
      if (path.includes('/access/status')) {
        return Response.json({
          auth_mode: 'rbac',
          actor: { id: actorId },
          project_permissions: ['view:read', 'view:write_personal'],
        });
      }
      if (path === viewsPath && init?.method === 'POST') {
        const payload = JSON.parse(init.body as string);
        const created: ViewDefinitionItem = {
          ...ownView,
          id: 'created-view',
          key: payload.key,
          name: payload.name,
          config: payload.config,
        };
        views = [...views, created];
        return Response.json(created, { status: 201 });
      }
      if (path === `${viewsPath}/${ownView.id}` && init?.method === 'PUT') {
        const payload = JSON.parse(init.body as string);
        const updated: ViewDefinitionItem = {
          ...ownView,
          ...payload,
          view_version: ownView.view_version + 1,
        };
        views = views.map((v) => (v.id === ownView.id ? updated : v));
        return Response.json(updated);
      }
      if (path === `${viewsPath}/${ownView.id}` && init?.method === 'DELETE') {
        views = views.filter((v) => v.id !== ownView.id);
        return new Response(null, { status: 204 });
      }
      if (path === viewsPath) {
        return Response.json(views);
      }
      return Response.json({});
    });
    vi.stubGlobal('fetch', fetchMock);

    const setGroupByHost = vi.fn();
    const { result } = renderController(setGroupByHost);
    await waitFor(() => {
      expect(result.current.canWritePersonalViews).toBe(true);
      expect(result.current.savedViews).toHaveLength(2);
    });
    expect(result.current.canEditView(ownView)).toBe(true);
    expect(result.current.canEditView(sharedView)).toBe(false);

    // Select ownView -> applies layers, overlay, groupByHost, and preserves base layout positions
    workspaceStore.updatePresentationLayout({ c1: { x: 250, y: 120 } });
    act(() => {
      result.current.handleSelectSavedView(ownView);
    });
    expect(workspaceStore.getState().view.activeViewId).toBe(ownView.id);
    expect(workspaceStore.getState().view.layerVisibility.physical_infrastructure).toBe('hidden');
    expect(workspaceStore.getState().view.activeOverlayKey).toBe('sec_vulnerabilities');
    expect(workspaceStore.getState().view.layoutPositions.c1).toEqual({ x: 250, y: 120 });
    expect(setGroupByHost).toHaveBeenCalledWith(true);

    // Create a new Saved View Lite by name
    await act(async () => {
      await result.current.handleCreateSavedView('Audyt Sieci');
    });
    await waitFor(() => {
      expect(result.current.savedViews.some((v) => v.name === 'Audyt Sieci')).toBe(true);
    });
    expect(workspaceStore.getState().view.activeViewId).toBe('created-view');

    // Update ownView and then delete it
    await act(async () => {
      await result.current.handleUpdateActiveSavedView(ownView);
      await result.current.handleDeleteSavedView(ownView);
    });
    await waitFor(() => {
      expect(result.current.savedViews.some((v) => v.id === ownView.id)).toBe(false);
    });
    expect(workspaceStore.getState().domain.dirty).toBe(false);
  });

  it('persists node position commits strictly to base twin layout endpoint even when a saved view is active', async () => {
    const fetchMock = vi.fn(async (path: string, init?: RequestInit) => {
      if (path.includes('/access/status')) {
        return Response.json({ auth_mode: 'single_user', actor: { id: actorId, is_admin: true } });
      }
      if (path === viewsPath) {
        return Response.json([ownView]);
      }
      if (path === `/api/v1/twins/${twinId}/layout` && init?.method === 'PUT') {
        return Response.json({ updated_count: 1 });
      }
      return Response.json({});
    });
    vi.stubGlobal('fetch', fetchMock);

    const { result } = renderController();
    await waitFor(() => {
      expect(result.current.savedViews).toHaveLength(1);
    });

    act(() => {
      result.current.handleSelectSavedView(ownView);
      result.current.commitNodePositions(new Map([['c1', { x: 400, y: 300 }]]));
    });
    await act(async () => {
      await result.current.layoutBatcherRef.current?.flush();
    });

    const layoutCalls = fetchMock.mock.calls.filter(
      ([path, init]) => typeof path === 'string' && path.includes('/layout') && init?.method === 'PUT'
    );
    expect(layoutCalls).toHaveLength(1);
    expect(layoutCalls[0][0]).toBe(`/api/v1/twins/${twinId}/layout`);
    expect(JSON.parse(layoutCalls[0][1]?.body as string)).toEqual({
      positions: { c1: { x: 400, y: 300 } },
    });
    expect(workspaceStore.getState().view.layoutDirty).toBe(false);
  });
});
