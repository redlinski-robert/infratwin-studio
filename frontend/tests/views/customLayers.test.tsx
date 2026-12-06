import { act, renderHook, waitFor } from '@testing-library/react';
import { ReactFlowProvider } from '@xyflow/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { useViewAndLayoutController } from '../../src/hooks/useViewAndLayoutController';
import { workspaceStore } from '../../src/state/workspaceStore';
import type { LayerDefinitionItem } from '../../src/types/infratwin';

const projectId = 'project-1';
const actorId = 'viewer-1';
const componentUid = 'component-1';
const parentGroupId = 'group-1';
const layerPath = `/api/v1/projects/${projectId}/layers`;
const ownLayer: LayerDefinitionItem = {
  id: 'own-layer', project_id: projectId, parent_group_id: parentGroupId, key: 'own-layer',
  name: 'Monitored servers', layer_kind: 'hybrid', scope: 'private', owner_user_id: actorId,
  description: 'Existing rule', rules: { field: 'category', op: 'eq', value: 'Compute' }, version: 1, is_builtin: false,
};
const sharedLayer: LayerDefinitionItem = { ...ownLayer, id: 'shared-layer', scope: 'project', owner_user_id: 'another-user' };

function renderController() {
  const props: Parameters<typeof useViewAndLayoutController>[0] = {
    pid: projectId, tid: '', revision: 1, dirty: false, types: [], groupByHost: false, hideHostEdges: false,
    latestPidRef: { current: projectId }, latestTidRef: { current: '' },
    latestModelRef: { current: { schema_version: '0.1', components: [], relationships: [] } },
    simCacheKeyRef: { current: '' },
    setGroupByHost: vi.fn(), setHideHostEdges: vi.fn(), setNotice: vi.fn(), fail: vi.fn(),
    run: async (fn) => { await fn(); },
  };
  return renderHook(() => useViewAndLayoutController(props), { wrapper: ReactFlowProvider });
}

describe('Project custom layers', () => {
  beforeEach(() => workspaceStore.reset());
  afterEach(() => vi.unstubAllGlobals());

  it('creates a personal layer and preserves existing scope, kind and rules during rename', async () => {
    let layers = [ownLayer, sharedLayer];
    const fetchMock = vi.fn(async (path: string, init?: RequestInit) => {
      if (path.includes('/access/status')) {
        return Response.json({ auth_mode: 'rbac', actor: { id: actorId }, project_permissions: ['view:read', 'view:write_personal'] });
      }
      const payload = typeof init?.body === 'string' ? JSON.parse(init.body) : {};
      if (path === `${layerPath}/${ownLayer.id}` && init?.method === 'PUT') {
        const updated = { ...ownLayer, ...payload };
        layers = [updated, sharedLayer];
        return Response.json(updated);
      }
      if (path === layerPath && init?.method === 'POST') {
        const created = { ...ownLayer, ...payload, id: 'new-layer' };
        layers = [...layers, created];
        return Response.json(created, { status: 201 });
      }
      return Response.json(path === layerPath ? layers : []);
    });
    vi.stubGlobal('fetch', fetchMock);
    const { result } = renderController();
    await waitFor(() => {
      expect(result.current.canCreateCustomLayer).toBe(true);
      expect(result.current.customLayers).toHaveLength(2);
    });
    expect(result.current.canEditCustomLayer(ownLayer)).toBe(true);
    expect(result.current.canEditCustomLayer(sharedLayer)).toBe(false);

    await act(async () => {
      expect(await result.current.onSaveCustomLayer({ name: 'Shared rename', description: '' }, sharedLayer)).toBe(false);
      expect(await result.current.onSaveCustomLayer({ name: 'Renamed', description: 'Updated' }, ownLayer)).toBe(true);
      expect(await result.current.onSaveCustomLayer({ name: 'Group', description: '', kind: 'group', parentGroupId })).toBe(true);
    });

    const writes = fetchMock.mock.calls
      .filter(([, init]) => init?.method === 'POST' || init?.method === 'PUT')
      .map(([path, init]) => [path, JSON.parse(init?.body as string)]);
    expect(writes).toEqual([
      [`${layerPath}/${ownLayer.id}`, { name: 'Renamed', description: 'Updated', layer_kind: ownLayer.layer_kind, parent_group_id: parentGroupId, rules: ownLayer.rules }],
      [layerPath, { key: expect.stringMatching(/^custom-group-[0-9a-f]{8}$/), name: 'Group', description: '', layer_kind: 'group', scope: 'private', parent_group_id: parentGroupId, rules: {} }],
    ]);
    expect(result.current.customLayers.map(({ name }) => name)).toEqual(['Renamed', 'Monitored servers', 'Group']);
  });

  it('refreshes persisted membership changes and surfaces denied requests', async () => {
    let membership: 'include' | 'exclude' | null = null;
    let backendAllowsWrite = true;
    const memberPath = `${layerPath}/${ownLayer.id}/memberships`;
    const fetchMock = vi.fn(async (path: string, init?: RequestInit) => {
      if (path.includes('/access/status')) {
        return Response.json({ auth_mode: 'rbac', actor: { id: actorId }, project_permissions: ['view:read', 'view:write_personal'] });
      }
      if (path === layerPath) return Response.json([ownLayer]);
      if (path === memberPath && init?.method === 'POST') {
        if (!backendAllowsWrite) return Response.json({ detail: 'Write denied' }, { status: 403 });
        const payload = JSON.parse(init.body as string);
        expect(payload).toEqual({ component_uid: componentUid, mode: 'include' });
        membership = payload.mode;
        return Response.json({ component_uid: componentUid, mode: membership }, { status: 201 });
      }
      if (path === `${memberPath}/${componentUid}` && init?.method === 'DELETE') {
        membership = null;
        return new Response(null, { status: 204 });
      }
      if (path === memberPath && membership) return Response.json([{ component_uid: componentUid, mode: membership }]);
      return Response.json([]);
    });
    vi.stubGlobal('fetch', fetchMock);
    const { result } = renderController();
    await waitFor(() => expect(result.current.canEditCustomLayer(ownLayer)).toBe(true));

    await act(async () => {
      expect(await result.current.onSetCustomLayerMembership(ownLayer, componentUid, 'include')).toBe(true);
    });
    expect(workspaceStore.getState().view.customMembershipsByUid[componentUid]).toEqual([
      expect.objectContaining({ layer_id: ownLayer.id, mode: 'include' }),
    ]);

    backendAllowsWrite = false;
    await expect(result.current.onSetCustomLayerMembership(ownLayer, componentUid, 'exclude')).rejects.toMatchObject({ status: 403 });
    expect(workspaceStore.getState().view.customMembershipsByUid[componentUid][0].mode).toBe('include');

    await act(async () => {
      expect(await result.current.onSetCustomLayerMembership(ownLayer, componentUid, null)).toBe(true);
    });
    expect(workspaceStore.getState().view.customMembershipsByUid[componentUid]).toBeUndefined();
    expect(workspaceStore.getState().domain.dirty).toBe(false);
  });

  it('surfaces custom layer refresh errors and recovers cleanly on retry', async () => {
    let failLayers = true;
    const fetchMock = vi.fn(async (path: string) => {
      if (path.includes('/access/status')) {
        return Response.json({ auth_mode: 'rbac', actor: { id: actorId }, project_permissions: ['view:read'] });
      }
      if (path === layerPath) {
        if (failLayers) return Response.json({ detail: 'Temporary backend outage' }, { status: 503 });
        return Response.json([ownLayer]);
      }
      return Response.json([]);
    });
    vi.stubGlobal('fetch', fetchMock);
    const { result } = renderController();
    await waitFor(() => {
      expect(result.current.customLayerRefreshError).toContain('Temporary backend outage');
    });

    failLayers = false;
    act(() => {
      result.current.reloadCustomLayers();
    });
    await waitFor(() => {
      expect(result.current.customLayerRefreshError).toBeNull();
      expect(result.current.customLayers).toHaveLength(1);
    });
  });
});
