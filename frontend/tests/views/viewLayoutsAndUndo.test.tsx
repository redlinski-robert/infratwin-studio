/**
 * VIEW-MS-D2 (INFRA-177): Tests for independent per-view positions & pins,
 * zero position recalculation on layer hide, multi-mode explicit auto-layout
 * honoring pinned nodes & AbortSignal, and presentation Undo/Redo stack.
 */
import { beforeEach, describe, expect, it } from 'vitest';
import type { ComponentTypeDef, InfraModel, LayoutAlgorithm } from '../../src/types/infratwin';
import { workspaceStore } from '../../src/state/workspaceStore';
import {
  AUTO_LAYOUT_MODES,
  computeViewAutoLayout,
  computeViewAutoLayoutAsync,
} from '../../src/utils/layout';
import {
  canEditSavedView,
  createViewLayoutPatchQueue,
  resolveLayoutPersistenceTarget,
} from '../../src/utils/viewConfig';
import { getBuiltinPresetByKey } from '../../src/utils/builtinPresets';

const SAMPLE_TYPES: ComponentTypeDef[] = [
  {
    key: 'firewall',
    version: 1,
    label: 'Firewall',
    category: 'Security',
    resource_role: 'consumer',
    schema: { properties: {} },
  },
  {
    key: 'web_app',
    version: 1,
    label: 'Web App',
    category: 'App',
    resource_role: 'consumer',
    schema: { properties: {} },
  },
  {
    key: 'postgresql',
    version: 1,
    label: 'PostgreSQL',
    category: 'Data',
    resource_role: 'consumer',
    schema: { properties: {} },
  },
  {
    key: 'server',
    version: 1,
    label: 'Server',
    category: 'Compute',
    resource_role: 'provider',
    schema: { properties: {} },
  },
];

function makeSampleModel(): InfraModel {
  return {
    schema_version: '0.1',
    components: [
      {
        id: 'fw1',
        component_uid: 'uid-fw1',
        name: 'Edge FW',
        type_key: 'firewall',
        type_version: 1,
        properties: { zone: 'dmz', environment: 'prod', location: 'dc-waw', business_domain: 'core' },
        layout: { x: 10, y: 20 },
      },
      {
        id: 'app1',
        component_uid: 'uid-app1',
        name: 'Billing API',
        type_key: 'web_app',
        type_version: 1,
        properties: { zone: 'app', environment: 'prod', location: 'dc-waw', business_domain: 'billing' },
        layout: { x: 210, y: 20 },
      },
      {
        id: 'db1',
        component_uid: 'uid-db1',
        name: 'Primary DB',
        type_key: 'postgresql',
        type_version: 1,
        properties: { zone: 'data', environment: 'staging', location: 'eu-central', business_domain: 'billing' },
        layout: { x: 410, y: 20 },
      },
      {
        id: 'srv1',
        component_uid: 'uid-srv1',
        name: 'Host 01',
        type_key: 'server',
        type_version: 1,
        properties: { zone: 'app', environment: 'prod', location: 'dc-waw', business_domain: 'infra' },
        layout: { x: 210, y: 220 },
      },
    ],
    relationships: [
      { id: 'r1', source: 'fw1', target: 'app1', type_key: 'CONNECTS_TO', properties: {} },
      { id: 'r2', source: 'app1', target: 'db1', type_key: 'REQUIRES', properties: {} },
      { id: 'r3', source: 'app1', target: 'srv1', type_key: 'HOSTED_ON', properties: {} },
    ],
  };
}

describe('VIEW-MS-D2 (INFRA-177): Per-view layouts, pinning, auto-layout, and Undo/Redo', () => {
  beforeEach(() => {
    workspaceStore.syncDomain('twin-1', 7, makeSampleModel(), false);
    workspaceStore.hydrateViewLayout({}, [], 'manual');
    workspaceStore.setActiveViewId(null);
  });

  it('VIEW-PRESET-17: holds independent positions and pins per view without touching domain revision or dirty', () => {
    // Hydrate View A
    workspaceStore.setActiveViewId('view-a');
    workspaceStore.hydrateViewLayout(
      { fw1: { x: 120, y: 180 }, db1: { x: 540, y: 180 } },
      ['fw1'],
      'zone',
      { x: -20, y: 10, zoom: 1.2 }
    );

    const stateA = workspaceStore.getState();
    expect(stateA.view.layoutPositions.fw1).toEqual({ x: 120, y: 180 });
    expect(stateA.view.pinnedComponentIds).toEqual(['fw1']);
    expect(stateA.view.layoutAlgorithm).toBe('zone');
    expect(stateA.view.camera).toEqual({ x: -20, y: 10, zoom: 1.2 });
    expect(stateA.view.hasSavedCamera).toBe(true);
    expect(stateA.domain.revision).toBe(7);
    expect(stateA.domain.dirty).toBe(false);

    // Switch to View B with completely different positions & pin
    workspaceStore.setActiveViewId('view-b');
    workspaceStore.hydrateViewLayout(
      { fw1: { x: 800, y: 90 }, db1: { x: 800, y: 490 } },
      ['db1'],
      'grid',
      { x: 50, y: -30, zoom: 0.8 }
    );

    const stateB = workspaceStore.getState();
    expect(stateB.view.layoutPositions.fw1).toEqual({ x: 800, y: 90 });
    expect(stateB.view.pinnedComponentIds).toEqual(['db1']);
    expect(stateB.view.layoutAlgorithm).toBe('grid');
    expect(stateB.view.camera).toEqual({ x: 50, y: -30, zoom: 0.8 });
    expect(stateB.domain.revision).toBe(7);
    expect(stateB.domain.dirty).toBe(false);
  });

  it('VIEW-PRESET-19: hiding a layer NEVER recalculates positions of remaining components', () => {
    workspaceStore.hydrateViewLayout(
      {
        fw1: { x: 111, y: 222 },
        app1: { x: 333, y: 444 },
        db1: { x: 555, y: 666 },
      },
      ['fw1'],
      'manual'
    );
    const beforePositions = { ...workspaceStore.getState().view.layoutPositions };

    workspaceStore.setLayerVisibility('security', 'hidden');
    workspaceStore.setLayerVisibility('data_storage', 'ghost');
    workspaceStore.toggleSoloLayer('applications');
    workspaceStore.clearSolo();

    expect(workspaceStore.getState().view.layoutPositions).toEqual(beforePositions);
  });

  it('VIEW-PRESET-19 & 20: all 7 explicit auto-layout algorithms preserve pinned nodes and never mutate model', () => {
    const model = makeSampleModel();
    const originalSnapshot = JSON.stringify(model);
    const currentPos = {
      fw1: { x: 777, y: 888 },
      app1: { x: 210, y: 20 },
      db1: { x: 410, y: 20 },
      srv1: { x: 210, y: 220 },
    };
    const pinned = new Set<string>(['fw1']);

    const algorithms: Array<Exclude<LayoutAlgorithm, 'manual'>> = AUTO_LAYOUT_MODES.map((m) => m.key);
    expect(algorithms).toEqual([
      'layered',
      'hierarchical',
      'grid',
      'zone',
      'stage',
      'location',
      'business',
    ]);

    for (const algo of algorithms) {
      const next = computeViewAutoLayout(model, SAMPLE_TYPES, algo, pinned, currentPos);
      // Pinned node keeps exact coordinates
      expect(next.fw1).toEqual({ x: 777, y: 888 });
      // Every component gets finite coordinates
      for (const comp of model.components) {
        expect(Number.isFinite(next[comp.id].x)).toBe(true);
        expect(Number.isFinite(next[comp.id].y)).toBe(true);
      }
    }

    // Domain model and relationships were never mutated
    expect(JSON.stringify(model)).toBe(originalSnapshot);
  });

  it('VIEW-PRESET-19: computeViewAutoLayoutAsync respects pre-aborted AbortSignal', async () => {
    const model = makeSampleModel();
    const controller = new AbortController();
    controller.abort();

    await expect(
      computeViewAutoLayoutAsync(model, SAMPLE_TYPES, 'layered', new Set(), {}, controller.signal)
    ).rejects.toThrow();
  });

  it('VIEW-PRESET-21: View Undo/Redo reverses and reapplies node moves, auto-layout, pinning, and layer visibility without touching domain', () => {
    workspaceStore.hydrateViewLayout(
      { fw1: { x: 10, y: 20 }, app1: { x: 210, y: 20 } },
      [],
      'manual',
      { x: 0, y: 0, zoom: 1 }
    );

    // 1. Node move (drag start pushes history, drag updates position)
    workspaceStore.pushViewHistory('Przesuniecie wezla');
    workspaceStore.updatePresentationLayout({ fw1: { x: 350, y: 420 } });
    expect(workspaceStore.getState().view.layoutPositions.fw1).toEqual({ x: 350, y: 420 });

    // 2. Pin node
    const pinnedNow = workspaceStore.togglePinComponent('fw1');
    expect(pinnedNow).toBe(true);
    expect(workspaceStore.getState().view.pinnedComponentIds).toContain('fw1');

    // 3. Explicit auto-layout
    workspaceStore.applyAutoLayoutPositions(
      { fw1: { x: 350, y: 420 }, app1: { x: 600, y: 120 } },
      'grid'
    );
    expect(workspaceStore.getState().view.layoutAlgorithm).toBe('grid');
    expect(workspaceStore.getState().view.layoutPositions.app1).toEqual({ x: 600, y: 120 });

    // 4. Layer visibility change
    workspaceStore.setLayerVisibility('network', 'hidden');
    expect(workspaceStore.getState().view.layerVisibility.network).toBe('hidden');
    expect(workspaceStore.getState().view.viewHistory.past.length).toBe(4);

    // Undo 4: layer visibility
    const u4 = workspaceStore.undoViewAction();
    expect(u4).not.toBeNull();
    expect(workspaceStore.getState().view.layerVisibility.network).toBeUndefined();

    // Undo 3: auto-layout
    const u3 = workspaceStore.undoViewAction();
    expect(u3?.layoutAlgorithm).toBe('manual');
    expect(workspaceStore.getState().view.layoutPositions.app1).toEqual({ x: 210, y: 20 });

    // Undo 2: pin node
    const u2 = workspaceStore.undoViewAction();
    expect(u2?.pinnedComponentIds).toEqual([]);
    expect(workspaceStore.getState().view.pinnedComponentIds).toEqual([]);

    // Undo 1: node move
    const u1 = workspaceStore.undoViewAction();
    expect(u1?.layoutPositions.fw1).toEqual({ x: 10, y: 20 });
    expect(workspaceStore.getState().view.layoutPositions.fw1).toEqual({ x: 10, y: 20 });
    expect(workspaceStore.getState().view.viewHistory.past.length).toBe(0);
    expect(workspaceStore.getState().view.viewHistory.future.length).toBe(4);

    // Redo all 4 steps
    workspaceStore.redoViewAction();
    expect(workspaceStore.getState().view.layoutPositions.fw1).toEqual({ x: 350, y: 420 });

    workspaceStore.redoViewAction();
    expect(workspaceStore.getState().view.pinnedComponentIds).toContain('fw1');

    workspaceStore.redoViewAction();
    expect(workspaceStore.getState().view.layoutAlgorithm).toBe('grid');
    expect(workspaceStore.getState().view.layoutPositions.app1).toEqual({ x: 600, y: 120 });

    workspaceStore.redoViewAction();
    expect(workspaceStore.getState().view.layerVisibility.network).toBe('hidden');
    expect(workspaceStore.getState().view.viewHistory.future.length).toBe(0);

    // Domain remained completely untouched throughout all undo/redo operations
    expect(workspaceStore.getState().domain.revision).toBe(7);
    expect(workspaceStore.getState().domain.dirty).toBe(false);
  });

  it('INFRA-372: isolates non-editable/switched saved views from base twin persistence and handles org scope', () => {
    // Org and project shared views require shared-view write or project admin permission
    expect(
      canEditSavedView(
        { scope: 'org', owner_user_id: 'other-user' },
        { canWriteSharedViews: false, isProjectAdminViews: false, currentUserId: 'viewer-1' }
      )
    ).toBe(false);
    expect(
      canEditSavedView(
        { scope: 'org', owner_user_id: 'other-user' },
        { canWriteSharedViews: true, isProjectAdminViews: false, currentUserId: 'arch-1' }
      )
    ).toBe(true);
    expect(
      canEditSavedView(
        { scope: 'project', owner_user_id: 'other-user' },
        { canWriteSharedViews: false, isProjectAdminViews: true, currentUserId: 'admin-1' }
      )
    ).toBe(true);
    expect(
      canEditSavedView(
        { scope: 'private', owner_user_id: 'owner-1' },
        { canWriteSharedViews: true, isProjectAdminViews: false, currentUserId: 'other-user' }
      )
    ).toBe(false);
    // Private views are strictly owner-only even for project admins (matches backend is_definition_visible_to_actor)
    expect(
      canEditSavedView(
        { scope: 'private', owner_user_id: 'owner-1' },
        { canWriteSharedViews: true, isProjectAdminViews: true, currentUserId: 'admin-1' }
      )
    ).toBe(false);
    expect(
      canEditSavedView(
        { scope: 'private', owner_user_id: 'owner-1' },
        { canWriteSharedViews: false, isProjectAdminViews: false, currentUserId: 'owner-1' }
      )
    ).toBe(true);

    // Non-editable active saved view NEVER falls through to base twin PUT /twins/{id}/layout
    expect(
      resolveLayoutPersistenceTarget({
        activeViewId: 'shared-view-1',
        startViewId: 'shared-view-1',
        projectId: 'proj-1',
        twinId: 'twin-1',
        canEditView: false,
      })
    ).toBe('none');

    // Switching views mid-auto-layout aborts persistence (neither saved_view nor base_twin)
    expect(
      resolveLayoutPersistenceTarget({
        activeViewId: 'view-2',
        startViewId: 'view-1',
        projectId: 'proj-1',
        twinId: 'twin-1',
        canEditView: true,
      })
    ).toBe('none');
    expect(
      resolveLayoutPersistenceTarget({
        activeViewId: null,
        startViewId: 'view-1',
        projectId: 'proj-1',
        twinId: 'twin-1',
        canEditView: true,
      })
    ).toBe('none');

    // Editable active saved view targets saved_view
    expect(
      resolveLayoutPersistenceTarget({
        activeViewId: 'view-1',
        startViewId: 'view-1',
        projectId: 'proj-1',
        twinId: 'twin-1',
        canEditView: true,
      })
    ).toBe('saved_view');

    // Base twin mode (activeViewId === null) targets base_twin
    expect(
      resolveLayoutPersistenceTarget({
        activeViewId: null,
        startViewId: null,
        projectId: 'proj-1',
        twinId: 'twin-1',
        canEditView: false,
      })
    ).toBe('base_twin');
  });

  it('INFRA-372: leaving a saved view via builtin preset or switching views resets per-view layout and undo history', () => {
    workspaceStore.setActiveViewId('view-a');
    workspaceStore.hydrateViewLayout(
      { fw1: { x: 910, y: 920 } },
      ['fw1'],
      'zone',
      { x: 12, y: 34, zoom: 1.5 }
    );
    workspaceStore.pushViewHistory('Drag in view A');
    workspaceStore.updatePresentationLayout({ fw1: { x: 950, y: 960 } });

    // Switching from View A to View B immediately clears View A positions so they cannot leak on GET failure
    workspaceStore.applySavedViewState({ activeViewId: 'view-b' });
    const afterSwitch = workspaceStore.getState().view;
    expect(afterSwitch.activeViewId).toBe('view-b');
    expect(afterSwitch.layoutPositions).toEqual({});
    expect(afterSwitch.pinnedComponentIds).toEqual([]);

    // Re-hydrating View B and applying a built-in preset must clear per-view layout & history before entering base mode
    workspaceStore.hydrateViewLayout(
      { fw1: { x: 700, y: 710 } },
      ['fw1'],
      'grid',
      { x: 5, y: 6, zoom: 1.1 }
    );
    workspaceStore.pushViewHistory('Drag in view B');
    workspaceStore.updatePresentationLayout({ fw1: { x: 750, y: 760 } });

    const preset = getBuiltinPresetByKey('security_engineering')!;
    workspaceStore.applyBuiltinPreset(preset);
    const afterPreset = workspaceStore.getState().view;
    expect(afterPreset.activeViewId).toBeNull();
    expect(afterPreset.layoutPositions).toEqual({});
    expect(afterPreset.pinnedComponentIds).toEqual([]);
    expect(afterPreset.layoutAlgorithm).toBe('manual');
    expect(afterPreset.hasSavedCamera).toBe(false);
    expect(afterPreset.viewHistory.past).toEqual([]);
    expect(workspaceStore.undoViewAction()).toBeNull();
  });

  it('INFRA-372 (M1/L1): serializes entries + camera patches so markLayoutSaved never sticks dirty, camera never caches stale entries, and twin switch/cancel drops queued writes', async () => {
    const queue = createViewLayoutPatchQueue();
    const events: string[] = [];
    let cachedEntries = 'initial';
    let cachedCamera = 'initial';
    let layoutDirty = true;
    let layoutError: string | null = null;
    let activeTid = 'twin-1';

    let resolveEntries!: () => void;
    const entriesGate = new Promise<void>((r) => {
      resolveEntries = r;
    });

    // 1. Slow entries PATCH (e.g. Auto-Layout / drag) starts first
    const p1 = queue.enqueue({
      tracksDirty: true,
      shouldRun: () => activeTid === 'twin-1',
      run: async () => {
        events.push('entries:start');
        await entriesGate;
        events.push('entries:done');
        return { entries: 'new-pos', camera: 'initial' };
      },
      onSuccess: (resp, ctx) => {
        cachedEntries = resp.entries;
        if (!ctx.hasPendingEntriesSaves) {
          layoutDirty = false;
        }
      },
    });

    // 2. Debounced camera PATCH (e.g. fitView/onMoveEnd) enqueued while entries PATCH is still in-flight
    const p2 = queue.enqueue({
      tracksDirty: false,
      shouldRun: () => activeTid === 'twin-1',
      run: async () => {
        events.push('camera:start');
        // Because queue serialized execution, server already persisted entries before camera runs
        return { entries: cachedEntries, camera: 'fitted-cam' };
      },
      onSuccess: (resp) => {
        cachedEntries = resp.entries;
        cachedCamera = resp.camera;
      },
    });

    // Camera must NOT start before entries finishes
    await Promise.resolve();
    expect(events).toEqual(['entries:start']);

    resolveEntries();
    await Promise.all([p1, p2]);

    expect(events).toEqual(['entries:start', 'entries:done', 'camera:start']);
    expect(layoutDirty).toBe(false);
    expect(cachedEntries).toBe('new-pos');
    expect(cachedCamera).toBe('fitted-cam');

    // 3. Failed entries PATCH followed by successful camera PATCH preserves layoutError
    layoutDirty = true;
    const pErr = queue.enqueue({
      tracksDirty: true,
      run: async () => {
        throw new Error('HTTP 500');
      },
      onError: (err) => {
        layoutError = err instanceof Error ? err.message : 'error';
      },
    });
    const pCamAfterErr = queue.enqueue({
      tracksDirty: false,
      run: async () => ({ entries: 'new-pos', camera: 'cam-2' }),
      onSuccess: (resp) => {
        cachedCamera = resp.camera;
      },
    });
    await Promise.all([pErr, pCamAfterErr]);
    expect(layoutError).toBe('HTTP 500');
    expect(layoutDirty).toBe(true);
    expect(cachedCamera).toBe('cam-2');

    // 4. L1: Switching twin skips queued patches before hitting the wire
    let skippedCalled = false;
    activeTid = 'twin-2';
    await queue.enqueue({
      tracksDirty: true,
      shouldRun: () => activeTid === 'twin-1',
      run: async () => {
        skippedCalled = true;
        return 'should-not-run';
      },
    });
    expect(skippedCalled).toBe(false);

    // 5. cancelAll suppresses in-flight callbacks and skips queued items
    let releaseStale!: () => void;
    const staleGate = new Promise<void>((r) => {
      releaseStale = r;
    });
    let staleCallbackCalled = false;
    let queuedAfterCancelRan = false;
    const pStale = queue.enqueue({
      tracksDirty: true,
      run: async () => {
        await staleGate;
        return 'stale';
      },
      onSuccess: () => {
        staleCallbackCalled = true;
      },
    });
    const pQueued = queue.enqueue({
      tracksDirty: false,
      run: async () => {
        queuedAfterCancelRan = true;
        return 'queued';
      },
    });
    queue.cancelAll();
    releaseStale();
    await Promise.all([pStale, pQueued]);
    expect(staleCallbackCalled).toBe(false);
    expect(queuedAfterCancelRan).toBe(false);
  });

  it('INFRA-373: hierarchical layout handles 40-diamond DAG in <50ms without exponential blow-up', () => {
    const diamonds = 40;
    const components: InfraModel['components'] = [];
    const relationships: InfraModel['relationships'] = [];

    for (let i = 0; i <= diamonds; i += 1) {
      components.push({
        id: `n${i}`,
        name: `Node ${String(i).padStart(2, '0')}`,
        type_key: 'web_app',
        type_version: 1,
        properties: {},
        layout: { x: 0, y: 0 },
      });
    }
    for (let i = 0; i < diamonds; i += 1) {
      const aId = `a${i}`;
      const bId = `b${i}`;
      components.push(
        {
          id: aId,
          name: `Branch A ${String(i).padStart(2, '0')}`,
          type_key: 'web_app',
          type_version: 1,
          properties: {},
          layout: { x: 0, y: 0 },
        },
        {
          id: bId,
          name: `Branch B ${String(i).padStart(2, '0')}`,
          type_key: 'web_app',
          type_version: 1,
          properties: {},
          layout: { x: 0, y: 0 },
        }
      );
      relationships.push(
        { id: `e_${i}_1`, source: `n${i}`, target: aId, type_key: 'CONNECTS_TO', properties: {} },
        { id: `e_${i}_2`, source: `n${i}`, target: bId, type_key: 'CONNECTS_TO', properties: {} },
        { id: `e_${i}_3`, source: aId, target: `n${i + 1}`, type_key: 'CONNECTS_TO', properties: {} },
        { id: `e_${i}_4`, source: bId, target: `n${i + 1}`, type_key: 'CONNECTS_TO', properties: {} },
        // Asymmetric shortcut edge that would trigger worst-case SPFA cascades
        { id: `e_${i}_5`, source: `n${i}`, target: `n${i + 1}`, type_key: 'REQUIRES', properties: {} }
      );
    }

    const diamondModel: InfraModel = { schema_version: '0.1', components, relationships };
    const t0 = performance.now();
    const pos = computeViewAutoLayout(diamondModel, SAMPLE_TYPES, 'hierarchical');
    const elapsedMs = performance.now() - t0;

    expect(elapsedMs).toBeLessThan(50);
    expect(Object.keys(pos)).toHaveLength(components.length);
    // Depth strictly increases across every diamond stage (longest path: n0 -> a0/b0 -> n1 -> ... -> n40)
    expect(pos.n0.y).toBeLessThan(pos.a0.y);
    expect(pos.a0.y).toBeLessThan(pos.n1.y);
    expect(pos.n1.y).toBeLessThan(pos[`n${diamonds}`].y);
  });

  it('INFRA-373: hierarchical layout deterministically separates disconnected cyclic components', () => {
    const cyclicModel: InfraModel = {
      schema_version: '0.1',
      components: [
        { id: 'c1a', name: 'Alpha 1', type_key: 'web_app', type_version: 1, properties: {}, layout: { x: 0, y: 0 } },
        { id: 'c1b', name: 'Alpha 2', type_key: 'web_app', type_version: 1, properties: {}, layout: { x: 0, y: 0 } },
        { id: 'c2a', name: 'Beta 1', type_key: 'postgresql', type_version: 1, properties: {}, layout: { x: 0, y: 0 } },
        { id: 'c2b', name: 'Beta 2', type_key: 'postgresql', type_version: 1, properties: {}, layout: { x: 0, y: 0 } },
      ],
      relationships: [
        { id: 'r1', source: 'c1a', target: 'c1b', type_key: 'CONNECTS_TO', properties: {} },
        { id: 'r2', source: 'c1b', target: 'c1a', type_key: 'CONNECTS_TO', properties: {} },
        { id: 'r3', source: 'c2a', target: 'c2b', type_key: 'REPLICATES_TO', properties: {} },
        { id: 'r4', source: 'c2b', target: 'c2a', type_key: 'REPLICATES_TO', properties: {} },
      ],
    };

    const pos1 = computeViewAutoLayout(cyclicModel, SAMPLE_TYPES, 'hierarchical');
    const pos2 = computeViewAutoLayout(
      { ...cyclicModel, relationships: [...cyclicModel.relationships].reverse() },
      SAMPLE_TYPES,
      'hierarchical'
    );

    expect(pos1).toEqual(pos2);
    // Both cycles advance from level 0 to level 1 (second cycle is NOT collapsed onto level 0)
    expect(pos1.c1a.y).toBeLessThan(pos1.c1b.y);
    expect(pos1.c2a.y).toBeLessThan(pos1.c2b.y);
    // All 4 nodes occupy distinct coordinates (zero overlap)
    const coordKeys = new Set(Object.values(pos1).map((p) => `${p.x},${p.y}`));
    expect(coordKeys.size).toBe(4);
  });
});
