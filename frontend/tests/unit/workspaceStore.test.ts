import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  buildSimulationCacheKey,
  computeDomainSignature,
  LayoutSaveBatcher,
  workspaceStore,
} from '../../src/state/workspaceStore';
import type { InfraModel } from '../../src/types/infratwin';
import { BUILTIN_WORKSPACES_FALLBACK } from '../../src/utils/builtinWorkspaces';
import { DEFAULT_DOCK_SIZES } from '../../src/utils/workspaceDocks';

function sampleModel(): InfraModel {
  return {
    schema_version: '0.1',
    components: [
      {
        id: 'gw-1',
        component_uid: 'uid-gw-1',
        name: 'Edge Gateway',
        type_key: 'nginx',
        type_version: 1,
        properties: {
          tls_enabled: true,
          custom_ports: [{ id: 'p1', type: 'source', position: 'right', label: 'OUT' }],
        },
        layout: { x: 100, y: 100 },
      },
      {
        id: 'db-1',
        component_uid: 'uid-db-1',
        name: 'Core DB',
        type_key: 'postgresql',
        type_version: 1,
        properties: { encryption_at_rest: true },
        layout: { x: 400, y: 100 },
      },
    ],
    relationships: [
      {
        id: 'rel-1',
        relationship_uid: 'ruid-1',
        source: 'gw-1',
        target: 'db-1',
        type_key: 'READS_WRITES',
        properties: { source_handle: 'p1', target_handle: 'in-left' },
      },
    ],
  };
}

describe('workspaceStore (VIEW-ARCH-03/04 / INFRA-151)', () => {
  beforeEach(() => {
    workspaceStore.reset();
  });

  it('computeDomainSignature ignores layout coordinates and visual handle/port metadata', () => {
    const base = sampleModel();
    const moved = sampleModel();
    moved.components[0].layout = { x: 999, y: 555 };
    moved.components[0].properties.custom_ports = [
      { id: 'p2', type: 'source', position: 'bottom', label: 'MOVED' },
    ];
    moved.relationships[0].properties.source_handle = 'p2';
    moved.relationships[0].properties.target_handle = 'in-top';

    expect(computeDomainSignature(moved)).toBe(computeDomainSignature(base));

    const domainEdited = sampleModel();
    domainEdited.components[0].properties.tls_enabled = false;
    expect(computeDomainSignature(domainEdited)).not.toBe(computeDomainSignature(base));
  });

  it('presentation layout, visibility, opacity and overlay changes NEVER dirty domain or wipe simulation cache', () => {
    const model = sampleModel();
    workspaceStore.syncDomain('twin-1', 3, model, false);
    const sig = workspaceStore.getState().domain.domainSignature;
    const cacheKey = buildSimulationCacheKey('twin-1', 3, sig);

    workspaceStore.putSimulationCache(cacheKey, {
      activeImpact: {
        source: 'postgresql',
        component_id: 'db-1',
        affected_components: [],
        dependencies: [],
      },
    });

    // Drag node, hide layer, change opacity, toggle overlay
    workspaceStore.updatePresentationLayout({ 'gw-1': { x: 750, y: 320 } });
    workspaceStore.setLayerVisibility('storage', 'hidden');
    workspaceStore.setLayerOpacity('compute', 0.25);
    workspaceStore.setActiveOverlays(['security_vulns', 'attack_paths']);

    const state = workspaceStore.getState();
    expect(state.domain.dirty).toBe(false);
    expect(state.domain.revision).toBe(3);
    expect(state.domain.domainSignature).toBe(sig);
    expect(state.view.layoutDirty).toBe(true);
    expect(state.view.layerVisibility.storage).toBe('hidden');
    expect(state.view.layerOpacity.compute).toBe(0.25);
    expect(state.view.activeOverlayIds).toEqual(['security_vulns', 'attack_paths']);

    // Simulation cache entry remains intact across drag & view changes
    expect(workspaceStore.getSimulationCache(cacheKey)?.activeImpact?.component_id).toBe('db-1');
  });

  it('starts graph-first with collapsed docks on general, isolates preferences per user/project, and resets cleanly', () => {
    localStorage.clear();
    const model = sampleModel();
    workspaceStore.syncDomain('twin-1', 1, model, false);
    const general = BUILTIN_WORKSPACES_FALLBACK.find((w) => w.key === 'general')!;
    const devops = BUILTIN_WORKSPACES_FALLBACK.find((w) => w.key === 'engineering')!;

    // General workspace starts graph-first with all docks collapsed
    workspaceStore.restoreWorkspaceDocks(general, 'user-1', 'proj-1');
    let view = workspaceStore.getState().view;
    expect(view.activeWorkspaceKey).toBe('general');
    expect(view.leftSidebarMode).toBeNull();
    expect(view.layerPanelOpen).toBe(false);
    expect(view.overlayPanelOpen).toBe(false);
    expect(view.analysisDrawerOpen).toBe(false);
    expect(view.showMiniMap).toBe(false);
    expect(view.inspectorPinned).toBe(false);

    // User customizes docks, resizes left/bottom, sets semantic zoom, minimap & project presentation
    workspaceStore.setLeftSidebarMode('catalog');
    workspaceStore.setDockSize('left', 340, true);
    workspaceStore.setDockSize('bottom', 280, true);
    workspaceStore.setSemanticZoomMode('detailed');
    workspaceStore.setShowMiniMap(true);
    workspaceStore.setLayerVisibility('network', 'hidden');

    // Re-hydrating same owner + project restores saved user preferences over default collapsed state
    workspaceStore.reset();
    workspaceStore.restoreWorkspaceDocks(general, 'user-1', 'proj-1');
    workspaceStore.restoreProjectPresentation();
    view = workspaceStore.getState().view;
    expect(view.leftSidebarMode).toBe('catalog');
    expect(view.dockSizes.left).toBe(340);
    expect(view.dockSizes.bottom).toBe(280);
    expect(view.semanticZoomMode).toBe('detailed');
    expect(view.showMiniMap).toBe(true);
    expect(view.layerVisibility.network).toBe('hidden');

    // hydrateShowMiniMap preserves local dock preference when server scope is default, overrides when explicit
    workspaceStore.hydrateShowMiniMap(false, false);
    expect(workspaceStore.getState().view.showMiniMap).toBe(true);
    workspaceStore.hydrateShowMiniMap(false, true);
    expect(workspaceStore.getState().view.showMiniMap).toBe(false);

    // Switching to another user isolates dock & project presentation preferences completely
    workspaceStore.invalidateWorkspacePreferences(true);
    workspaceStore.restoreWorkspaceDocks(general, 'user-2', 'proj-1');
    workspaceStore.restoreProjectPresentation();
    view = workspaceStore.getState().view;
    expect(view.leftSidebarMode).toBeNull();
    expect(view.dockSizes).toEqual(DEFAULT_DOCK_SIZES);
    expect(view.showMiniMap).toBe(false);
    expect(view.layerVisibility).toEqual({});

    // Role-specific workspace (engineering) applies its role dock defaults on first visit
    workspaceStore.restoreWorkspaceDocks(devops, 'user-2', 'proj-2');
    view = workspaceStore.getState().view;
    expect(view.activeWorkspaceKey).toBe('engineering');
    expect(view.layerPanelOpen).toBe(true);
    expect(view.analysisDrawerOpen).toBe(true);

    // Resetting docks restores defaults without marking domain dirty
    workspaceStore.restoreWorkspaceDocks(general, 'user-1', 'proj-1');
    workspaceStore.resetWorkspaceDocks();
    view = workspaceStore.getState().view;
    expect(view.leftSidebarMode).toBeNull();
    expect(view.layerPanelOpen).toBe(false);
    expect(view.overlayPanelOpen).toBe(false);
    expect(view.analysisDrawerOpen).toBe(false);
    expect(view.dockSizes).toEqual(DEFAULT_DOCK_SIZES);
    expect(workspaceStore.getState().domain.dirty).toBe(false);
  });

  it('clears legacy key locks cleanly when unlocking a custom layer by id/object', () => {
    const customLayer = { id: 'layer-uuid-1', key: 'custom-qa' };
    workspaceStore.setCustomMembershipsByUid({}, [customLayer]);
    // Simulate a legacy lock stored under layer.key
    workspaceStore.setLayerLock('custom-qa', { layout: true, config: true, edit: true });
    expect(workspaceStore.getState().view.layerLocks['custom-qa']?.edit).toBe(true);

    // Unlocking via custom layer object clears the legacy alias too
    workspaceStore.setLayerLock(customLayer, { layout: false, config: false, edit: false });
    expect(workspaceStore.getState().view.layerLocks['custom-qa']).toBeUndefined();
    expect(workspaceStore.getState().view.layerLocks['layer-uuid-1']).toEqual({
      layout: false,
      config: false,
      edit: false,
    });

    // Re-lock legacy key and test unlockEditLayers
    workspaceStore.setLayerLock('custom-qa', { layout: true, config: false, edit: true });
    workspaceStore.unlockEditLayers(['layer-uuid-1']);
    expect(workspaceStore.getState().view.layerLocks['custom-qa']).toBeUndefined();
    expect(workspaceStore.getState().view.layerLocks['layer-uuid-1']?.edit).toBe(false);
  });

  it('global resetView restores full graph presentation while preserving layoutPositions, dock sizes, and app preferences', () => {
    const model = sampleModel();
    workspaceStore.syncDomain('twin-1', 5, model, false);
    workspaceStore.updatePresentationLayout({ 'gw-1': { x: 750, y: 320 } });
    workspaceStore.setDockSize('left', 360, false);
    workspaceStore.setTheme('light');
    workspaceStore.setLocale('en');
    workspaceStore.setShowMiniMap(true);
    workspaceStore.setActiveViewId('saved-1');
    workspaceStore.setLayerVisibility('network', 'hidden');
    workspaceStore.setLayerVisibility('data_storage', 'ghost');
    workspaceStore.toggleSoloLayer('applications_services');
    workspaceStore.setActiveOverlayKey('sec_vulnerabilities');
    workspaceStore.setEdgeVisibilityMode('selected_types');
    workspaceStore.setSelectedEdgeTypes(['READS_WRITES']);
    workspaceStore.pushFocusScope({
      kind: 'isolate',
      componentId: 'gw-1',
      label: 'Isolate: Edge Gateway',
      includedIds: ['gw-1'],
      contextualIds: ['db-1'],
    });

    workspaceStore.resetView();

    const state = workspaceStore.getState();
    // Reset presentation fields
    expect(state.view.activeViewId).toBeNull();
    expect(state.view.activePresetKey).toBeNull();
    expect(state.view.layerVisibility).toEqual({});
    expect(state.view.soloLayerKeys).toEqual([]);
    expect(state.view.activeOverlayKey).toBeNull();
    expect(state.view.activeOverlayIds).toEqual([]);
    expect(state.view.edgeVisibilityMode).toBe('all');
    expect(state.view.selectedEdgeTypes).toEqual([]);
    expect(state.view.focusScope).toBeNull();
    expect(state.view.navHistory).toEqual([]);
    // Preserved positions, docks, app preferences & domain
    expect(state.view.layoutPositions).toEqual({ 'gw-1': { x: 750, y: 320 } });
    expect(state.view.dockSizes.left).toBe(360);
    expect(state.view.theme).toBe('light');
    expect(state.view.locale).toBe('en');
    expect(state.view.showMiniMap).toBe(true);
    expect(state.domain.dirty).toBe(false);
    expect(state.domain.revision).toBe(5);
  });
});

describe('LayoutSaveBatcher (INFRA-193)', () => {
  beforeEach(() => {
    workspaceStore.reset();
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('accumulates multiple drags within the 400ms debounce window into one merged request without dropping A', async () => {
    const saveFn = vi.fn().mockResolvedValue({ updated_count: 2 });
    const onSaved = vi.fn(() => workspaceStore.markLayoutSaved());
    const batcher = new LayoutSaveBatcher({ debounceMs: 400, saveFn, onSaved });

    workspaceStore.updatePresentationLayout({ 'node-a': { x: 10, y: 20 } });
    batcher.enqueue('twin-1', { 'node-a': { x: 10, y: 20 } });

    await vi.advanceTimersByTimeAsync(200);
    workspaceStore.updatePresentationLayout({ 'node-b': { x: 300, y: 400 } });
    batcher.enqueue('twin-1', { 'node-b': { x: 300, y: 400 } });

    expect(saveFn).not.toHaveBeenCalled();

    await vi.advanceTimersByTimeAsync(400);
    expect(saveFn).toHaveBeenCalledTimes(1);
    expect(saveFn).toHaveBeenCalledWith(
      'twin-1',
      {
        'node-a': { x: 10, y: 20 },
        'node-b': { x: 300, y: 400 },
      },
      undefined
    );
    expect(onSaved).toHaveBeenCalledTimes(1);
    expect(workspaceStore.getState().view.layoutDirty).toBe(false);
    expect(batcher.hasPending()).toBe(false);
  });

  it('surfaces persistence errors and clears stuck layoutDirty state instead of swallowing failures', async () => {
    const saveFn = vi.fn().mockRejectedValue(new Error('HTTP 403 Forbidden'));
    const onError = vi.fn((_tid, err: Error) => workspaceStore.markLayoutSaveFailed(err.message));
    const batcher = new LayoutSaveBatcher({ debounceMs: 400, saveFn, onError });

    workspaceStore.updatePresentationLayout({ 'node-a': { x: 50, y: 60 } });
    batcher.enqueue('twin-1', { 'node-a': { x: 50, y: 60 } });

    await vi.advanceTimersByTimeAsync(400);
    expect(onError).toHaveBeenCalledTimes(1);
    expect(workspaceStore.getState().view.layoutDirty).toBe(false);
    expect(workspaceStore.getState().view.layoutError).toContain('403');
  });

  it('flushes pending layout with keepalive on dispose (unmount/beforeunload) and preserves in-flight drags', async () => {
    let resolveFirst!: () => void;
    const saveFn = vi
      .fn()
      .mockImplementationOnce(
        () =>
          new Promise<void>((resolve) => {
            resolveFirst = resolve;
          })
      )
      .mockResolvedValue({ updated_count: 1 });
    const onSaved = vi.fn();
    const batcher = new LayoutSaveBatcher({ debounceMs: 400, saveFn, onSaved });

    batcher.enqueue('twin-1', { 'node-a': { x: 1, y: 2 } });
    const firstFlush = batcher.flush();

    // Node C moved while first flush is still in flight
    batcher.enqueue('twin-1', { 'node-c': { x: 99, y: 88 } });
    resolveFirst();
    await firstFlush;

    // Must NOT mark saved yet because node-c is still pending
    expect(onSaved).not.toHaveBeenCalled();
    expect(batcher.hasPending()).toBe(true);

    // Unmount/dispose flushes node-c immediately with keepalive
    batcher.dispose();
    await Promise.resolve();
    expect(saveFn).toHaveBeenCalledTimes(2);
    expect(saveFn).toHaveBeenLastCalledWith(
      'twin-1',
      { 'node-c': { x: 99, y: 88 } },
      { keepalive: true }
    );
  });
});
