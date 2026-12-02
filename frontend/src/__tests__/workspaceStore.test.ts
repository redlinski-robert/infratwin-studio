import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  buildSimulationCacheKey,
  computeDomainSignature,
  LayoutSaveBatcher,
  workspaceStore,
} from '../state/workspaceStore';
import type { InfraModel } from '../types/infratwin';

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
