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
import { canEditSavedView } from '../../src/utils/viewConfig';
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

describe('VIEW-MS-D2 (INFRA-177): Simplified base-twin layouts, 2-mode auto-layout & saved view RBAC', () => {
  beforeEach(() => {
    workspaceStore.reset();
    workspaceStore.syncDomain('twin-1', 7, makeSampleModel(), false);
  });

  it('VIEW-PRESET-19: hiding a layer NEVER recalculates positions of remaining components', () => {
    workspaceStore.updatePresentationLayout({
      fw1: { x: 111, y: 222 },
      app1: { x: 333, y: 444 },
      db1: { x: 555, y: 666 },
    });
    const beforePositions = { ...workspaceStore.getState().view.layoutPositions };

    workspaceStore.setLayerVisibility('security', 'hidden');
    workspaceStore.setLayerVisibility('data_storage', 'ghost');
    workspaceStore.toggleSoloLayer('applications');
    workspaceStore.clearSolo();

    expect(workspaceStore.getState().view.layoutPositions).toEqual(beforePositions);
  });

  it('VIEW-PRESET-19 & 20: curated 2 auto-layout modes compute finite coordinates and never mutate model', () => {
    const model = makeSampleModel();
    const originalSnapshot = JSON.stringify(model);
    const currentPos = {
      fw1: { x: 777, y: 888 },
      app1: { x: 210, y: 20 },
      db1: { x: 410, y: 20 },
      srv1: { x: 210, y: 220 },
    };

    const algorithms: Array<Exclude<LayoutAlgorithm, 'manual'>> = AUTO_LAYOUT_MODES.map((m) => m.key);
    expect(algorithms).toEqual(['layered', 'hierarchical']);

    for (const algo of algorithms) {
      const next = computeViewAutoLayout(model, SAMPLE_TYPES, algo, new Set(), currentPos);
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

  it('INFRA-372: enforces saved view edit permissions across private, project, and org scopes', () => {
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
  });

  it('switching saved views or applying built-in presets preserves base-twin layoutPositions and resets focusScope', () => {
    workspaceStore.updatePresentationLayout({ fw1: { x: 910, y: 920 } });
    workspaceStore.pushFocusScope({
      kind: 'component',
      componentId: 'fw1',
      label: 'Focus: Edge FW',
      includedIds: ['fw1'],
      contextualIds: ['app1'],
    });

    workspaceStore.applySavedViewState({ activeViewId: 'view-b', layerVisibility: { network: 'ghost' } });
    const afterSwitch = workspaceStore.getState().view;
    expect(afterSwitch.activeViewId).toBe('view-b');
    expect(afterSwitch.layoutPositions.fw1).toEqual({ x: 910, y: 920 });
    expect(afterSwitch.focusScope).toBeNull();

    const preset = getBuiltinPresetByKey('security_engineering')!;
    workspaceStore.applyBuiltinPreset(preset);
    const afterPreset = workspaceStore.getState().view;
    expect(afterPreset.activeViewId).toBeNull();
    expect(afterPreset.activePresetKey).toBe('security_engineering');
    expect(afterPreset.layoutPositions.fw1).toEqual({ x: 910, y: 920 });
    expect(afterPreset.focusScope).toBeNull();
    expect(workspaceStore.getState().domain.dirty).toBe(false);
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
