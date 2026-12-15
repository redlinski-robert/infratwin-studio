import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import { RelationshipsPanel } from '../../src/components/RelationshipsPanel';
import {
  computeDomainSignature,
  workspaceStore,
} from '../../src/state/workspaceStore';
import type {
  ComponentTypeDef,
  InfraModel,
  RelationshipTypeDef,
} from '../../src/types/infratwin';
import { resolveCrossLayerEdges } from '../../src/utils/crossLayerEdges';
import { resolveGraphVisibility } from '../../src/utils/visibilityEngine';

const TYPES: ComponentTypeDef[] = [
  { key: 'nginx', version: 1, label: 'Nginx', category: 'Network', resource_role: 'consumer', schema: { properties: {} } },
  { key: 'fastapi', version: 1, label: 'FastAPI', category: 'Application', resource_role: 'consumer', schema: { properties: {} } },
  { key: 'postgresql', version: 1, label: 'PostgreSQL', category: 'Database', resource_role: 'consumer', schema: { properties: {} } },
];

const RTYPES: RelationshipTypeDef[] = [
  { key: 'ROUTES_TO', label: 'Routes traffic to', schema: { properties: {} } },
  { key: 'READS_WRITES', label: 'Reads / writes', schema: { properties: {} } },
  { key: 'REPLICATES_TO', label: 'Replicates to', schema: { properties: {} } },
];

const TYPE_MAP = new Map(TYPES.map((t) => [`${t.key}@${t.version}`, t]));

function sampleModel(): InfraModel {
  return {
    schema_version: '0.1',
    components: [
      { id: 'proxy', component_uid: 'uid-proxy', name: 'Nginx', type_key: 'nginx', type_version: 1, properties: {}, layout: { x: 0, y: 0 } },
      { id: 'api', component_uid: 'uid-api', name: 'API', type_key: 'fastapi', type_version: 1, properties: {}, layout: { x: 200, y: 0 } },
      { id: 'db', component_uid: 'uid-db', name: 'Postgres', type_key: 'postgresql', type_version: 1, properties: {}, layout: { x: 400, y: 0 } },
    ],
    relationships: [
      { id: 'e1', relationship_uid: 'ruid-1', source: 'proxy', target: 'api', type_key: 'ROUTES_TO', properties: {} },
      { id: 'e2', relationship_uid: 'ruid-2', source: 'api', target: 'db', type_key: 'READS_WRITES', properties: {} },
    ],
  };
}

describe('Unified RelationshipsPanel (2D + 3D) & Dock Mutual Exclusion', () => {
  beforeEach(() => {
    workspaceStore.reset();
  });

  it('exposes all 6 edge visibility modes, hides unused types by default, toggles per-type visibility, and never mutates domain', () => {
    const model = sampleModel();
    const sigBefore = computeDomainSignature(model);
    workspaceStore.syncDomain('twin-rel-1', 1, model, false);

    const counts = new Map<string, number>([
      ['ROUTES_TO', 1],
      ['READS_WRITES', 1],
    ]);

    render(
      <RelationshipsPanel
        rtypes={RTYPES}
        edgeCountsByType={counts}
        visibleEdgeCount={2}
        totalEdgeCount={2}
        hasSelectedComponent={false}
        is3DMode={false}
        onClose={vi.fn()}
      />
    );

    // All 6 visibility modes are exposed in a single unified selector
    const modeSelect = screen.getByTestId('relationships-edge-mode-select') as HTMLSelectElement;
    expect(Array.from(modeSelect.options).map((o) => o.value)).toEqual([
      'all',
      'cross_layer',
      'internal',
      'selected_components',
      'selected_types',
      'none',
    ]);

    // Visible/total counter shows 2/2
    expect(screen.getByTestId('relationships-visible-counter').textContent).toBe('2/2');

    // Present types shown, unused REPLICATES_TO hidden by default
    expect(screen.getByTestId('relationships-type-row-ROUTES_TO')).toBeTruthy();
    expect(screen.getByTestId('relationships-type-row-READS_WRITES')).toBeTruthy();
    expect(screen.queryByTestId('relationships-type-row-REPLICATES_TO')).toBeNull();

    // Toggling "Show unused" reveals REPLICATES_TO with count 0
    fireEvent.click(screen.getByTestId('relationships-show-unused'));
    expect(screen.getByTestId('relationships-type-row-REPLICATES_TO')).toBeTruthy();
    expect(screen.getByTestId('relationships-type-count-REPLICATES_TO').textContent).toBe('0');

    // Search filters by key or label
    fireEvent.change(screen.getByTestId('relationships-search-input'), { target: { value: 'traffic' } });
    expect(screen.getByTestId('relationships-type-row-ROUTES_TO')).toBeTruthy();
    expect(screen.queryByTestId('relationships-type-row-READS_WRITES')).toBeNull();
    fireEvent.change(screen.getByTestId('relationships-search-input'), { target: { value: '' } });

    // Per-type toggle hides ROUTES_TO via unified hiddenEdgeTypes
    fireEvent.click(screen.getByTestId('relationships-type-toggle-ROUTES_TO'));
    expect(workspaceStore.getState().view.layer3d.hiddenEdgeTypes).toEqual(['ROUTES_TO']);

    // Show all restores hidden types
    fireEvent.click(screen.getByTestId('relationships-show-all-btn'));
    expect(workspaceStore.getState().view.layer3d.hiddenEdgeTypes).toEqual([]);

    // Hide all hides displayed types
    fireEvent.click(screen.getByTestId('relationships-hide-all-btn'));
    expect(workspaceStore.getState().view.layer3d.hiddenEdgeTypes).toEqual(
      expect.arrayContaining(['ROUTES_TO', 'READS_WRITES', 'REPLICATES_TO'])
    );

    // Selected components without selection renders contextual hint
    fireEvent.change(modeSelect, { target: { value: 'selected_components' } });
    expect(screen.getByTestId('relationships-selected-comp-hint')).toBeTruthy();

    // Selected types mode toggles allow-list (selectedEdgeTypes)
    fireEvent.change(modeSelect, { target: { value: 'selected_types' } });
    expect(screen.getByTestId('relationships-selected-types-hint')).toBeTruthy();
    fireEvent.click(screen.getByTestId('relationships-type-toggle-READS_WRITES'));
    expect(workspaceStore.getState().view.selectedEdgeTypes).toEqual(['READS_WRITES']);
    expect(screen.queryByTestId('relationships-selected-types-hint')).toBeNull();

    // 2D hidden dependency stubs checkbox works in 2D mode
    const stubsToggle = screen.getByTestId('relationships-hidden-dep-stubs-toggle') as HTMLInputElement;
    expect(stubsToggle.checked).toBe(true);
    fireEvent.click(stubsToggle);
    expect(workspaceStore.getState().view.showHiddenDepStubs).toBe(false);

    // Reset button restores clean default relationship visibility
    fireEvent.click(screen.getByTestId('relationships-reset-btn'));
    expect(workspaceStore.getState().view.edgeVisibilityMode).toBe('all');
    expect(workspaceStore.getState().view.selectedEdgeTypes).toEqual([]);
    expect(workspaceStore.getState().view.layer3d.hiddenEdgeTypes).toEqual([]);
    expect(workspaceStore.getState().view.showHiddenDepStubs).toBe(true);

    // Strictly presentation-only: domain never mutated
    expect(workspaceStore.getState().domain.dirty).toBe(false);
    expect(computeDomainSignature(model)).toBe(sigBefore);
  });

  it('hides 2D-only hidden dependency stubs option when rendered in 3D mode', () => {
    render(
      <RelationshipsPanel
        rtypes={RTYPES}
        edgeCountsByType={new Map([['ROUTES_TO', 1]])}
        visibleEdgeCount={1}
        totalEdgeCount={1}
        is3DMode={true}
        onClose={vi.fn()}
      />
    );
    expect(screen.queryByTestId('relationships-hidden-dep-stubs-toggle')).toBeNull();
  });

  it('applies unified hiddenEdgeTypes in 2D resolveCrossLayerEdges for non-selected_types modes and respects selectedEdgeTypes in selected_types mode', () => {
    const model = sampleModel();
    const byId = new Map(model.components.map((c) => [c.id, c]));
    const vis = resolveGraphVisibility(model.components, TYPE_MAP, {
      layerVisibility: {},
      layerOpacity: {},
      strictExcludeLayers: {},
      layerLocks: {},
      soloLayerKeys: [],
      soloOthersMode: 'ghost',
      multiLayerPolicy: 'union',
      multiLayerLockPolicy: 'any_locked',
      globalGhostOpacity: 0.28,
      elementOpacity: { components: 1, edges: 1, labels: 1 },
      dimUnselected: false,
      selectedComponentIds: new Set(),
      overrideHiddenComponentIds: new Set(),
      tempRevealedComponentIds: new Set(),
      tempRevealedLayerKeys: new Set(),
      masterFilter: { searchQuery: '', categories: [], onlyWarnings: false, onlyWithCves: false },
      warningNodeIds: new Set(),
      cveNodeIds: new Set(),
    });

    // In 'all' mode, hiddenEdgeTypes hides matching types in 2D
    const filteredAll = resolveCrossLayerEdges({
      relationships: model.relationships,
      componentsById: byId,
      visibilityByNode: vis,
      edgeMode: 'all',
      selectedEdgeTypes: new Set(),
      hiddenEdgeTypes: new Set(['ROUTES_TO']),
      selectedComponentIds: new Set(),
      edgeOpacity: 1,
      labelOpacity: 1,
      ghostOpacity: 0.28,
    });
    expect(filteredAll.edges.map((e) => e.edge.type_key)).toEqual(['READS_WRITES']);

    // In 'selected_types' mode, explicit selectedEdgeTypes takes precedence even if hiddenEdgeTypes has stale entries
    const filteredSelected = resolveCrossLayerEdges({
      relationships: model.relationships,
      componentsById: byId,
      visibilityByNode: vis,
      edgeMode: 'selected_types',
      selectedEdgeTypes: new Set(['ROUTES_TO']),
      hiddenEdgeTypes: new Set(['ROUTES_TO']),
      selectedComponentIds: new Set(),
      edgeOpacity: 1,
      labelOpacity: 1,
      ghostOpacity: 0.28,
    });
    expect(filteredSelected.edges.map((e) => e.edge.type_key)).toEqual(['ROUTES_TO']);
  });

  it('enforces mutual exclusion across left-dock panels (layers, relationships, overlays, explorer/catalog)', () => {
    workspaceStore.setLayerPanelOpen(true);
    expect(workspaceStore.getState().view.layerPanelOpen).toBe(true);
    expect(workspaceStore.getState().view.relationshipsPanelOpen).toBe(false);

    workspaceStore.toggleRelationshipsPanel();
    expect(workspaceStore.getState().view.relationshipsPanelOpen).toBe(true);
    expect(workspaceStore.getState().view.layerPanelOpen).toBe(false);
    expect(workspaceStore.getState().view.overlayPanelOpen).toBe(false);
    expect(workspaceStore.getState().view.leftSidebarMode).toBeNull();

    workspaceStore.setOverlayPanelOpen(true);
    expect(workspaceStore.getState().view.overlayPanelOpen).toBe(true);
    expect(workspaceStore.getState().view.relationshipsPanelOpen).toBe(false);

    workspaceStore.setRelationshipsPanelOpen(true);
    workspaceStore.setLeftSidebarMode('explorer');
    expect(workspaceStore.getState().view.leftSidebarMode).toBe('explorer');
    expect(workspaceStore.getState().view.relationshipsPanelOpen).toBe(false);
  });

  it('contains zero hardcoded color literals in RelationshipsPanel.tsx', async () => {
    const fsModuleName = 'node:' + 'fs';
    const pathModuleName = 'node:' + 'path';
    const nodeFs = (await import(/* @vite-ignore */ fsModuleName)) as {
      readFileSync: (filePath: string, encoding: string) => string;
    };
    const nodePath = (await import(/* @vite-ignore */ pathModuleName)) as {
      resolve: (...segments: string[]) => string;
    };
    const src = nodeFs.readFileSync(
      nodePath.resolve('src/components/RelationshipsPanel.tsx'),
      'utf8'
    );
    expect(src).not.toMatch(/#[0-9a-fA-F]{3,8}\b/);
    expect(src).not.toMatch(/\brgba?\s*\(/i);
  });
});
