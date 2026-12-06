import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import type {
  BuiltinLayersRegistryResponse,
  ComponentTypeDef,
  InfraModel,
  RelationshipTypeDef,
  VirtualMainEdge,
} from '../../src/types/infratwin';
import { LayerPanel } from '../../src/components/LayerPanel';
import { PropertiesPanel } from '../../src/components/PropertiesPanel';
import {
  computeDomainSignature,
  computeVisualTopologySignature,
  workspaceStore,
} from '../../src/state/workspaceStore';
import {
  BUILTIN_LAYERS_FALLBACK,
  computeBuiltinLayerCounts,
  resolveComponentBuiltinLayers,
} from '../../src/utils/builtinLayers';
import {
  computeNeighborhoodHighlight,
  computeShortestDependencyPath,
  resolveCrossLayerEdges,
} from '../../src/utils/crossLayerEdges';
import { resolveGroupNodePosition } from '../../src/utils/layout';
import { resolveComponentVisibility, resolveGraphVisibility } from '../../src/utils/visibilityEngine';

const TYPES: ComponentTypeDef[] = [
  { key: 'fortigate', version: 1, label: 'FortiGate', category: 'Security', resource_role: 'consumer', schema: { properties: {} } },
  { key: 'nginx', version: 1, label: 'Nginx', category: 'Network', resource_role: 'consumer', schema: { properties: {} } },
  { key: 'fastapi', version: 1, label: 'FastAPI', category: 'Application', resource_role: 'consumer', schema: { properties: {} } },
  { key: 'postgresql', version: 1, label: 'PostgreSQL', category: 'Database', resource_role: 'consumer', schema: { properties: {} } },
];

const RTYPES: RelationshipTypeDef[] = [
  { key: 'ROUTES_TO', label: 'Routes To', schema: { properties: {} } },
  { key: 'READS_WRITES', label: 'Reads/Writes', schema: { properties: {} } },
];

const TYPE_MAP = new Map(TYPES.map((t) => [`${t.key}@${t.version}`, t]));

function sampleModel(): InfraModel {
  return {
    schema_version: '0.1',
    components: [
      { id: 'fw', component_uid: 'uid-fw', name: 'Edge FW', type_key: 'fortigate', type_version: 1, properties: {}, layout: { x: 10, y: 20 } },
      { id: 'proxy', component_uid: 'uid-proxy', name: 'Nginx', type_key: 'nginx', type_version: 1, properties: {}, layout: { x: 200, y: 20 } },
      { id: 'api', component_uid: 'uid-api', name: 'Billing API', type_key: 'fastapi', type_version: 1, properties: {}, layout: { x: 400, y: 20 } },
      { id: 'db', component_uid: 'uid-db', name: 'Postgres', type_key: 'postgresql', type_version: 1, properties: { backup_enabled: true }, layout: { x: 600, y: 20 } },
    ],
    relationships: [
      { id: 'e1', relationship_uid: 'ruid-1', source: 'fw', target: 'proxy', type_key: 'ROUTES_TO', properties: {} },
      { id: 'e2', relationship_uid: 'ruid-2', source: 'proxy', target: 'api', type_key: 'ROUTES_TO', properties: {} },
      { id: 'e3', relationship_uid: 'ruid-3', source: 'api', target: 'db', type_key: 'READS_WRITES', properties: {} },
    ],
  };
}

describe('VIEW-MS-B: Built-in Layers, Visibility, Locks, Cross-Layer Edges & LayerPanel', () => {
  beforeEach(() => {
    workspaceStore.reset();
  });

  it('INFRA-154: maps components across 11 built-in layers, hides 0-count layers by default, and never mutates domain', () => {
    expect(BUILTIN_LAYERS_FALLBACK).toHaveLength(11);
    const model = sampleModel();
    const sigBefore = computeDomainSignature(model);
    workspaceStore.syncDomain('twin-1', 3, model, false);

    const counts = computeBuiltinLayerCounts(model.components, TYPE_MAP);
    expect(counts.get('security')).toBe(1);
    expect(counts.get('network')).toBe(2); // fw (secondary) + proxy (primary)
    expect(counts.get('applications_services')).toBe(1);
    expect(counts.get('data_storage')).toBe(1);
    expect(counts.get('backup_recovery')).toBe(1); // db has backup_enabled=true
    expect(counts.get('business_services')).toBe(0);

    const onClose = vi.fn();
    render(
      <LayerPanel
        projectId="proj-1"
        layerCounts={counts}
        rtypes={RTYPES}
        selectedNode={model.components[0]}
        selectedNodeVisibility={resolveComponentVisibility(model.components[0], TYPES[0], {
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
          selectedComponentIds: new Set(['fw']),
          overrideHiddenComponentIds: new Set(),
          tempRevealedComponentIds: new Set(),
          tempRevealedLayerKeys: new Set(),
          masterFilter: { searchQuery: '', categories: [], onlyWarnings: false, onlyWithCves: false },
          warningNodeIds: new Set(),
          cveNodeIds: new Set(),
        })}
        onClose={onClose}
      />
    );

    // 0-count layers (e.g. business_services) are hidden by default
    expect(screen.queryByTestId('layer-row-business_services')).toBeNull();
    expect(screen.getByTestId('layer-row-network')).toBeTruthy();

    // Toggling "Pokaż puste" reveals empty layers
    fireEvent.click(screen.getByLabelText(/Poka[zż] puste/i));
    expect(screen.getByTestId('layer-row-business_services')).toBeTruthy();

    // Clicking Ghost & Solo & Explain NEVER marks domain dirty or alters domainSignature
    fireEvent.click(screen.getByRole('button', { name: 'Opcje warstwy Sieć i ruch' }));
    fireEvent.click(screen.getByLabelText('Ghost network'));
    expect(workspaceStore.getState().view.layerVisibility.network).toBe('ghost');
    fireEvent.click(screen.getByRole('button', { name: 'Opcje warstwy Aplikacje i usługi' }));
    fireEvent.click(screen.getByLabelText('Solo applications_services'));
    expect(screen.getByTestId('solo-mode-banner')).toBeTruthy();
    fireEvent.click(screen.getByTestId('explain-visibility-toggle'));
    expect(screen.getByTestId('explain-visibility-box')).toBeTruthy();

    expect(workspaceStore.getState().domain.dirty).toBe(false);
    expect(computeDomainSignature(model)).toBe(sigBefore);
  });

  it('INFRA-155: Solo Mode captures and losslessly restores previous visibility settings on exit', () => {
    workspaceStore.setLayerVisibility('network', 'ghost');
    workspaceStore.setLayerVisibility('data_storage', 'hidden');

    workspaceStore.toggleSoloLayer('applications_services');
    expect(workspaceStore.getState().view.soloLayerKeys).toEqual(['applications_services']);
    expect(workspaceStore.getState().view.preSoloVisibilitySnapshot).toEqual({
      network: 'ghost',
      data_storage: 'hidden',
    });

    // Multi-layer Solo
    workspaceStore.toggleSoloLayer('security');
    expect(workspaceStore.getState().view.soloLayerKeys).toEqual(['applications_services', 'security']);

    // Exit Solo restores exact pre-Solo visibility snapshot
    workspaceStore.clearSolo();
    expect(workspaceStore.getState().view.soloLayerKeys).toEqual([]);
    expect(workspaceStore.getState().view.layerVisibility).toEqual({
      network: 'ghost',
      data_storage: 'hidden',
    });
  });

  it('INFRA-156: resolves multi-layer visibility permutation-invariantly, enforces Lock Config/Layout and explains cause', () => {
    const model = sampleModel();
    const fw = model.components[0]; // belongs to security + network

    const baseInput = {
      layerOpacity: {},
      strictExcludeLayers: {},
      layerLocks: { security: { layout: true, config: true, edit: false } },
      soloLayerKeys: [],
      soloOthersMode: 'ghost' as const,
      multiLayerPolicy: 'union' as const,
      multiLayerLockPolicy: 'any_locked' as const,
      globalGhostOpacity: 0.28,
      elementOpacity: { components: 1, edges: 1, labels: 1 },
      dimUnselected: false,
      selectedComponentIds: new Set<string>(),
      overrideHiddenComponentIds: new Set<string>(),
      tempRevealedComponentIds: new Set<string>(),
      tempRevealedLayerKeys: new Set<string>(),
      masterFilter: { searchQuery: '', categories: [], onlyWarnings: false, onlyWithCves: false },
      warningNodeIds: new Set<string>(),
      cveNodeIds: new Set<string>(),
    };

    const resA = resolveComponentVisibility(fw, TYPES[0], {
      ...baseInput,
      layerVisibility: { security: 'hidden', network: 'visible' },
    });
    const resB = resolveComponentVisibility(fw, TYPES[0], {
      ...baseInput,
      layerVisibility: { network: 'visible', security: 'hidden' },
    });
    expect(resA).toEqual(resB);
    expect(resA.effective_visibility).toBe('visible');
    expect(resA.winning_rule).toBe('multi_layer_union');
    expect(resA.locks.layout_locked).toBe(true);
    expect(resA.locks.lock_note).toMatch(/RBAC/i);

    // Intersection flips fw to hidden
    const resInter = resolveComponentVisibility(fw, TYPES[0], {
      ...baseInput,
      multiLayerPolicy: 'intersection',
      layerVisibility: { security: 'hidden', network: 'visible' },
    });
    expect(resInter.effective_visibility).toBe('hidden');
    expect(resInter.winning_rule).toBe('multi_layer_intersection');

    // Temporary reveal overrides strict exclusion & hidden
    const resReveal = resolveComponentVisibility(fw, TYPES[0], {
      ...baseInput,
      strictExcludeLayers: { security: true },
      layerVisibility: { security: 'hidden', network: 'visible' },
      tempRevealedComponentIds: new Set(['fw']),
    });
    expect(resReveal.effective_visibility).toBe('visible');
    expect(resReveal.temp_revealed).toBe(true);

    // Lock Config blocks visibility changes on locked layer in store
    workspaceStore.setLayerLock('security', { config: true });
    workspaceStore.setLayerVisibility('security', 'hidden');
    expect(workspaceStore.getState().view.layerVisibility.security).toBeUndefined();

    // Basic block mapping sanity check
    expect(resolveComponentBuiltinLayers('database_basic', 'Basic')[0].layer_key).toBe('data_storage');
  });

  it('INFRA-157: supports all 6 edge modes, hidden dependency indicators, temp reveal, and <100ms 1k-node neighborhood', () => {
    const model = sampleModel();
    const byId = new Map(model.components.map((c) => [c.id, c]));

    const visHiddenDb = resolveGraphVisibility(model.components, TYPE_MAP, {
      layerVisibility: { data_storage: 'hidden', backup_recovery: 'hidden' },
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
      selectedComponentIds: new Set(['proxy']),
      overrideHiddenComponentIds: new Set(),
      tempRevealedComponentIds: new Set(),
      tempRevealedLayerKeys: new Set(),
      masterFilter: { searchQuery: '', categories: [], onlyWarnings: false, onlyWithCves: false },
      warningNodeIds: new Set(),
      cveNodeIds: new Set(),
    });

    // Hidden db yields exact hidden dependency counter on api without mutating model.relationships
    const withHidden = resolveCrossLayerEdges({
      relationships: model.relationships,
      componentsById: byId,
      visibilityByNode: visHiddenDb,
      edgeMode: 'all',
      selectedEdgeTypes: new Set(),
      selectedComponentIds: new Set(['proxy']),
      edgeOpacity: 1,
      labelOpacity: 1,
      ghostOpacity: 0.28,
    });
    expect(withHidden.edges.map((e) => e.edge.id)).toEqual(['e1', 'e2']);
    const apiHidden = withHidden.hiddenDepsByNode.get('api');
    expect(apiHidden?.totalCount).toBe(1);
    expect(apiHidden?.outgoingCount).toBe(1);
    expect(apiHidden?.items[0].hidden_component_id).toBe('db');
    expect(model.relationships).toHaveLength(3);

    // All 6 edge visibility modes on fully visible graph
    const visAll = resolveGraphVisibility(model.components, TYPE_MAP, {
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
      selectedComponentIds: new Set(['proxy']),
      overrideHiddenComponentIds: new Set(),
      tempRevealedComponentIds: new Set(),
      tempRevealedLayerKeys: new Set(),
      masterFilter: { searchQuery: '', categories: [], onlyWarnings: false, onlyWithCves: false },
      warningNodeIds: new Set(),
      cveNodeIds: new Set(),
    });

    const runMode = (mode: 'all' | 'internal' | 'cross_layer' | 'selected_types' | 'selected_components' | 'none') =>
      resolveCrossLayerEdges({
        relationships: model.relationships,
        componentsById: byId,
        visibilityByNode: visAll,
        edgeMode: mode,
        selectedEdgeTypes: new Set(['READS_WRITES']),
        selectedComponentIds: new Set(['proxy']),
        edgeOpacity: 1,
        labelOpacity: 1,
        ghostOpacity: 0.28,
      }).edges.map((e) => e.edge.id);

    expect(runMode('all')).toEqual(['e1', 'e2', 'e3']);
    expect(runMode('internal')).toEqual(['e1']);
    expect(runMode('cross_layer')).toEqual(['e2', 'e3']);
    expect(runMode('selected_types')).toEqual(['e3']);
    expect(runMode('selected_components')).toEqual(['e1', 'e2']);
    expect(runMode('none')).toEqual([]);

    // Shortest dependency path
    const path = computeShortestDependencyPath(model.relationships, 'fw', 'db');
    expect(path?.nodeIds).toEqual(['fw', 'proxy', 'api', 'db']);
    expect(path?.edgeIds).toEqual(['e1', 'e2', 'e3']);

    // Performance AC: Neighborhood highlight on 1 000 nodes completes in < 100 ms
    const bigEdges = [];
    for (let i = 0; i < 999; i += 1) {
      bigEdges.push({
        id: `be-${i}`,
        source: `n-${i}`,
        target: `n-${i + 1}`,
        type_key: 'CALLS_API',
        properties: {},
      });
      if (i % 2 === 0 && i + 10 < 1000) {
        bigEdges.push({
          id: `bx-${i}`,
          source: `n-${i}`,
          target: `n-${i + 10}`,
          type_key: 'CONNECTS_TO',
          properties: {},
        });
      }
    }
    const t0 = performance.now();
    const nb = computeNeighborhoodHighlight(bigEdges, 'n-500', 2);
    const elapsedMs = performance.now() - t0;
    expect(nb.nodeIds.has('n-500')).toBe(true);
    expect(nb.nodeIds.has('n-501')).toBe(true);
    expect(nb.nodeIds.has('n-502')).toBe(true);
    expect(elapsedMs).toBeLessThan(100);
  });

  it('INFRA-197: clearSolo() merges deliberate in-Solo visibility edits and respects Lock Config', () => {
    workspaceStore.setLayerVisibility('network', 'ghost');
    workspaceStore.setLayerVisibility('data_storage', 'hidden');
    workspaceStore.setLayerLock('security', { config: true });

    workspaceStore.toggleSoloLayer('applications_services');
    // Deliberate change during Solo on unlocked layer
    workspaceStore.setLayerVisibility('network', 'hidden');
    // Blocked change during Solo on Lock Config layer
    workspaceStore.setLayerVisibility('security', 'hidden');
    expect(workspaceStore.getState().view.layerVisibility.security).toBeUndefined();

    // Exit Solo: deliberate in-Solo change is preserved, pre-Solo data_storage is restored, Lock Config untouched
    workspaceStore.clearSolo();
    expect(workspaceStore.getState().view.soloLayerKeys).toEqual([]);
    expect(workspaceStore.getState().view.layerVisibility.network).toBe('hidden');
    expect(workspaceStore.getState().view.layerVisibility.data_storage).toBe('hidden');
    expect(workspaceStore.getState().view.layerVisibility.security).toBeUndefined();
  });

  it('INFRA-197: PropertiesPanel enforces viewEditLocked banner, disables fieldset, guards mutations, and supports 1-click unlock', () => {
    const model = sampleModel();
    const onPatchNode = vi.fn();
    const onPatchEdge = vi.fn();
    const onDeleteSelected = vi.fn();
    const onUnlockViewEdit = vi.fn();

    const { container } = render(
      <PropertiesPanel
        model={model}
        types={TYPES}
        rtypes={RTYPES}
        selection={{ kind: 'node', id: 'fw' }}
        snapshots={[]}
        hasTwin={true}
        busy={false}
        dirty={false}
        activeImpact={null}
        vulnMatch={null}
        viewEditLocked={true}
        viewEditLockedByLayers={['security']}
        onUnlockViewEdit={onUnlockViewEdit}
        onSelect={vi.fn()}
        onPatchNode={onPatchNode}
        onPatchEdge={onPatchEdge}
        onDeleteSelected={onDeleteSelected}
        onHighlightImpact={vi.fn()}
        onClearImpact={vi.fn()}
        onCloneTwin={vi.fn()}
        onCreateSnapshot={vi.fn()}
        onLoadSnapshot={vi.fn()}
        onOpenBlueprint={vi.fn()}
      />
    );

    const banner = screen.getByTestId('view-edit-lock-banner');
    expect(banner.textContent).toContain('security');

    const fieldset = container.querySelector('fieldset.inspector-fieldset') as HTMLFieldSetElement;
    expect(fieldset).toBeTruthy();
    expect(fieldset.disabled).toBe(true);

    // Attempting to fire change on name input inside locked inspector does NOT invoke onPatchNode
    const nameInput = container.querySelector('input[value="Edge FW"]') as HTMLInputElement;
    if (nameInput) {
      fireEvent.change(nameInput, { target: { value: 'Hacked FW' } });
    }
    expect(onPatchNode).not.toHaveBeenCalled();
    expect(onDeleteSelected).not.toHaveBeenCalled();

    // 1-click unlock button outside fieldset triggers callback
    fireEvent.click(screen.getByText(/Odblokuj edycje w widoku/i));
    expect(onUnlockViewEdit).toHaveBeenCalledTimes(1);

    // Selected edge attached to locked component also shows lock banner, disables fieldset, and blocks onPatchEdge
    const onPatchEdge2 = vi.fn();
    const onDeleteEdge2 = vi.fn();
    const { container: edgeContainer } = render(
      <PropertiesPanel
        model={model}
        types={TYPES}
        rtypes={RTYPES}
        selection={{ kind: 'edge', id: 'e1' }}
        snapshots={[]}
        hasTwin={true}
        busy={false}
        dirty={false}
        activeImpact={null}
        vulnMatch={null}
        viewEditLocked={true}
        viewEditLockedByLayers={['security']}
        onUnlockViewEdit={vi.fn()}
        onSelect={vi.fn()}
        onPatchNode={vi.fn()}
        onPatchEdge={onPatchEdge2}
        onDeleteSelected={onDeleteEdge2}
        onHighlightImpact={vi.fn()}
        onClearImpact={vi.fn()}
        onCloneTwin={vi.fn()}
        onCreateSnapshot={vi.fn()}
        onLoadSnapshot={vi.fn()}
        onOpenBlueprint={vi.fn()}
      />
    );
    const edgeFieldset = edgeContainer.querySelector('fieldset.inspector-fieldset') as HTMLFieldSetElement;
    expect(edgeFieldset.disabled).toBe(true);
    const edgeTypeSelect = edgeContainer.querySelector('select[value="ROUTES_TO"]') ?? edgeContainer.querySelectorAll('select')[2];
    if (edgeTypeSelect) {
      fireEvent.change(edgeTypeSelect, { target: { value: 'READS_WRITES' } });
    }
    expect(onPatchEdge2).not.toHaveBeenCalled();
    expect(onDeleteEdge2).not.toHaveBeenCalled();
  });

  it('INFRA-196 & INFRA-198: customMembershipsByUid isolates private/project keys, exclude wins deterministically, built-in untouched', () => {
    const model = sampleModel();
    const rowsA = [
      { layer_id: 'lid-priv', layer_key: 'shared-key', layer_name: 'Priv', scope: 'private' as const, mode: 'include' as const },
      { layer_id: 'lid-priv', layer_key: 'shared-key', layer_name: 'Priv', scope: 'private' as const, mode: 'exclude' as const },
      { layer_id: 'lid-proj', layer_key: 'shared-key', layer_name: 'Proj', scope: 'project' as const, mode: 'include' as const },
      { layer_id: 'lid-shadow', layer_key: 'network', layer_name: 'Shadow', scope: 'private' as const, mode: 'exclude' as const },
    ];
    const rowsB = [...rowsA].reverse();

    const makeVis = (rows: typeof rowsA) =>
      resolveGraphVisibility(model.components, TYPE_MAP, {
        layerVisibility: { 'lid-proj': 'ghost', security: 'hidden', network: 'visible' },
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
        customMembershipsByUid: { 'uid-fw': rows },
      });

    const fwA = makeVis(rowsA).get('fw')!;
    const fwB = makeVis(rowsB).get('fw')!;
    expect(fwA).toEqual(fwB);
    const refs = new Set(fwA.member_layers.map((m) => m.layer_ref));
    expect(refs.has('builtin:network')).toBe(true);
    expect(refs.has('builtin:security')).toBe(true);
    expect(refs.has('custom:lid-proj')).toBe(true);
    expect(refs.has('custom:lid-priv')).toBe(false);
    expect(refs.has('custom:lid-shadow')).toBe(false);
  });

  it('INFRA-199: virtual edges respect all 6 edge modes and suppressed HOSTED_ON + groupByHost hidden parent preserve coords & hidden deps', () => {
    const model = sampleModel();
    const hostNode = {
      id: 'host-1',
      component_uid: 'uid-host-1',
      name: 'ESXi Host 1',
      type_key: 'physical_server',
      type_version: 1,
      properties: {},
      layout: { x: 300, y: 200 },
    };
    const typesWithHost: ComponentTypeDef[] = [
      ...TYPES,
      { key: 'physical_server', version: 1, label: 'Server', category: 'Compute', resource_role: 'provider', schema: { properties: {} } },
    ];
    const typeMapWithHost = new Map(typesWithHost.map((t) => [`${t.key}@${t.version}`, t]));
    const comps = [...model.components, hostNode];
    const byId = new Map(comps.map((c) => [c.id, c]));

    const visHostHidden = resolveGraphVisibility(comps, typeMapWithHost, {
      layerVisibility: { physical_infrastructure: 'hidden' },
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
      selectedComponentIds: new Set(['proxy']),
      overrideHiddenComponentIds: new Set(),
      tempRevealedComponentIds: new Set(),
      tempRevealedLayerKeys: new Set(),
      masterFilter: { searchQuery: '', categories: [], onlyWarnings: false, onlyWithCves: false },
      warningNodeIds: new Set(),
      cveNodeIds: new Set(),
    });

    const virtualEdges: VirtualMainEdge[] = [
      {
        id: 'virt-fw-proxy',
        source: 'fw',
        source_name: 'Edge FW',
        target: 'proxy',
        target_name: 'Nginx',
        primary_type_key: 'ROUTES_TO',
        type_keys: ['ROUTES_TO'],
        underlying_count: 2,
        underlying_edges: [],
      },
      {
        id: 'virt-api-db',
        source: 'api',
        source_name: 'Billing API',
        target: 'db',
        target_name: 'Postgres',
        primary_type_key: 'READS_WRITES',
        type_keys: ['READS_WRITES'],
        underlying_count: 1,
        underlying_edges: [],
      },
      {
        id: 'virt-api-host',
        source: 'api',
        source_name: 'Billing API',
        target: 'host-1',
        target_name: 'ESXi Host 1',
        primary_type_key: 'CALLS_API',
        type_keys: ['CALLS_API'],
        underlying_count: 1,
        underlying_edges: [],
      },
    ];

    const suppressedHostRels = [
      { id: 'r-hosted', source: 'api', target: 'host-1', type_key: 'HOSTED_ON', properties: {} },
    ];

    const runVirtual = (mode: 'all' | 'internal' | 'cross_layer' | 'selected_types' | 'selected_components' | 'none') =>
      resolveCrossLayerEdges({
        relationships: model.relationships,
        hiddenOnlyRelationships: suppressedHostRels,
        virtualMainEdges: virtualEdges,
        componentsById: byId,
        visibilityByNode: visHostHidden,
        edgeMode: mode,
        selectedEdgeTypes: new Set(['READS_WRITES']),
        selectedComponentIds: new Set(['proxy']),
        edgeOpacity: 1,
        labelOpacity: 1,
        ghostOpacity: 0.28,
      });

    expect(runVirtual('all').visibleVirtualEdges.map((v) => v.id)).toEqual(['virt-fw-proxy', 'virt-api-db']);
    expect(runVirtual('internal').visibleVirtualEdges.map((v) => v.id)).toEqual(['virt-fw-proxy']);
    expect(runVirtual('cross_layer').visibleVirtualEdges.map((v) => v.id)).toEqual(['virt-api-db']);
    expect(runVirtual('selected_types').visibleVirtualEdges.map((v) => v.id)).toEqual(['virt-api-db']);
    expect(runVirtual('selected_components').visibleVirtualEdges.map((v) => v.id)).toEqual(['virt-fw-proxy']);
    expect(runVirtual('none').visibleVirtualEdges).toEqual([]);

    // Suppressed HOSTED_ON + hidden-target virtual edge BOTH surface on api's hiddenDepsByNode
    const apiHidden = runVirtual('all').hiddenDepsByNode.get('api');
    expect(apiHidden?.totalCount).toBe(2);
    expect(apiHidden?.items.some((i) => i.type_key === 'HOSTED_ON' && i.hidden_component_id === 'host-1')).toBe(true);
    expect(apiHidden?.items.some((i) => i.type_key === 'CALLS_API' && i.hidden_component_id === 'host-1')).toBe(true);

    // groupByHost hidden parent position resolution keeps exact absolute coords (never relative (24, 74) stacking!)
    const groupLayout = {
      hostIds: new Set(['host-1', 'vm1']),
      parentByNode: new Map([
        ['vm1', 'host-1'],
        ['app1', 'vm1'],
      ]),
      groupSizes: new Map<string, { width: number; height: number }>(),
      nodePositions: new Map([
        ['host-1', { x: 300, y: 200 }],
        ['vm1', { x: 24, y: 74 }],
        ['app1', { x: 20, y: 40 }],
      ]),
    };
    const renderedIds = new Set(['vm1', 'app1']); // host-1 is hidden!
    expect(resolveGroupNodePosition('vm1', { x: 0, y: 0 }, groupLayout, renderedIds)).toEqual({
      parentId: undefined,
      pos: { x: 324, y: 274 },
    });
    // app1 still has visible parent vm1 -> stays relative to vm1
    expect(resolveGroupNodePosition('app1', { x: 0, y: 0 }, groupLayout, renderedIds)).toEqual({
      parentId: 'vm1',
      pos: { x: 20, y: 40 },
    });
    // If both host-1 AND vm1 are hidden -> app1 accumulates full chain (300+24+20, 200+74+40)
    expect(resolveGroupNodePosition('app1', { x: 0, y: 0 }, groupLayout, new Set(['app1']))).toEqual({
      parentId: undefined,
      pos: { x: 344, y: 314 },
    });
  });

  it('INFRA-200: WeakMap registry lookup cache resolves 5 000 components well within 500 ms', () => {
    const registry: BuiltinLayersRegistryResponse = {
      version: 1,
      schema_version: '1.0',
      default_fallback_layer: 'applications_services',
      layers: BUILTIN_LAYERS_FALLBACK,
      primary_type_map: {},
      secondary_type_map: {},
      category_map: {},
    };
    const bulkComps = Array.from({ length: 5000 }, (_, i) => ({
      id: `c-${i}`,
      component_uid: `uid-${i}`,
      name: `Comp-${i}`,
      type_key: (['fortigate', 'nginx', 'fastapi', 'postgresql'] as const)[i % 4],
      type_version: 1,
      properties: { backup_enabled: i % 5 === 0 },
      layout: { x: i * 10, y: 0 },
    }));

    const t0 = performance.now();
    const res = resolveGraphVisibility(bulkComps, TYPE_MAP, {
      layerVisibility: { network: 'ghost' },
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
      registry,
    });
    const elapsedMs = performance.now() - t0;
    expect(res.size).toBe(5000);
    expect(elapsedMs).toBeLessThan(500);
  });

  it('INFRA-200: computeVisualTopologySignature ignores drag layout x/y but updates immediately on twinId, custom_ports, or edge handles', () => {
    const base = sampleModel();
    const domSig = computeDomainSignature(base);
    const sigBase = computeVisualTopologySignature('twin-a', domSig, base);

    // Drag tick (only layout x/y changed) -> IDENTICAL visual topology signature
    const dragged: InfraModel = {
      ...base,
      components: base.components.map((c, idx) => (idx === 0 ? { ...c, layout: { x: 777, y: 888 } } : c)),
    };
    expect(computeVisualTopologySignature('twin-a', computeDomainSignature(dragged), dragged)).toBe(sigBase);

    // Switching twin with identical model -> DIFFERENT signature
    expect(computeVisualTopologySignature('twin-b', domSig, base)).not.toBe(sigBase);

    // Adding custom_ports (ignored by domainSignature) -> DIFFERENT visual topology signature
    const withPort: InfraModel = {
      ...base,
      components: base.components.map((c, idx) =>
        idx === 0
          ? {
              ...c,
              properties: {
                ...c.properties,
                custom_ports: [{ id: 'p-1', type: 'source', position: 'bottom', label: 'Port WY #1' }],
              },
            }
          : c
      ),
    };
    expect(computeDomainSignature(withPort)).toBe(domSig);
    expect(computeVisualTopologySignature('twin-a', domSig, withPort)).not.toBe(sigBase);

    // Changing edge source_handle (ignored by domainSignature) -> DIFFERENT visual topology signature
    const withHandle: InfraModel = {
      ...base,
      relationships: base.relationships.map((r, idx) =>
        idx === 0 ? { ...r, properties: { ...r.properties, source_handle: 'p-1' } } : r
      ),
    };
    expect(computeDomainSignature(withHandle)).toBe(domSig);
    expect(computeVisualTopologySignature('twin-a', domSig, withHandle)).not.toBe(sigBase);
  });
});
