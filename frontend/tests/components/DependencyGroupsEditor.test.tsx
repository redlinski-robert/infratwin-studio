import { useState } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { PropertiesPanel } from '../../src/components/PropertiesPanel';
import { workspaceStore } from '../../src/state/workspaceStore';
import type {
  ComponentDependencyGroupProp,
  ComponentNode,
  ComponentTypeDef,
  DependencyGroupHighlightScope,
  InfraModel,
  RelationshipEdge,
  RelationshipTypeDef,
  Selection,
} from '../../src/types/infratwin';
import { evaluateBuiltinOverlay } from '../../src/utils/overlayEngine';

const SAMPLE_TYPES: ComponentTypeDef[] = [
  {
    key: 'backend',
    version: 1,
    label: 'Backend API',
    category: 'Application',
    resource_role: 'consumer',
    schema: {
      properties: {
        description: { type: 'string', title: 'Opis', 'x-profile': 'identity' },
        failure_domain: { type: 'string', title: 'Failure Domain', 'x-profile': 'availability' },
        degradation_threshold: { type: 'number', title: 'Deg', minimum: 0, maximum: 1, 'x-profile': 'availability' },
        failure_threshold: { type: 'number', title: 'Fail', minimum: 0, maximum: 1, 'x-profile': 'availability' },
        quorum_size: { type: 'integer', title: 'Quorum', minimum: 1, 'x-profile': 'availability' },
        min_healthy_targets: { type: 'integer', title: 'Min healthy', minimum: 1, 'x-profile': 'availability' },
      },
    },
  },
  {
    key: 'postgresql',
    version: 1,
    label: 'PostgreSQL',
    category: 'Database',
    resource_role: 'consumer',
    schema: {
      properties: {
        failure_domain: { type: 'string', title: 'Failure Domain', 'x-profile': 'availability' },
        degradation_threshold: { type: 'number', title: 'Deg', minimum: 0, maximum: 1, 'x-profile': 'availability' },
        failure_threshold: { type: 'number', title: 'Fail', minimum: 0, maximum: 1, 'x-profile': 'availability' },
      },
    },
  },
];

const SAMPLE_RTYPES: RelationshipTypeDef[] = [
  {
    key: 'CALLS_API',
    label: 'Calls API',
    schema: {
      properties: {
        dependency_mode: { type: 'string', enum: ['hard', 'soft', 'async_buffered'], 'x-profile': 'availability' },
        dependency_weight: { type: 'number', minimum: 0, maximum: 1, 'x-profile': 'availability' },
        dependency_group: { type: 'string', 'x-profile': 'availability' },
        dependency_operator: {
          type: 'string',
          enum: ['AND', 'OR', 'K_OF_N', 'QUORUM', 'ACTIVE_STANDBY'],
          'x-profile': 'availability',
        },
        minimum_required: { type: 'integer', minimum: 1, 'x-profile': 'availability' },
      },
    },
  },
  {
    key: 'REQUIRES',
    label: 'Requires',
    schema: {
      properties: {
        dependency_weight: { type: 'number', minimum: 0, maximum: 1, 'x-profile': 'availability' },
        dependency_group: { type: 'string', 'x-profile': 'availability' },
        dependency_operator: {
          type: 'string',
          enum: ['AND', 'OR', 'K_OF_N', 'QUORUM', 'ACTIVE_STANDBY'],
          'x-profile': 'availability',
        },
        minimum_required: { type: 'integer', minimum: 1, 'x-profile': 'availability' },
      },
    },
  },
  {
    key: 'FAILOVER_TO',
    label: 'Failover to',
    schema: {
      properties: {
        replication_state: {
          type: 'string',
          enum: ['in_sync', 'lagging', 'split_brain', 'broken'],
          'x-profile': 'availability',
        },
        replication_lag_ms: { type: 'number', minimum: 0, 'x-profile': 'availability' },
        max_rpo_ms: { type: 'number', minimum: 0, 'x-profile': 'availability' },
      },
    },
  },
];

function buildInitialModel(): InfraModel {
  return {
    schema_version: '0.1',
    components: [
      {
        id: 'app-1',
        name: 'Backend API',
        type_key: 'backend',
        type_version: 1,
        properties: {},
        layout: { x: 0, y: 0 },
      },
      {
        id: 'pg-1',
        name: 'PG Primary',
        type_key: 'postgresql',
        type_version: 1,
        properties: { failure_domain: 'az-1' },
        layout: { x: 200, y: 0 },
      },
      {
        id: 'pg-2',
        name: 'PG Replica',
        type_key: 'postgresql',
        type_version: 1,
        properties: { failure_domain: 'az-1' },
        layout: { x: 200, y: 120 },
      },
      {
        id: 'pg-3',
        name: 'PG Standby',
        type_key: 'postgresql',
        type_version: 1,
        properties: { failure_domain: 'az-2' },
        layout: { x: 200, y: 240 },
      },
    ],
    relationships: [
      { id: 'e-pg1', source: 'app-1', target: 'pg-1', type_key: 'CALLS_API', properties: {} },
      { id: 'e-pg2', source: 'app-1', target: 'pg-2', type_key: 'CALLS_API', properties: {} },
      { id: 'e-fo', source: 'app-1', target: 'pg-3', type_key: 'FAILOVER_TO', properties: {} },
    ],
  };
}

function StatefulInspectorHarness({
  initialModel,
  initialSelection,
  viewEditLocked = false,
  onModelChange,
  onHoverGroup,
  onAtomicBatch,
}: {
  initialModel: InfraModel;
  initialSelection: Selection;
  viewEditLocked?: boolean;
  onModelChange?: (m: InfraModel) => void;
  onHoverGroup?: (scope: DependencyGroupHighlightScope | null) => void;
  onAtomicBatch?: (calls: number) => void;
}) {
  const [model, setModel] = useState<InfraModel>(initialModel);
  const [selection, setSelection] = useState<Selection>(initialSelection);

  const updateModel = (updater: (m: InfraModel) => InfraModel) => {
    setModel((prev) => {
      const next = updater(prev);
      onModelChange?.(next);
      return next;
    });
  };

  return (
    <PropertiesPanel
      model={model}
      types={SAMPLE_TYPES}
      rtypes={SAMPLE_RTYPES}
      selection={selection}
      snapshots={[]}
      hasTwin
      busy={false}
      dirty={false}
      activeImpact={null}
      viewEditLocked={viewEditLocked}
      onSelect={setSelection}
      onPatchNode={(patch: Partial<ComponentNode>) =>
        updateModel((m) => ({
          ...m,
          components: m.components.map((n) =>
            selection?.kind === 'node' && n.id === selection.id ? { ...n, ...patch } : n
          ),
        }))
      }
      onPatchEdge={(patch: Partial<RelationshipEdge>) =>
        updateModel((m) => ({
          ...m,
          relationships: m.relationships.map((e) =>
            selection?.kind === 'edge' && e.id === selection.id ? { ...e, ...patch } : e
          ),
        }))
      }
      onPatchEdgesBatch={(updates) => {
        onAtomicBatch?.(updates.length);
        const map = new Map(updates.map((u) => [u.id, u.patch]));
        updateModel((m) => ({
          ...m,
          relationships: m.relationships.map((e) => (map.has(e.id) ? { ...e, ...map.get(e.id)! } : e)),
        }));
      }}
      onPatchNodeAndEdges={(nodeId, nodePatch, edgeUpdates) => {
        onAtomicBatch?.(edgeUpdates.length);
        const map = new Map(edgeUpdates.map((u) => [u.id, u.patch]));
        updateModel((m) => ({
          ...m,
          components: m.components.map((n) => (n.id === nodeId ? { ...n, ...nodePatch } : n)),
          relationships: m.relationships.map((e) => (map.has(e.id) ? { ...e, ...map.get(e.id)! } : e)),
        }));
      }}
      onHoverDependencyGroup={onHoverGroup}
      onDeleteSelected={vi.fn()}
      onHighlightImpact={vi.fn()}
      onClearImpact={vi.fn()}
      onCloneTwin={vi.fn()}
      onCreateSnapshot={vi.fn()}
      onLoadSnapshot={vi.fn()}
      onOpenBlueprint={vi.fn()}
    />
  );
}

describe('Visual Dependency Groups & Propagation Properties Editor', () => {
  beforeEach(() => {
    workspaceStore.setLocale('pl');
  });

  afterEach(() => {
    cleanup();
  });

  it('creates, edits, hovers, and deletes structured dependency groups with SPOF warning and formula preview', () => {
    let latestModel = buildInitialModel();
    const hoverSpy = vi.fn();

    render(
      <StatefulInspectorHarness
        initialModel={latestModel}
        initialSelection={{ kind: 'node', id: 'app-1' }}
        onModelChange={(m) => {
          latestModel = m;
        }}
        onHoverGroup={hoverSpy}
      />
    );

    // Open "Grupy zależności logicznych" disclosure
    fireEvent.click(screen.getByText('Grupy zależności logicznych'));
    fireEvent.click(screen.getByTestId('dep-group-add-btn'));

    // Default members are pg-1 & pg-2 (both in failure_domain az-1) with operator OR -> live SPOF warning!
    expect(screen.getByTestId('dep-draft-spof-warning')).toBeTruthy();

    // Switch to K_OF_N and test K > N validation guard
    fireEvent.change(screen.getByTestId('dep-group-operator-select'), { target: { value: 'K_OF_N' } });
    fireEvent.change(screen.getByTestId('dep-group-min-req-input'), { target: { value: '3' } });
    expect((screen.getByTestId('dep-group-save-btn') as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getByTestId('dep-draft-errors')).toBeTruthy();

    // Fix K = 2 and save
    fireEvent.change(screen.getByTestId('dep-group-id-input'), { target: { value: 'db-quorum' } });
    fireEvent.change(screen.getByTestId('dep-group-min-req-input'), { target: { value: '2' } });
    expect((screen.getByTestId('dep-group-save-btn') as HTMLButtonElement).disabled).toBe(false);
    fireEvent.click(screen.getByTestId('dep-group-save-btn'));

    // Formula preview & stored property match backend contract
    expect(screen.getByTestId('dep-groups-formula-preview').textContent).toContain('2-of-2: PG Primary, PG Replica');
    const savedGroups = latestModel.components[0].properties.dependency_groups as ComponentDependencyGroupProp[];
    expect(savedGroups).toEqual([
      {
        group_id: 'db-quorum',
        operator: 'K_OF_N',
        member_ids: ['pg-1', 'pg-2'],
        minimum_required: 2,
      },
    ]);

    // Hover highlights group members and edges on canvas
    const card = screen.getByTestId('dep-group-card-component-db-quorum');
    fireEvent.mouseEnter(card);
    expect(hoverSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        consumerId: 'app-1',
        groupId: 'db-quorum',
        memberIds: ['pg-1', 'pg-2'],
      })
    );
    fireEvent.mouseLeave(card);
    expect(hoverSpy).toHaveBeenLastCalledWith(null);

    // Edit group to ACTIVE_STANDBY with standby pg-3
    fireEvent.click(screen.getByTestId('dep-group-edit-db-quorum'));
    fireEvent.change(screen.getByTestId('dep-group-operator-select'), { target: { value: 'ACTIVE_STANDBY' } });
    fireEvent.click(screen.getByTestId('dep-standby-check-pg-3'));
    fireEvent.click(screen.getByTestId('dep-group-save-btn'));
    const updatedGroups = latestModel.components[0].properties.dependency_groups as ComponentDependencyGroupProp[];
    expect(updatedGroups[0].operator).toBe('ACTIVE_STANDBY');
    expect(updatedGroups[0].standby_ids).toEqual(['pg-3']);

    // Delete group clears property cleanly
    fireEvent.click(screen.getByTestId('dep-group-delete-db-quorum'));
    expect(latestModel.components[0].properties.dependency_groups).toBeUndefined();
  });

  it('promotes an edge-declared dependency group to a structured component group atomically', () => {
    const model = buildInitialModel();
    model.relationships[0].properties = { dependency_group: 'db-pool', dependency_operator: 'OR' };
    model.relationships[1].properties = { dependency_group: 'db-pool', dependency_operator: 'OR' };
    let latestModel = model;
    const batchSpy = vi.fn();

    render(
      <StatefulInspectorHarness
        initialModel={model}
        initialSelection={{ kind: 'node', id: 'app-1' }}
        onModelChange={(m) => {
          latestModel = m;
        }}
        onAtomicBatch={batchSpy}
      />
    );

    fireEvent.click(screen.getByText('Grupy zależności logicznych'));
    fireEvent.click(screen.getByTestId('dep-group-convert-db-pool'));

    expect(batchSpy).toHaveBeenCalledWith(2);
    const savedGroups = latestModel.components[0].properties.dependency_groups as ComponentDependencyGroupProp[];
    expect(savedGroups).toEqual([
      {
        group_id: 'db-pool',
        operator: 'OR',
        member_ids: ['pg-1', 'pg-2'],
      },
    ]);
    // Both edge group fields were cleared to prevent double counting / shadowing
    expect(latestModel.relationships[0].properties.dependency_group).toBeUndefined();
    expect(latestModel.relationships[1].properties.dependency_group).toBeUndefined();
  });

  it('validates degradation <= failure thresholds inline and manages primary + extra failure domains', () => {
    let latestModel = buildInitialModel();

    render(
      <StatefulInspectorHarness
        initialModel={latestModel}
        initialSelection={{ kind: 'node', id: 'app-1' }}
        onModelChange={(m) => {
          latestModel = m;
        }}
      />
    );

    fireEvent.click(screen.getByText('Propagacja awarii i odporność'));

    // Valid threshold pair
    fireEvent.change(screen.getByTestId('prop-failure-threshold'), { target: { value: '0.5' } });
    fireEvent.change(screen.getByTestId('prop-degradation-threshold'), { target: { value: '0.25' } });
    expect(latestModel.components[0].properties.degradation_threshold).toBe(0.25);
    expect(latestModel.components[0].properties.failure_threshold).toBe(0.5);

    // Invalid deg > fail -> shows inline error and does NOT commit invalid value
    fireEvent.change(screen.getByTestId('prop-degradation-threshold'), { target: { value: '0.75' } });
    expect(screen.getByTestId('prop-threshold-error')).toBeTruthy();
    expect(latestModel.components[0].properties.degradation_threshold).toBe(0.25);

    // Reset thresholds
    fireEvent.click(screen.getByTestId('prop-thresholds-reset'));
    expect(latestModel.components[0].properties.degradation_threshold).toBeUndefined();
    expect(latestModel.components[0].properties.failure_threshold).toBeUndefined();

    // Primary and additional failure domains
    fireEvent.change(screen.getByTestId('prop-failure-domain'), { target: { value: 'dc-waw' } });
    expect(latestModel.components[0].properties.failure_domain).toBe('dc-waw');

    fireEvent.change(screen.getByTestId('prop-failure-domains-input'), { target: { value: 'rack-a' } });
    fireEvent.click(screen.getByTestId('prop-failure-domains-add-btn'));
    expect(latestModel.components[0].properties.failure_domains).toEqual(['rack-a']);
  });

  it('edits edge weight, syncs sibling edge group operators atomically, and evaluates failover RPO', () => {
    const model = buildInitialModel();
    model.relationships[0].properties = { dependency_group: 'api-pool', dependency_operator: 'AND' };
    model.relationships[1].properties = { dependency_group: 'api-pool', dependency_operator: 'AND' };
    let latestModel = model;
    const batchSpy = vi.fn();

    render(
      <StatefulInspectorHarness
        initialModel={model}
        initialSelection={{ kind: 'edge', id: 'e-pg1' }}
        onModelChange={(m) => {
          latestModel = m;
        }}
        onAtomicBatch={batchSpy}
      />
    );

    // Override dependency_weight and reset
    fireEvent.change(screen.getByTestId('rel-dependency-weight'), { target: { value: '0.45' } });
    expect(latestModel.relationships[0].properties.dependency_weight).toBe(0.45);
    fireEvent.click(screen.getByTestId('rel-weight-reset'));
    expect(latestModel.relationships[0].properties.dependency_weight).toBeUndefined();

    // Switching operator on e-pg1 synchronizes e-pg2 in a single batch
    fireEvent.change(screen.getByTestId('rel-dep-operator'), { target: { value: 'OR' } });
    expect(batchSpy).toHaveBeenCalledWith(2);
    expect(latestModel.relationships[0].properties.dependency_operator).toBe('OR');
    expect(latestModel.relationships[1].properties.dependency_operator).toBe('OR');

    // Non-propagating FAILOVER_TO edge shows RPO readiness indicator
    cleanup();
    render(
      <StatefulInspectorHarness
        initialModel={latestModel}
        initialSelection={{ kind: 'edge', id: 'e-fo' }}
        onModelChange={(m) => {
          latestModel = m;
        }}
      />
    );
    expect(screen.getByTestId('rel-override-nonprop-btn')).toBeTruthy();
    fireEvent.change(screen.getByTestId('rel-replication-lag'), { target: { value: '500' } });
    fireEvent.change(screen.getByTestId('rel-max-rpo'), { target: { value: '100' } });
    expect(screen.getByTestId('rel-rpo-status-exceeded')).toBeTruthy();

    fireEvent.change(screen.getByTestId('rel-max-rpo'), { target: { value: '1000' } });
    expect(screen.getByTestId('rel-rpo-status-ok')).toBeTruthy();
  });

  it('respects viewEditLocked and blocks edits in propagation editors', () => {
    const model = buildInitialModel();
    const changeSpy = vi.fn();

    render(
      <StatefulInspectorHarness
        initialModel={model}
        initialSelection={{ kind: 'node', id: 'app-1' }}
        viewEditLocked
        onModelChange={changeSpy}
      />
    );

    expect(screen.getByTestId('view-edit-lock-banner')).toBeTruthy();
    fireEvent.click(screen.getByText('Grupy zależności logicznych'));
    expect((screen.getByTestId('dep-group-add-btn') as HTMLButtonElement).disabled).toBe(true);
    expect(changeSpy).not.toHaveBeenCalled();
  });

  it('evaluates avail_failure_domains overlay with explicit failure_domain and failure_domains', () => {
    const model = buildInitialModel();
    model.components[0].properties = { failure_domain: 'az-eu-1', failure_domains: ['rack-a'] };
    model.components[1].properties = { failure_domain: 'az-eu-1' };
    model.components[2].properties = {};
    model.components[3].properties = {};

    const res = evaluateBuiltinOverlay('avail_failure_domains', {
      components: model.components,
      relationships: model.relationships,
      typeMap: new Map(SAMPLE_TYPES.map((t) => [`${t.key}@${t.version}`, t])),
    });

    expect(res).not.toBeNull();
    expect(res!.status).toBe('active');
    expect(res!.nodes.get('app-1')?.severity).toBe('ok');
    expect(res!.nodes.get('app-1')?.badgeIconTag).toBe('2FD');
    expect(res!.nodes.get('pg-1')?.severity).toBe('info');
    expect(res!.nodes.get('pg-1')?.badgeText).toBe('az-eu-1');
  });
});
