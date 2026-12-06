import { describe, expect, it } from 'vitest';
import type {
  AnalysisReport,
  ComponentNode,
  ComponentTypeDef,
  InfraModel,
  ModelVulnerabilityMatchResponse,
} from '../../src/types/infratwin';
import {
  computeLocalParentRollups,
  computeLocalVirtualMainEdges,
  getAllowedChildTypes,
  getBlueprintOwnerId,
  getDescendants,
  getExternalRelationshipsForSubtree,
  getMainGraphComponents,
  getMainGraphRepresentativeId,
  getRootAncestorId,
  isBlueprintOnlyType,
  isInternalComponent,
} from '../../src/utils/hierarchy';

const baseSchema = { type: 'object', properties: {} };

const TYPES: ComponentTypeDef[] = [
  {
    key: 'virtual_machine',
    version: 1,
    label: 'Virtual Machine',
    category: 'Compute',
    resource_role: 'provider',
    presentation_scope: 'main_graph',
    schema: baseSchema,
  },
  {
    key: 'postgresql',
    version: 1,
    label: 'PostgreSQL',
    category: 'Database',
    resource_role: 'consumer',
    presentation_scope: 'both',
    blueprint_domain: 'postgresql',
    hierarchy_rules: { allowed_child_types: ['pg_database'] },
    schema: baseSchema,
  },
  {
    key: 'pg_database',
    version: 1,
    label: 'PG Database',
    category: 'Database',
    resource_role: 'logical',
    presentation_scope: 'blueprint_only',
    blueprint_domain: 'postgresql',
    hierarchy_rules: { allowed_parent_types: ['postgresql'] },
    schema: baseSchema,
  },
  {
    key: 'pg_table',
    version: 1,
    label: 'PG Table',
    category: 'Database',
    resource_role: 'logical',
    presentation_scope: 'blueprint_only',
    blueprint_domain: 'postgresql',
    hierarchy_rules: { allowed_parent_types: ['pg_database'] },
    schema: baseSchema,
  },
  {
    key: 'fastapi',
    version: 1,
    label: 'FastAPI',
    category: 'Application',
    resource_role: 'consumer',
    presentation_scope: 'main_graph',
    schema: baseSchema,
  },
];

const TYPE_MAP = new Map(TYPES.map((t) => [`${t.key}@${t.version}`, t]));

const SAMPLE_MODEL: InfraModel = {
  schema_version: '0.1',
  components: [
    { id: 'vm-1', name: 'vm-1', type_key: 'virtual_machine', type_version: 1, properties: {}, layout: { x: 0, y: 0 } },
    { id: 'pg-1', name: 'pg-1', type_key: 'postgresql', type_version: 1, parent_id: 'vm-1', properties: {}, layout: { x: 100, y: 0 } },
    { id: 'db-orders', name: 'orders', type_key: 'pg_database', type_version: 1, parent_id: 'pg-1', properties: {}, layout: { x: 0, y: 0 } },
    { id: 'tbl-inv', name: 'invoices', type_key: 'pg_table', type_version: 1, parent_id: 'db-orders', properties: {}, layout: { x: 0, y: 50 } },
    { id: 'api-1', name: 'api-1', type_key: 'fastapi', type_version: 1, properties: {}, layout: { x: 300, y: 0 } },
  ],
  relationships: [
    { id: 'e-internal', source: 'db-orders', target: 'tbl-inv', type_key: 'CONTAINS', properties: {} },
    { id: 'e-cross', source: 'api-1', target: 'tbl-inv', type_key: 'READS_FROM', properties: {} },
  ],
};

describe('utils/hierarchy', () => {
  it('classifies main graph vs internal blueprint components accurately', () => {
    expect(isBlueprintOnlyType(TYPE_MAP.get('pg_database@1'))).toBe(true);
    expect(isBlueprintOnlyType(TYPE_MAP.get('postgresql@1'))).toBe(false);

    const nodesById = new Map(SAMPLE_MODEL.components.map((c) => [c.id, c]));
    // postgresql has presentation_scope="both" so it remains visible on main graph even with parent_id
    expect(isInternalComponent(nodesById.get('pg-1')!, TYPE_MAP)).toBe(false);
    expect(isInternalComponent(nodesById.get('db-orders')!, TYPE_MAP)).toBe(true);
    expect(isInternalComponent(nodesById.get('tbl-inv')!, TYPE_MAP)).toBe(true);

    const mainIds = getMainGraphComponents(SAMPLE_MODEL, TYPE_MAP).map((c) => c.id);
    expect(mainIds).toEqual(['vm-1', 'pg-1', 'api-1']);
  });

  it('resolves root ancestors, blueprint owners, main representatives, and descendants without cycling', () => {
    const nodesById = new Map(SAMPLE_MODEL.components.map((c) => [c.id, c]));
    expect(getRootAncestorId('tbl-inv', nodesById)).toBe('vm-1');
    expect(getBlueprintOwnerId('tbl-inv', nodesById, TYPE_MAP)).toBe('pg-1');
    expect(getBlueprintOwnerId('api-1', nodesById, TYPE_MAP)).toBeUndefined();
    expect(getMainGraphRepresentativeId('tbl-inv', nodesById, TYPE_MAP)).toBe('pg-1');

    const desc = getDescendants('pg-1', SAMPLE_MODEL.components).map((c) => c.id);
    expect(desc).toEqual(['db-orders', 'tbl-inv']);

    // Guard against malformed parent cycle
    const cyclic: ComponentNode[] = [
      { id: 'a', name: 'a', type_key: 'pg_database', type_version: 1, parent_id: 'b', properties: {}, layout: { x: 0, y: 0 } },
      { id: 'b', name: 'b', type_key: 'pg_database', type_version: 1, parent_id: 'a', properties: {}, layout: { x: 0, y: 0 } },
    ];
    expect(getDescendants('a', cyclic).map((c) => c.id)).toEqual(['b']);
  });

  it('resolves allowed child types by explicit rules and blueprint domain', () => {
    const allowed = getAllowedChildTypes(TYPE_MAP.get('postgresql@1'), TYPES).map((t) => t.key);
    expect(allowed).toContain('pg_database');
    expect(allowed).toContain('pg_table');
    expect(allowed).not.toContain('fastapi');
    expect(getAllowedChildTypes(undefined, TYPES)).toEqual([]);
  });

  it('computes virtual main edges, parent rollups, and external subtree relationships', () => {
    const virtualEdges = computeLocalVirtualMainEdges(SAMPLE_MODEL, TYPE_MAP);
    expect(virtualEdges).toHaveLength(1);
    expect(virtualEdges[0]).toMatchObject({
      source: 'api-1',
      target: 'pg-1',
      primary_type_key: 'READS_FROM',
      underlying_count: 1,
    });

    const mockVuln = {
      components: [{ component_id: 'tbl-inv', vulnerability_count: 2 }],
      misconfigurations: [{ component_id: 'db-orders' }],
      parent_rollups: {},
    } as unknown as ModelVulnerabilityMatchResponse;

    const mockAnalysis = {
      compatibility_issues: [{ component_id: 'tbl-inv', severity: 'warning' }],
      parent_rollups: {},
    } as unknown as AnalysisReport;

    const rollups = computeLocalParentRollups(SAMPLE_MODEL, TYPE_MAP, mockAnalysis, mockVuln);
    const pgRollup = rollups.get('pg-1');
    expect(pgRollup).toBeDefined();
    expect(pgRollup?.childCount).toBe(2);
    expect(pgRollup?.propagatedCveCount).toBe(2);
    expect(pgRollup?.propagatedMisconfigCount).toBe(1);
    expect(pgRollup?.propagatedWarningCount).toBe(1);

    const subtree = getExternalRelationshipsForSubtree('pg-1', SAMPLE_MODEL);
    expect(subtree.internalEdges.map((e) => e.id)).toEqual(['e-internal']);
    expect(subtree.externalEdges).toHaveLength(1);
    expect(subtree.externalEdges[0]).toMatchObject({
      direction: 'incoming',
      isCrossBlueprint: false,
    });
  });
});
