import { describe, expect, it } from 'vitest';
import type { ComponentNode, InfraModel, RelationshipEdge } from '../../src/types/infratwin';
import {
  DEFAULT_RELATION_TYPE_WEIGHTS,
  buildEdgePropagationBadges,
  cleanupDependencyGroupReferences,
  collectComponentDependencyGroups,
  collectModelFailureDomainSuggestions,
  extractCausalDependencyCandidates,
  findComponentsReferencingInDepGroups,
  findSharedFailureDomains,
  formatDependencyFormula,
  normalizeDependencyGroupForSave,
  resolveEffectiveEdgeWeight,
  suggestNextGroupId,
  validateDependencyGroupDraft,
  validateThresholdPair,
} from '../../src/utils/dependencyGroups';

function mkNode(
  id: string,
  name: string,
  type_key = 'backend',
  properties: ComponentNode['properties'] = {},
  parent_id: string | null = null
): ComponentNode {
  return {
    id,
    name,
    type_key,
    type_version: 1,
    parent_id,
    properties,
    layout: { x: 0, y: 0 },
  };
}

function mkEdge(
  id: string,
  source: string,
  target: string,
  type_key: string,
  properties: RelationshipEdge['properties'] = {}
): RelationshipEdge {
  return { id, source, target, type_key, properties };
}

describe('dependencyGroups domain helpers', () => {
  it('extracts causal dependency candidates respecting edge orientation and excluding BACKED_UP_BY', () => {
    const model: InfraModel = {
      schema_version: '0.1',
      components: [
        mkNode('app', 'Backend API', 'backend'),
        mkNode('pg1', 'PG Primary', 'postgresql', { failure_domain: 'az-1' }),
        mkNode('pg2', 'PG Replica', 'postgresql', { failure_domain: 'az-2' }),
        mkNode('vm1', 'App VM', 'vm'),
        mkNode('rack1', 'Rack A', 'physical_server'),
        mkNode('bkp', 'Backup Vault', 'storage'),
        mkNode('other', 'Analytics', 'backend'),
      ],
      relationships: [
        mkEdge('e1', 'app', 'pg1', 'REQUIRES'),
        mkEdge('e2', 'app', 'vm1', 'HOSTED_ON'),
        mkEdge('e3', 'rack1', 'app', 'CONTAINS'),
        mkEdge('e4', 'app', 'pg2', 'FAILOVER_TO'),
        mkEdge('e5', 'app', 'bkp', 'BACKED_UP_BY'),
      ],
    };

    const { directDependencies, standbyCandidates, otherComponents } = extractCausalDependencyCandidates('app', model);
    expect(directDependencies.map((d) => d.componentId)).toEqual(['vm1', 'pg1', 'rack1']);
    expect(standbyCandidates.map((s) => s.componentId)).toEqual(['pg2']);
    // Backup vault & Analytics are not direct runtime dependencies
    expect(otherComponents.map((o) => o.componentId)).toEqual(['other', 'bkp']);
  });

  it('resolves inherited default vs explicit edge weights and non-propagating semantics', () => {
    const implicitApi = resolveEffectiveEdgeWeight(mkEdge('e1', 'a', 'b', 'CALLS_API'));
    expect(implicitApi.value).toBe(DEFAULT_RELATION_TYPE_WEIGHTS.CALLS_API);
    expect(implicitApi.isExplicit).toBe(false);
    expect(implicitApi.isNonPropagatingType).toBe(false);

    const explicitApi = resolveEffectiveEdgeWeight(mkEdge('e2', 'a', 'b', 'CALLS_API', { dependency_weight: 0.45 }));
    expect(explicitApi.value).toBe(0.45);
    expect(explicitApi.isExplicit).toBe(true);
    expect(explicitApi.inheritedDefault).toBe(0.8);

    const failover = resolveEffectiveEdgeWeight(mkEdge('e3', 'a', 'b', 'FAILOVER_TO'));
    expect(failover.value).toBe(0.0);
    expect(failover.isNonPropagatingType).toBe(true);
  });

  it('collects edge and component groups with shadow, mismatch, and shared failure domain diagnostics', () => {
    const model: InfraModel = {
      schema_version: '0.1',
      components: [
        mkNode('app', 'Backend', 'backend', {
          dependency_groups: [
            {
              group_id: 'db-pool',
              operator: 'OR',
              member_ids: ['pg1', 'pg2'],
            },
            {
              group_id: 'quorum-cache',
              operator: 'K_OF_N',
              member_ids: ['c1', 'c2'],
              minimum_required: 2,
            },
          ],
        }),
        mkNode('host1', 'ESXi-01', 'physical_server'),
        mkNode('pg1', 'PG-1', 'postgresql'),
        mkNode('pg2', 'PG-2', 'postgresql'),
        mkNode('c1', 'Redis-1', 'redis', { failure_domain: 'rack-1' }),
        mkNode('c2', 'Redis-2', 'redis', { failure_domain: 'rack-1' }),
      ],
      relationships: [
        // Edge group with same name shadows component group + has mismatched operators
        mkEdge('e1', 'app', 'pg1', 'REQUIRES', { dependency_group: 'db-pool', dependency_operator: 'OR' }),
        mkEdge('e2', 'app', 'pg2', 'REQUIRES', { dependency_group: 'db-pool', dependency_operator: 'AND' }),
        // Both PG nodes hosted on the same host1 -> SPOF warning!
        mkEdge('h1', 'pg1', 'host1', 'HOSTED_ON'),
        mkEdge('h2', 'pg2', 'host1', 'HOSTED_ON'),
      ],
    };

    const groups = collectComponentDependencyGroups(model.components[0], model);
    expect(groups).toHaveLength(3);

    const edgeGrp = groups.find((g) => g.origin === 'edge' && g.group_id === 'db-pool')!;
    expect(edgeGrp.diagnostics.some((d) => d.code === 'edge_operator_mismatch')).toBe(true);
    expect(edgeGrp.diagnostics.some((d) => d.code === 'shared_failure_domain')).toBe(true);

    const shadowedCompGrp = groups.find((g) => g.origin === 'component' && g.group_id === 'db-pool')!;
    expect(shadowedCompGrp.diagnostics.some((d) => d.code === 'edge_shadows_component')).toBe(true);

    const quorumGrp = groups.find((g) => g.group_id === 'quorum-cache')!;
    expect(quorumGrp.diagnostics.some((d) => d.code === 'shared_failure_domain' && d.detail.includes('fd:rack-1'))).toBe(true);
  });

  it('formats readable boolean dependency formulas for all 5 operators', () => {
    const comps = new Map([
      ['pg1', { id: 'pg1', name: 'PG Primary' }],
      ['pg2', { id: 'pg2', name: 'PG Replica' }],
      ['dns1', { id: 'dns1', name: 'DNS 1' }],
      ['dns2', { id: 'dns2', name: 'DNS 2' }],
      ['auth', { id: 'auth', name: 'Auth' }],
      ['n1', { id: 'n1', name: 'Node 1' }],
      ['n2', { id: 'n2', name: 'Node 2' }],
      ['n3', { id: 'n3', name: 'Node 3' }],
    ]);

    const formula = formatDependencyFormula(
      [
        { operator: 'OR', member_ids: ['pg1', 'pg2'], standby_ids: [], required: true },
        { operator: 'OR', member_ids: ['dns1', 'dns2'], standby_ids: [], required: true },
        { operator: 'AND', member_ids: ['auth'], standby_ids: [], required: true },
        { operator: 'K_OF_N', member_ids: ['n1', 'n2', 'n3'], standby_ids: [], minimum_required: 2, required: true },
        { operator: 'ACTIVE_STANDBY', member_ids: ['pg1'], standby_ids: ['pg2'], required: false },
      ],
      comps
    );

    expect(formula).toBe(
      '(PG Primary OR PG Replica) AND (DNS 1 OR DNS 2) AND Auth AND (2-of-3: Node 1, Node 2, Node 3) AND [soft] (Active: PG Primary ⇄ Standby: PG Replica)'
    );
  });

  it('validates threshold pairs and dependency group drafts matching backend rules', () => {
    expect(validateThresholdPair(0.2, 0.6).valid).toBe(true);
    expect(validateThresholdPair(0.6, 0.6).valid).toBe(true);
    expect(validateThresholdPair(0.7, 0.5)).toEqual({ valid: false, errorCode: 'deg_exceeds_fail' });
    expect(validateThresholdPair(Number.NaN, 0.5)).toEqual({ valid: false, errorCode: 'not_finite' });
    expect(validateThresholdPair(-0.1, 0.5)).toEqual({ valid: false, errorCode: 'out_of_range' });

    const existing = new Set(['db-pool']);
    expect(
      validateDependencyGroupDraft(
        { group_id: 'db-pool', operator: 'OR', member_ids: ['a', 'b'] },
        existing
      ).errors
    ).toContain('group_id_duplicate');

    expect(
      validateDependencyGroupDraft(
        { group_id: 'k-bad', operator: 'K_OF_N', member_ids: ['a', 'b'], minimum_required: 3 },
        existing
      ).errors
    ).toContain('minimum_required_invalid');

    expect(
      validateDependencyGroupDraft(
        { group_id: 'valid-k', operator: 'K_OF_N', member_ids: ['a', 'b', 'c'], minimum_required: 2, weight: 0.5 },
        existing
      ).valid
    ).toBe(true);

    const normalized = normalizeDependencyGroupForSave({
      group_id: '  failover-1  ',
      operator: 'ACTIVE_STANDBY',
      member_ids: ['pg1', 'pg1'],
      standby_ids: ['pg1', 'pg2'],
      required: true,
      allow_degraded_member: true,
    });
    expect(normalized).toEqual({
      group_id: 'failover-1',
      operator: 'ACTIVE_STANDBY',
      member_ids: ['pg1'],
      standby_ids: ['pg2'],
    });
  });

  it('cleans up dependency_groups references and clamps K/quorum on component deletion', () => {
    const components: ComponentNode[] = [
      mkNode('app', 'App', 'backend', {
        dependency_groups: [
          { group_id: 'cluster', operator: 'K_OF_N', member_ids: ['n1', 'n2', 'n3'], minimum_required: 3 },
          { group_id: 'single', operator: 'AND', member_ids: ['n3'] },
          { group_id: 'fo', operator: 'ACTIVE_STANDBY', member_ids: ['n1'], standby_ids: ['n3'] },
        ],
      }),
      mkNode('n1', 'N1'),
      mkNode('n2', 'N2'),
      mkNode('n3', 'N3'),
    ];

    const removed = new Set(['n3']);
    const refs = findComponentsReferencingInDepGroups(components, removed);
    expect(refs.map((c) => c.id)).toEqual(['app']);

    const cleaned = cleanupDependencyGroupReferences(
      components.filter((c) => !removed.has(c.id)),
      removed
    );
    expect(cleaned.affectedComponentIds).toEqual(['app']);
    expect(cleaned.removedGroupCount).toBe(1);
    expect(cleaned.adjustedGroupCount).toBe(2);

    const appGroups = cleaned.components[0].properties.dependency_groups;
    expect(appGroups).toEqual([
      { group_id: 'cluster', operator: 'K_OF_N', member_ids: ['n1', 'n2'], minimum_required: 2 },
      { group_id: 'fo', operator: 'ACTIVE_STANDBY', member_ids: ['n1'] },
    ]);
  });

  it('builds compact edge propagation badges and model failure-domain suggestions', () => {
    const rels: RelationshipEdge[] = [
      mkEdge('e1', 'app', 'pg1', 'REQUIRES', {
        dependency_group: 'db',
        dependency_operator: 'K_OF_N',
        minimum_required: 2,
        dependency_weight: 0.6,
      }),
      mkEdge('e2', 'app', 'pg2', 'REQUIRES', {
        dependency_group: 'db',
        dependency_operator: 'K_OF_N',
        minimum_required: 2,
      }),
      mkEdge('e3', 'app', 'pg3', 'REQUIRES', {
        dependency_group: 'db',
        dependency_operator: 'K_OF_N',
        minimum_required: 2,
      }),
    ];
    expect(buildEdgePropagationBadges(rels[0], rels)).toEqual(['[2/3: db]', 'w=0.60']);
    expect(buildEdgePropagationBadges(mkEdge('e4', 'app', 'x', 'CALLS_API'), rels)).toEqual([]);

    const nodes = [
      mkNode('a', 'A', 'backend', { failure_domain: 'az-1', failure_domains: ['rack-a', 'pdu-1'] }),
      mkNode('b', 'B', 'backend', { availability_zone: 'az-2', failure_domain: 'az-1' }),
    ];
    expect(collectModelFailureDomainSuggestions(nodes)).toEqual(['az-1', 'az-2', 'pdu-1', 'rack-a']);
    expect(suggestNextGroupId('OR', new Set(['ha-pool-1']))).toBe('ha-pool-2');

    const map = new Map(nodes.map((n) => [n.id, n]));
    expect(findSharedFailureDomains(['a', 'b'], map, [])).toEqual(['fd:az-1']);
  });
});
