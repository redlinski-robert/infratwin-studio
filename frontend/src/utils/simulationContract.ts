/**
 * VIEW-MS-C2 (INFRA-169, INFRA-170): Pure Frontend Simulation-Visualization Contract,
 * Multidimensional State Projector, Stale Result Checker & O(V+E) Off-View Impact / Causal Path Extractor.
 *
 * Strictly read-only presentation layer (100% parity with backend/app/domain/simulation_contract.py):
 * - Zero simulation/propagation logic runs in the browser
 * - Switching any of the 7 dimensions NEVER re-runs simulations
 * - Stale results (revision, snapshot_id, or domainSignature mismatch) are explicitly flagged (stale_result=true)
 * - Single O(V+E) multi-source BFS from root causes extracts shortest causal paths without queue.shift()
 */
import type {
  AttackSimulationResult,
  BuiltinOverlayDef,
  CausalPathEntry,
  EdgeOverlayEvaluation,
  FailureSimulationResult,
  InfraModel,
  LayerVisMode,
  NodeOverlayEvaluation,
  OffViewImpactSummary,
  OverlayEvaluationResult,
  OverlaySeverity,
  RelationshipEdge,
  SimulationComponentState,
  SimulationDimension,
  SimulationFreshnessResult,
  SimulationRelationshipTrace,
  SimulationTraceStep,
  SimulationVisualizationOutput,
} from '../types/infratwin';

export const SIMULATION_DIMENSIONS_ORDER: SimulationDimension[] = [
  'availability',
  'security',
  'confidentiality',
  'integrity',
  'performance',
  'reachability',
  'recoverability',
];

export const SIMULATION_DIMENSION_META: Record<
  SimulationDimension,
  { label: string; shortLabel: string; description: string }
> = {
  availability: {
    label: 'Dostepnosc',
    shortLabel: 'Avail',
    description: 'Stan operacyjny uslugi (operational / degraded / failed)',
  },
  security: {
    label: 'Bezpieczenstwo',
    shortLabel: 'Sec',
    description: 'Stan kompromitacji i blokad (secure / exposed / compromised / blocked)',
  },
  confidentiality: {
    label: 'Poufnosc',
    shortLabel: 'Conf',
    description: 'Wyciek lub ryzyko utraty poufnosci danych (intact / at_risk / breached)',
  },
  integrity: {
    label: 'Integralnosc',
    shortLabel: 'Integ',
    description: 'Naruszenie integralnosci konfiguracji lub danych (intact / at_risk / compromised)',
  },
  performance: {
    label: 'Wydajnosc',
    shortLabel: 'Perf',
    description: 'Degradacja lub nasycenie wydajnosci (normal / degraded / saturated)',
  },
  reachability: {
    label: 'Osiagalnosc',
    shortLabel: 'Reach',
    description: 'Osiagalnosc sieciowa i izolacja (reachable / exposed / isolated)',
  },
  recoverability: {
    label: 'Odzyskiwalnosc',
    shortLabel: 'Recov',
    description: 'Zdolnosc odtworzenia RPO/RTO (recoverable / degraded_rto / unrecoverable / unknown)',
  },
};

function recoverabilityForProps(
  props: Record<string, unknown> | undefined,
  hasBackupRel: boolean,
  permanentLoss = false
): 'recoverable' | 'degraded_rto' | 'unrecoverable' | 'unknown' {
  if (permanentLoss) return 'unrecoverable';
  const rto = props?.rto_target_minutes;
  const backup = props?.backup_enabled;
  if (backup === true || hasBackupRel) {
    if (typeof rto === 'number' && Number.isFinite(rto) && rto > 240) return 'degraded_rto';
    return 'recoverable';
  }
  if (backup === false) return 'degraded_rto';
  return 'unknown';
}

function dimensionChangesForComponent(state: SimulationComponentState): Record<string, string> {
  const baseline: Record<string, string> = {
    availability: 'operational',
    confidentiality: 'intact',
    integrity: 'intact',
    performance: 'normal',
    reachability: 'reachable',
    security: 'secure',
  };
  const dims = state.dimensions as unknown as Record<string, string>;
  const changes: Record<string, string> = {};
  for (const [k, baseVal] of Object.entries(baseline)) {
    const val = dims[k];
    if (val !== undefined && val !== baseVal) {
      changes[k] = val;
    }
  }
  return changes;
}

function computePropagationDepths(rootIds: Set<string>, edges: RelationshipEdge[]): Map<string, number> {
  const adj = new Map<string, string[]>();
  for (const rel of edges) {
    const a = adj.get(rel.source) ?? [];
    a.push(rel.target);
    adj.set(rel.source, a);
    const b = adj.get(rel.target) ?? [];
    b.push(rel.source);
    adj.set(rel.target, b);
  }
  for (const list of adj.values()) list.sort();

  const dist = new Map<string, number>();
  const queue: string[] = [];
  for (const rid of Array.from(rootIds).sort()) {
    dist.set(rid, 0);
    queue.push(rid);
  }
  let head = 0;
  while (head < queue.length) {
    const cur = queue[head++];
    const d = dist.get(cur) ?? 0;
    for (const nxt of adj.get(cur) ?? []) {
      if (!dist.has(nxt)) {
        dist.set(nxt, d + 1);
        queue.push(nxt);
      }
    }
  }
  return dist;
}

export function adaptAttackResultToContract(
  model: InfraModel,
  twinId: string,
  modelRevision: number,
  domainSignature: string,
  res: AttackSimulationResult,
  snapshotId: string | null = null
): SimulationVisualizationOutput {
  const ov = res.graph_overlay;
  const breachedEntries = new Set(ov.breached_entry_ids ?? []);
  const blockedEntries = new Set(ov.blocked_entry_ids ?? []);
  const compromised = new Set(ov.compromised_ids ?? []);
  const defended = new Set(ov.defended_ids ?? []);
  const breachedData = new Set(ov.data_breach_ids ?? []);
  const disrupted = new Set(ov.disrupted_ids ?? []);
  const attackEdges = new Set(ov.attack_edge_ids ?? []);
  const blockedEdges = new Set(ov.blocked_edge_ids ?? []);
  // INFRA-369: Ensure targets of strictly blocked edges are marked mitigated so timeline reconciliation
  // never overwrites a blocked edge step back to `unaffected` / `secure`.
  const blockedEdgeVictims = new Set<string>();
  for (const rel of model.relationships) {
    if (blockedEdges.has(rel.id) && !attackEdges.has(rel.id)) {
      const srcAtt = breachedEntries.has(rel.source) || compromised.has(rel.source);
      const tgtAtt = breachedEntries.has(rel.target) || compromised.has(rel.target);
      const victimId = srcAtt && !tgtAtt ? rel.target : tgtAtt && !srcAtt ? rel.source : rel.target;
      blockedEdgeVictims.add(victimId);
    }
  }
  const backupSources = new Set(
    model.relationships.filter((r) => r.type_key === 'BACKED_UP_BY').map((r) => r.source)
  );
  const profileStr = String(res.attack_profile ?? '');
  const isDestructive = profileStr === 'ransomware' || profileStr === 'wiper' || profileStr === 'ddos';

  const components: Record<string, SimulationComponentState> = {};
  const affectedIds: string[] = [];

  for (const c of model.components) {
    const isEntry = breachedEntries.has(c.id);
    const isComp = compromised.has(c.id);
    const isData = breachedData.has(c.id);
    const isDisrupted = disrupted.has(c.id);
    const isMit = defended.has(c.id) || blockedEntries.has(c.id) || blockedEdgeVictims.has(c.id);
    const recov = recoverabilityForProps(c.properties, backupSources.has(c.id));
    const unknownData =
      c.properties?.rto_target_minutes == null && c.properties?.backup_enabled == null
        ? ['recoverability_metadata']
        : [];

    if (isEntry || isComp) {
      affectedIds.push(c.id);
      const avail = isDestructive && isDisrupted ? 'failed' : isDisrupted ? 'degraded' : 'operational';
      components[c.id] = {
        component_id: c.id,
        component_uid: c.component_uid ?? null,
        name: c.name,
        effect_kind: isEntry ? 'root_cause' : 'secondary',
        dimensions: {
          availability: avail,
          confidentiality: isData ? 'breached' : 'at_risk',
          integrity: 'compromised',
          performance: isDisrupted ? 'degraded' : 'normal',
          reachability: isEntry ? 'exposed' : 'reachable',
          security: 'compromised',
          recoverability: recov,
        },
        blocking_conditions: [],
        controls_applied: [],
        recovery_actions: [],
        unknown_data: unknownData,
        assumptions: [],
      };
    } else if (isData) {
      affectedIds.push(c.id);
      components[c.id] = {
        component_id: c.id,
        component_uid: c.component_uid ?? null,
        name: c.name,
        effect_kind: 'secondary',
        dimensions: {
          availability: isDisrupted ? 'degraded' : 'operational',
          confidentiality: 'breached',
          integrity: 'at_risk',
          performance: isDisrupted ? 'degraded' : 'normal',
          reachability: 'reachable',
          security: 'exposed',
          recoverability: recov,
        },
        blocking_conditions: [],
        controls_applied: [],
        recovery_actions: [],
        unknown_data: unknownData,
        assumptions: [],
      };
    } else if (isDisrupted) {
      affectedIds.push(c.id);
      components[c.id] = {
        component_id: c.id,
        component_uid: c.component_uid ?? null,
        name: c.name,
        effect_kind: 'secondary',
        dimensions: {
          availability: 'degraded',
          confidentiality: 'intact',
          integrity: 'intact',
          performance: 'degraded',
          reachability: 'reachable',
          security: 'secure',
          recoverability: recov,
        },
        blocking_conditions: [],
        controls_applied: [],
        recovery_actions: [],
        unknown_data: unknownData,
        assumptions: [],
      };
    } else if (isMit) {
      components[c.id] = {
        component_id: c.id,
        component_uid: c.component_uid ?? null,
        name: c.name,
        effect_kind: 'mitigated',
        dimensions: {
          availability: 'operational',
          confidentiality: 'intact',
          integrity: 'intact',
          performance: 'normal',
          reachability: blockedEntries.has(c.id) ? 'exposed' : 'reachable',
          security: 'blocked',
          recoverability: recov,
        },
        blocking_conditions: ['security_controls_blocked_progression'],
        controls_applied: ['perimeter_or_lateral_defense'],
        recovery_actions: [],
        unknown_data: unknownData,
        assumptions: [],
      };
    } else {
      components[c.id] = {
        component_id: c.id,
        component_uid: c.component_uid ?? null,
        name: c.name,
        effect_kind: 'unaffected',
        dimensions: {
          availability: 'operational',
          confidentiality: 'intact',
          integrity: 'intact',
          performance: 'normal',
          reachability: c.properties?.exposed_public === true ? 'exposed' : 'reachable',
          security: c.properties?.exposed_public === true ? 'exposed' : 'secure',
          recoverability: recov,
        },
        blocking_conditions: [],
        controls_applied: [],
        recovery_actions: [],
        unknown_data: unknownData,
        assumptions: [],
      };
    }
  }

  const relationships: SimulationRelationshipTrace[] = [];
  const trace: SimulationTraceStep[] = [];
  let stepIdx = 0;

  const coveredTargets = new Set<string>();
  for (const entryId of Array.from(breachedEntries).sort()) {
    if (components[entryId]) {
      stepIdx += 1;
      coveredTargets.add(entryId);
      const changes = dimensionChangesForComponent(components[entryId]);
      trace.push({
        step_index: stepIdx,
        source_id: null,
        target_id: entryId,
        relationship_id: null,
        relationship_uid: null,
        transition_rule: `initial_access:${profileStr || 'attack'}`,
        outcome: 'breached_entry',
        effect_kind: 'root_cause',
        dimension_changes:
          Object.keys(changes).length > 0 ? changes : { security: 'compromised', integrity: 'compromised' },
      });
    }
  }

  const activeRels = model.relationships.filter((r) => attackEdges.has(r.id) || blockedEdges.has(r.id));
  const hopDepths = computePropagationDepths(breachedEntries, activeRels);

  const ordered = activeRels
    .map((rel) => {
      const isBlocked = blockedEdges.has(rel.id) && !attackEdges.has(rel.id);
      const dSrc = hopDepths.get(rel.source) ?? 9999;
      const dDst = hopDepths.get(rel.target) ?? 9999;
      const causeId = dDst < dSrc ? rel.target : rel.source;
      const victimId = dDst < dSrc ? rel.source : rel.target;
      const depth = Math.min(dSrc, dDst);
      return { rel, isBlocked, causeId, victimId, depth };
    })
    .sort((a, b) => {
      if (a.depth !== b.depth) return a.depth - b.depth;
      if (a.isBlocked !== b.isBlocked) return a.isBlocked ? 1 : -1;
      if (a.causeId !== b.causeId) return a.causeId < b.causeId ? -1 : 1;
      if (a.victimId !== b.victimId) return a.victimId < b.victimId ? -1 : 1;
      return a.rel.id < b.rel.id ? -1 : a.rel.id > b.rel.id ? 1 : 0;
    });

  for (const item of ordered) {
    stepIdx += 1;
    const { rel, isBlocked, causeId, victimId } = item;
    coveredTargets.add(victimId);
    const victimChanges = components[victimId] ? dimensionChangesForComponent(components[victimId]) : {};
    if (!isBlocked) {
      relationships.push({
        relationship_id: rel.id,
        relationship_uid: rel.relationship_uid ?? null,
        source_id: rel.source,
        target_id: rel.target,
        type_key: rel.type_key,
        role: 'attack_step',
        step_index: stepIdx,
        rule_label: `lateral_movement:${rel.type_key}`,
      });
      trace.push({
        step_index: stepIdx,
        source_id: causeId,
        target_id: victimId,
        relationship_id: rel.id,
        relationship_uid: rel.relationship_uid ?? null,
        transition_rule: `lateral_movement:${rel.type_key}`,
        outcome: 'compromised',
        effect_kind: 'secondary',
        dimension_changes:
          Object.keys(victimChanges).length > 0
            ? victimChanges
            : { security: 'compromised', integrity: 'compromised' },
      });
    } else {
      relationships.push({
        relationship_id: rel.id,
        relationship_uid: rel.relationship_uid ?? null,
        source_id: rel.source,
        target_id: rel.target,
        type_key: rel.type_key,
        role: 'blocked_path',
        step_index: stepIdx,
        rule_label: `blocked:${rel.type_key}`,
      });
      trace.push({
        step_index: stepIdx,
        source_id: causeId,
        target_id: victimId,
        relationship_id: rel.id,
        relationship_uid: rel.relationship_uid ?? null,
        transition_rule: `blocked:${rel.type_key}`,
        outcome: 'blocked',
        effect_kind: 'mitigated',
        dimension_changes:
          Object.keys(victimChanges).length > 0 ? victimChanges : { security: 'blocked' },
      });
    }
  }

  for (const cid of Object.keys(components).sort()) {
    const st = components[cid];
    if (st.effect_kind === 'unaffected' || coveredTargets.has(cid)) continue;
    stepIdx += 1;
    trace.push({
      step_index: stepIdx,
      source_id: null,
      target_id: cid,
      relationship_id: null,
      relationship_uid: null,
      transition_rule: st.effect_kind === 'mitigated' ? 'perimeter_defense' : 'secondary_impact',
      outcome: st.effect_kind === 'mitigated' ? 'blocked' : 'impacted',
      effect_kind: st.effect_kind,
      dimension_changes: dimensionChangesForComponent(st),
    });
  }

  return {
    schema_version: '1.0',
    simulation_kind: 'attack',
    twin_id: twinId,
    model_revision: modelRevision,
    snapshot_id: snapshotId,
    domain_signature: domainSignature,
    scope_mode: 'full_model',
    boundary_policy: 'include_external_dependencies',
    scope_warnings: [],
    root_cause_ids: Array.from(breachedEntries).sort(),
    affected_ids: Array.from(new Set(affectedIds)).sort(),
    components,
    relationships,
    trace,
    assumptions: [`attack_profile=${profileStr || 'default'}`, `attacker_skill=${res.attacker_skill}`],
    raw_summary: res.summary as unknown as Record<string, unknown>,
  };
}

export function adaptFailureResultToContract(
  model: InfraModel,
  twinId: string,
  modelRevision: number,
  domainSignature: string,
  res: FailureSimulationResult,
  snapshotId: string | null = null
): SimulationVisualizationOutput {
  const ov = res.graph_overlay;
  const directIds = new Set(ov.failed_direct_ids ?? []);
  const cascadeIds = new Set(ov.failed_cascade_ids ?? []);
  const degradedIds = new Set(ov.degraded_ids ?? []);
  const protectedIds = new Set(ov.protected_ids ?? []);
  const indeterminateIds = new Set(ov.indeterminate_ids ?? []);
  const protectionKindById = ov.protection_kind_by_id ?? {};
  const cascadeEdges = new Set(ov.cascade_edge_ids ?? []);
  const propModelId = res.propagation_model?.id ?? 'deterministic_bfs';
  const backupSources = new Set(
    model.relationships.filter((r) => r.type_key === 'BACKED_UP_BY').map((r) => r.source)
  );
  const permLoss = new Set(
    (res.data_loss_events ?? []).filter((ev) => ev.permanent_loss).map((ev) => ev.component_id)
  );
  const isCorruption = res.failure_mode === 'data_corruption';

  const components: Record<string, SimulationComponentState> = {};
  const affectedIds: string[] = [];

  for (const c of model.components) {
    const recov = recoverabilityForProps(c.properties, backupSources.has(c.id), permLoss.has(c.id));
    const unknownData =
      c.properties?.rto_target_minutes == null && c.properties?.backup_enabled == null
        ? ['recoverability_metadata']
        : [];
    if (directIds.has(c.id)) {
      affectedIds.push(c.id);
      components[c.id] = {
        component_id: c.id,
        component_uid: c.component_uid ?? null,
        name: c.name,
        effect_kind: 'root_cause',
        dimensions: {
          availability: 'failed',
          confidentiality: 'intact',
          integrity: isCorruption ? 'compromised' : 'intact',
          performance: 'saturated',
          reachability: 'isolated',
          security: 'secure',
          recoverability: recov,
        },
        blocking_conditions: [],
        controls_applied: [],
        recovery_actions: [],
        unknown_data: unknownData,
        assumptions: [],
      };
    } else if (cascadeIds.has(c.id)) {
      affectedIds.push(c.id);
      components[c.id] = {
        component_id: c.id,
        component_uid: c.component_uid ?? null,
        name: c.name,
        effect_kind: 'secondary',
        dimensions: {
          availability: 'failed',
          confidentiality: 'intact',
          integrity: isCorruption ? 'at_risk' : 'intact',
          performance: 'saturated',
          reachability: 'isolated',
          security: 'secure',
          recoverability: recov,
        },
        blocking_conditions: [],
        controls_applied: [],
        recovery_actions: [],
        unknown_data: unknownData,
        assumptions: [],
      };
    } else if (degradedIds.has(c.id)) {
      affectedIds.push(c.id);
      components[c.id] = {
        component_id: c.id,
        component_uid: c.component_uid ?? null,
        name: c.name,
        effect_kind: 'secondary',
        dimensions: {
          availability: 'degraded',
          confidentiality: 'intact',
          integrity: 'intact',
          performance: 'degraded',
          reachability: 'reachable',
          security: 'secure',
          recoverability: recov,
        },
        blocking_conditions: [],
        controls_applied: [],
        recovery_actions: [],
        unknown_data: unknownData,
        assumptions: [],
      };
    } else if (indeterminateIds.has(c.id)) {
      affectedIds.push(c.id);
      components[c.id] = {
        component_id: c.id,
        component_uid: c.component_uid ?? null,
        name: c.name,
        effect_kind: 'secondary',
        dimensions: {
          availability: 'unknown',
          confidentiality: 'intact',
          integrity: isCorruption ? 'at_risk' : 'unknown',
          performance: 'unknown',
          reachability: 'unknown',
          security: 'secure',
          recoverability: recov,
        },
        blocking_conditions: [],
        controls_applied: [],
        recovery_actions: [],
        unknown_data: [...unknownData, 'propagation_non_convergent'],
        assumptions: [],
      };
    } else if (protectedIds.has(c.id)) {
      const pKind = protectionKindById[c.id];
      const actionLabel =
        pKind === 'failover'
          ? 'active_standby_failover'
          : pKind === 'replication'
          ? 'replication_promotion'
          : 'ha_or_failover_mitigation';
      components[c.id] = {
        component_id: c.id,
        component_uid: c.component_uid ?? null,
        name: c.name,
        effect_kind: 'mitigated',
        dimensions: {
          availability: 'operational',
          confidentiality: 'intact',
          integrity: 'intact',
          performance: 'normal',
          reachability: 'reachable',
          security: 'secure',
          recoverability: recov,
        },
        blocking_conditions: [],
        controls_applied: [],
        recovery_actions: [actionLabel],
        unknown_data: unknownData,
        assumptions: [],
      };
    } else {
      components[c.id] = {
        component_id: c.id,
        component_uid: c.component_uid ?? null,
        name: c.name,
        effect_kind: 'unaffected',
        dimensions: {
          availability: 'operational',
          confidentiality: 'intact',
          integrity: 'intact',
          performance: 'normal',
          reachability: 'reachable',
          security: 'secure',
          recoverability: recov,
        },
        blocking_conditions: [],
        controls_applied: [],
        recovery_actions: [],
        unknown_data: unknownData,
        assumptions: [],
      };
    }
  }

  const relationships: SimulationRelationshipTrace[] = [];
  const trace: SimulationTraceStep[] = [];
  let stepIdx = 0;

  const coveredFailureTargets = new Set<string>();
  for (const rootId of Array.from(directIds).sort()) {
    if (components[rootId]) {
      stepIdx += 1;
      coveredFailureTargets.add(rootId);
      const changes = dimensionChangesForComponent(components[rootId]);
      trace.push({
        step_index: stepIdx,
        source_id: null,
        target_id: rootId,
        relationship_id: null,
        relationship_uid: null,
        transition_rule: `direct_failure:${res.failure_mode}`,
        outcome: 'failed_direct',
        effect_kind: 'root_cause',
        dimension_changes:
          Object.keys(changes).length > 0 ? changes : { availability: 'failed', reachability: 'isolated' },
      });
    }
  }

  const cascadeRels = model.relationships.filter((r) => cascadeEdges.has(r.id));
  const hopDepths = computePropagationDepths(directIds, cascadeRels);

  const orderedCascade = cascadeRels
    .map((rel) => {
      const dSrc = hopDepths.get(rel.source) ?? 9999;
      const dDst = hopDepths.get(rel.target) ?? 9999;
      const causeId = dDst <= dSrc ? rel.target : rel.source;
      const victimId = dDst <= dSrc ? rel.source : rel.target;
      const depth = Math.min(dSrc, dDst);
      return { rel, causeId, victimId, depth };
    })
    .sort((a, b) => {
      if (a.depth !== b.depth) return a.depth - b.depth;
      if (a.causeId !== b.causeId) return a.causeId < b.causeId ? -1 : 1;
      if (a.victimId !== b.victimId) return a.victimId < b.victimId ? -1 : 1;
      return a.rel.id < b.rel.id ? -1 : a.rel.id > b.rel.id ? 1 : 0;
    });

  for (const { rel, causeId, victimId } of orderedCascade) {
    stepIdx += 1;
    coveredFailureTargets.add(victimId);
    const victimChanges = components[victimId] ? dimensionChangesForComponent(components[victimId]) : {};
    relationships.push({
      relationship_id: rel.id,
      relationship_uid: rel.relationship_uid ?? null,
      source_id: rel.source,
      target_id: rel.target,
      type_key: rel.type_key,
      role: 'failure_propagation',
      step_index: stepIdx,
      rule_label: `cascade:${rel.type_key}`,
    });
    trace.push({
      step_index: stepIdx,
      source_id: causeId,
      target_id: victimId,
      relationship_id: rel.id,
      relationship_uid: rel.relationship_uid ?? null,
      transition_rule: `cascade:${rel.type_key}`,
      outcome: degradedIds.has(victimId) ? 'degraded' : 'failed_cascade',
      effect_kind: 'secondary',
      dimension_changes:
        Object.keys(victimChanges).length > 0
          ? victimChanges
          : { availability: degradedIds.has(victimId) ? 'degraded' : 'failed' },
    });
  }

  for (const cid of Object.keys(components).sort()) {
    const st = components[cid];
    if (st.effect_kind === 'unaffected' || coveredFailureTargets.has(cid)) continue;
    stepIdx += 1;
    trace.push({
      step_index: stepIdx,
      source_id: null,
      target_id: cid,
      relationship_id: null,
      relationship_uid: null,
      transition_rule: st.effect_kind === 'mitigated' ? 'ha_mitigation' : 'cascade_impact',
      outcome: st.effect_kind === 'mitigated' ? 'mitigated' : degradedIds.has(cid) ? 'degraded' : 'failed_cascade',
      effect_kind: st.effect_kind,
      dimension_changes: dimensionChangesForComponent(st),
    });
  }

  return {
    schema_version: '1.0',
    simulation_kind: 'failure',
    twin_id: twinId,
    model_revision: modelRevision,
    snapshot_id: snapshotId,
    domain_signature: domainSignature,
    scope_mode: 'full_model',
    boundary_policy: 'include_external_dependencies',
    scope_warnings: [],
    root_cause_ids: Array.from(directIds).sort(),
    affected_ids: Array.from(new Set(affectedIds)).sort(),
    components,
    relationships,
    trace,
    assumptions: [
      `propagation_model=${propModelId}`,
      `failure_mode=${res.failure_mode}`,
      `failover_works=${res.failover_works}`,
    ],
    raw_summary: res.summary as unknown as Record<string, unknown>,
  };
}

export function checkSimulationFreshness(
  simOutput: SimulationVisualizationOutput | null,
  currentRevision: number,
  currentDomainSignature?: string | null,
  currentSnapshotId?: string | null
): SimulationFreshnessResult | null {
  if (!simOutput) return null;
  const reasons: string[] = [];
  const simSnap = simOutput.snapshot_id ?? null;
  const curSnap = currentSnapshotId ?? null;

  if (simOutput.model_revision !== currentRevision) {
    reasons.push(
      `Wynik pochodzi z rewizji ${simOutput.model_revision}, a biezacy model ma rewizje ${currentRevision}.`
    );
  }
  if ((simSnap || curSnap) && simSnap !== curSnap) {
    if (!simSnap && curSnap) {
      reasons.push(
        `Wynik pochodzi z modelu biezacego (live), a aktywny widok prezentuje snapshot '${curSnap}'.`
      );
    } else if (simSnap && !curSnap) {
      reasons.push(
        `Wynik pochodzi ze snapshotu '${simSnap}', a aktywny widok prezentuje model biezacy (live).`
      );
    } else {
      reasons.push(`Niezgodnosc snapshot_id ('${simSnap}' != '${curSnap}').`);
    }
  }
  if (
    simOutput.domain_signature &&
    currentDomainSignature &&
    simOutput.domain_signature !== currentDomainSignature
  ) {
    reasons.push('Model domeny zostal zmieniony od czasu uruchomienia symulacji.');
  }
  const stale = reasons.length > 0;
  return {
    is_stale: stale,
    stale_result: stale,
    reason: stale ? reasons.join(' ') : null,
    sim_revision: simOutput.model_revision,
    current_revision: currentRevision,
    sim_snapshot_id: simSnap,
    current_snapshot_id: curSnap,
  };
}

const DIM_STYLES: Record<
  string,
  { severity: OverlaySeverity; borderColor: string; bgTint: string; tag: string; label: string }
> = {
  operational: {
    severity: 'ok',
    borderColor: '#10b981',
    bgTint: 'rgba(16, 185, 129, 0.12)',
    tag: 'OP',
    label: 'Operational',
  },
  degraded: {
    severity: 'warn',
    borderColor: '#eab308',
    bgTint: 'rgba(234, 179, 8, 0.14)',
    tag: 'DEG',
    label: 'Degraded',
  },
  failed: {
    severity: 'crit',
    borderColor: '#ef4444',
    bgTint: 'rgba(239, 68, 68, 0.16)',
    tag: 'FAIL',
    label: 'Failed',
  },
  intact: {
    severity: 'ok',
    borderColor: '#10b981',
    bgTint: 'rgba(16, 185, 129, 0.12)',
    tag: 'OK',
    label: 'Intact',
  },
  at_risk: {
    severity: 'warn',
    borderColor: '#f59e0b',
    bgTint: 'rgba(245, 158, 11, 0.14)',
    tag: 'RISK',
    label: 'At Risk',
  },
  breached: {
    severity: 'crit',
    borderColor: '#ef4444',
    bgTint: 'rgba(239, 68, 68, 0.18)',
    tag: 'BREACH',
    label: 'Breached',
  },
  compromised: {
    severity: 'crit',
    borderColor: '#ef4444',
    bgTint: 'rgba(239, 68, 68, 0.18)',
    tag: 'COMP',
    label: 'Compromised',
  },
  normal: {
    severity: 'ok',
    borderColor: '#10b981',
    bgTint: 'rgba(16, 185, 129, 0.12)',
    tag: 'NORM',
    label: 'Normal',
  },
  saturated: {
    severity: 'crit',
    borderColor: '#ef4444',
    bgTint: 'rgba(239, 68, 68, 0.16)',
    tag: 'SAT',
    label: 'Saturated',
  },
  reachable: {
    severity: 'ok',
    borderColor: '#10b981',
    bgTint: 'rgba(16, 185, 129, 0.12)',
    tag: 'REACH',
    label: 'Reachable',
  },
  exposed: {
    severity: 'warn',
    borderColor: '#f97316',
    bgTint: 'rgba(249, 115, 22, 0.15)',
    tag: 'EXP',
    label: 'Exposed',
  },
  isolated: {
    severity: 'crit',
    borderColor: '#ef4444',
    bgTint: 'rgba(239, 68, 68, 0.16)',
    tag: 'ISOL',
    label: 'Isolated',
  },
  secure: {
    severity: 'ok',
    borderColor: '#10b981',
    bgTint: 'rgba(16, 185, 129, 0.12)',
    tag: 'SEC',
    label: 'Secure',
  },
  blocked: {
    severity: 'info',
    borderColor: '#38bdf8',
    bgTint: 'rgba(56, 189, 248, 0.14)',
    tag: 'BLK',
    label: 'Blocked',
  },
  recoverable: {
    severity: 'ok',
    borderColor: '#14b8a6',
    bgTint: 'rgba(20, 184, 166, 0.12)',
    tag: 'REC',
    label: 'Recoverable',
  },
  degraded_rto: {
    severity: 'warn',
    borderColor: '#f59e0b',
    bgTint: 'rgba(245, 158, 11, 0.14)',
    tag: 'RTO!',
    label: 'Degraded RTO',
  },
  unrecoverable: {
    severity: 'crit',
    borderColor: '#ef4444',
    bgTint: 'rgba(239, 68, 68, 0.18)',
    tag: 'LOSS',
    label: 'Unrecoverable',
  },
  unknown: {
    severity: 'unknown',
    borderColor: '#64748b',
    bgTint: 'rgba(100, 116, 139, 0.12)',
    tag: 'UNK',
    label: 'Unknown',
  },
};

export function projectSimulationDimensionToOverlay(
  simOutput: SimulationVisualizationOutput,
  dimension: SimulationDimension,
  baseOverlay: BuiltinOverlayDef,
  reducedMotion = false
): OverlayEvaluationResult {
  const meta = SIMULATION_DIMENSION_META[dimension];
  const nodes = new Map<string, NodeOverlayEvaluation>();
  const edges = new Map<string, EdgeOverlayEvaluation>();
  let unknownCount = 0;
  let criticalCount = 0;
  let warnCount = 0;

  for (const state of Object.values(simOutput.components)) {
    const val = state.dimensions[dimension];
    const st = DIM_STYLES[val] ?? DIM_STYLES.unknown;
    if (st.severity === 'unknown') unknownCount += 1;
    if (st.severity === 'crit') criticalCount += 1;
    if (st.severity === 'warn') warnCount += 1;
    nodes.set(state.component_id, {
      severity: st.severity,
      borderColor: st.borderColor,
      bgTint: st.bgTint,
      badgeText: st.label,
      badgeIconTag: st.tag,
      secondaryLabel: `${meta.shortLabel}: ${val}`,
      dataOrigin: st.severity === 'unknown' ? 'unknown' : 'simulated',
      tooltip: `${state.name} | ${meta.label}: ${val} (effect: ${state.effect_kind})`,
      isUnknown: st.severity === 'unknown',
    });
  }

  const allowAnim = !reducedMotion && Object.keys(simOutput.components).length <= 250;
  for (const rel of simOutput.relationships) {
    const isBlocked = rel.role === 'blocked_path';
    edges.set(rel.relationship_id, {
      stroke: isBlocked ? '#38bdf8' : rel.role === 'attack_step' ? '#ef4444' : '#f97316',
      strokeWidth: isBlocked ? 2.2 : 2.8,
      strokeDasharray: isBlocked ? '5 4' : undefined,
      label: rel.step_index ? `#${rel.step_index}` : undefined,
      animated: allowAnim && !isBlocked,
      tooltip: rel.rule_label,
    });
  }

  return {
    overlay: baseOverlay,
    status: 'active',
    statusMessage: `Wymiar stanu symulacji: ${meta.label} (${meta.description}). Przelaczanie wymiarow nie uruchamia ponownej symulacji.`,
    summaryMetrics: [
      { label: 'Wymiar', value: meta.label, tone: 'info' },
      { label: 'Krytyczne', value: String(criticalCount), tone: criticalCount > 0 ? 'crit' : 'ok' },
      { label: 'Ostrzezenia', value: String(warnCount), tone: warnCount > 0 ? 'warn' : 'ok' },
      ...(unknownCount > 0 ? [{ label: 'Unknown', value: String(unknownCount), tone: 'muted' as const }] : []),
    ],
    nodes,
    edges,
    unknownCount,
  };
}

/**
 * VIEW-SIM-09, VIEW-SIM-10: Single O(V+E) multi-source BFS from root causes
 * computing off-view impact counts and shortest causal paths without queue.shift().
 */
export function computeOffViewImpactClient(
  simOutput: SimulationVisualizationOutput,
  visibilityByComponentId: Record<string, LayerVisMode>,
  maxPathHops = 12
): OffViewImpactSummary {
  const visibleAffected: string[] = [];
  const ghostAffected: string[] = [];
  const hiddenAffected: string[] = [];

  for (const cid of simOutput.affected_ids) {
    const vis = visibilityByComponentId[cid] ?? 'visible';
    if (vis === 'hidden') hiddenAffected.push(cid);
    else if (vis === 'ghost') ghostAffected.push(cid);
    else visibleAffected.push(cid);
  }

  const hiddenRoots = simOutput.root_cause_ids.filter(
    (cid) => (visibilityByComponentId[cid] ?? 'visible') === 'hidden'
  );
  const ghostRoots = simOutput.root_cause_ids.filter(
    (cid) => (visibilityByComponentId[cid] ?? 'visible') === 'ghost'
  );

  const adj = new Map<string, { next: string; relId: string | null }[]>();
  const seenPairs = new Set<string>();
  const addEdge = (a: string, b: string, relId: string | null) => {
    const k1 = `${a}->${b}::${relId ?? ''}`;
    if (!seenPairs.has(k1)) {
      seenPairs.add(k1);
      const listA = adj.get(a) ?? [];
      listA.push({ next: b, relId });
      adj.set(a, listA);
    }
    const k2 = `${b}->${a}::${relId ?? ''}`;
    if (!seenPairs.has(k2)) {
      seenPairs.add(k2);
      const listB = adj.get(b) ?? [];
      listB.push({ next: a, relId });
      adj.set(b, listB);
    }
  };

  for (const step of simOutput.trace) {
    if (step.source_id) addEdge(step.source_id, step.target_id, step.relationship_id);
  }
  for (const rel of simOutput.relationships) {
    addEdge(rel.source_id, rel.target_id, rel.relationship_id);
  }

  // Single multi-source BFS from root_cause_ids (O(V+E))
  const rootSet = new Set(simOutput.root_cause_ids);
  const parent = new Map<string, { prev: string | null; relId: string | null }>();
  const dist = new Map<string, number>();
  const queue: string[] = [];
  for (const rid of Array.from(rootSet).sort()) {
    parent.set(rid, { prev: null, relId: null });
    dist.set(rid, 0);
    queue.push(rid);
  }

  let head = 0;
  while (head < queue.length) {
    const cur = queue[head++];
    const d = dist.get(cur) ?? 0;
    if (d >= maxPathHops) continue;
    for (const edge of adj.get(cur) ?? []) {
      if (!dist.has(edge.next)) {
        dist.set(edge.next, d + 1);
        parent.set(edge.next, { prev: cur, relId: edge.relId });
        queue.push(edge.next);
      }
    }
  }

  const causalPaths: Record<string, CausalPathEntry> = {};
  for (const visCid of visibleAffected) {
    if (rootSet.has(visCid) || !parent.has(visCid)) continue;
    const revNodes: string[] = [];
    const revEdges: string[] = [];
    let cur: string | null = visCid;
    while (cur !== null) {
      revNodes.push(cur);
      const entry = parent.get(cur);
      if (entry?.relId) revEdges.push(entry.relId);
      cur = entry?.prev ?? null;
    }
    const pNodes = revNodes.reverse();
    const pEdges = revEdges.reverse();
    const hiddenOnPath = pNodes.filter((nid) => (visibilityByComponentId[nid] ?? 'visible') !== 'visible');
    if (hiddenOnPath.length > 0) {
      causalPaths[visCid] = {
        target_id: visCid,
        root_cause_id: pNodes[0],
        component_ids: pNodes,
        edge_ids: pEdges,
        hidden_component_ids: hiddenOnPath,
      };
    }
  }

  const offCnt = hiddenAffected.length;
  const offRootsCnt = hiddenRoots.length;
  let bannerMessage: string | null = null;
  if (offCnt > 0) {
    const noun =
      offCnt === 1
        ? 'dotkniety komponent'
        : offCnt >= 2 && offCnt <= 4
          ? 'dotkniete komponenty'
          : 'dotknietych komponentow';
    const rootNote =
      offRootsCnt > 0 ? ` (w tym ${offRootsCnt} przyczyn zrodlowych w ukrytych warstwach)` : '';
    bannerMessage = `+${offCnt} ${noun} poza aktualnym widokiem${rootNote}`;
  }

  return {
    total_affected_count: simOutput.affected_ids.length,
    visible_affected_count: visibleAffected.length,
    ghost_affected_count: ghostAffected.length,
    off_view_affected_count: offCnt,
    off_view_root_cause_count: offRootsCnt,
    hidden_affected_ids: hiddenAffected,
    ghost_affected_ids: ghostAffected,
    hidden_root_cause_ids: hiddenRoots,
    ghost_root_cause_ids: ghostRoots,
    banner_message: bannerMessage,
    causal_paths_by_component_id: causalPaths,
  };
}
