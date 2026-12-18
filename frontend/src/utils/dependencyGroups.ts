/**
 * Pure domain utilities for Boolean Dependency Groups (AND / OR / K_OF_N / QUORUM / ACTIVE_STANDBY),
 * propagation weight defaults, threshold validation, failure-domain SPOF hints, and referential cleanup.
 *
 * Keeps frontend inspector validation in strict 1:1 parity with
 * `backend/app/domain/validation.py` and `backend/app/domain/sim_engine/failure_propagation/topology.py`.
 */
import type {
  ComponentDependencyGroupProp,
  ComponentNode,
  ComponentPropValue,
  DependencyGroupOperator,
  InfraModel,
  RelationshipEdge,
} from '../types/infratwin';

export const DEPENDENCY_GROUP_OPERATORS: readonly DependencyGroupOperator[] = [
  'AND',
  'OR',
  'K_OF_N',
  'QUORUM',
  'ACTIVE_STANDBY',
] as const;

export const ALLOWED_DEPENDENCY_OPERATORS = new Set<string>(DEPENDENCY_GROUP_OPERATORS);

/**
 * Default weights per relationship type matching backend `DEFAULT_RELATION_TYPE_WEIGHTS`.
 * Structural/hard dependencies default to 1.0; synchronous API/routing to 0.8; soft/optional to 0.3;
 * redundancy, backup, management and membership edges do not propagate unavailability (0.0).
 */
export const DEFAULT_RELATION_TYPE_WEIGHTS: Readonly<Record<string, number>> = {
  // Structural & physical hosting/utility dependencies
  HOSTED_ON: 1.0,
  CONTAINS: 1.0,
  PART_OF: 1.0,
  POWERED_BY: 1.0,
  COOLED_BY: 1.0,
  // Hard functional & write data dependencies
  REQUIRES: 1.0,
  READS_WRITES: 1.0,
  WRITES_TO: 1.0,
  DEPLOYED_ON: 1.0,
  // Authentication
  AUTHENTICATES_VIA: 0.85,
  // Communication, routing, reads & messaging
  CALLS_API: 0.8,
  ROUTES_TO: 0.8,
  READS_FROM: 0.75,
  PUBLISHES_TO: 0.75,
  CONSUMES_FROM: 0.75,
  CONNECTS_TO: 0.7,
  // Soft / optional / resource sharing
  OPTIONAL: 0.3,
  USES: 0.3,
  SHARES_RESOURCE_WITH: 0.25,
  // Redundancy, backup, security controls, observability, management & membership (non-propagating)
  FAILOVER_TO: 0.0,
  REPLICATES_TO: 0.0,
  BACKED_UP_BY: 0.0,
  PROTECTED_BY: 0.0,
  MONITORED_BY: 0.0,
  MANAGED_BY: 0.0,
  LOCATED_IN: 0.0,
  BELONGS_TO_ZONE: 0.0,
  INSTANCE_OF: 0.0,
  PROVIDES: 0.0,
  BASED_ON: 0.0,
  STARTS_AFTER: 0.0,
};

export const NON_PROPAGATING_REL_TYPES = new Set<string>([
  'FAILOVER_TO',
  'REPLICATES_TO',
  'BACKED_UP_BY',
  'PROTECTED_BY',
  'MONITORED_BY',
  'MANAGED_BY',
  'LOCATED_IN',
  'BELONGS_TO_ZONE',
  'INSTANCE_OF',
  'PROVIDES',
  'BASED_ON',
  'STARTS_AFTER',
]);

export const RESILIENCE_STANDBY_REL_TYPES = new Set<string>(['FAILOVER_TO', 'REPLICATES_TO']);

export const STRUCTURAL_HARD_REL_TYPES = new Set<string>([
  'HOSTED_ON',
  'CONTAINS',
  'PART_OF',
  'POWERED_BY',
  'COOLED_BY',
]);

export const CAUSAL_SOURCE_DEPENDS_ON_TARGET_REL_TYPES = new Set<string>([
  'HOSTED_ON',
  'PART_OF',
  'POWERED_BY',
  'COOLED_BY',
  'REQUIRES',
  'READS_WRITES',
  'WRITES_TO',
  'DEPLOYED_ON',
  'AUTHENTICATES_VIA',
  'CALLS_API',
  'ROUTES_TO',
  'READS_FROM',
  'PUBLISHES_TO',
  'CONSUMES_FROM',
  'CONNECTS_TO',
  'OPTIONAL',
  'USES',
  'SHARES_RESOURCE_WITH',
]);

export const MAX_DEPENDENCY_GROUPS_PER_COMPONENT = 50;
export const MAX_MEMBERS_PER_GROUP = 100;
export const MAX_GROUP_ID_LENGTH = 80;
export const MAX_FAILURE_DOMAINS_PER_COMPONENT = 32;
export const MAX_FAILURE_DOMAIN_LENGTH = 80;

export const DEFAULT_COMPONENT_DEGRADATION_THRESHOLD = 0.2;
export const DEFAULT_COMPONENT_FAILURE_THRESHOLD = 0.6;
export const DEFAULT_GLOBAL_DEPENDENCY_WEIGHT = 0.8;

/** Matches control chars / newlines / bidi controls rejected by backend validation.py. */
const UNSAFE_TEXT_RE = /[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]/;

export interface CausalDependencyCandidate {
  componentId: string;
  name: string;
  typeKey: string;
  edgeIds: string[];
  relTypes: string[];
  failureDomains: string[];
  isStandbyCandidate: boolean;
  isDirectDependency: boolean;
}

export type DependencyGroupDiagnosticCode =
  | 'edge_shadows_component'
  | 'edge_operator_mismatch'
  | 'edge_min_required_mismatch'
  | 'missing_members'
  | 'missing_standby'
  | 'shared_failure_domain'
  | 'invalid_k_exceeds_n';

export interface DependencyGroupDiagnostic {
  code: DependencyGroupDiagnosticCode;
  severity: 'warn' | 'error';
  detail: string;
}

export interface UnifiedDependencyGroupView {
  group_id: string;
  origin: 'component' | 'edge';
  operator: DependencyGroupOperator;
  member_ids: string[];
  standby_ids: string[];
  edge_ids: string[];
  minimum_required?: number;
  quorum_size?: number;
  required: boolean;
  allow_degraded_member: boolean;
  weight?: number;
  diagnostics: DependencyGroupDiagnostic[];
  rawIndex?: number;
}

export interface EffectiveWeightInfo {
  value: number;
  isExplicit: boolean;
  inheritedDefault: number;
  isNonPropagatingType: boolean;
}

export interface ThresholdValidationResult {
  valid: boolean;
  errorCode?: 'not_finite' | 'out_of_range' | 'deg_exceeds_fail';
}

export interface DependencyGroupDraftValidation {
  valid: boolean;
  errors: string[];
}

export interface ReferenceCleanupResult {
  components: ComponentNode[];
  affectedComponentIds: string[];
  removedGroupCount: number;
  adjustedGroupCount: number;
}

export function isSafeConfigIdentifier(raw: string, maxLength: number): boolean {
  const trimmed = raw.trim();
  if (!trimmed || raw.length > maxLength) return false;
  return !UNSAFE_TEXT_RE.test(raw);
}

export function isFiniteUnitFloat(val: unknown): val is number {
  return typeof val === 'number' && Number.isFinite(val) && val >= 0 && val <= 1;
}

/**
 * Safely parse `component.properties.dependency_groups` into typed entries.
 */
export function extractComponentDependencyGroups(
  properties: Record<string, ComponentPropValue> | undefined
): ComponentDependencyGroupProp[] {
  const raw = properties?.dependency_groups;
  if (!Array.isArray(raw)) return [];
  const result: ComponentDependencyGroupProp[] = [];
  for (const item of raw) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
    const rec = item as unknown as Record<string, unknown>;
    const gid = typeof rec.group_id === 'string' ? rec.group_id.trim() : '';
    const opRaw = typeof rec.operator === 'string' ? rec.operator.trim().toUpperCase() : 'AND';
    const operator: DependencyGroupOperator = ALLOWED_DEPENDENCY_OPERATORS.has(opRaw)
      ? (opRaw as DependencyGroupOperator)
      : 'AND';
    const members = Array.isArray(rec.member_ids)
      ? Array.from(new Set(rec.member_ids.filter((m): m is string => typeof m === 'string' && m.trim().length > 0)))
      : [];
    const standby = Array.isArray(rec.standby_ids)
      ? Array.from(new Set(rec.standby_ids.filter((s): s is string => typeof s === 'string' && s.trim().length > 0)))
      : undefined;
    const minReq =
      typeof rec.minimum_required === 'number' && Number.isInteger(rec.minimum_required) && rec.minimum_required >= 1
        ? rec.minimum_required
        : undefined;
    const quorum =
      typeof rec.quorum_size === 'number' && Number.isInteger(rec.quorum_size) && rec.quorum_size >= 1
        ? rec.quorum_size
        : undefined;
    const required = typeof rec.required === 'boolean' ? rec.required : undefined;
    const allowDegraded =
      typeof rec.allow_degraded_member === 'boolean' ? rec.allow_degraded_member : undefined;
    const weight = isFiniteUnitFloat(rec.weight) ? rec.weight : undefined;

    result.push({
      group_id: gid,
      operator,
      member_ids: members,
      ...(minReq !== undefined ? { minimum_required: minReq } : {}),
      ...(quorum !== undefined ? { quorum_size: quorum } : {}),
      ...(standby && standby.length > 0 ? { standby_ids: standby } : {}),
      ...(required !== undefined ? { required } : {}),
      ...(allowDegraded !== undefined ? { allow_degraded_member: allowDegraded } : {}),
      ...(weight !== undefined ? { weight } : {}),
    });
  }
  return result;
}

/**
 * Safely parse `component.properties.failure_domains` string array.
 */
export function extractComponentFailureDomains(
  properties: Record<string, ComponentPropValue> | undefined
): string[] {
  const raw = properties?.failure_domains;
  if (!Array.isArray(raw)) return [];
  const out: string[] = [];
  const seen = new Set<string>();
  for (const item of raw) {
    if (typeof item !== 'string') continue;
    const trimmed = item.trim();
    if (!trimmed || seen.has(trimmed)) continue;
    seen.add(trimmed);
    out.push(trimmed);
  }
  return out;
}

/**
 * Resolve all effective failure domains for a component: explicit `failure_domain`,
 * `failure_domains[]`, `availability_zone`/`rack`/`region`, and transitive `HOSTED_ON` / `parent_id` host tokens.
 */
export function resolveComponentFailureDomains(
  componentId: string,
  componentsById: ReadonlyMap<string, ComponentNode>,
  relationships: readonly RelationshipEdge[]
): { explicit: string[]; inheritedHosts: string[]; all: string[] } {
  const node = componentsById.get(componentId);
  const explicit: string[] = [];
  const seenExplicit = new Set<string>();
  const addExplicit = (v: unknown) => {
    if (typeof v !== 'string') return;
    const trimmed = v.trim();
    if (!trimmed || seenExplicit.has(trimmed)) return;
    seenExplicit.add(trimmed);
    explicit.push(trimmed);
  };

  if (node) {
    addExplicit(node.properties.failure_domain);
    for (const fd of extractComponentFailureDomains(node.properties)) {
      addExplicit(fd);
    }
    addExplicit(node.properties.availability_zone);
    addExplicit(node.properties.rack);
  }

  // Transitive HOSTED_ON / parent_id lookup
  const hostByChild = new Map<string, string>();
  for (const edge of relationships) {
    if (edge.type_key === 'HOSTED_ON' && !hostByChild.has(edge.source)) {
      hostByChild.set(edge.source, edge.target);
    }
  }

  const inheritedHosts: string[] = [];
  const visited = new Set<string>([componentId]);
  let cursor = componentId;
  while (true) {
    const curNode = componentsById.get(cursor);
    const nextHost = hostByChild.get(cursor) ?? (curNode?.parent_id ?? undefined);
    if (!nextHost || visited.has(nextHost) || !componentsById.has(nextHost)) break;
    visited.add(nextHost);
    inheritedHosts.push(`host:${nextHost}`);
    cursor = nextHost;
  }

  const all = Array.from(new Set([...explicit.map((fd) => `fd:${fd}`), ...inheritedHosts]));
  return { explicit, inheritedHosts, all };
}

/**
 * Collect all unique explicit failure domain identifiers declared anywhere in the model
 * (useful for autocomplete suggestions in the inspector).
 */
export function collectModelFailureDomainSuggestions(components: readonly ComponentNode[]): string[] {
  const seen = new Set<string>();
  for (const comp of components) {
    const primary = comp.properties.failure_domain;
    if (typeof primary === 'string' && primary.trim()) seen.add(primary.trim());
    for (const fd of extractComponentFailureDomains(comp.properties)) {
      seen.add(fd);
    }
    for (const key of ['availability_zone', 'rack', 'region'] as const) {
      const v = comp.properties[key];
      if (typeof v === 'string' && v.trim()) seen.add(v.trim());
    }
  }
  return Array.from(seen).sort((a, b) => a.localeCompare(b));
}

/**
 * Resolve default and effective propagation weight for a relationship edge.
 */
export function resolveEffectiveEdgeWeight(
  edge: Pick<RelationshipEdge, 'type_key' | 'properties'>,
  customTypeDefaults?: Readonly<Record<string, number>>
): EffectiveWeightInfo {
  const isNonPropagatingType = NON_PROPAGATING_REL_TYPES.has(edge.type_key);
  const inheritedDefault =
    customTypeDefaults && isFiniteUnitFloat(customTypeDefaults[edge.type_key])
      ? customTypeDefaults[edge.type_key]
      : DEFAULT_RELATION_TYPE_WEIGHTS[edge.type_key] ?? DEFAULT_GLOBAL_DEPENDENCY_WEIGHT;

  const rawWeight = edge.properties.dependency_weight;
  if (isFiniteUnitFloat(rawWeight)) {
    return {
      value: rawWeight,
      isExplicit: true,
      inheritedDefault,
      isNonPropagatingType,
    };
  }
  return {
    value: inheritedDefault,
    isExplicit: false,
    inheritedDefault,
    isNonPropagatingType,
  };
}

/**
 * Extract causal dependency candidates for `componentId` respecting InfraTwin edge orientation:
 * - For `HOSTED_ON`, `REQUIRES`, `READS_WRITES`, `CALLS_API`, `ROUTES_TO`, `CONNECTS_TO`,
 *   `AUTHENTICATES_VIA`, `OPTIONAL`, etc.: `edge.source === componentId` -> provider is `edge.target`.
 * - For `CONTAINS`: `edge.target === componentId` -> container provider is `edge.source`.
 * - For `FAILOVER_TO` / `REPLICATES_TO`: `edge.source === componentId` -> standby candidate is `edge.target`.
 * - `BACKED_UP_BY` and other non-availability-propagating edges are NOT treated as runtime dependencies.
 */
export function extractCausalDependencyCandidates(
  componentId: string,
  model: InfraModel
): {
  directDependencies: CausalDependencyCandidate[];
  standbyCandidates: CausalDependencyCandidate[];
  otherComponents: CausalDependencyCandidate[];
} {
  const componentsById = new Map(model.components.map((c) => [c.id, c]));
  const directMap = new Map<string, { edgeIds: string[]; relTypes: Set<string> }>();
  const standbyMap = new Map<string, { edgeIds: string[]; relTypes: Set<string> }>();

  const pushMap = (
    map: Map<string, { edgeIds: string[]; relTypes: Set<string> }>,
    providerId: string,
    edgeId: string,
    relType: string
  ) => {
    if (providerId === componentId || !componentsById.has(providerId)) return;
    const entry = map.get(providerId) ?? { edgeIds: [], relTypes: new Set<string>() };
    entry.edgeIds.push(edgeId);
    entry.relTypes.add(relType);
    map.set(providerId, entry);
  };

  for (const edge of model.relationships) {
    if (edge.source === componentId && CAUSAL_SOURCE_DEPENDS_ON_TARGET_REL_TYPES.has(edge.type_key)) {
      pushMap(directMap, edge.target, edge.id, edge.type_key);
    } else if (edge.target === componentId && edge.type_key === 'CONTAINS') {
      pushMap(directMap, edge.source, edge.id, edge.type_key);
    } else if (edge.source === componentId && RESILIENCE_STANDBY_REL_TYPES.has(edge.type_key)) {
      pushMap(standbyMap, edge.target, edge.id, edge.type_key);
    }
  }

  // Also include parent_id structural dependency if present
  const selfNode = componentsById.get(componentId);
  if (selfNode?.parent_id && componentsById.has(selfNode.parent_id)) {
    const parentEntry = directMap.get(selfNode.parent_id) ?? { edgeIds: [], relTypes: new Set<string>() };
    parentEntry.relTypes.add('PARENT_OF');
    directMap.set(selfNode.parent_id, parentEntry);
  }

  const toCandidate = (
    comp: ComponentNode,
    info: { edgeIds: string[]; relTypes: Set<string> } | undefined,
    isDirect: boolean,
    isStandby: boolean
  ): CausalDependencyCandidate => {
    const fd = resolveComponentFailureDomains(comp.id, componentsById, model.relationships);
    return {
      componentId: comp.id,
      name: comp.name,
      typeKey: comp.type_key,
      edgeIds: info?.edgeIds ?? [],
      relTypes: info ? Array.from(info.relTypes).sort() : [],
      failureDomains: fd.explicit.length > 0 ? fd.explicit : fd.inheritedHosts,
      isStandbyCandidate: isStandby,
      isDirectDependency: isDirect,
    };
  };

  const directDependencies: CausalDependencyCandidate[] = [];
  const standbyCandidates: CausalDependencyCandidate[] = [];
  const otherComponents: CausalDependencyCandidate[] = [];

  for (const comp of [...model.components].sort((a, b) => a.name.localeCompare(b.name))) {
    if (comp.id === componentId) continue;
    const directInfo = directMap.get(comp.id);
    const standbyInfo = standbyMap.get(comp.id);
    if (directInfo) {
      directDependencies.push(toCandidate(comp, directInfo, true, Boolean(standbyInfo)));
    }
    if (standbyInfo) {
      standbyCandidates.push(toCandidate(comp, standbyInfo, Boolean(directInfo), true));
    }
    if (!directInfo && !standbyInfo) {
      otherComponents.push(toCandidate(comp, undefined, false, false));
    }
  }

  return { directDependencies, standbyCandidates, otherComponents };
}

/**
 * Compute shared failure domains among a list of component IDs (for SPOF warnings on redundant groups).
 */
export function findSharedFailureDomains(
  memberIds: readonly string[],
  componentsById: ReadonlyMap<string, ComponentNode>,
  relationships: readonly RelationshipEdge[]
): string[] {
  const existing = memberIds.filter((id) => componentsById.has(id));
  if (existing.length < 2) return [];
  let intersection: Set<string> | null = null;
  for (const mid of existing) {
    const { all } = resolveComponentFailureDomains(mid, componentsById, relationships);
    const current = new Set<string>(all);
    if (intersection === null) {
      intersection = current;
    } else {
      const nextIntersection = new Set<string>();
      for (const token of intersection) {
        if (current.has(token)) nextIntersection.add(token);
      }
      intersection = nextIntersection;
    }
    if (intersection.size === 0) return [];
  }
  return Array.from(intersection ?? []).sort();
}

/**
 * Collect both edge-declared (`edge.properties.dependency_group`) and component-declared
 * (`component.properties.dependency_groups`) groups for `component`, attaching parity diagnostics.
 */
export function collectComponentDependencyGroups(
  component: ComponentNode,
  model: InfraModel
): UnifiedDependencyGroupView[] {
  const componentsById = new Map(model.components.map((c) => [c.id, c]));
  const result: UnifiedDependencyGroupView[] = [];

  // 1. Edge-declared groups originating from `component.id`
  const edgeBuckets = new Map<string, RelationshipEdge[]>();
  for (const edge of model.relationships) {
    if (edge.source !== component.id) continue;
    const rawGrp = edge.properties.dependency_group;
    if (typeof rawGrp === 'string' && rawGrp.trim()) {
      const grpName = rawGrp.trim();
      const bucket = edgeBuckets.get(grpName) ?? [];
      bucket.push(edge);
      edgeBuckets.set(grpName, bucket);
    }
  }

  const edgeGroupNames = new Set<string>();
  for (const [grpName, edges] of Array.from(edgeBuckets.entries()).sort(([a], [b]) => a.localeCompare(b))) {
    edgeGroupNames.add(grpName);
    const operators = new Set<string>();
    const minReqs = new Set<number>();
    let resolvedOp: DependencyGroupOperator = 'AND';
    let minReq: number | undefined;
    let required = true;
    let maxWeight: number | undefined;
    const memberIds: string[] = [];
    const edgeIds: string[] = [];

    for (const edge of edges) {
      if (!memberIds.includes(edge.target)) memberIds.push(edge.target);
      edgeIds.push(edge.id);
      const rawOp = edge.properties.dependency_operator;
      if (typeof rawOp === 'string' && ALLOWED_DEPENDENCY_OPERATORS.has(rawOp.trim().toUpperCase())) {
        const normalizedOp = rawOp.trim().toUpperCase() as DependencyGroupOperator;
        operators.add(normalizedOp);
        resolvedOp = normalizedOp;
      }
      const rawMin = edge.properties.minimum_required;
      if (typeof rawMin === 'number' && Number.isInteger(rawMin) && rawMin >= 1) {
        minReqs.add(rawMin);
        minReq = rawMin;
      }
      if (edge.properties.dependency_mode === 'soft' || edge.type_key === 'OPTIONAL') {
        required = false;
      }
      const rawW = edge.properties.dependency_weight;
      if (isFiniteUnitFloat(rawW)) {
        maxWeight = maxWeight === undefined ? rawW : Math.max(maxWeight, rawW);
      }
    }

    const diagnostics: DependencyGroupDiagnostic[] = [];
    if (operators.size > 1) {
      diagnostics.push({
        code: 'edge_operator_mismatch',
        severity: 'warn',
        detail: Array.from(operators).join(' vs '),
      });
    }
    if (minReqs.size > 1) {
      diagnostics.push({
        code: 'edge_min_required_mismatch',
        severity: 'warn',
        detail: Array.from(minReqs).join(' vs '),
      });
    }
    if (resolvedOp === 'K_OF_N' && minReq !== undefined && minReq > memberIds.length) {
      diagnostics.push({
        code: 'invalid_k_exceeds_n',
        severity: 'error',
        detail: `${minReq} > ${memberIds.length}`,
      });
    }
    const hasRedundantOp = resolvedOp !== 'AND' || Array.from(operators).some((op) => op !== 'AND');
    if (hasRedundantOp) {
      const sharedFds = findSharedFailureDomains(memberIds, componentsById, model.relationships);
      if (sharedFds.length > 0) {
        diagnostics.push({
          code: 'shared_failure_domain',
          severity: 'warn',
          detail: sharedFds.join(', '),
        });
      }
    }

    result.push({
      group_id: grpName,
      origin: 'edge',
      operator: resolvedOp,
      member_ids: memberIds,
      standby_ids: [],
      edge_ids: edgeIds,
      minimum_required: resolvedOp === 'K_OF_N' ? (minReq ?? 1) : minReq,
      required,
      allow_degraded_member: true,
      weight: maxWeight,
      diagnostics,
    });
  }

  // 2. Component-declared structured groups (`properties.dependency_groups`)
  const compGroups = extractComponentDependencyGroups(component.properties);
  compGroups.forEach((grp, idx) => {
    const diagnostics: DependencyGroupDiagnostic[] = [];
    if (edgeGroupNames.has(grp.group_id)) {
      diagnostics.push({
        code: 'edge_shadows_component',
        severity: 'warn',
        detail: grp.group_id,
      });
    }
    const missingMembers = grp.member_ids.filter((id) => !componentsById.has(id));
    if (missingMembers.length > 0) {
      diagnostics.push({
        code: 'missing_members',
        severity: 'error',
        detail: missingMembers.join(', '),
      });
    }
    if (grp.operator === 'K_OF_N' && grp.minimum_required !== undefined && grp.minimum_required > grp.member_ids.length) {
      diagnostics.push({
        code: 'invalid_k_exceeds_n',
        severity: 'error',
        detail: `${grp.minimum_required} > ${grp.member_ids.length}`,
      });
    }
    if (grp.operator === 'ACTIVE_STANDBY' && (!grp.standby_ids || grp.standby_ids.length === 0)) {
      const hasFailoverEdge = model.relationships.some(
        (e) =>
          (e.source === component.id || grp.member_ids.includes(e.source)) &&
          RESILIENCE_STANDBY_REL_TYPES.has(e.type_key)
      );
      if (!hasFailoverEdge) {
        diagnostics.push({
          code: 'missing_standby',
          severity: 'warn',
          detail: grp.group_id,
        });
      }
    }
    if (grp.operator !== 'AND') {
      const domainCheckIds =
        grp.operator === 'ACTIVE_STANDBY'
          ? [...grp.member_ids, ...(grp.standby_ids ?? [])]
          : grp.member_ids;
      const sharedFds = findSharedFailureDomains(domainCheckIds, componentsById, model.relationships);
      if (sharedFds.length > 0) {
        diagnostics.push({
          code: 'shared_failure_domain',
          severity: 'warn',
          detail: sharedFds.join(', '),
        });
      }
    }

    // Collect related edge IDs for canvas hover-highlighting
    const memberSet = new Set([...grp.member_ids, ...(grp.standby_ids ?? [])]);
    const matchingEdgeIds = model.relationships
      .filter(
        (e) =>
          (e.source === component.id && memberSet.has(e.target)) ||
          (e.target === component.id && e.type_key === 'CONTAINS' && memberSet.has(e.source))
      )
      .map((e) => e.id);

    result.push({
      group_id: grp.group_id,
      origin: 'component',
      operator: grp.operator,
      member_ids: grp.member_ids,
      standby_ids: grp.standby_ids ?? [],
      edge_ids: matchingEdgeIds,
      minimum_required: grp.minimum_required,
      quorum_size: grp.quorum_size,
      required: grp.required !== false,
      allow_degraded_member: grp.allow_degraded_member !== false,
      weight: grp.weight,
      diagnostics,
      rawIndex: idx,
    });
  });

  return result;
}

/**
 * Format a compact badge for an operator, e.g. `OR`, `AND`, `2/3`, `QUORUM 2/3`, `ACT/STB`.
 */
export function formatOperatorBadge(
  operator: DependencyGroupOperator,
  memberCount: number,
  minimumRequired?: number,
  quorumSize?: number
): string {
  switch (operator) {
    case 'AND':
      return 'AND';
    case 'OR':
      return 'OR';
    case 'K_OF_N':
      return `${minimumRequired ?? 1}/${memberCount}`;
    case 'QUORUM': {
      const q = quorumSize ?? Math.floor(memberCount / 2) + 1;
      return `Q ${q}/${memberCount}`;
    }
    case 'ACTIVE_STANDBY':
      return 'ACT/STB';
  }
}

/**
 * Render a human-readable boolean expression for all dependency groups of a component,
 * e.g. `(PG Primary OR PG Replica) AND (DNS 1 OR DNS 2) AND Auth`.
 */
export function formatDependencyFormula(
  groups: readonly Pick<
    UnifiedDependencyGroupView,
    'operator' | 'member_ids' | 'standby_ids' | 'minimum_required' | 'quorum_size' | 'required'
  >[],
  componentsById: ReadonlyMap<string, Pick<ComponentNode, 'id' | 'name'>>
): string {
  if (groups.length === 0) return '';
  const nameOf = (id: string) => componentsById.get(id)?.name ?? id;

  const clauses = groups
    .filter((g) => g.member_ids.length > 0)
    .map((g) => {
      const names = g.member_ids.map(nameOf);
      let expr: string;
      switch (g.operator) {
        case 'AND':
          expr = names.length === 1 ? names[0] : `(${names.join(' AND ')})`;
          break;
        case 'OR':
          expr = names.length === 1 ? names[0] : `(${names.join(' OR ')})`;
          break;
        case 'K_OF_N': {
          const k = g.minimum_required ?? 1;
          expr = `(${k}-of-${names.length}: ${names.join(', ')})`;
          break;
        }
        case 'QUORUM': {
          const q = g.quorum_size ?? Math.floor(names.length / 2) + 1;
          expr = `(Quorum ${q}/${names.length}: ${names.join(', ')})`;
          break;
        }
        case 'ACTIVE_STANDBY': {
          const standbyNames = (g.standby_ids ?? []).map(nameOf);
          expr =
            standbyNames.length > 0
              ? `(Active: ${names.join(', ')} ⇄ Standby: ${standbyNames.join(', ')})`
              : `(Active/Standby: ${names.join(', ')})`;
          break;
        }
      }
      return g.required === false ? `[soft] ${expr}` : expr;
    });

  return clauses.join(' AND ');
}

/**
 * Validate threshold pair (`degradation_threshold`, `failure_threshold`) matching backend `validation.py`.
 */
export function validateThresholdPair(
  degradationThreshold: number | undefined,
  failureThreshold: number | undefined
): ThresholdValidationResult {
  for (const val of [degradationThreshold, failureThreshold]) {
    if (val === undefined) continue;
    if (typeof val !== 'number' || !Number.isFinite(val)) {
      return { valid: false, errorCode: 'not_finite' };
    }
    if (val < 0 || val > 1) {
      return { valid: false, errorCode: 'out_of_range' };
    }
  }
  if (
    degradationThreshold !== undefined &&
    failureThreshold !== undefined &&
    degradationThreshold > failureThreshold
  ) {
    return { valid: false, errorCode: 'deg_exceeds_fail' };
  }
  return { valid: true };
}

/**
 * Sanitize and validate a `ComponentDependencyGroupProp` draft before persisting to `component.properties.dependency_groups`.
 */
export function normalizeDependencyGroupForSave(
  draft: ComponentDependencyGroupProp
): ComponentDependencyGroupProp {
  const memberIds = Array.from(new Set(draft.member_ids.map((m) => m.trim()).filter(Boolean)));
  const standbyIds = Array.from(
    new Set((draft.standby_ids ?? []).map((s) => s.trim()).filter((s) => s && !memberIds.includes(s)))
  );
  const out: ComponentDependencyGroupProp = {
    group_id: draft.group_id.trim(),
    operator: draft.operator,
    member_ids: memberIds,
  };
  if (draft.operator === 'K_OF_N') {
    const k = draft.minimum_required ?? 1;
    out.minimum_required = Math.max(1, Math.min(Math.trunc(k), Math.max(1, memberIds.length)));
  } else if (draft.minimum_required !== undefined && Number.isInteger(draft.minimum_required)) {
    out.minimum_required = draft.minimum_required;
  }
  if (draft.operator === 'QUORUM' && draft.quorum_size !== undefined && Number.isInteger(draft.quorum_size)) {
    out.quorum_size = draft.quorum_size;
  }
  if (draft.operator === 'ACTIVE_STANDBY' && standbyIds.length > 0) {
    out.standby_ids = standbyIds;
  }
  if (draft.required === false) {
    out.required = false;
  }
  if (draft.allow_degraded_member === false) {
    out.allow_degraded_member = false;
  }
  if (draft.weight !== undefined && isFiniteUnitFloat(draft.weight)) {
    out.weight = Math.round(draft.weight * 1000) / 1000;
  }
  return out;
}

/**
 * Validate a dependency group draft in strict parity with `_validate_dependency_groups_prop` in `validation.py`.
 */
export function validateDependencyGroupDraft(
  draft: ComponentDependencyGroupProp,
  existingGroupIds: ReadonlySet<string>,
  editingOriginalGroupId?: string
): DependencyGroupDraftValidation {
  const errors: string[] = [];
  const gid = draft.group_id.trim();
  if (!gid || !isSafeConfigIdentifier(draft.group_id, MAX_GROUP_ID_LENGTH)) {
    errors.push('group_id_invalid');
  } else if (gid !== editingOriginalGroupId && existingGroupIds.has(gid)) {
    errors.push('group_id_duplicate');
  }

  if (!ALLOWED_DEPENDENCY_OPERATORS.has(draft.operator)) {
    errors.push('operator_invalid');
  }

  const uniqueMembers = Array.from(new Set(draft.member_ids.filter((m) => m.trim().length > 0)));
  if (uniqueMembers.length === 0 || uniqueMembers.length > MAX_MEMBERS_PER_GROUP) {
    errors.push('members_invalid');
  }

  if (draft.operator === 'K_OF_N') {
    const k = draft.minimum_required;
    if (k === undefined || !Number.isInteger(k) || k < 1 || k > uniqueMembers.length) {
      errors.push('minimum_required_invalid');
    }
  } else if (draft.minimum_required !== undefined) {
    if (!Number.isInteger(draft.minimum_required) || draft.minimum_required < 1 || draft.minimum_required > uniqueMembers.length) {
      errors.push('minimum_required_invalid');
    }
  }

  if (draft.quorum_size !== undefined) {
    if (!Number.isInteger(draft.quorum_size) || draft.quorum_size < 1 || draft.quorum_size > uniqueMembers.length) {
      errors.push('quorum_size_invalid');
    }
  }

  if (draft.standby_ids && draft.standby_ids.length > MAX_MEMBERS_PER_GROUP) {
    errors.push('standby_invalid');
  }

  if (draft.weight !== undefined && !isFiniteUnitFloat(draft.weight)) {
    errors.push('weight_invalid');
  }

  return { valid: errors.length === 0, errors };
}

/**
 * Suggest a unique readable group ID for a component (e.g., `dep-group-1`, `or-group-1`, `quorum-1`).
 */
export function suggestNextGroupId(
  operator: DependencyGroupOperator,
  existingGroupIds: ReadonlySet<string>
): string {
  const prefixMap: Record<DependencyGroupOperator, string> = {
    AND: 'and-group',
    OR: 'ha-pool',
    K_OF_N: 'k-of-n',
    QUORUM: 'quorum',
    ACTIVE_STANDBY: 'failover',
  };
  const prefix = prefixMap[operator] ?? 'dep-group';
  let idx = 1;
  while (existingGroupIds.has(`${prefix}-${idx}`)) {
    idx += 1;
  }
  return `${prefix}-${idx}`;
}

/**
 * Return all components (outside `candidateRemoveIds`) whose `properties.dependency_groups`
 * reference any component ID in `candidateRemoveIds` (via `member_ids` or `standby_ids`).
 */
export function findComponentsReferencingInDepGroups(
  components: readonly ComponentNode[],
  candidateRemoveIds: ReadonlySet<string>
): ComponentNode[] {
  if (candidateRemoveIds.size === 0) return [];
  return components.filter((comp) => {
    if (candidateRemoveIds.has(comp.id)) return false;
    const groups = extractComponentDependencyGroups(comp.properties);
    return groups.some(
      (grp) =>
        grp.member_ids.some((id) => candidateRemoveIds.has(id)) ||
        (grp.standby_ids ?? []).some((id) => candidateRemoveIds.has(id))
    );
  });
}

/**
 * Clean up `member_ids` and `standby_ids` references when components in `removedIds` are deleted.
 * - Drops empty groups (`member_ids.length === 0`).
 * - Clamps `minimum_required` / `quorum_size` to `<= remaining member_ids.length` so saved models
 *   never violate backend validation invariants after a node deletion.
 */
export function cleanupDependencyGroupReferences(
  components: readonly ComponentNode[],
  removedIds: ReadonlySet<string>
): ReferenceCleanupResult {
  if (removedIds.size === 0) {
    return {
      components: [...components],
      affectedComponentIds: [],
      removedGroupCount: 0,
      adjustedGroupCount: 0,
    };
  }

  const affectedComponentIds: string[] = [];
  let removedGroupCount = 0;
  let adjustedGroupCount = 0;

  const updated = components.map((comp) => {
    const groups = extractComponentDependencyGroups(comp.properties);
    if (groups.length === 0) return comp;

    let changed = false;
    const nextGroups: ComponentDependencyGroupProp[] = [];

    for (const grp of groups) {
      const nextMembers = grp.member_ids.filter((id) => !removedIds.has(id));
      const nextStandby = (grp.standby_ids ?? []).filter((id) => !removedIds.has(id));
      const membersChanged = nextMembers.length !== grp.member_ids.length;
      const standbyChanged = nextStandby.length !== (grp.standby_ids?.length ?? 0);

      if (!membersChanged && !standbyChanged) {
        nextGroups.push(grp);
        continue;
      }

      changed = true;
      if (nextMembers.length === 0) {
        removedGroupCount += 1;
        continue;
      }

      adjustedGroupCount += 1;
      const nextGrp: ComponentDependencyGroupProp = {
        ...grp,
        member_ids: nextMembers,
      };
      if (nextStandby.length > 0) {
        nextGrp.standby_ids = nextStandby;
      } else {
        delete nextGrp.standby_ids;
      }
      if (nextGrp.minimum_required !== undefined && nextGrp.minimum_required > nextMembers.length) {
        nextGrp.minimum_required = nextMembers.length;
      }
      if (nextGrp.quorum_size !== undefined && nextGrp.quorum_size > nextMembers.length) {
        nextGrp.quorum_size = nextMembers.length;
      }
      nextGroups.push(nextGrp);
    }

    if (!changed) return comp;
    affectedComponentIds.push(comp.id);
    const nextProps: Record<string, ComponentPropValue> = { ...comp.properties };
    if (nextGroups.length > 0) {
      nextProps.dependency_groups = nextGroups;
    } else {
      delete nextProps.dependency_groups;
    }
    return { ...comp, properties: nextProps };
  });

  return {
    components: updated,
    affectedComponentIds,
    removedGroupCount,
    adjustedGroupCount,
  };
}

/**
 * Compact edge label suffix for explicit propagation config on canvas (strictly presentation-only).
 * Returns empty array when edge uses inherited defaults and has no explicit group.
 */
export function buildEdgePropagationBadges(
  edge: Pick<RelationshipEdge, 'source' | 'type_key' | 'properties'>,
  allRelationships?: readonly RelationshipEdge[]
): string[] {
  const badges: string[] = [];
  const rawGrp = edge.properties.dependency_group;
  if (typeof rawGrp === 'string' && rawGrp.trim()) {
    const grpName = rawGrp.trim();
    const rawOp =
      typeof edge.properties.dependency_operator === 'string' &&
      ALLOWED_DEPENDENCY_OPERATORS.has(edge.properties.dependency_operator.trim().toUpperCase())
        ? (edge.properties.dependency_operator.trim().toUpperCase() as DependencyGroupOperator)
        : 'AND';
    const siblingCount = allRelationships
      ? allRelationships.filter(
          (e) =>
            e.source === edge.source &&
            typeof e.properties.dependency_group === 'string' &&
            e.properties.dependency_group.trim() === grpName
        ).length
      : 1;
    const minReq =
      typeof edge.properties.minimum_required === 'number' && Number.isInteger(edge.properties.minimum_required)
        ? edge.properties.minimum_required
        : undefined;
    const opBadge = formatOperatorBadge(rawOp, Math.max(1, siblingCount), minReq);
    badges.push(`[${opBadge}: ${grpName}]`);
  }
  const rawWeight = edge.properties.dependency_weight;
  if (isFiniteUnitFloat(rawWeight)) {
    badges.push(`w=${rawWeight.toFixed(2)}`);
  }
  return badges;
}
