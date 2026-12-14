import type {
  AnalysisReport,
  ComponentNode,
  ComponentTypeDef,
  InfraModel,
  ModelVulnerabilityMatchResponse,
  ParentRollup,
  RelationshipEdge,
  VirtualMainEdge,
} from '../types/infratwin';

export function isBlueprintOnlyType(t: ComponentTypeDef | undefined): boolean {
  return t?.presentation_scope === 'blueprint_only';
}

export function isInternalComponent(
  node: ComponentNode,
  typeMap: Map<string, ComponentTypeDef>
): boolean {
  const type = typeMap.get(`${node.type_key}@${node.type_version}`);
  return isBlueprintOnlyType(type) || (!!node.parent_id && type?.presentation_scope !== 'both');
}

export function getMainGraphComponents(
  model: InfraModel,
  typeMap: Map<string, ComponentTypeDef>
): ComponentNode[] {
  return model.components.filter((c) => !isInternalComponent(c, typeMap));
}

export function getRootAncestorId(nodeId: string, nodesById: Map<string, ComponentNode>): string {
  let cur = nodesById.get(nodeId);
  const seen = new Set<string>([nodeId]);
  while (cur?.parent_id && nodesById.has(cur.parent_id) && !seen.has(cur.parent_id)) {
    seen.add(cur.parent_id);
    cur = nodesById.get(cur.parent_id);
  }
  return cur?.id ?? nodeId;
}

export function getBlueprintOwnerId(
  nodeId: string,
  nodesById: Map<string, ComponentNode>,
  typeMap: Map<string, ComponentTypeDef>
): string | undefined {
  let node = nodesById.get(nodeId);
  if (!node || !isInternalComponent(node, typeMap)) return;

  // A service can own a topology even when it is nested under a host.
  const seen = new Set([nodeId]);
  while (node.parent_id && !seen.has(node.parent_id)) {
    const parent = nodesById.get(node.parent_id);
    if (!parent) return;
    seen.add(parent.id);
    const type = typeMap.get(`${parent.type_key}@${parent.type_version}`);
    if (type && !isBlueprintOnlyType(type)) return parent.id;
    node = parent;
  }
}

export function getMainGraphRepresentativeId(
  nodeId: string,
  nodesById: Map<string, ComponentNode>,
  typeMap: Map<string, ComponentTypeDef>
): string {
  let node = nodesById.get(nodeId);
  const seen = new Set([nodeId]);
  while (node?.parent_id && isInternalComponent(node, typeMap) && !seen.has(node.parent_id)) {
    const parent = nodesById.get(node.parent_id);
    if (!parent) break;
    seen.add(parent.id);
    node = parent;
  }
  return node?.id ?? nodeId;
}

export function buildChildrenByParentMap(
  components: ComponentNode[]
): Map<string, ComponentNode[]> {
  const byParent = new Map<string, ComponentNode[]>();
  for (const c of components) {
    if (c.parent_id) {
      const list = byParent.get(c.parent_id);
      if (list) list.push(c);
      else byParent.set(c.parent_id, [c]);
    }
  }
  return byParent;
}

export function getDescendants(
  parentId: string,
  components: ComponentNode[],
  prebuiltByParent?: Map<string, ComponentNode[]>
): ComponentNode[] {
  const byParent = prebuiltByParent ?? buildChildrenByParentMap(components);
  const direct = byParent.get(parentId);
  if (!direct || direct.length === 0) return [];
  const out: ComponentNode[] = [];
  const seen = new Set<string>([parentId]);
  const queue: ComponentNode[] = [...direct];
  let head = 0;
  while (head < queue.length) {
    const cur = queue[head++];
    if (seen.has(cur.id)) continue;
    seen.add(cur.id);
    out.push(cur);
    const kids = byParent.get(cur.id);
    if (kids) {
      for (let i = 0; i < kids.length; i += 1) {
        queue.push(kids[i]);
      }
    }
  }
  return out;
}

/**
 * Declaratively resolves which internal resource types are allowed inside a given parent component.
 * Reads both parent's `hierarchy_rules.allowed_child_types` AND any child type's `allowed_parent_types`
 * (including user-registered custom component types).
 */
export function getAllowedChildTypes(
  parentType: ComponentTypeDef | undefined,
  allTypes: ComponentTypeDef[],
  enabledRoles?: string[]
): ComponentTypeDef[] {
  if (!parentType) return [];
  const activeRoleSet = new Set(enabledRoles ?? []);
  const explicit = new Set<string>(parentType.hierarchy_rules?.allowed_child_types ?? []);

  // Merge role-expanded child types from backend hierarchy_rules.role_extensions and technology_profile.optional_roles
  const roleExtensions = parentType.hierarchy_rules?.role_extensions;
  if (roleExtensions) {
    for (const rkey of activeRoleSet) {
      for (const ck of roleExtensions[rkey]?.allowed_child_types ?? []) {
        explicit.add(ck);
      }
    }
  }
  for (const optRole of parentType.technology_profile?.optional_roles ?? []) {
    if (activeRoleSet.has(optRole.key)) {
      for (const ck of optRole.additional_child_types ?? []) {
        explicit.add(ck);
      }
    }
  }

  const domain = parentType.blueprint_domain ?? null;

  // Also include nested child types of direct children (e.g. pg_schema -> pg_table, k8s_namespace -> k8s_deployment -> k8s_pod)
  const matching = new Map<string, ComponentTypeDef>();
  for (const t of allTypes) {
    if (t.key === parentType.key) continue;
    const rawReqRoles = t.hierarchy_rules?.required_parent_roles;
    if (Array.isArray(rawReqRoles)) {
      if (rawReqRoles.length > 0 && !rawReqRoles.some((rk) => activeRoleSet.has(rk))) {
        continue;
      }
    } else if (rawReqRoles && typeof rawReqRoles === 'object') {
      const reqRole = rawReqRoles[parentType.key];
      if (reqRole && !activeRoleSet.has(reqRole)) {
        continue;
      }
    }
    const allowedParents = t.hierarchy_rules?.allowed_parent_types ?? [];
    if (
      explicit.has(t.key) ||
      allowedParents.includes(parentType.key) ||
      (domain && t.blueprint_domain === domain && t.presentation_scope === 'blueprint_only')
    ) {
      matching.set(t.key, t);
    }
  }
  return [...matching.values()];
}

export function computeLocalVirtualMainEdges(
  model: InfraModel,
  typeMap: Map<string, ComponentTypeDef>
): VirtualMainEdge[] {
  const nodesById = new Map(model.components.map((c) => [c.id, c]));
  const grouped = new Map<string, VirtualMainEdge['underlying_edges']>();

  for (const edge of model.relationships) {
    const src = nodesById.get(edge.source);
    const tgt = nodesById.get(edge.target);
    if (!src || !tgt) continue;
    const srcInt = isInternalComponent(src, typeMap);
    const tgtInt = isInternalComponent(tgt, typeMap);
    if (!srcInt && !tgtInt) continue;

    const rootSrc = getMainGraphRepresentativeId(src.id, nodesById, typeMap);
    const rootTgt = getMainGraphRepresentativeId(tgt.id, nodesById, typeMap);
    if (rootSrc === rootTgt) continue;

    const key = `${rootSrc}::${rootTgt}`;
    const list = grouped.get(key) ?? [];
    list.push({
      id: edge.id,
      source: edge.source,
      source_name: src.name,
      source_type: src.type_key,
      source_internal: srcInt,
      target: edge.target,
      target_name: tgt.name,
      target_type: tgt.type_key,
      target_internal: tgtInt,
      type_key: edge.type_key,
    });
    grouped.set(key, list);
  }

  const out: VirtualMainEdge[] = [];
  for (const [key, items] of grouped.entries()) {
    const [rootSrc, rootTgt] = key.split('::');
    const counts = new Map<string, number>();
    for (const it of items) {
      counts.set(it.type_key, (counts.get(it.type_key) ?? 0) + 1);
    }
    const sortedTypes = [...counts.entries()].sort((a, b) => b[1] - a[1]);
    out.push({
      id: `virtual-${rootSrc}--${rootTgt}`,
      source: rootSrc,
      source_name: nodesById.get(rootSrc)?.name ?? rootSrc,
      target: rootTgt,
      target_name: nodesById.get(rootTgt)?.name ?? rootTgt,
      primary_type_key: sortedTypes[0]?.[0] ?? 'CONNECTS_TO',
      type_keys: sortedTypes.map((x) => x[0]),
      underlying_count: items.length,
      underlying_edges: items,
    });
  }
  return out;
}

export interface LocalParentRollup {
  childCount: number;
  propagatedCveCount: number;
  propagatedMisconfigCount: number;
  propagatedWarningCount: number;
  crossEdgeCount: number;
}

export function computeLocalParentRollups(
  model: InfraModel,
  typeMap: Map<string, ComponentTypeDef>,
  liveAnalysis: AnalysisReport | null,
  vulnMatch: ModelVulnerabilityMatchResponse | null | undefined
): Map<string, LocalParentRollup> {
  const result = new Map<string, LocalParentRollup>();
  const nodesById = new Map(model.components.map((c) => [c.id, c]));

  const cveByNode = new Map<string, number>();
  for (const cm of vulnMatch?.components ?? []) {
    if (cm.vulnerability_count > 0) cveByNode.set(cm.component_id, cm.vulnerability_count);
  }
  const misByNode = new Map<string, number>();
  for (const m of vulnMatch?.misconfigurations ?? []) {
    misByNode.set(m.component_id, (misByNode.get(m.component_id) ?? 0) + 1);
  }
  const warnByNode = new Map<string, number>();
  for (const iss of liveAnalysis?.compatibility_issues ?? []) {
    if (iss.component_id && (iss.severity === 'error' || iss.severity === 'warning')) {
      warnByNode.set(iss.component_id, (warnByNode.get(iss.component_id) ?? 0) + 1);
    }
  }

  const crossByRoot = new Map<string, number>();
  for (const e of model.relationships) {
    const sn = nodesById.get(e.source);
    const tn = nodesById.get(e.target);
    if (!sn || !tn) continue;
    const rsrc = getRootAncestorId(sn.id, nodesById);
    const rtgt = getRootAncestorId(tn.id, nodesById);
    if (rsrc !== rtgt) {
      if (sn.parent_id) crossByRoot.set(rsrc, (crossByRoot.get(rsrc) ?? 0) + 1);
      if (tn.parent_id) crossByRoot.set(rtgt, (crossByRoot.get(rtgt) ?? 0) + 1);
    }
  }

  // INFRA-183: Build parent->children tree index ONCE in O(N) instead of O(R * N)
  const byParent = buildChildrenByParentMap(model.components);

  for (const root of getMainGraphComponents(model, typeMap)) {
    const desc = getDescendants(root.id, model.components, byParent);
    if (desc.length === 0) continue;
    let cves = 0;
    let mis = 0;
    let warns = 0;
    for (const ch of desc) {
      cves += cveByNode.get(ch.id) ?? 0;
      mis += misByNode.get(ch.id) ?? 0;
      warns += warnByNode.get(ch.id) ?? 0;
    }
    const serverRollup: ParentRollup | undefined =
      vulnMatch?.parent_rollups?.[root.id] ?? liveAnalysis?.parent_rollups?.[root.id];
    result.set(root.id, {
      childCount: desc.length,
      propagatedCveCount: serverRollup?.propagated_cve_count ?? cves,
      propagatedMisconfigCount: serverRollup?.propagated_misconfig_count ?? mis,
      propagatedWarningCount:
        (serverRollup?.propagated_warning_count ?? 0) +
          (serverRollup?.propagated_error_count ?? 0) || warns,
      crossEdgeCount: crossByRoot.get(root.id) ?? 0,
    });
  }
  return result;
}

export function getExternalRelationshipsForSubtree(
  rootId: string,
  model: InfraModel
): {
  internalEdges: RelationshipEdge[];
  externalEdges: {
    edge: RelationshipEdge;
    direction: 'incoming' | 'outgoing';
    localNode: ComponentNode;
    remoteNode: ComponentNode;
    remoteRoot: ComponentNode;
    isCrossBlueprint: boolean;
  }[];
} {
  const nodesById = new Map(model.components.map((c) => [c.id, c]));
  const desc = getDescendants(rootId, model.components);
  const subtreeIds = new Set<string>([rootId, ...desc.map((d) => d.id)]);

  const internalEdges: RelationshipEdge[] = [];
  const externalEdges: {
    edge: RelationshipEdge;
    direction: 'incoming' | 'outgoing';
    localNode: ComponentNode;
    remoteNode: ComponentNode;
    remoteRoot: ComponentNode;
    isCrossBlueprint: boolean;
  }[] = [];

  for (const edge of model.relationships) {
    const srcIn = subtreeIds.has(edge.source);
    const tgtIn = subtreeIds.has(edge.target);
    if (srcIn && tgtIn) {
      internalEdges.push(edge);
    } else if (srcIn || tgtIn) {
      const localId = srcIn ? edge.source : edge.target;
      const remoteId = srcIn ? edge.target : edge.source;
      const localNode = nodesById.get(localId);
      const remoteNode = nodesById.get(remoteId);
      if (!localNode || !remoteNode) continue;
      const remoteRootId = getRootAncestorId(remoteNode.id, nodesById);
      const remoteRoot = nodesById.get(remoteRootId) ?? remoteNode;
      externalEdges.push({
        edge,
        direction: srcIn ? 'outgoing' : 'incoming',
        localNode,
        remoteNode,
        remoteRoot,
        isCrossBlueprint: Boolean(remoteNode.parent_id),
      });
    }
  }
  return { internalEdges, externalEdges };
}
